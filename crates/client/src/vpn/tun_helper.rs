//! A client of `chisel-tun-helper` (docs/vpn-helper.md), the privileged helper that opens a
//! TUN, routes into it and, when its own start allows it, forwards and masquerades for it. The
//! unprivileged process asks over the helper's Unix socket, one text line a command, and the
//! TUN's descriptor comes back with the reply to `open-tun`. What the connection added goes when
//! it closes, so holding a [`TunHelper`] holds the routes and rules.

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use chisel_core::prefix::Prefix;

use super::tun::recv_with_fd;

/// The longest command or reply line, newline included.
const MAX_LINE: usize = 256;

/// A connection to the TUN helper. Each call is one command and waits for its reply.
#[derive(Debug)]
pub struct TunHelper {
    stream: UnixStream,
}

impl TunHelper {
    /// Connect to the helper's socket.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<TunHelper> {
        Ok(TunHelper::from_stream(UnixStream::connect(path)?))
    }

    /// A helper over an already connected stream.
    pub fn from_stream(stream: UnixStream) -> TunHelper {
        TunHelper { stream }
    }

    /// Have the helper create the TUN `name` with `mtu`, up, and return its descriptor.
    pub fn open_tun(&mut self, name: &str, mtu: usize) -> io::Result<OwnedFd> {
        self.command(&format!("open-tun {name} {mtu}"))?
            .ok_or_else(|| io::Error::other("the TUN helper sent no descriptor"))
    }

    /// Route `prefix` through the TUN `name`.
    pub fn add_route(&mut self, name: &str, prefix: Prefix) -> io::Result<()> {
        self.command(&format!("route-add {name} {prefix}"))
            .map(drop)
    }

    /// Switch the TUN's own IPv4 forwarding (the helper needs `--allow-nat`).
    pub fn forward(&mut self, name: &str, on: bool) -> io::Result<()> {
        let on = if on { "on" } else { "off" };
        self.command(&format!("forward {name} {on}")).map(drop)
    }

    /// Masquerade traffic from `prefix` that came in on the TUN as it leaves through `oif` (the
    /// helper needs `--allow-nat` and `--nat-out`).
    pub fn nat(&mut self, name: &str, prefix: Prefix, oif: &str) -> io::Result<()> {
        self.command(&format!("nat {name} {prefix} {oif}"))
            .map(drop)
    }

    /// Resolves once the helper's end of the connection closes or fails: what the helper added
    /// for it (routes, forwarding, masquerades) is then no longer its to guard. Watched by a
    /// thread of its own on a duplicate of the connection, which reads what arrives: start it
    /// only once every command has had its reply (the helper sends nothing unasked).
    pub fn closed(&self) -> io::Result<impl Future<Output = ()> + Send + use<>> {
        let mut watch = self.stream.try_clone()?;
        let (gone, heard) = tokio::sync::oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("tun-helper-watch".into())
            .spawn(move || {
                until_closed(&mut watch);
                let _ = gone.send(());
            })?;
        Ok(async move {
            let _ = heard.await;
        })
    }

    /// Send `line` and read the reply; the descriptor that came with it, if any. An `err`
    /// reply is an error with the helper's reason.
    fn command(&mut self, line: &str) -> io::Result<Option<OwnedFd>> {
        if line.contains(['\n', '\r']) || line.len() >= MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not one command line",
            ));
        }
        self.stream.write_all(format!("{line}\n").as_bytes())?;
        // A descriptor arrives with the first byte of its reply, so read byte by byte.
        let (mut reply, mut fd) = (Vec::new(), None);
        loop {
            let mut byte = [0u8; 1];
            let (n, got) = recv_with_fd(&self.stream, &mut byte)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            fd = fd.or(got);
            if byte[0] == b'\n' {
                break;
            }
            reply.push(byte[0]);
            if reply.len() >= MAX_LINE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the TUN helper's reply is too long",
                ));
            }
        }
        match String::from_utf8_lossy(&reply).as_ref() {
            "ok" => Ok(fd),
            other => Err(io::Error::other(match other.strip_prefix("err ") {
                Some(why) => format!("the TUN helper refused {line:?}: {why}"),
                None => format!("the TUN helper answered {other:?}"),
            })),
        }
    }
}

/// Read `stream` until it ends or fails; an interrupted read is read again.
fn until_closed(stream: &mut impl Read) {
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

impl Drop for TunHelper {
    /// Close the connection for every duplicate of it too (the [`TunHelper::closed`] watcher's),
    /// so the helper removes what it added as soon as this goes.
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a reader returns, one call each; then the end of the stream.
    struct Script(Vec<io::Result<usize>>);

    impl Read for Script {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            match self.0.is_empty() {
                true => Ok(0),
                false => self.0.remove(0),
            }
        }
    }

    /// crs-rqvn review: a signal interrupting the watcher's read is not the helper going.
    #[test]
    fn the_watch_reads_past_an_interrupt_and_ends_at_the_close() {
        let mut stream = Script(vec![
            Err(io::ErrorKind::Interrupted.into()),
            Ok(3),
            Err(io::ErrorKind::Interrupted.into()),
        ]);
        until_closed(&mut stream);
        assert!(stream.0.is_empty(), "every read was made before the close");
        let mut broken = Script(vec![Err(io::ErrorKind::ConnectionReset.into()), Ok(1)]);
        until_closed(&mut broken);
        assert_eq!(broken.0.len(), 1, "an error is the end");
    }
}
