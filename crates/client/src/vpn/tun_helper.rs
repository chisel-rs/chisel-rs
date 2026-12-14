//! A client of `chisel-tun-helper` (docs/vpn-helper.md), the privileged helper that opens a
//! TUN, routes into it and, when its own start allows it, forwards and masquerades for it. The
//! unprivileged process asks over the helper's Unix socket, one text line a command, and the
//! TUN's descriptor comes back with the reply to `open-tun`. What the connection added goes when
//! it closes, so holding a [`TunHelper`] holds the routes and rules.

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use chisel_core::prefix::Prefix;

use super::tun::{hang_up, recv_with_fd};

/// The longest command or reply line, newline included.
const MAX_LINE: usize = 256;

/// How long one command may take, from sending it to its reply: the helper answers at once
/// unless `ip` hangs, and a helper that has stopped answering must not hang the VPN.
const DEADLINE: Duration = Duration::from_secs(15);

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
        TunHelper { stream }.with_deadline(DEADLINE)
    }

    /// The same connection, with each command bounded by `deadline` (both its write and its
    /// reply) in place of the default.
    pub fn with_deadline(self, deadline: Duration) -> TunHelper {
        // Setting a nonzero timeout on a connected socket cannot fail.
        let _ = self.stream.set_read_timeout(Some(deadline));
        let _ = self.stream.set_write_timeout(Some(deadline));
        self
    }

    /// Have the helper create the TUN `name` with `mtu`, up, and return its descriptor.
    pub fn open_tun(&mut self, name: &str, mtu: usize) -> io::Result<OwnedFd> {
        self.command(&format!("open-tun {name} {mtu}"), true)?
            .ok_or_else(|| io::Error::other("the TUN helper sent no descriptor"))
    }

    /// Give the TUN `name` the host address `addr` (`/32` or `/128`).
    pub fn add_addr(&mut self, name: &str, addr: IpAddr) -> io::Result<()> {
        self.simple(&format!("addr {name} {}", Prefix::host(addr)))
    }

    /// Route `prefix` through the TUN `name`.
    pub fn add_route(&mut self, name: &str, prefix: Prefix) -> io::Result<()> {
        self.simple(&format!("route-add {name} {prefix}"))
    }

    /// Remove the route to `prefix` this connection added through the TUN `name`.
    pub fn del_route(&mut self, name: &str, prefix: Prefix) -> io::Result<()> {
        self.simple(&format!("route-del {name} {prefix}"))
    }

    /// Switch the TUN's own IPv4 forwarding (the helper needs `--allow-nat`).
    pub fn forward(&mut self, name: &str, on: bool) -> io::Result<()> {
        let on = if on { "on" } else { "off" };
        self.simple(&format!("forward {name} {on}"))
    }

    /// Masquerade traffic from `prefix` that came in on the TUN as it leaves through `oif` (the
    /// helper needs `--allow-nat` and `--nat-out`).
    pub fn nat(&mut self, name: &str, prefix: Prefix, oif: &str) -> io::Result<()> {
        self.simple(&format!("nat {name} {prefix} {oif}"))
    }

    /// Resolves once the helper's end of the connection closes or fails: what the helper added
    /// for it (routes, forwarding, masquerades) is then no longer its to guard. Watched by a
    /// thread of its own on a duplicate of the connection, which waits for the hang-up and
    /// reads nothing, so commands still get their replies while it runs.
    pub fn closed(&self) -> io::Result<impl Future<Output = ()> + Send + use<>> {
        let watch = self.stream.try_clone()?;
        let (gone, heard) = tokio::sync::oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("tun-helper-watch".into())
            .spawn(move || {
                until_closed(&mut HangUp(watch));
                let _ = gone.send(());
            })?;
        Ok(async move {
            let _ = heard.await;
        })
    }

    /// A command whose reply carries nothing: `ok`, or the helper's reason.
    fn simple(&mut self, line: &str) -> io::Result<()> {
        self.command(line, false).map(drop)
    }

    /// Send `line` and read the reply; the descriptor that came with it, if `takes_fd`. An
    /// `err` reply is an error with the helper's reason. `SCM_RIGHTS` is taken once: more than
    /// one descriptor, or one with a reply that carries none, is an error, and none is kept.
    fn command(&mut self, line: &str, takes_fd: bool) -> io::Result<Option<OwnedFd>> {
        if line.contains(['\n', '\r']) || line.len() >= MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not one command line",
            ));
        }
        self.stream.write_all(format!("{line}\n").as_bytes())?;
        // A descriptor arrives with the first byte of its reply, so read byte by byte.
        let (mut reply, mut fds) = (Vec::new(), Vec::new());
        loop {
            let mut byte = [0u8; 1];
            let (n, got) = recv_with_fd(&self.stream, &mut byte)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            fds.extend(got);
            if fds.len() > usize::from(takes_fd) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the TUN helper sent a descriptor {line:?} does not take"),
                ));
            }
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
            "ok" => Ok(fds.pop()),
            other => Err(io::Error::other(match other.strip_prefix("err ") {
                Some(why) => format!("the TUN helper refused {line:?}: {why}"),
                None => format!("the TUN helper answered {other:?}"),
            })),
        }
    }
}

/// Read `stream` until it ends or fails; an interrupted read is read again.
/// A connection read only for its hang-up: a read waits for the peer to close its end and then
/// says so (`Ok(0)`), and never takes what the peer sent.
struct HangUp(UnixStream);

impl Read for HangUp {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        hang_up(&self.0).map(|()| 0)
    }
}

fn until_closed(stream: &mut impl Read) {
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            // Interrupted, or the command deadline the duplicate shares: not a close.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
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
    use super::super::tun::send_with_fds;
    use super::*;
    use std::os::fd::{AsRawFd, RawFd};
    use std::time::{Duration, Instant};

    /// A helper that reads one command line and answers with `reply`, the descriptors in
    /// `fds` sent with its first byte (and, with `split`, the second descriptor with its last
    /// byte); the command it read comes back from the thread.
    fn helper(
        reply: &'static [u8],
        fds: Vec<OwnedFd>,
        split: bool,
    ) -> (TunHelper, std::thread::JoinHandle<String>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            let mut theirs = theirs;
            while theirs.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
            if split && raw.len() == 2 && reply.len() > 1 {
                send_with_fds(&theirs, &reply[..1], &raw[..1]).unwrap();
                send_with_fds(&theirs, &reply[1..], &raw[1..]).unwrap();
            } else {
                send_with_fds(&theirs, reply, &raw).unwrap();
            }
            // Keep the connection open until the client has read the reply.
            let _ = theirs.read(&mut byte);
            String::from_utf8(line).unwrap()
        });
        (TunHelper::from_stream(ours), thread)
    }

    fn a_descriptor() -> OwnedFd {
        let (a, _b) = UnixStream::pair().unwrap();
        a.into()
    }

    /// crs-javd: the client end of an L3 session gives its TUN the address it was granted
    /// (`addr`, a host address), and takes back a route it no longer holds (`route-del`).
    #[test]
    fn an_address_and_a_route_removal_are_one_command_each() {
        let (mut h, said) = helper(b"ok\n", vec![], false);
        h.add_addr("chisel-vpn", "100.64.0.7".parse().unwrap())
            .unwrap();
        drop(h);
        assert_eq!(said.join().unwrap(), "addr chisel-vpn 100.64.0.7/32");
        let (mut h, said) = helper(b"ok\n", vec![], false);
        h.add_addr("chisel-vpn", "fd64::7".parse().unwrap())
            .unwrap();
        drop(h);
        assert_eq!(said.join().unwrap(), "addr chisel-vpn fd64::7/128");
        let (mut h, said) = helper(b"ok\n", vec![], false);
        h.del_route("chisel-vpn", "10.0.0.0/8".parse().unwrap())
            .unwrap();
        drop(h);
        assert_eq!(said.join().unwrap(), "route-del chisel-vpn 10.0.0.0/8");
    }

    /// crs-javd: a descriptor is taken only with the reply to `open-tun`; one that comes with
    /// any other reply is refused, never kept.
    #[test]
    fn a_descriptor_with_a_reply_that_carries_none_is_refused() {
        let (mut h, said) = helper(b"ok\n", vec![a_descriptor()], false);
        let e = h
            .add_route("chisel-vpn", "10.0.0.0/8".parse().unwrap())
            .unwrap_err();
        drop(h);
        said.join().unwrap();
        assert!(e.to_string().contains("descriptor"), "{e}");
    }

    /// crs-javd: `SCM_RIGHTS` is taken once. Two descriptors with one reply, in one message
    /// or two, are refused, and neither is kept.
    #[test]
    fn a_reply_with_two_descriptors_is_refused() {
        for split in [false, true] {
            let (mut h, said) = helper(b"ok\n", vec![a_descriptor(), a_descriptor()], split);
            let e = h.open_tun("chisel-vpn", 1400).unwrap_err();
            drop(h);
            said.join().unwrap();
            assert!(e.to_string().contains("descriptor"), "split {split}: {e}");
        }
    }

    /// crs-javd: more descriptors than the control buffer holds (`MSG_CTRUNC`) are refused.
    #[test]
    fn truncated_descriptors_are_refused() {
        let many: Vec<OwnedFd> = (0..64).map(|_| a_descriptor()).collect();
        let (mut h, said) = helper(b"ok\n", many, false);
        let e = h.open_tun("chisel-vpn", 1400).unwrap_err();
        drop(h);
        said.join().unwrap();
        assert!(e.to_string().contains("truncated"), "{e}");
    }

    /// crs-javd: a helper that never answers fails the command within its deadline.
    #[test]
    fn a_helper_that_never_answers_fails_the_command_in_time() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut h = TunHelper::from_stream(ours).with_deadline(Duration::from_millis(300));
        let started = Instant::now();
        let e = h
            .add_route("chisel-vpn", "10.0.0.0/8".parse().unwrap())
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e:?}"
        );
    }

    /// crs-javd: the deadline on commands never reads as the helper going: the watcher waits
    /// through it for the real close.
    #[test]
    fn the_watch_outlasts_the_command_deadline() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let h = TunHelper::from_stream(ours).with_deadline(Duration::from_millis(100));
        let closed = h.closed().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let early = tokio::time::timeout(Duration::from_millis(500), closed).await;
            assert!(
                early.is_err(),
                "the watch ended at the deadline, not at the close"
            );
        });
        drop(theirs);
        drop(h);
    }

    /// crs-javd: a client's TUN asks the helper for routes all through its session, while
    /// the watch runs: the watch never takes a reply, and still ends at the close.
    #[test]
    fn commands_after_the_watch_starts_still_get_their_replies() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let answers = std::thread::spawn(move || {
            let mut theirs = theirs;
            let mut byte = [0u8; 1];
            while theirs.read(&mut byte).unwrap_or(0) == 1 {
                if byte[0] == b'\n' {
                    theirs.write_all(b"ok\n").unwrap();
                }
            }
            theirs
        });
        let mut h = TunHelper::from_stream(ours).with_deadline(Duration::from_secs(5));
        let closed = h.closed().unwrap();
        for n in 0..20u8 {
            let route = format!("10.{n}.0.0/16").parse().unwrap();
            h.add_route("chisel-vpn", route)
                .expect("the reply reached the command");
        }
        // The helper goes: its end closes.
        h.stream.shutdown(Shutdown::Write).unwrap();
        drop(answers.join().unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), closed)
                .await
                .expect("the watch ends at the close");
        });
    }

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
