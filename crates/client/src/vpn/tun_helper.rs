//! A client of `chisel-tun-helper` (docs/vpn-helper.md), the privileged helper that opens a
//! TUN, routes into it and, when its own start allows it, forwards and masquerades for it. The
//! unprivileged process asks over the helper's Unix socket, one text line a command, and the
//! TUN's descriptor comes back with the reply to `open-tun`. What the connection added goes when
//! it closes, so holding a [`TunHelper`] holds the routes and rules.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use chisel_core::prefix::Prefix;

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

    /// Stub (cycle 3's red): no command reaches the helper yet.
    fn command(&mut self, _line: &str) -> io::Result<Option<OwnedFd>> {
        let _ = (&self.stream, MAX_LINE);
        Err(io::Error::other("not yet"))
    }
}
