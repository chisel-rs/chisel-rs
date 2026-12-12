//! Serving one client of the helper: who may ask, what it may ask, and the state of its TUNs.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use crate::fdpass::send_with_fd;
use crate::protocol::{self, Cidr, Command, Frames, MAX_LINE, PROTOCOL_VERSION, Reply};

/// What the helper does to the system; [`crate::linux::Linux`] really does it, and a test
/// double records it.
pub trait Backend {
    /// Create the TUN `name` with `mtu`, up, framed as `frames`, and return its descriptor. The
    /// device goes when the last descriptor of it closes.
    fn open_tun(&mut self, name: &str, mtu: u32, frames: Frames) -> io::Result<OwnedFd>;
    fn add_addr(&mut self, name: &str, addr: IpAddr, len: u8) -> io::Result<()>;
    fn add_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()>;
    fn del_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()>;
}

/// Who may ask, and for what.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The uids that may use the helper (the peer's, from `SO_PEERCRED`).
    pub allowed_uids: Vec<u32>,
    /// Every TUN name starts with this.
    pub name_prefix: String,
    /// TUNs one connection may have open at once.
    pub max_tuns: usize,
    /// Routes one connection may have at once.
    pub max_routes: usize,
}

impl Policy {
    pub fn new(allowed_uids: Vec<u32>) -> Policy {
        Policy {
            allowed_uids,
            name_prefix: "chisel".into(),
            max_tuns: 4,
            max_routes: 256,
        }
    }
}

/// The uid of the process at the other end of `stream`, as the kernel reports it
/// (`SO_PEERCRED`): the peer cannot forge it.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    // SAFETY: an all-zero ucred is valid (integers).
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are live and sized for SO_PEERCRED, which fills at most `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// One line without its newline; `None` at a clean end of the stream. A longer line than
/// [`MAX_LINE`] is an error: the stream cannot be resynchronised after it.
fn read_line(stream: &mut impl Read) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if stream.read(&mut byte)? == 0 {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        if byte[0] == b'\n' {
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"));
        }
        if line.len() + 1 >= MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.push(byte[0]);
    }
}

/// What one connection has: its TUNs, and the routes it added to each.
#[derive(Default)]
struct Session {
    tuns: HashMap<String, Vec<Cidr>>,
}

impl Session {
    fn routes(&self) -> usize {
        self.tuns.values().map(Vec::len).sum()
    }

    fn tun(&mut self, name: &str) -> Result<&mut Vec<Cidr>, String> {
        self.tuns
            .get_mut(name)
            .ok_or_else(|| format!("no tun {name} on this connection"))
    }

    /// Run one command: the words of its `ok`, if any, and the descriptor to hand over with
    /// it, if the command made one.
    fn run(
        &mut self,
        policy: &Policy,
        backend: &mut dyn Backend,
        command: Command,
    ) -> Result<(Option<String>, Option<OwnedFd>), String> {
        let failed = |e: io::Error| e.to_string();
        match command {
            Command::Hello { version } => {
                if version != PROTOCOL_VERSION {
                    return Err(format!(
                        "the client speaks protocol {version} and this helper speaks \
                         {PROTOCOL_VERSION}: use a client and helper of the same protocol"
                    ));
                }
                let offers = Frames::VnetHdr.word().unwrap_or_default();
                Ok((Some(format!("{PROTOCOL_VERSION} {offers}")), None))
            }
            Command::OpenTun { name, mtu, frames } => {
                protocol::valid_name(&name, &policy.name_prefix).map_err(|e| e.to_string())?;
                if self.tuns.contains_key(&name) {
                    return Err(format!("tun {name} is already open on this connection"));
                }
                if self.tuns.len() >= policy.max_tuns {
                    return Err(format!("at most {} tuns per connection", policy.max_tuns));
                }
                let fd = backend.open_tun(&name, mtu, frames).map_err(failed)?;
                self.tuns.insert(name, Vec::new());
                Ok((frames.word().map(String::from), Some(fd)))
            }
            Command::Addr { name, cidr } => {
                self.tun(&name)?;
                backend
                    .add_addr(&name, cidr.addr, cidr.len)
                    .map_err(failed)?;
                Ok((None, None))
            }
            Command::RouteAdd { name, prefix } => {
                let total = self.routes();
                let routes = self.tun(&name)?;
                if routes.contains(&prefix) {
                    return Err(format!("{prefix} is already routed to {name}"));
                }
                if total >= policy.max_routes {
                    return Err(format!(
                        "at most {} routes per connection",
                        policy.max_routes
                    ));
                }
                backend.add_route(&name, prefix).map_err(failed)?;
                routes.push(prefix);
                Ok((None, None))
            }
            Command::RouteDel { name, prefix } => {
                let routes = self.tun(&name)?;
                let at = routes
                    .iter()
                    .position(|r| *r == prefix)
                    .ok_or_else(|| format!("{prefix} is not a route this connection added"))?;
                backend.del_route(&name, prefix).map_err(failed)?;
                routes.remove(at);
                Ok((None, None))
            }
            Command::Close { name } => {
                self.tun(&name)?;
                self.release(backend, &name);
                Ok((None, None))
            }
        }
    }

    /// Forget `name` and remove its routes (best effort: the device itself goes with its last
    /// descriptor).
    fn release(&mut self, backend: &mut dyn Backend, name: &str) {
        for prefix in self.tuns.remove(name).unwrap_or_default() {
            let _ = backend.del_route(name, prefix);
        }
    }
}

fn reply(stream: &mut UnixStream, reply: &Reply, fd: Option<&OwnedFd>) -> io::Result<()> {
    let line = reply.encode();
    match fd {
        Some(fd) => send_with_fd(stream, line.as_bytes(), fd.as_raw_fd()),
        None => stream.write_all(line.as_bytes()),
    }
}

/// Serve `stream` until its peer closes it: check the peer's uid, then answer each command.
/// What the connection added (routes) is removed when it ends.
pub fn serve_connection(
    mut stream: UnixStream,
    policy: &Policy,
    backend: &mut dyn Backend,
) -> io::Result<()> {
    let allowed = policy.allowed_uids.contains(&peer_uid(&stream)?);
    let mut session = Session::default();
    let result = (|| {
        while let Some(line) = read_line(&mut stream)? {
            let answer = if !allowed {
                Err("not allowed: this uid is not in the helper's allowed users".to_string())
            } else {
                protocol::parse(&line)
                    .map_err(|e| e.to_string())
                    .and_then(|command| session.run(policy, backend, command))
            };
            match answer {
                Ok((None, fd)) => reply(&mut stream, &Reply::Ok, fd.as_ref())?,
                Ok((Some(words), fd)) => reply(&mut stream, &Reply::OkWith(words), fd.as_ref())?,
                Err(why) => reply(&mut stream, &Reply::Err(why), None)?,
            }
        }
        Ok(())
    })();
    let names: Vec<String> = session.tuns.keys().cloned().collect();
    for name in names {
        session.release(backend, &name);
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::client::{Hello, Helper};
    use crate::protocol::Frames;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// A backend that records what it is asked, and hands out one end of a socketpair as a TUN.
    #[derive(Clone, Default)]
    pub struct Fake {
        pub calls: Arc<Mutex<Vec<String>>>,
        pub ends: Arc<Mutex<Vec<UnixStream>>>,
    }

    impl Backend for Fake {
        fn open_tun(&mut self, name: &str, mtu: u32, frames: Frames) -> io::Result<OwnedFd> {
            let mode = frames.word().map(|w| format!(" {w}")).unwrap_or_default();
            self.calls
                .lock()
                .unwrap()
                .push(format!("open-tun {name} {mtu}{mode}"));
            let (ours, theirs) = UnixStream::pair()?;
            self.ends.lock().unwrap().push(ours);
            Ok(theirs.into())
        }
        fn add_addr(&mut self, name: &str, addr: IpAddr, len: u8) -> io::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("addr {name} {addr}/{len}"));
            Ok(())
        }
        fn add_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("route-add {name} {prefix}"));
            Ok(())
        }
        fn del_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("route-del {name} {prefix}"));
            Ok(())
        }
    }

    fn me() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    /// A client connected to a served connection under `policy`; the backend's record.
    fn connect(policy: Policy) -> (Helper, Fake, thread::JoinHandle<()>) {
        let (client, server) = UnixStream::pair().unwrap();
        let fake = Fake::default();
        let mut backend = fake.clone();
        let handle = thread::spawn(move || {
            let _ = serve_connection(server, &policy, &mut backend);
        });
        (Helper::from_stream(client), fake, handle)
    }

    fn allowing_me() -> Policy {
        Policy::new(vec![me()])
    }

    #[test]
    fn the_peers_uid_is_the_kernels() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), me());
        assert_eq!(peer_uid(&b).unwrap(), me());
    }

    #[test]
    fn a_peer_not_in_the_allowed_users_is_refused_everything() {
        let (helper, fake, handle) = connect(Policy::new(vec![me() + 1]));
        let error = helper.open_tun("chisel0", 1400).unwrap_err().to_string();
        assert!(error.contains("not allowed"), "{error}");
        drop(helper);
        handle.join().unwrap();
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_tun_is_created_with_its_mtu_and_its_descriptor_reaches_the_client() {
        let (helper, fake, handle) = connect(allowing_me());
        let fd = helper.open_tun("chisel0", 1400).unwrap();
        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            ["open-tun chisel0 1400"]
        );
        // The client's descriptor is the device's other end: a packet the device sends arrives.
        let mut ours = fake.ends.lock().unwrap().pop().unwrap();
        std::io::Write::write_all(&mut ours, b"packet").unwrap();
        let mut got = [0u8; 6];
        let mut theirs = UnixStream::from(fd);
        std::io::Read::read_exact(&mut theirs, &mut got).unwrap();
        assert_eq!(&got, b"packet");
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn addresses_and_routes_apply_only_to_a_tun_this_connection_opened() {
        let (helper, fake, handle) = connect(allowing_me());
        for result in [
            helper.add_route("chisel0", "10.0.0.0/8".parse().unwrap()),
            helper.add_addr("chisel0", "100.70.0.5/32".parse().unwrap()),
        ] {
            assert!(result.unwrap_err().to_string().contains("no tun chisel0"));
        }
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .add_addr("chisel0", "100.70.0.5/32".parse().unwrap())
            .unwrap();
        helper
            .add_route("chisel0", "10.0.0.0/8".parse().unwrap())
            .unwrap();
        helper
            .remove_route("chisel0", "10.0.0.0/8".parse().unwrap())
            .unwrap();
        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            [
                "open-tun chisel0 1400",
                "addr chisel0 100.70.0.5/32",
                "route-add chisel0 10.0.0.0/8",
                "route-del chisel0 10.0.0.0/8",
            ]
        );
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn a_name_outside_the_prefix_is_refused_and_nothing_is_created() {
        let (helper, fake, handle) = connect(allowing_me());
        let error = helper.open_tun("eth0", 1400).unwrap_err().to_string();
        assert!(error.contains("name"), "{error}");
        drop(helper);
        handle.join().unwrap();
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_tun_is_opened_once_and_connections_are_limited() {
        let mut policy = allowing_me();
        policy.max_tuns = 2;
        let (helper, _fake, handle) = connect(policy);
        let _a = helper.open_tun("chisel0", 1400).unwrap();
        let again = helper.open_tun("chisel0", 1400).unwrap_err().to_string();
        assert!(again.contains("already"), "{again}");
        let _b = helper.open_tun("chisel1", 1400).unwrap();
        let third = helper.open_tun("chisel2", 1400).unwrap_err().to_string();
        assert!(third.contains("at most 2"), "{third}");
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn routes_are_limited_per_connection() {
        let mut policy = allowing_me();
        policy.max_routes = 1;
        let (helper, _fake, handle) = connect(policy);
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .add_route("chisel0", "10.0.0.0/8".parse().unwrap())
            .unwrap();
        let error = helper
            .add_route("chisel0", "172.16.0.0/12".parse().unwrap())
            .unwrap_err()
            .to_string();
        assert!(error.contains("at most 1"), "{error}");
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn closing_removes_the_routes_and_so_does_a_dropped_connection() {
        let (helper, fake, handle) = connect(allowing_me());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .add_route("chisel0", "10.0.0.0/8".parse().unwrap())
            .unwrap();
        helper
            .add_route("chisel0", "fd00::/8".parse().unwrap())
            .unwrap();
        helper.close("chisel0").unwrap();
        let after_close: Vec<String> = fake.calls.lock().unwrap().clone();
        assert!(after_close.contains(&"route-del chisel0 10.0.0.0/8".to_string()));
        assert!(after_close.contains(&"route-del chisel0 fd00::/8".to_string()));
        // The name is free again.
        let _again = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .add_route("chisel0", "192.168.0.0/16".parse().unwrap())
            .unwrap();
        drop(helper);
        handle.join().unwrap();
        assert!(
            fake.calls
                .lock()
                .unwrap()
                .contains(&"route-del chisel0 192.168.0.0/16".to_string())
        );
    }

    /// crs-6jii: a client that asks for offloaded frames gets a device opened with
    /// `IFF_VNET_HDR`, and the reply says so beside the descriptor.
    #[test]
    fn an_offloaded_tun_is_asked_of_the_backend_and_the_reply_names_its_mode() {
        let (helper, fake, handle) = connect(allowing_me());
        let _fd = helper.open_tun_offloaded("chisel0", 1400).unwrap();
        let _plain = helper.open_tun("chisel1", 1400).unwrap();
        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            ["open-tun chisel0 1400 vnet-hdr", "open-tun chisel1 1400"]
        );
        assert_eq!(
            helper
                .raw_reply("open-tun chisel2 1400 vnet-hdr\n")
                .unwrap()
                .1,
            "vnet-hdr"
        );
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn hello_names_the_protocol_version_and_offloaded_frames() {
        let (helper, _fake, handle) = connect(allowing_me());
        assert_eq!(
            helper.hello().unwrap(),
            Hello {
                version: 2,
                vnet_hdr: true
            }
        );
        drop(helper);
        handle.join().unwrap();
    }

    /// A client newer than the helper is told which versions the helper speaks, rather than
    /// sending it commands it would read another way.
    #[test]
    fn a_client_of_another_protocol_version_is_refused_by_name() {
        let (helper, fake, handle) = connect(allowing_me());
        for version in ["3", "1", "0"] {
            let error = helper
                .raw(&format!("hello {version}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("protocol {version}")) && error.contains("speaks 2"),
                "{error}"
            );
        }
        drop(helper);
        handle.join().unwrap();
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_malformed_line_is_an_error_reply_and_the_connection_goes_on() {
        let (helper, _fake, handle) = connect(allowing_me());
        let error = helper.raw("shell rm -rf /\n").unwrap_err().to_string();
        assert!(error.contains("unknown command"), "{error}");
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        drop(helper);
        handle.join().unwrap();
    }
}
