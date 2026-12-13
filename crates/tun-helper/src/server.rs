//! Serving one client of the helper: who may ask, what it may ask, and the state of its TUNs.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use crate::fdpass::send_with_fd;
use crate::nat::{Entry, Host, Rules};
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
    /// Whether the interface `name` forwards IPv4 (its `conf.<name>.forwarding`).
    fn forwarding(&mut self, name: &str) -> io::Result<bool>;
    fn set_forwarding(&mut self, name: &str, on: bool) -> io::Result<()>;
    /// Make the helper's nftables table hold exactly `rules` (none: no table).
    fn apply_nat(&mut self, rules: &Rules) -> io::Result<()>;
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
    /// The prefixes a `nat` may masquerade, inside one of these (`--allow-nat`). Empty: no
    /// `forward` and no `nat`, the default.
    pub allow_nat: Vec<Cidr>,
    /// The interfaces a `nat` may masquerade out of (`--nat-out`).
    pub nat_out: Vec<String>,
    /// Masquerades one connection may have at once.
    pub max_nat: usize,
}

impl Policy {
    pub fn new(allowed_uids: Vec<u32>) -> Policy {
        Policy {
            allowed_uids,
            name_prefix: "chisel".into(),
            max_tuns: 4,
            max_routes: 256,
            allow_nat: Vec::new(),
            nat_out: Vec::new(),
            max_nat: 8,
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

/// What one connection has: its TUNs and the routes it added to each. Its masquerades and the
/// forwarding it switched on are the [`Host`]'s, under its id.
struct Session<'h> {
    id: u64,
    host: &'h Host,
    tuns: HashMap<String, Vec<Cidr>>,
}

/// `forward` and `nat` need the helper's `--allow-nat`.
fn nat_allowed(policy: &Policy) -> Result<(), String> {
    if policy.allow_nat.is_empty() {
        return Err("not allowed: the helper was started without --allow-nat".into());
    }
    Ok(())
}

impl Session<'_> {
    fn routes(&self) -> usize {
        self.tuns.values().map(Vec::len).sum()
    }

    fn tun(&mut self, name: &str) -> Result<&mut Vec<Cidr>, String> {
        self.tuns
            .get_mut(name)
            .ok_or_else(|| format!("no tun {name} on this connection"))
    }

    /// Run one command: its `ok` reply, and the descriptor to hand over with it, if the
    /// command made one.
    fn run(
        &mut self,
        policy: &Policy,
        backend: &mut dyn Backend,
        command: Command,
    ) -> Result<(Reply, Option<OwnedFd>), String> {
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
                Ok((Reply::OkWith(format!("{PROTOCOL_VERSION} {offers}")), None))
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
                let reply = frames.word().map_or(Reply::Ok, |w| Reply::OkWith(w.into()));
                Ok((reply, Some(fd)))
            }
            Command::Addr { name, cidr } => {
                self.tun(&name)?;
                backend
                    .add_addr(&name, cidr.addr, cidr.len)
                    .map_err(failed)?;
                Ok((Reply::Ok, None))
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
                Ok((Reply::Ok, None))
            }
            Command::RouteDel { name, prefix } => {
                let routes = self.tun(&name)?;
                let at = routes
                    .iter()
                    .position(|r| *r == prefix)
                    .ok_or_else(|| format!("{prefix} is not a route this connection added"))?;
                backend.del_route(&name, prefix).map_err(failed)?;
                routes.remove(at);
                Ok((Reply::Ok, None))
            }
            Command::Close { name } => {
                self.tun(&name)?;
                self.release(backend, &name);
                Ok((Reply::Ok, None))
            }
            Command::Forward { name, on } => {
                nat_allowed(policy)?;
                self.tun(&name)?;
                self.host.forward(self.id, &name, on, backend)?;
                Ok((Reply::Ok, None))
            }
            Command::Nat { name, prefix, oif } => {
                nat_allowed(policy)?;
                self.tun(&name)?;
                if !policy.allow_nat.iter().any(|a| a.contains(prefix)) {
                    return Err(format!("{prefix} is not inside --allow-nat"));
                }
                if !policy.nat_out.contains(&oif) {
                    return Err(format!("{oif} is not a --nat-out interface"));
                }
                if self.host.count(self.id) >= policy.max_nat {
                    return Err(format!(
                        "at most {} masquerades per connection",
                        policy.max_nat
                    ));
                }
                let entry = Entry {
                    tun: name,
                    prefix,
                    oif,
                };
                self.host.add(self.id, entry, backend)?;
                Ok((Reply::Ok, None))
            }
        }
    }

    /// Forget `name`: switch its forwarding back, remove its masquerades and its routes (best
    /// effort: the device itself goes with its last descriptor).
    fn release(&mut self, backend: &mut dyn Backend, name: &str) {
        self.host.release(self.id, Some(name), backend);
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
    host: &Host,
    backend: &mut dyn Backend,
) -> io::Result<()> {
    let allowed = policy.allowed_uids.contains(&peer_uid(&stream)?);
    let mut session = Session {
        id: host.connection(),
        host,
        tuns: HashMap::new(),
    };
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
                Ok((ok, fd)) => reply(&mut stream, &ok, fd.as_ref())?,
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
        /// Interfaces that forward IPv4.
        pub forwarding: Arc<Mutex<std::collections::BTreeSet<String>>>,
        /// What the table holds now.
        pub rules: Arc<Mutex<Rules>>,
        /// Interfaces that are gone: switching their forwarding fails with `ENOENT`.
        pub gone: Arc<Mutex<std::collections::BTreeSet<String>>>,
        /// Interfaces whose forwarding will not switch off: that fails with `EIO`.
        pub stuck: Arc<Mutex<std::collections::BTreeSet<String>>>,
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
        fn forwarding(&mut self, name: &str) -> io::Result<bool> {
            Ok(self.forwarding.lock().unwrap().contains(name))
        }
        fn set_forwarding(&mut self, name: &str, on: bool) -> io::Result<()> {
            if self.gone.lock().unwrap().contains(name) {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            if !on && self.stuck.lock().unwrap().contains(name) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            self.calls.lock().unwrap().push(format!(
                "forwarding {name} {}",
                if on { "on" } else { "off" }
            ));
            let mut forwarding = self.forwarding.lock().unwrap();
            if on {
                forwarding.insert(name.into());
            } else {
                forwarding.remove(name);
            }
            Ok(())
        }
        fn apply_nat(&mut self, rules: &Rules) -> io::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("nft forwarded {:?}", rules.forwarded));
            *self.rules.lock().unwrap() = rules.clone();
            Ok(())
        }
    }

    fn me() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    /// A client connected to a served connection under `policy`; the backend's record.
    fn connect(policy: Policy) -> (Helper, Fake, thread::JoinHandle<()>) {
        let fake = Fake::default();
        let (helper, handle) = connect_to(policy, Arc::new(Host::default()), fake.clone());
        (helper, fake, handle)
    }

    /// A client of one more connection to `host`, served by `backend`.
    fn connect_to(
        policy: Policy,
        host: Arc<Host>,
        mut backend: Fake,
    ) -> (Helper, thread::JoinHandle<()>) {
        let (client, server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let _ = serve_connection(server, &policy, &host, &mut backend);
        });
        (Helper::from_stream(client), handle)
    }

    /// A policy that allows NAT from inside `100.64.0.0/10` out through `eth0`.
    fn allowing_nat() -> Policy {
        let mut policy = allowing_me();
        policy.allow_nat = vec!["100.64.0.0/10".parse().unwrap()];
        policy.nat_out = vec!["eth0".into()];
        policy
    }

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    /// Decision 0019 §4: without `--allow-nat` the helper forwards and masquerades nothing.
    #[test]
    fn forward_and_nat_are_refused_without_allow_nat() {
        let (helper, fake, handle) = connect(allowing_me());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        let forward = helper.forward("chisel0", true).unwrap_err().to_string();
        assert!(forward.contains("--allow-nat"), "{forward}");
        let nat = helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap_err()
            .to_string();
        assert!(nat.contains("--allow-nat"), "{nat}");
        drop(helper);
        handle.join().unwrap();
        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            ["open-tun chisel0 1400"]
        );
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
    }

    /// A `nat` names a TUN of this connection, a prefix inside an allowed one and an allowed
    /// outgoing interface; anything else is refused and nothing is added.
    #[test]
    fn nat_takes_only_its_tun_an_allowed_prefix_and_an_allowed_interface() {
        let (helper, fake, handle) = connect(allowing_nat());
        for (tun, prefix, oif, why) in [
            ("chisel0", "100.64.0.0/16", "eth0", "no tun chisel0"),
            ("chisel1", "100.64.0.0/16", "eth0", "no tun chisel1"),
            ("chisel0", "10.0.0.0/8", "eth0", "not inside --allow-nat"),
            ("chisel0", "0.0.0.0/0", "eth0", "not inside --allow-nat"),
            ("chisel0", "100.0.0.0/8", "eth0", "not inside --allow-nat"),
            ("chisel0", "100.64.0.0/16", "eth1", "not a --nat-out"),
        ] {
            if why != "no tun chisel0" && helper.open_tun("chisel0", 1400).is_ok() {
                // Opened once, before the checks that need it.
            }
            let error = helper.nat(tun, cidr(prefix), oif).unwrap_err().to_string();
            assert!(error.contains(why), "{tun} {prefix} {oif}: {error}");
        }
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        let again = helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap_err()
            .to_string();
        assert!(again.contains("already"), "{again}");
        assert_eq!(
            fake.rules.lock().unwrap().entries,
            [crate::nat::Entry {
                tun: "chisel0".into(),
                prefix: cidr("100.64.0.0/16"),
                oif: "eth0".into()
            }]
        );
        drop(helper);
        handle.join().unwrap();
    }

    #[test]
    fn masquerades_are_limited_per_connection() {
        let mut policy = allowing_nat();
        policy.max_nat = 1;
        let (helper, _fake, handle) = connect(policy);
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        let error = helper
            .nat("chisel0", cidr("100.65.0.0/16"), "eth0")
            .unwrap_err()
            .to_string();
        assert!(error.contains("at most 1"), "{error}");
        drop(helper);
        handle.join().unwrap();
    }

    /// `forward` switches the TUN's own forwarding, and a close or a dropped connection switches
    /// it back.
    #[test]
    fn forward_is_the_tuns_own_and_is_undone_on_close_and_on_drop() {
        let (helper, fake, handle) = connect(allowing_nat());
        let forward = helper.forward("chisel0", true).unwrap_err().to_string();
        assert!(forward.contains("no tun chisel0"), "{forward}");
        let _a = helper.open_tun("chisel0", 1400).unwrap();
        helper.forward("chisel0", true).unwrap();
        assert!(fake.forwarding.lock().unwrap().contains("chisel0"));
        helper.close("chisel0").unwrap();
        assert!(!fake.forwarding.lock().unwrap().contains("chisel0"));
        let _b = helper.open_tun("chisel1", 1400).unwrap();
        helper.forward("chisel1", true).unwrap();
        drop(helper);
        handle.join().unwrap();
        assert!(fake.forwarding.lock().unwrap().is_empty());
    }

    /// T-L3-5 (crs-rqvn review): the table holds a TUN to its masquerades before its forwarding
    /// is switched on, and its forwarding is switched off before the table lets go of it.
    #[test]
    fn a_tun_is_held_to_its_masquerades_while_it_forwards() {
        let (helper, fake, handle) = connect(allowing_nat());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper.forward("chisel0", true).unwrap();
        assert_eq!(fake.rules.lock().unwrap().forwarded, ["chisel0"]);
        helper.forward("chisel0", false).unwrap();
        assert!(fake.rules.lock().unwrap().forwarded.is_empty());
        helper.forward("chisel0", true).unwrap();
        drop(helper);
        handle.join().unwrap();
        let calls = fake.calls.lock().unwrap().clone();
        let at = |c: &str| {
            calls
                .iter()
                .position(|x| x == c)
                .unwrap_or_else(|| panic!("{c}: {calls:?}"))
        };
        let held = "nft forwarded [\"chisel0\"]";
        assert!(at(held) < at("forwarding chisel0 on"), "{calls:?}");
        assert!(
            calls.ends_with(&[
                "forwarding chisel0 off".to_string(),
                "nft forwarded []".to_string()
            ]),
            "{calls:?}"
        );
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
    }

    /// crs-rqvn review: a TUN whose forwarding will not switch off when it is released keeps its
    /// drop, rather than forwarding with no rule while the server still holds it.
    #[test]
    fn a_tun_whose_forwarding_will_not_switch_off_keeps_its_drop() {
        let fake = Fake::default();
        fake.stuck.lock().unwrap().insert("chisel0".into());
        let (helper, handle) = connect_to(allowing_nat(), Arc::default(), fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper.forward("chisel0", true).unwrap();
        drop(helper);
        handle.join().unwrap();
        assert_eq!(fake.rules.lock().unwrap().forwarded, ["chisel0"]);
    }

    /// crs-rqvn review: an outgoing interface whose forwarding will not switch back stays
    /// guarded, and with no masquerade left its guard drops everything forwarded from it.
    #[test]
    fn an_interface_whose_forwarding_will_not_switch_off_stays_guarded() {
        let fake = Fake::default();
        fake.stuck.lock().unwrap().insert("eth0".into());
        let (helper, handle) = connect_to(allowing_nat(), Arc::default(), fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        drop(helper);
        handle.join().unwrap();
        let rules = fake.rules.lock().unwrap().clone();
        assert_eq!(rules.guarded, ["eth0"]);
        assert!(rules.entries.is_empty());
        let script = crate::nat::script(&rules);
        assert!(script.contains("forward iifname \"eth0\" drop"), "{script}");
    }

    /// The outgoing interface forwards only while a masquerade needs it, and only if the helper
    /// had to switch it on; the rules go with the connection.
    #[test]
    fn nat_switches_its_interfaces_forwarding_on_and_back_when_the_connection_ends() {
        let (helper, fake, handle) = connect(allowing_nat());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        assert!(fake.forwarding.lock().unwrap().contains("eth0"));
        assert_eq!(fake.rules.lock().unwrap().guarded, ["eth0"]);
        drop(helper);
        handle.join().unwrap();
        assert!(fake.forwarding.lock().unwrap().is_empty());
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
    }

    /// An interface that already forwarded is left as it was, and gets no guard.
    #[test]
    fn an_interface_that_already_forwards_is_left_alone() {
        let fake = Fake::default();
        fake.forwarding.lock().unwrap().insert("eth0".into());
        let (helper, handle) = connect_to(allowing_nat(), Arc::default(), fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        assert!(fake.rules.lock().unwrap().guarded.is_empty());
        drop(helper);
        handle.join().unwrap();
        assert!(fake.forwarding.lock().unwrap().contains("eth0"));
        assert!(
            !fake
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("eth0"))
        );
    }

    /// Two connections masquerading out of one interface: it forwards until the last one goes.
    #[test]
    fn a_shared_interface_forwards_until_its_last_masquerade_goes() {
        let (fake, host) = (Fake::default(), Arc::new(Host::default()));
        let (a, a_done) = connect_to(allowing_nat(), host.clone(), fake.clone());
        let (b, b_done) = connect_to(allowing_nat(), host, fake.clone());
        let _fa = a.open_tun("chisel0", 1400).unwrap();
        let _fb = b.open_tun("chisel1", 1400).unwrap();
        a.nat("chisel0", cidr("100.64.0.0/16"), "eth0").unwrap();
        b.nat("chisel1", cidr("100.65.0.0/16"), "eth0").unwrap();
        drop(a);
        a_done.join().unwrap();
        assert!(fake.forwarding.lock().unwrap().contains("eth0"));
        assert_eq!(fake.rules.lock().unwrap().entries.len(), 1);
        drop(b);
        b_done.join().unwrap();
        assert!(fake.forwarding.lock().unwrap().is_empty());
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
    }

    /// A directory of its own for one test's state file, private to this user.
    fn state_dir(test: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("chisel-helper-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// The state file names each interface and TUN while the helper has its forwarding switched
    /// on; a helper that starts after a crash switches back what the file names, then removes the
    /// table.
    #[test]
    fn startup_cleanup_undoes_what_a_crashed_run_left() {
        let dir = state_dir("crash");
        let state = dir.join("nat-state");
        let fake = Fake::default();
        let host = Arc::new(Host::new(Some(state.clone())));
        let (helper, handle) = connect_to(allowing_nat(), host, fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper.forward("chisel0", true).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&state).unwrap(),
            "out eth0\ntun chisel0\n"
        );
        // A crash: the kernel keeps the rules and the forwarding; the helper's memory is gone.
        std::mem::forget(helper);
        drop(handle);
        let mut after = fake.clone();
        let notes = Host::new(Some(state.clone()))
            .cleanup(&allowing_nat(), &mut after)
            .unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
        assert!(fake.forwarding.lock().unwrap().is_empty());
        assert!(!state.exists(), "the state file is removed once undone");
        // A clean start with no state file is a no-op beyond the table.
        Host::new(Some(state))
            .cleanup(&allowing_nat(), &mut after)
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: an interface that is gone (a ppp or wg device that went with its link)
    /// has nothing left to switch back; cleanup says so and carries on, rather than refusing to
    /// start for ever.
    #[test]
    fn startup_cleanup_carries_on_past_an_interface_that_is_gone() {
        let dir = state_dir("gone");
        let state = dir.join("nat-state");
        std::fs::write(&state, "out ppp0\nout eth0\ntun chisel0\n").unwrap();
        let mut policy = allowing_nat();
        policy.nat_out.push("ppp0".into());
        let mut fake = Fake::default();
        fake.gone.lock().unwrap().insert("ppp0".into());
        let notes = Host::new(Some(state.clone()))
            .cleanup(&policy, &mut fake)
            .unwrap();
        assert!(notes.iter().any(|n| n.contains("ppp0")), "{notes:?}");
        let calls = fake.calls.lock().unwrap().clone();
        assert!(
            calls.contains(&"forwarding eth0 off".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"forwarding chisel0 off".to_string()),
            "{calls:?}"
        );
        assert!(!state.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: a run with NAT that crashed, then a start without `--allow-nat`: the
    /// interface it switched on is switched back, not left forwarding with no guard and no note.
    #[test]
    fn a_start_without_nat_undoes_a_crashed_run_with_nat() {
        let dir = state_dir("nat-then-none");
        let state = dir.join("nat-state");
        let fake = Fake::default();
        let host = Arc::new(Host::new(Some(state.clone())));
        let (helper, handle) = connect_to(allowing_nat(), host, fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper
            .nat("chisel0", cidr("100.64.0.0/16"), "eth0")
            .unwrap();
        std::mem::forget(helper);
        drop(handle);
        assert!(fake.forwarding.lock().unwrap().contains("eth0"));
        let mut after = fake.clone();
        Host::new(Some(state.clone()))
            .cleanup(&allowing_me(), &mut after)
            .unwrap();
        assert!(fake.forwarding.lock().unwrap().is_empty());
        assert_eq!(*fake.rules.lock().unwrap(), Rules::default());
        assert!(!state.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: a name read back from the state file is used only if this helper could
    /// have written it: an interface name for `out` (whatever `--nat-out` says now: the
    /// directory is the helper's own, and an earlier run may have had another), a TUN of its
    /// prefix for `tun`.
    #[test]
    fn startup_cleanup_switches_back_only_names_the_policy_allows() {
        let dir = state_dir("names");
        let state = dir.join("nat-state");
        std::fs::write(&state, "out wlan0\ntun eth1\nout eth0\neth2\ntun chisel3\n").unwrap();
        let mut fake = Fake::default();
        Host::new(Some(state))
            .cleanup(&allowing_nat(), &mut fake)
            .unwrap();
        let switched: Vec<String> = fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("forwarding"))
            .cloned()
            .collect();
        assert_eq!(
            switched,
            [
                "forwarding wlan0 off",
                "forwarding eth0 off",
                "forwarding chisel3 off"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: the state file is never written or read through a symlink.
    #[test]
    fn the_state_file_is_not_followed_through_a_link() {
        let dir = state_dir("link");
        let state = dir.join("nat-state");
        let victim = dir.join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        std::os::unix::fs::symlink(&victim, state.with_extension("new")).unwrap();
        let fake = Fake::default();
        let host = Arc::new(Host::new(Some(state.clone())));
        let (helper, handle) = connect_to(allowing_nat(), host, fake.clone());
        let _fd = helper.open_tun("chisel0", 1400).unwrap();
        helper.forward("chisel0", true).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(std::fs::symlink_metadata(&state).unwrap().is_file());
        drop(helper);
        handle.join().unwrap();

        std::fs::write(&victim, "out eth0\n").unwrap();
        let _ = std::fs::remove_file(&state);
        std::os::unix::fs::symlink(&victim, &state).unwrap();
        let mut fake = Fake::default();
        assert!(
            Host::new(Some(state))
                .cleanup(&allowing_nat(), &mut fake)
                .is_err()
        );
        assert!(fake.calls.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: a state file in a directory others can write could be swapped under the
    /// helper, so the helper refuses to start with one.
    #[test]
    fn a_state_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = state_dir("open");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let error = Host::new(Some(dir.join("nat-state")))
            .cleanup(&allowing_nat(), &mut Fake::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("writable"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: a helper without `--allow-nat` and no state directory has nothing to
    /// clean: it starts, touches no table and creates nothing (run by hand with its own socket).
    #[test]
    fn without_nat_a_missing_state_directory_is_nothing_to_clean() {
        let dir = state_dir("missing");
        let state = dir.join("absent").join("nat-state");
        let mut fake = Fake::default();
        let notes = Host::new(Some(state.clone()))
            .cleanup(&allowing_me(), &mut fake)
            .unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert!(fake.calls.lock().unwrap().is_empty());
        assert!(!dir.join("absent").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// With `--allow-nat`, a missing state directory is created, private to the helper.
    #[test]
    fn with_nat_the_state_directory_is_created_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = state_dir("create");
        let state = dir.join("made").join("nat-state");
        Host::new(Some(state))
            .cleanup(&allowing_nat(), &mut Fake::default())
            .unwrap();
        let mode = std::fs::metadata(dir.join("made"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// crs-rqvn review: a state directory another user owns is refused, whatever its mode.
    #[test]
    fn a_state_directory_another_user_owns_is_refused() {
        if me() == 0 {
            return; // root owns "/": nothing here is another user's
        }
        let error = Host::new(Some("/nat-state".into()))
            .cleanup(&allowing_nat(), &mut Fake::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("owned"), "{error}");
    }

    /// crs-rqvn review: a FIFO in place of the state file cannot hang the helper's start, and
    /// a huge file is not read whole: anything but a small regular file is refused.
    #[test]
    fn a_planted_fifo_or_huge_state_file_is_refused() {
        let dir = state_dir("planted");
        let state = dir.join("nat-state");
        let status = std::process::Command::new("mkfifo")
            .arg(&state)
            .status()
            .unwrap();
        assert!(status.success());
        let (done, finished) = std::sync::mpsc::channel();
        let fifo = state.clone();
        thread::spawn(move || {
            let result = Host::new(Some(fifo)).cleanup(&allowing_nat(), &mut Fake::default());
            let _ = done.send(result.map_err(|e| e.to_string()));
        });
        let result = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the start does not hang on a FIFO");
        assert!(result.unwrap_err().contains("regular"));

        std::fs::remove_file(&state).unwrap();
        std::fs::write(&state, "out eth0\n".repeat(10_000)).unwrap();
        let mut fake = Fake::default();
        let error = Host::new(Some(state))
            .cleanup(&allowing_nat(), &mut fake)
            .unwrap_err()
            .to_string();
        assert!(error.contains("too large"), "{error}");
        assert!(fake.calls.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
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
