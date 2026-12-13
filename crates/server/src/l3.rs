//! The server's end of the L3 mode (decision 0019 §2, §4, §6): one packet device for every L3
//! session, and each session's lane. A packet from a lane passes the packet engine and the
//! identity's policy before the device has it; a packet from the device goes to the session
//! its destination belongs to, when it is a reply to a flow that session started. Routing
//! between the device and the network is the operator's.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chisel_core::log::Logger;
use chisel_core::prefix::Prefix;
use chisel_tunnel::l3::{
    DropLog, DropReason, Engine, ErrorLimit, Limits, Narrowing, Parsed, Policy, Protocols,
    SessionLimits, Sources, local, send_or_answer,
};
use chisel_tunnel::quic_flows::{Lane, Sent};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::PacketDevice;
use crate::log::info;
use crate::vpn::LivePolicy;

/// Packets waiting for one session's lane before the newest are dropped.
const SESSION_QUEUE: usize = 1024;

/// Where the device's packets go, by the address a session holds.
type Peers = Arc<Mutex<HashMap<IpAddr, mpsc::Sender<Vec<u8>>>>>;

/// A session's hold on its address: the device's packets for it queue here until its lane
/// serves them.
pub(crate) struct Claim {
    addresses: Vec<IpAddr>,
    queued: mpsc::Receiver<Vec<u8>>,
    peers: Peers,
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut peers = self.peers.lock().unwrap();
        for address in &self.addresses {
            peers.remove(address);
        }
    }
}

/// How far a session is with the L3 mode.
#[derive(Default)]
enum State {
    #[default]
    None,
    /// Granted: the claim waits for the session's lane.
    Held(Claim),
    /// The session's one lane was opened, or the session is over.
    Served,
}

/// One session's L3 mode, shared by its requests and its streams. A session is granted one
/// lane: each has its own flow table and queue, so more would be memory without bound.
#[derive(Clone, Default)]
pub(crate) struct SessionL3(Arc<Mutex<State>>);

impl SessionL3 {
    /// Whether the session may set the VPN up again, letting go of what it holds.
    pub(crate) fn renew(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        if matches!(*state, State::Served) {
            return false;
        }
        *state = State::None;
        true
    }

    pub(crate) fn hold(&self, claim: Claim) {
        *self.0.lock().unwrap() = State::Held(claim);
    }

    /// The claim for the session's lane.
    pub(crate) fn take(&self) -> Option<Claim> {
        let mut state = self.0.lock().unwrap();
        match std::mem::take(&mut *state) {
            State::Held(claim) => {
                *state = State::Served;
                Some(claim)
            }
            other => {
                *state = other;
                None
            }
        }
    }
}

/// The session's own end of [`SessionL3`]: when it goes, a claim no lane took goes too.
#[derive(Default)]
pub(crate) struct Owned(pub(crate) SessionL3);

impl Drop for Owned {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap() = State::Served;
    }
}

/// The server's own addresses as last read (0019 §6.4).
type Own = Arc<RwLock<Known>>;

/// What one read of the kernel's local routes gave, per address family: `None` where its
/// table could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalRead {
    pub(crate) v4: Option<Vec<Prefix>>,
    pub(crate) v6: Option<Vec<Prefix>>,
}

/// Reads the kernel's local routes; the server's is [`read_local`], a test's its own.
pub(crate) type Reader = Arc<dyn Fn() -> LocalRead + Send + Sync>;

/// Where the server's own addresses come from.
pub(crate) enum OwnSource {
    /// As configured (`Config::vpn_local_addresses`): both families known.
    Fixed(Vec<Prefix>),
    /// Read now and every [`OWN_REFRESH`].
    Read(Reader),
}

/// The server's own addresses per family, as last read; a family never read is unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OwnState {
    v4: Option<Vec<Prefix>>,
    v6: Option<Vec<Prefix>>,
}

impl OwnState {
    /// Takes what `read` gave; a family it could not read keeps what it had.
    pub(crate) fn update(&mut self, read: LocalRead) {
        if read.v4.is_some() {
            self.v4 = read.v4;
        }
        if read.v6.is_some() {
            self.v6 = read.v6;
        }
    }

    /// Every address known, both families.
    pub(crate) fn all(&self) -> Vec<Prefix> {
        let mut all: Vec<Prefix> = self.v4.iter().chain(&self.v6).flatten().copied().collect();
        all.sort();
        all.dedup();
        all
    }

    /// Whether the addresses of a family (`v6`, else IPv4) have never been read.
    pub(crate) fn unknown(&self, v6: bool) -> bool {
        if v6 {
            self.v6.is_none()
        } else {
            self.v4.is_none()
        }
    }

    /// The configured addresses `own`: both families known.
    fn fixed(own: Vec<Prefix>) -> OwnState {
        let (v4, v6) = own.into_iter().partition(|p| p.addr().is_ipv4());
        OwnState {
            v4: Some(v4),
            v6: Some(v6),
        }
    }
}

/// The server's own addresses as last read, with every one of them at hand for the packet
/// path.
#[derive(Default)]
struct Known {
    state: OwnState,
    all: Arc<Vec<Prefix>>,
}

impl Known {
    fn new(state: OwnState) -> Known {
        let all = Arc::new(state.all());
        Known { state, all }
    }

    fn update(&mut self, read: LocalRead) {
        self.state.update(read);
        self.all = Arc::new(self.state.all());
    }
}

/// How often the kernel's local routes are read again.
const OWN_REFRESH: Duration = Duration::from_secs(5);

/// The device and who is on it.
pub(crate) struct Hub {
    device: PacketDevice,
    peers: Peers,
    /// The ICMPv6 errors written to the device, for every session together.
    errors: Mutex<ErrorLimit>,
    own: Own,
    tasks: Vec<AbortHandle>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Hub {
    /// Reads `device` in the background, handing each packet to the session it is for. The
    /// server's own addresses are `own`, or (`None`) the kernel's local routes, read now and
    /// again every few seconds.
    pub(crate) fn start(device: PacketDevice, own: OwnSource) -> Arc<Hub> {
        let peers = Peers::default();
        let mut tasks = vec![tokio::spawn(route(device.clone(), peers.clone())).abort_handle()];
        let own: Own = match own {
            OwnSource::Fixed(own) => Arc::new(RwLock::new(Known::new(OwnState::fixed(own)))),
            OwnSource::Read(reader) => {
                let mut known = Known::default();
                known.update(reader());
                let own = Arc::new(RwLock::new(known));
                tasks.push(tokio::spawn(refresh_local(own.clone(), reader)).abort_handle());
                own
            }
        };
        Arc::new(Hub {
            device,
            peers,
            errors: Mutex::new(ErrorLimit::new(Instant::now())),
            own,
            tasks,
        })
    }

    /// The server's own addresses now.
    fn own(&self) -> Arc<Vec<Prefix>> {
        self.own.read().unwrap().all.clone()
    }

    /// Whether the server's own addresses of a family (`v6`, else IPv4) could not be read, so
    /// a session of that family must not be granted L3 (0019 §6.4: fail closed).
    pub(crate) fn own_unreadable(&self, v6: bool) -> bool {
        self.own.read().unwrap().state.unknown(v6)
    }

    /// The family of the first of `addresses` whose server's own addresses could not be read,
    /// so the session holding them must not be granted L3 (0019 §6.4: fail closed).
    pub(crate) fn unreadable_family(&self, addresses: &[IpAddr]) -> Option<&'static str> {
        addresses
            .iter()
            .find(|a| self.own_unreadable(a.is_ipv6()))
            .map(|a| if a.is_ipv6() { "IPv6" } else { "IPv4" })
    }

    /// The device's own MTU, when it has said one.
    pub(crate) fn mtu(&self) -> Option<usize> {
        Some(self.device.mtu()).filter(|mtu| *mtu > 0)
    }

    /// Claim `addresses` for one session, all or none; `None` while another holds any of them.
    pub(crate) fn claim(&self, addresses: &[IpAddr]) -> Option<Claim> {
        let (packets, queued) = mpsc::channel(SESSION_QUEUE);
        let mut peers = self.peers.lock().unwrap();
        if addresses.iter().any(|a| peers.contains_key(a)) {
            return None;
        }
        for address in addresses {
            peers.insert(*address, packets.clone());
        }
        Some(Claim {
            addresses: addresses.to_vec(),
            queued,
            peers: self.peers.clone(),
        })
    }

    /// Hands `packet` to the device; a full queue drops it, as a router would.
    fn deliver(&self, packet: Vec<u8>) -> bool {
        self.device.incoming().try_send(packet).is_ok()
    }

    /// Carry the packets of the session holding `claim` until its lane ends or a reload takes
    /// the mode away.
    pub(crate) async fn serve(
        &self,
        mut lane: Lane,
        mut claim: Claim,
        mut policy: LivePolicy,
        log: &Logger,
        prefix: &str,
    ) {
        let sources = Sources::new(claim.addresses.iter().map(|a| Prefix::host(*a)).collect());
        let mut engine = Engine::new(sources, Protocols::default(), Limits::default());
        let (mut sent, mut received, mut dropped) = (0u64, 0u64, 0u64);
        let mut narrowing = Narrowing::default();
        let mut drops = DropLog::default();
        let mut seen = None;
        info!(log, "{prefix}: L3 lane open");
        // A reload that moves an address ends the lane: it may now be another identity's.
        while policy.l3_at(&claim.addresses) {
            let mut refused = |reason: DropReason, now: Instant| {
                if let Some(line) = drops.notice(reason, now) {
                    info!(log, "{prefix}: {line}");
                }
            };
            tokio::select! {
                packet = lane.recv() => {
                    let Some(packet) = packet else { break };
                    // A reload that takes the mode away applies to the next packet too.
                    if !policy.l3_at(&claim.addresses) {
                        break;
                    }
                    let now = Instant::now();
                    let mut rules = Rules { policy: &mut policy, own: self.own(), seen: &mut seen };
                    match engine.admit_from_peer(&packet, now, &mut rules) {
                        Ok(_) if self.deliver(packet.into()) => sent += 1,
                        Ok(_) => dropped += 1,
                        Err(reason) => {
                            dropped += 1;
                            refused(reason, now);
                        }
                    }
                }
                packet = claim.queued.recv() => {
                    let Some(packet) = packet else { break };
                    if !policy.l3_at(&claim.addresses) {
                        break;
                    }
                    let now = Instant::now();
                    let mut rules = Rules { policy: &mut policy, own: self.own(), seen: &mut seen };
                    if let Err(reason) = engine.admit_to_peer(&packet, now, &mut rules) {
                        dropped += 1;
                        refused(reason, now);
                        continue;
                    }
                    let allow = || self.errors.lock().unwrap().allow(Instant::now());
                    let (outcome, answer) = send_or_answer(&lane, &packet, allow);
                    if let Some(answer) = answer {
                        self.deliver(answer);
                    }
                    if let Some(why) = narrowing.notice(&lane, outcome) {
                        info!(log, "{prefix}: {why}");
                    }
                    match outcome {
                        Sent::Sent => received += 1,
                        Sent::TooBig => dropped += 1,
                        Sent::Closed => break,
                    }
                }
                () = policy.reloaded() => {}
            }
        }
        info!(
            log,
            "{prefix}: L3 lane closed (sent {sent}, received {received}, dropped {dropped})"
        );
    }
}

/// A session's policy as the packet engine asks it: the identity's live entry and the
/// server's own addresses.
struct Rules<'a> {
    policy: &'a mut LivePolicy,
    own: Arc<Vec<Prefix>>,
    /// The reading of the policy whose limits the engine has.
    seen: &'a mut Option<u64>,
}

impl Policy for Rules<'_> {
    fn allow(&mut self, packet: &Parsed) -> Result<(), DropReason> {
        self.policy.allow_l3(packet, &self.own)
    }

    fn inbound(&mut self, packet: &Parsed) -> bool {
        self.policy.inbound_l3(packet)
    }

    fn limits(&mut self) -> Option<SessionLimits> {
        let generation = self.policy.generation();
        if *self.seen == Some(generation) {
            return None;
        }
        *self.seen = Some(generation);
        let (protocols, rate) = self.policy.l3_limits();
        Some(SessionLimits {
            protocols: Protocols::with_extra(&protocols),
            rate,
        })
    }
}

/// The kernel's local routes (Linux): IPv4 from `/proc/net/fib_trie`, IPv6 from
/// `/proc/net/ipv6_route`, each `None` when its table cannot be read.
pub(crate) fn read_local() -> LocalRead {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    LocalRead {
        v4: read("/proc/net/fib_trie").map(|t| local::fib_trie(&t)),
        v6: read("/proc/net/ipv6_route").map(|t| local::ipv6_route(&t)),
    }
}

/// Reads the kernel's local routes again every [`OWN_REFRESH`], so an address the server
/// gains is internal within seconds; a family whose read fails keeps its last set.
async fn refresh_local(own: Own, reader: Reader) {
    let mut tick = tokio::time::interval(OWN_REFRESH);
    tick.tick().await;
    loop {
        tick.tick().await;
        let reader = reader.clone();
        if let Ok(read) = tokio::task::spawn_blocking(move || reader()).await {
            own.write().unwrap().update(read);
        }
    }
}

/// Hands each packet of the device to the session whose address it is for.
async fn route(device: PacketDevice, peers: Peers) {
    let mut packets = device.outgoing().lock().await;
    while let Some(packet) = packets.recv().await {
        let Some(dst) = destination(&packet) else {
            continue;
        };
        if let Some(peer) = peers.lock().unwrap().get(&dst) {
            let _ = peer.try_send(packet);
        }
    }
}

/// The destination of an IPv4 or IPv6 packet.
fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let bytes: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        6 => {
            let bytes: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::packet_device;

    fn address() -> IpAddr {
        "fd00::2".parse().unwrap()
    }

    fn address4() -> IpAddr {
        "100.64.0.2".parse().unwrap()
    }

    /// An IPv6 header alone, to `dst`: all the device's reader looks at.
    fn ipv6_to(dst: IpAddr) -> Vec<u8> {
        let IpAddr::V6(dst) = dst else { panic!("IPv6") };
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[24..].copy_from_slice(&dst.octets());
        packet
    }

    /// An IPv4 header alone, to `dst`.
    fn ipv4_to(dst: IpAddr) -> Vec<u8> {
        let IpAddr::V4(dst) = dst else { panic!("IPv4") };
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[16..].copy_from_slice(&dst.octets());
        packet
    }

    /// Slice L4: a session holds its IPv4 and its IPv6 address together, the device's packets for
    /// either reach it, and while it holds them no other session can claim either.
    #[tokio::test]
    async fn a_claim_holds_both_addresses_of_a_session() {
        let (device, end) = packet_device(4);
        let hub = Hub::start(device, OwnSource::Fixed(Vec::new()));
        let mut both = hub.claim(&[address4(), address()]).expect("free");
        assert!(
            hub.claim(&[address4()]).is_none(),
            "its IPv4 address is taken"
        );
        let other: IpAddr = "100.64.0.3".parse().unwrap();
        assert!(hub.claim(&[other, address()]).is_none(), "its IPv6 one too");
        assert!(
            hub.claim(&[other]).is_some(),
            "a claim that fails takes nothing"
        );
        for packet in [ipv4_to(address4()), ipv6_to(address())] {
            end.to_tunnel.send(packet.clone()).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), both.queued.recv()).await;
            assert_eq!(got.expect("in time"), Some(packet));
        }
        drop(both);
        assert!(hub.claim(&[address4(), address()]).is_some(), "free again");
    }

    /// Two sessions of one identity have the same address: the second gets no claim, and the
    /// first keeps the device's packets.
    #[tokio::test]
    async fn an_address_has_one_claim_at_a_time() {
        let (device, end) = packet_device(4);
        let hub = Hub::start(device, OwnSource::Fixed(Vec::new()));
        let mut first = hub.claim(&[address()]).expect("free");
        assert!(hub.claim(&[address()]).is_none(), "taken");
        let packet = ipv6_to(address());
        end.to_tunnel.send(packet.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), first.queued.recv()).await;
        assert_eq!(got.expect("in time"), Some(packet));
        drop(first);
        assert!(hub.claim(&[address()]).is_some(), "free again");
    }

    /// A session has one lane: once it is taken, no setup may grant another.
    #[tokio::test]
    async fn a_session_is_granted_l3_once() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(device, OwnSource::Fixed(Vec::new()));
        let session = SessionL3::default();
        assert!(session.renew());
        session.hold(hub.claim(&[address()]).expect("free"));
        assert!(session.renew(), "set up again before its lane");
        session.hold(hub.claim(&[address()]).expect("the old claim was let go"));
        let _lane = session.take().expect("held");
        assert!(session.take().is_none(), "one lane");
        assert!(!session.renew(), "no second grant");
    }

    fn reader(read: LocalRead) -> OwnSource {
        OwnSource::Read(Arc::new(move || read.clone()))
    }

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    /// 0019 §6.4, fail closed: a family whose own addresses cannot be read gets no L3, since
    /// nothing would keep its sessions from the server's own services.
    #[tokio::test]
    async fn a_family_whose_own_addresses_cannot_be_read_gets_no_l3() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(
            device,
            reader(LocalRead {
                v4: Some(vec![p("192.0.2.1/32")]),
                v6: None,
            }),
        );
        assert!(hub.own_unreadable(true));
        assert!(!hub.own_unreadable(false));
        assert_eq!(*hub.own(), [p("192.0.2.1/32")]);
        let (device, _end) = packet_device(4);
        let hub = Hub::start(device, OwnSource::Fixed(Vec::new()));
        assert!(
            !hub.own_unreadable(true) && !hub.own_unreadable(false),
            "configured"
        );
    }

    /// Slice L4 with 0019 §6.4: a session is refused L3 when the server's own addresses of the
    /// family of any of its addresses cannot be read, IPv4 as well as IPv6.
    #[tokio::test]
    async fn a_session_with_an_address_of_an_unreadable_family_gets_no_l3() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(
            device,
            reader(LocalRead {
                v4: None,
                v6: Some(vec![p("fd00::1/128")]),
            }),
        );
        assert_eq!(hub.unreadable_family(&[address()]), None);
        assert_eq!(
            hub.unreadable_family(&[address4(), address()]),
            Some("IPv4")
        );
        assert_eq!(hub.unreadable_family(&[address4()]), Some("IPv4"));
        let (device, _end) = packet_device(4);
        let hub = Hub::start(
            device,
            reader(LocalRead {
                v4: Some(Vec::new()),
                v6: None,
            }),
        );
        assert_eq!(hub.unreadable_family(&[address4()]), None);
        assert_eq!(
            hub.unreadable_family(&[address4(), address()]),
            Some("IPv6")
        );
    }

    /// A later read that fails for a family keeps that family's last addresses.
    #[test]
    fn a_failed_read_keeps_the_last_addresses_of_its_family() {
        let mut own = OwnState::default();
        assert!(own.unknown(true) && own.unknown(false));
        own.update(LocalRead {
            v4: Some(vec![p("192.0.2.1/32")]),
            v6: Some(vec![p("fd00::1/128")]),
        });
        own.update(LocalRead {
            v4: Some(vec![p("192.0.2.2/32")]),
            v6: None,
        });
        assert!(!own.unknown(true) && !own.unknown(false));
        assert_eq!(own.all(), [p("192.0.2.2/32"), p("fd00::1/128")]);
    }

    /// A session that ends before its lane opens frees its address.
    #[tokio::test]
    async fn the_end_of_a_session_frees_its_address() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(device, OwnSource::Fixed(Vec::new()));
        let session = SessionL3::default();
        let owner = Owned(session.clone());
        session.hold(hub.claim(&[address()]).expect("free"));
        drop(owner);
        assert!(hub.claim(&[address()]).is_some(), "freed");
        assert!(session.take().is_none());
    }
}
