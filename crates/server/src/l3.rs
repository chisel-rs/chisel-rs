//! The server's end of the L3 mode (decision 0019 §2, §4, §6): one packet device for every L3
//! session, and each session's lane. A packet from a lane passes the packet engine and the
//! identity's policy before the device has it; a packet from the device goes to the session
//! its destination belongs to, when it is a reply to a flow that session started. Routing
//! between the device and the network is the operator's.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chisel_core::log::Logger;
use chisel_core::prefix::Prefix;
use chisel_tunnel::l3::{
    DropLog, DropReason, Engine, ErrorLimit, Limits, Narrowing, Parsed, Policy, Protocols, Sources,
    local, send_or_answer,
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
type Peers = Arc<Mutex<HashMap<Ipv6Addr, mpsc::Sender<Vec<u8>>>>>;

/// A session's hold on its address: the device's packets for it queue here until its lane
/// serves them.
pub(crate) struct Claim {
    address: Ipv6Addr,
    queued: mpsc::Receiver<Vec<u8>>,
    peers: Peers,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.peers.lock().unwrap().remove(&self.address);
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
type Own = Arc<RwLock<Arc<Vec<Prefix>>>>;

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
    pub(crate) fn start(device: PacketDevice, own: Option<Vec<Prefix>>) -> Arc<Hub> {
        let peers = Peers::default();
        let system = own.is_none();
        let own: Own = Arc::new(RwLock::new(Arc::new(
            own.or_else(read_local).unwrap_or_default(),
        )));
        let mut tasks = vec![tokio::spawn(route(device.clone(), peers.clone())).abort_handle()];
        if system {
            tasks.push(tokio::spawn(refresh_local(own.clone())).abort_handle());
        }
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
        self.own.read().unwrap().clone()
    }

    /// The device's own MTU, when it has said one.
    pub(crate) fn mtu(&self) -> Option<usize> {
        Some(self.device.mtu()).filter(|mtu| *mtu > 0)
    }

    /// Claim `address` for one session; `None` while another holds it.
    pub(crate) fn claim(&self, address: Ipv6Addr) -> Option<Claim> {
        let (packets, queued) = mpsc::channel(SESSION_QUEUE);
        match self.peers.lock().unwrap().entry(address) {
            Entry::Occupied(_) => return None,
            Entry::Vacant(free) => free.insert(packets),
        };
        Some(Claim {
            address,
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
        let sources = Sources::new(vec![Prefix::host(IpAddr::V6(claim.address))]);
        let mut engine = Engine::new(sources, Protocols::default(), Limits::default());
        let (mut sent, mut received, mut dropped) = (0u64, 0u64, 0u64);
        let mut narrowing = Narrowing::default();
        let mut drops = DropLog::default();
        let mut seen = None;
        info!(log, "{prefix}: L3 lane open");
        while policy.l3() {
            // A reload of `vpn.protocols` or `vpn.rate` applies to the next packet.
            let generation = policy.generation();
            if seen != Some(generation) {
                seen = Some(generation);
                let (protocols, rate) = policy.l3_limits();
                engine.set_protocols(Protocols::with_extra(&protocols));
                engine.set_rate(rate, Instant::now());
            }
            let mut refused = |reason: DropReason, now: Instant| {
                if let Some(line) = drops.notice(reason, now) {
                    info!(log, "{prefix}: {line}");
                }
            };
            tokio::select! {
                packet = lane.recv() => {
                    let Some(packet) = packet else { break };
                    let now = Instant::now();
                    let mut rules = Rules { policy: &mut policy, own: self.own() };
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
                    let now = Instant::now();
                    let mut rules = Rules { policy: &mut policy, own: self.own() };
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
}

impl Policy for Rules<'_> {
    fn allow(&mut self, packet: &Parsed) -> Result<(), DropReason> {
        self.policy.allow_l3(packet, &self.own)
    }

    fn reach(&mut self, packet: &Parsed) -> bool {
        self.policy.reach_l3(packet)
    }
}

/// The kernel's local routes, IPv4 and IPv6 (Linux); `None` when neither table can be read.
fn read_local() -> Option<Vec<Prefix>> {
    let v4 = std::fs::read_to_string("/proc/net/fib_trie").ok();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").ok();
    if v4.is_none() && v6.is_none() {
        return None;
    }
    let mut all = v4.map(|t| local::fib_trie(&t)).unwrap_or_default();
    all.extend(v6.map(|t| local::ipv6_route(&t)).unwrap_or_default());
    all.sort();
    all.dedup();
    Some(all)
}

/// Reads the kernel's local routes again every [`OWN_REFRESH`], so an address the server
/// gains is internal within seconds; a failed read keeps the last set.
async fn refresh_local(own: Own) {
    let mut tick = tokio::time::interval(OWN_REFRESH);
    tick.tick().await;
    loop {
        tick.tick().await;
        if let Ok(Some(fresh)) = tokio::task::spawn_blocking(read_local).await {
            *own.write().unwrap() = Arc::new(fresh);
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

/// The destination of an IPv6 packet.
fn destination(packet: &[u8]) -> Option<Ipv6Addr> {
    let bytes: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    (packet[0] >> 4 == 6).then(|| Ipv6Addr::from(bytes))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::packet_device;

    fn address() -> Ipv6Addr {
        "fd00::2".parse().unwrap()
    }

    /// An IPv6 header alone, to `dst`: all the device's reader looks at.
    fn ipv6_to(dst: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[24..].copy_from_slice(&dst.octets());
        packet
    }

    /// Two sessions of one identity have the same address: the second gets no claim, and the
    /// first keeps the device's packets.
    #[tokio::test]
    async fn an_address_has_one_claim_at_a_time() {
        let (device, end) = packet_device(4);
        let hub = Hub::start(device, Some(Vec::new()));
        let mut first = hub.claim(address()).expect("free");
        assert!(hub.claim(address()).is_none(), "taken");
        let packet = ipv6_to(address());
        end.to_tunnel.send(packet.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), first.queued.recv()).await;
        assert_eq!(got.expect("in time"), Some(packet));
        drop(first);
        assert!(hub.claim(address()).is_some(), "free again");
    }

    /// A session has one lane: once it is taken, no setup may grant another.
    #[tokio::test]
    async fn a_session_is_granted_l3_once() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(device, Some(Vec::new()));
        let session = SessionL3::default();
        assert!(session.renew());
        session.hold(hub.claim(address()).expect("free"));
        assert!(session.renew(), "set up again before its lane");
        session.hold(hub.claim(address()).expect("the old claim was let go"));
        let _lane = session.take().expect("held");
        assert!(session.take().is_none(), "one lane");
        assert!(!session.renew(), "no second grant");
    }

    /// A session that ends before its lane opens frees its address.
    #[tokio::test]
    async fn the_end_of_a_session_frees_its_address() {
        let (device, _end) = packet_device(4);
        let hub = Hub::start(device, Some(Vec::new()));
        let session = SessionL3::default();
        let owner = Owned(session.clone());
        session.hold(hub.claim(address()).expect("free"));
        drop(owner);
        assert!(hub.claim(address()).is_some(), "freed");
        assert!(session.take().is_none());
    }
}
