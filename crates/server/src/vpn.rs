//! VPN mode on the server (decision 0007 §2.1, §2.2, §7): the `vpn-setup@D` request and the
//! `vpn-packets@D` channel, checked against the session identity's live `vpn` policy. What
//! happens to a packet that passes the check is the egress's: ICMP echo through unprivileged
//! sockets ([`crate::icmp::egress`]). TCP flows (`vpn-tcp@D`) are dialled by the
//! session itself (`ChiselHandler::open_tcp_flow`); UDP flows (`vpn-udp@D`) are served here,
//! through a connected socket ([`serve_udp_flow`]).

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chisel_core::log::Logger;
use chisel_core::mappings::Proto;
use chisel_core::offers::{
    Limits as OfferLimits, Offer, OfferReply, OfferRequest, Registry as OfferRegistry,
};
use chisel_core::policy::Denial;
use chisel_core::vpn::l3::Rate;
use chisel_core::vpn::pool::Addresses;
use chisel_core::vpn::{Prefix, SetupReply, SetupRequest, VpnPolicy, grant, granted_mtu, inspect};
use chisel_tunnel::l3::{self, DropReason, Parsed};
use chisel_tunnel::packets;
use chisel_tunnel::quic_flows::Lane;
use chisel_tunnel::udp::Limits;
use chisel_tunnel::udp_flows::serve_connected;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};

use crate::identities::{Identities, Principal, VpnGrant};
use crate::log::{debug, info};

/// The established `vpn-tcp@D` and `vpn-udp@D` flows of one session, so a reload that narrows
/// the identity's policy can close the ones it no longer allows (crs-wwxa.21), hub flows into
/// another client's offer among them (crs-2hc2). The session is the flows' consumer; a hub
/// flow also keeps its owner. A flow is closed by failing its stream, so the pipe that serves
/// it ends the way it does for a peer's close, and logs and counts it the same; its entry goes
/// when that stream is dropped, however the flow ends.
#[derive(Clone, Default)]
pub struct LiveFlows(Arc<std::sync::Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    next: u64,
    open: std::collections::HashMap<u64, Flow>,
    /// How many reload sweeps have run, so a flow that registers late can tell whether one
    /// ran after it read its policy (crs-93d9).
    sweeps: u64,
}

/// Taken before a flow reads its policy: whether a reload's sweep ran between that read and
/// the flow's registration, and so may have missed it (crs-93d9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket(u64);

/// Whether `grant` (`None`: no VPN access at all) of the identity `name` allows a `proto` flow
/// to `dst`, by the function that admits it: an egress flow by `decide`, a hub flow into an
/// offer that `owner` owns by `decide_reach`. The one judgement of a flow after its admission,
/// by a reload's sweep or by the flow itself when it may have missed one; the rule that
/// refuses it, if any.
pub fn judge(
    name: &str,
    grant: Option<&VpnGrant>,
    owner: Option<&str>,
    dst: SocketAddr,
    proto: Proto,
) -> Result<(), Option<Denial>> {
    let grant = grant.ok_or(None)?;
    let consumer = grant.consumer(name);
    match owner {
        None => grant.policy.decide(&consumer, &grant.global, dst, proto),
        Some(owner) => grant
            .policy
            .decide_reach(&consumer, &grant.global, owner, dst, proto),
    }
    .map_err(Some)
}

/// A flow just registered: its stream, and whether a sweep ran since its [`Ticket`], in which
/// case the caller re-judges it with [`LiveFlows::recheck`] against the current grant.
pub struct Admitted<S> {
    pub stream: Killable<S>,
    pub missed_sweep: bool,
}

struct Flow {
    proto: Proto,
    dst: SocketAddr,
    /// The offer's owner for a hub flow (0013 §6), `None` for one by the server's egress.
    owner: Option<String>,
    kill: Option<oneshot::Sender<()>>,
}

impl Flow {
    /// Close this flow unless `grant` (`None`: no VPN access at all) of the identity `name`
    /// allows it, by the function that admitted it: an egress flow by `decide`, a hub flow by
    /// `decide_reach`. Says what it closed, once.
    fn close_unless_allowed(&mut self, name: &str, grant: Option<&VpnGrant>) -> Option<Closed> {
        let why = judge(name, grant, self.owner.as_deref(), self.dst, self.proto).err()?;
        let _ = self.kill.take()?.send(());
        Some(Closed {
            proto: self.proto,
            dst: self.dst,
            owner: self.owner.clone(),
            why,
        })
    }
}

/// A flow a reload closed, and why.
#[derive(Debug, PartialEq, Eq)]
pub struct Closed {
    pub proto: Proto,
    pub dst: SocketAddr,
    /// The offer's owner, for a hub flow.
    pub owner: Option<String>,
    /// The rule that refuses it now, or `None` when the identity has no VPN access at all.
    pub why: Option<Denial>,
}

impl LiveFlows {
    /// The ticket a flow takes before it reads its policy, and hands to its registration.
    pub fn ticket(&self) -> Ticket {
        Ticket(self.0.lock().unwrap().sweeps)
    }

    /// Register a flow to `dst`, by the server's egress, or into an offer that `owner` owns
    /// for a hub flow (0013 §6), under the `ticket` it took before its policy read; `stream`
    /// is the one that carries it, and fails once the flow is closed. The flow is forgotten
    /// when the returned stream is dropped.
    pub fn admit<S>(
        &self,
        ticket: Ticket,
        proto: Proto,
        dst: SocketAddr,
        owner: Option<&str>,
        stream: S,
    ) -> Admitted<S> {
        let (kill, killed) = oneshot::channel();
        let mut registry = self.0.lock().unwrap();
        let missed_sweep = registry.sweeps != ticket.0;
        let id = registry.next;
        registry.next += 1;
        registry.open.insert(
            id,
            Flow {
                proto,
                dst,
                owner: owner.map(str::to_owned),
                kill: Some(kill),
            },
        );
        let stream = Killable {
            stream,
            killed: Some(killed),
            gone: false,
            id,
            flows: self.clone(),
        };
        Admitted {
            stream,
            missed_sweep,
        }
    }

    /// Close every flow that `grant` (`None`: no VPN access at all) of the identity `name`
    /// does not allow, and say which, each once: an egress flow by `allow`, its own entry and
    /// the global lists together; a hub flow by `reach` and `deny` and the global lists, as
    /// its admission was.
    /// Closing only signals the flow; nothing here waits for it to drain.
    pub fn close_disallowed(&self, name: &str, grant: Option<&VpnGrant>) -> Vec<Closed> {
        let mut registry = self.0.lock().unwrap();
        registry.sweeps = registry.sweeps.wrapping_add(1);
        registry
            .open
            .values_mut()
            .filter_map(|flow| flow.close_unless_allowed(name, grant))
            .collect()
    }

    /// [`close_disallowed`](Self::close_disallowed) for the one flow `flow`, which missed a
    /// sweep (crs-93d9): `grant` is the one current now, read after its registration.
    pub fn recheck<S>(
        &self,
        flow: &Killable<S>,
        name: &str,
        grant: Option<&VpnGrant>,
    ) -> Option<Closed> {
        self.0
            .lock()
            .unwrap()
            .open
            .get_mut(&flow.id)?
            .close_unless_allowed(name, grant)
    }

    /// How many flows are registered.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().open.len()
    }
}

/// Test seam (crs-93d9): hold a flow to one destination at one [`Stage`](gate::Stage) of its
/// admission, so a test can land an identities reload between the flow's policy read and that
/// stage. Keyed by destination and stage, so tests running side by side do not meet.
#[cfg(test)]
pub(crate) mod gate {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{LazyLock, Mutex};
    use std::time::Duration;

    use tokio::sync::oneshot;

    struct Waiting {
        reached: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    }

    /// Where a flow is held.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    pub enum Stage {
        /// An egress TCP flow, just before it dials.
        Dial,
        /// Any flow, just before it registers in [`LiveFlows`](super::LiveFlows).
        Register,
    }

    type Gates = HashMap<(SocketAddr, Stage), Waiting>;

    static GATES: LazyLock<Mutex<Gates>> = LazyLock::new(Default::default);

    /// A held destination: the next flow to it waits at its registration until released.
    pub struct Gate {
        reached: oneshot::Receiver<()>,
        release: oneshot::Sender<()>,
    }

    /// Hold the next flow to `dst` at `stage`.
    pub fn hold(dst: SocketAddr, stage: Stage) -> Gate {
        let (reached_tx, reached) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let waiting = Waiting {
            reached: reached_tx,
            release: release_rx,
        };
        GATES.lock().unwrap().insert((dst, stage), waiting);
        Gate { reached, release }
    }

    impl Gate {
        /// Wait, at most five seconds, for the held flow to reach its registration.
        pub async fn reached(&mut self) {
            tokio::time::timeout(Duration::from_secs(5), &mut self.reached)
                .await
                .expect("the held flow reached its registration within 5s")
                .unwrap();
        }

        /// Let the held flow register.
        pub fn release(self) {
            let _ = self.release.send(());
        }
    }

    /// Where a flow to `dst` reaches `stage`: wait there while a test holds it.
    pub async fn pass(dst: SocketAddr, stage: Stage) {
        let waiting = GATES.lock().unwrap().remove(&(dst, stage));
        if let Some(waiting) = waiting {
            let _ = waiting.reached.send(());
            let _ = waiting.release.await;
        }
    }
}

/// A flow's stream: reads and writes fail with `ConnectionAborted` once [`LiveFlows`] closes it.
pub struct Killable<S> {
    stream: S,
    killed: Option<oneshot::Receiver<()>>,
    gone: bool,
    id: u64,
    flows: LiveFlows,
}

impl<S> Killable<S> {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(killed) = &mut self.killed {
            match Pin::new(killed).poll(cx) {
                Poll::Ready(Ok(())) => self.gone = true,
                // The registry dropped the sender without closing: never closed.
                Poll::Ready(Err(_)) => self.killed = None,
                Poll::Pending => {}
            }
        }
        if self.gone {
            return Err(io::Error::new(
                ErrorKind::ConnectionAborted,
                "no longer allowed by its policy",
            ));
        }
        Ok(())
    }
}

impl<S> Drop for Killable<S> {
    fn drop(&mut self) {
        self.flows.0.lock().unwrap().open.remove(&self.id);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Killable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Killable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The owned offers of every session of the server (0013 §2, §3), and what an offer must not
/// collide with.
pub struct Offers {
    pub(crate) registry: std::sync::Mutex<OfferRegistry>,
    limits: OfferLimits,
    /// The proxies' flows into the offers (0013 §5).
    pub(crate) flows: crate::offer_flows::FlowState,
    /// The discovery frames between owners and consumers (0013 §16.8).
    pub(crate) hub: Arc<crate::discovery_hub::Hub>,
}

/// What a session's offers amount to once judged.
pub struct Judged {
    /// The reply to send.
    pub reply: OfferReply,
    /// The accepted offers, as written.
    pub accepted: Vec<String>,
    /// The refused offers, as written, with the `Code`, and the owner of an overlapping range
    /// (for the server's log alone, never the reply).
    pub refused: Vec<(String, &'static str, Option<String>)>,
}

impl Offers {
    /// Offers whose claims outlive their owner's last session by `hold`.
    pub fn new(hold: Duration, limits: OfferLimits) -> Offers {
        Offers {
            registry: std::sync::Mutex::new(OfferRegistry::new(hold)),
            limits,
            flows: Default::default(),
            hub: Default::default(),
        }
    }

    /// Every offered network and the identity that owns it.
    pub fn claimed(&self) -> Vec<(String, chisel_core::prefix::Prefix)> {
        let registry = self.registry.lock().unwrap();
        let claimed = registry.claimed();
        claimed.map(|(by, net)| (by.to_owned(), net)).collect()
    }

    /// A session of `identity` started: its claims stand while it lives, and for the hold
    /// time after (0013 §8).
    pub fn connect(&self, identity: &str) {
        self.registry
            .lock()
            .unwrap()
            .connect(identity, Instant::now());
    }

    /// A session of `identity` ended.
    pub fn disconnect(&self, identity: &str) {
        self.registry
            .lock()
            .unwrap()
            .disconnect(identity, Instant::now());
    }

    /// `vpn-offer@D` (0013 §2): replace `identity`'s offers by those in `payload`, each judged
    /// against the identity's `offer` rules, the server's limits and the other identities'
    /// claims. `Err` is the failure text of a request that cannot be judged at all.
    pub fn declare(
        &self,
        identity: &str,
        policy: Option<&VpnPolicy>,
        payload: &[u8],
    ) -> Result<Judged, String> {
        let rules = match policy {
            Some(policy) if !policy.offer.is_empty() => &policy.offer,
            _ => return Err("vpn-offer not allowed for this identity".into()),
        };
        let invalid = |e: String| format!("invalid vpn-offer request: {e}");
        let request: OfferRequest =
            serde_json::from_slice(payload).map_err(|e| invalid(e.to_string()))?;
        let offers = request
            .offers
            .iter()
            .map(Offer::from_wire)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let declared = self.registry.lock().unwrap().declare(
            identity,
            offers,
            rules,
            &self.limits,
            Instant::now(),
        );
        Ok(Judged {
            reply: OfferReply::from_declared(&declared),
            accepted: declared.accepted.iter().map(ToString::to_string).collect(),
            refused: declared
                .refused
                .iter()
                .map(|(o, r)| (o.to_string(), r.code.as_str(), r.owner.clone()))
                .collect(),
        })
    }
}

/// One session's link to the egress: packets that passed policy go into `to_egress`, and
/// packets for the client come back on `from_egress`.
pub struct PacketPipe {
    pub to_egress: mpsc::Sender<Vec<u8>>,
    pub from_egress: mpsc::Receiver<Vec<u8>>,
}

/// What the server does with VPN packets: called once per packet channel, for the session's
/// identity.
pub type Egress = Arc<dyn Fn(&Principal) -> PacketPipe + Send + Sync>;

/// An egress that takes nothing, as on a server without ICMP sockets: every packet is
/// dropped, and nothing comes back.
#[cfg(test)]
pub fn stub_egress() -> Egress {
    Arc::new(|_| {
        let (to_egress, _) = mpsc::channel(1);
        let (_, from_egress) = mpsc::channel(1);
        PacketPipe {
            to_egress,
            from_egress,
        }
    })
}

/// ` addresses <v4>, <v6>` for the grant log line, so that a VPN address maps back to the
/// identity and key that held it (0006 §8); empty when none were granted.
pub fn addresses_note(reply: &SetupReply) -> String {
    let held: Vec<_> = reply
        .address4
        .iter()
        .chain(&reply.address6)
        .map(|p| p.addr())
        .collect();
    if held.is_empty() {
        String::new()
    } else {
        format!(" addresses {}", chisel_core::vpn::list(&held))
    }
}

/// The reply to `vpn-setup@D` with `payload` from a session whose policy is `policy` and
/// whose identity has `addresses`, with the server's resolvers `dns`, of which the client
/// is granted those that pass `screen` (the deny lists); or the refusal text
/// (0007 §2.1, §3).
pub fn setup(
    policy: Option<&VpnPolicy>,
    addresses: Option<Addresses>,
    dns: &[std::net::IpAddr],
    screen: impl Fn(std::net::IpAddr) -> bool,
    payload: &[u8],
) -> Result<SetupReply, String> {
    let policy = policy
        .filter(|p| p.has_vpn())
        .ok_or("vpn not allowed for this user")?;
    let request: SetupRequest =
        serde_json::from_slice(payload).map_err(|e| format!("invalid vpn-setup request: {e}"))?;
    let dns = if policy.dns.is_empty() {
        dns.iter().copied().filter(|r| policy.allows(*r)).collect()
    } else {
        policy.dns.clone()
    };
    let dns = dns.into_iter().filter(|r| screen(*r)).collect();
    Ok(SetupReply {
        address4: addresses.map(|a| Prefix::host(a.v4.into())),
        address6: addresses.map(|a| Prefix::host(a.v6.into())),
        routes: grant(&request.routes, &policy.routable_prefixes()),
        mtu: granted_mtu(request.mtu),
        dns,
        split: Vec::new(),
        mode: None,
    })
}

/// An identity's `vpn` policy as the identities file has it now: re-read after every reload,
/// so a reload applies to the next packet (0007 §7).
pub struct LivePolicy {
    ids: Arc<Identities>,
    name: String,
    changed: watch::Receiver<u64>,
    current: Option<VpnGrant>,
    /// How many times `current` has been read: a change says a reload happened.
    generation: u64,
    /// The offers a packet must not reach the server's own network through (0013 §8).
    offers: Option<Arc<Offers>>,
}

impl LivePolicy {
    pub fn new(ids: Arc<Identities>, name: &str) -> LivePolicy {
        let mut changed = ids.subscribe();
        changed.mark_unchanged();
        let current = ids.vpn_grant(name);
        LivePolicy {
            ids,
            name: name.to_owned(),
            changed,
            current,
            generation: 0,
            offers: None,
        }
    }

    /// Also refuse a packet to an address in an offer, owned now or not, or in a prefix some
    /// identity may offer: such a destination is never reached through the server's own
    /// network (0013 §8), whatever the identity's allow says.
    pub fn refusing_offers(mut self, offers: Option<Arc<Offers>>) -> LivePolicy {
        self.offers = offers;
        self
    }

    /// Re-read the policy if the identities have been reloaded.
    fn refresh(&mut self) {
        if self.changed.has_changed().unwrap_or(false) {
            self.changed.mark_unchanged();
            self.current = self.ids.vpn_grant(&self.name);
            self.generation += 1;
        }
    }

    /// Whether the identity still has the L3 mode (0019 §6), and still has each of `addresses`.
    pub(crate) fn l3_at(&mut self, addresses: &[IpAddr]) -> bool {
        self.refresh();
        self.current.as_ref().is_some_and(|g| {
            let holds = |a: &IpAddr| {
                g.addresses
                    .is_some_and(|ours| *a == IpAddr::V4(ours.v4) || *a == IpAddr::V6(ours.v6))
            };
            g.policy.l3 && addresses.iter().all(holds)
        })
    }

    /// Waits for the next reload of the identities.
    pub(crate) async fn reloaded(&mut self) {
        if self.changed.changed().await.is_err() {
            return std::future::pending().await;
        }
        self.current = self.ids.vpn_grant(&self.name);
        self.generation += 1;
    }

    /// Which reading of the policy is current: it changes with every reload read.
    pub(crate) fn generation(&mut self) -> u64 {
        self.refresh();
        self.generation
    }

    /// The identity's `vpn.protocols` and `vpn.rate` (0019 §6.3, §6.6), as they stand.
    pub(crate) fn l3_limits(&self) -> (Vec<u8>, Option<Rate>) {
        self.current
            .as_ref()
            .map(|g| (g.policy.protocols.clone(), g.policy.rate))
            .unwrap_or_default()
    }

    /// Check 4 of 0019 §6 on an L3 packet from the client: the identity's `allow`, on its
    /// port for TCP and UDP, the internal-address rule, and every address of the server
    /// itself (`own`, multicast and broadcast with them) internal unless `allow` names it
    /// exactly; never into an offered or offerable prefix (0013 §8).
    pub(crate) fn allow_l3(&mut self, packet: &Parsed, own: &[Prefix]) -> Result<(), DropReason> {
        self.verdict(packet.dst, l3_flow(packet), Some(own))
            .map_err(|refusal| match refusal {
                Refusal::Own | Refusal::Policy(Denial::InternalAddress) => DropReason::Internal,
                Refusal::Offered | Refusal::Policy(_) => DropReason::Denied,
            })
    }

    /// Check 5 of 0019 §6: whether the network behind the server may start the flow an L3
    /// packet toward the client opens: an `inbound` entry in the identity's own entry.
    pub(crate) fn inbound_l3(&mut self, packet: &Parsed) -> bool {
        self.refresh();
        self.current
            .as_ref()
            .is_some_and(|g| g.policy.admits_inbound(packet.src, l3_flow(packet)))
    }

    /// Whether the identity may send a packet to `dst`, as the policy stands now: on a port
    /// for TCP and UDP, the host alone for the rest, and never into an offered or offerable
    /// prefix (0013 §8).
    fn reaches(&mut self, dst: IpAddr, flow: Option<(Proto, u16)>) -> bool {
        self.verdict(dst, flow, None).is_ok()
    }

    /// The one evaluation behind both modes: the identity's verdict on `dst` as the policy
    /// stands now, on a port for TCP and UDP (`flow`) and the host alone otherwise, and never
    /// into an offered or offerable prefix (0013 §8). With `own` (the L3 mode, 0019 §6.4), an
    /// address of the server itself is decided by the `allow` entries that name it exactly,
    /// and refused when none does.
    fn verdict(
        &mut self,
        dst: IpAddr,
        flow: Option<(Proto, u16)>,
        own: Option<&[Prefix]>,
    ) -> Result<(), Refusal> {
        self.refresh();
        let Some(grant) = &self.current else {
            return Err(Refusal::Policy(Denial::NoAllowRule));
        };
        let own_only;
        let policy = match own {
            Some(own) if is_own(dst, own) => {
                if !grant.policy.names_exactly(dst) {
                    return Err(Refusal::Own);
                }
                own_only = grant.policy.naming_only(dst);
                &own_only
            }
            _ => &grant.policy,
        };
        if Offers::is_offered_in(self.offers.as_ref(), dst) {
            return Err(Refusal::Offered);
        }
        let consumer = grant.consumer(&self.name);
        match flow {
            Some((proto, port)) => {
                let dst = SocketAddr::new(dst, port);
                policy.decide(&consumer, &grant.global, dst, proto)
            }
            None => policy.decide_host(&consumer, &grant.global, dst),
        }
        .map_err(Refusal::Policy)
    }

    /// Whether `packet` may go to the egress: ICMP (the packet channel's only protocol in
    /// v1, §2.2) to an address the policy allows (§7), and not into an offered or offerable
    /// prefix (0013 §8).
    fn admits(&mut self, packet: &[u8]) -> bool {
        inspect(packet).is_some_and(|info| info.icmp && self.reaches(info.dst, None))
    }
}

/// Why [`LivePolicy::verdict`] refused a destination.
enum Refusal {
    /// An address of the server itself that no `allow` entry names exactly (L3 mode).
    Own,
    /// Inside an offered or offerable prefix.
    Offered,
    /// The identity's entry or the global lists.
    Policy(Denial),
}

/// The protocol and destination port of an L3 packet, for TCP and UDP; `None` for the rest,
/// which only a whole-host rule covers.
fn l3_flow(packet: &Parsed) -> Option<(Proto, u16)> {
    match packet.proto {
        l3::header::TCP => Some((Proto::Tcp, packet.dst_port)),
        l3::header::UDP => Some((Proto::Udp, packet.dst_port)),
        _ => None,
    }
}

/// Whether the server's kernel would take a packet to `dst` for itself (0019 §6.4): one of
/// its `own` addresses, or a multicast or broadcast address.
fn is_own(dst: IpAddr, own: &[Prefix]) -> bool {
    dst.is_multicast()
        || dst == IpAddr::V4(Ipv4Addr::BROADCAST)
        || own.iter().any(|p| p.contains(dst))
}

/// What a packet channel or UDP flow carried, for its closing log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Packets or datagrams from the client handed on.
    pub sent: u64,
    /// Packets or datagrams written to the client.
    pub received: u64,
    /// Packets or datagrams dropped: refused by policy, not ICMP, not IP, oversized, or a
    /// full queue.
    pub dropped: u64,
}

/// Logs a packet channel's closing counts when dropped.
struct ClosingCounts {
    pumped: packets::Counts,
    log: Logger,
    prefix: String,
}

impl From<packets::Counts> for Counts {
    fn from(pumped: packets::Counts) -> Counts {
        Counts {
            sent: pumped.from_peer,
            received: pumped.to_peer,
            dropped: pumped.dropped,
        }
    }
}

impl Drop for ClosingCounts {
    fn drop(&mut self) {
        let counts = Counts::from(self.pumped);
        debug!(
            self.log,
            "{}: packet channel closed (sent {}, received {}, dropped {}), over datagrams {}",
            self.prefix,
            counts.sent,
            counts.received,
            counts.dropped,
            self.pumped.datagrams
        );
    }
}

/// Where a session's packet channel takes its datagram lanes (decision 0018 §7): open while
/// the channel is served, so a lane asked for without one is refused.
#[derive(Clone, Default)]
pub struct LaneSlot(Arc<std::sync::Mutex<Option<mpsc::Sender<Lane>>>>);

impl LaneSlot {
    /// Opens the slot for a packet channel: the lanes it takes, one at a time, each replacing
    /// the one before.
    pub fn open(&self) -> mpsc::Receiver<Lane> {
        let (tx, rx) = mpsc::channel(1);
        *self.0.lock().unwrap() = Some(tx);
        rx
    }

    /// Where a lane goes, while a packet channel is served.
    pub fn sender(&self) -> Option<mpsc::Sender<Lane>> {
        let tx = self.0.lock().unwrap().clone();
        tx.filter(|tx| !tx.is_closed())
    }
}

/// Serve one `vpn-packets@D` channel until either side ends it or a frame is malformed. The
/// packets of the lanes from `lanes` (0018 §7) are judged by the same policy.
pub async fn serve_packets<S>(
    stream: S,
    mtu: usize,
    pipe: PacketPipe,
    mut lanes: mpsc::Receiver<Lane>,
    policy: LivePolicy,
    log: Logger,
    prefix: String,
) -> Counts
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let PacketPipe {
        to_egress,
        mut from_egress,
    } = pipe;
    let mut policy = policy;
    // 0007 §4: an egress that takes nothing is said once per session.
    let mut said_no_egress = false;
    let deliver = |packet: Vec<u8>| {
        if !policy.admits(&packet) {
            return false;
        }
        match to_egress.try_send(packet) {
            Ok(()) => true,
            Err(TrySendError::Closed(_)) if !said_no_egress => {
                info!(log, "{prefix}: no egress takes packets; dropping them");
                said_no_egress = true;
                false
            }
            Err(_) => false,
        }
    };
    // The guard logs the counts when this future ends, however it ends: the channel
    // closing, or the session being dropped and the task with it (0007 §4).
    let mut closing = ClosingCounts {
        pumped: packets::Counts::default(),
        log: log.clone(),
        prefix: prefix.clone(),
    };
    let pumped = &mut closing.pumped;
    let error =
        packets::pump_lanes(stream, mtu, &mut from_egress, &mut lanes, deliver, pumped).await;
    if let Some(e) = error {
        debug!(log, "{prefix}: {e}; closing the packet channel");
    }
    Counts::from(closing.pumped)
}

/// Serve one `vpn-udp@D` channel (0007 §2.3, §4, §5) through `socket`, already connected to
/// the flow's destination, until either end stops or no datagram has passed for
/// `limits.deadline`; what it carried (see [`serve_connected`], which 0011's `/udp` mappings
/// share).
pub async fn serve_udp_flow<S>(stream: S, socket: UdpSocket, limits: Limits) -> Counts
where
    S: AsyncRead + AsyncWrite,
{
    let carried = serve_connected(stream, socket, limits).await;
    Counts {
        sent: carried.sent,
        received: carried.received,
        dropped: carried.dropped,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::identities::test_keys::*;
    use crate::identities::tests::File;
    use chisel_core::vpn::{Prefix, encode_frame};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A grant of `vpn`, a `vpn` entry as the identities file writes it.
    fn grant_of(vpn: serde_json::Value) -> VpnGrant {
        VpnGrant {
            policy: serde_json::from_value(vpn).unwrap(),
            addresses: None,
            global: Default::default(),
        }
    }

    /// Crs-2hc2: a hub flow is judged by `reach` and `deny`, as its admission was, never by
    /// `allow`; an egress flow by `allow`.
    #[test]
    fn a_hub_flow_is_rechecked_by_reach_and_an_egress_flow_by_allow() {
        let flows = LiveFlows::default();
        let (hub, egress) = (
            "10.8.1.5:22".parse().unwrap(),
            "10.1.1.1:22".parse().unwrap(),
        );
        let _hub = flows.admit(flows.ticket(), Proto::Tcp, hub, Some("lab"), ());
        let _egress = flows.admit(flows.ticket(), Proto::Tcp, egress, None, ());
        let reach_only = grant_of(serde_json::json!({
            "reach": [{"from": "lab", "to": "10.8.0.0/16"}]}));
        assert_eq!(
            flows.close_disallowed("alice", Some(&reach_only)),
            [Closed {
                proto: Proto::Tcp,
                dst: egress,
                owner: None,
                why: Some(Denial::NoAllowRule),
            }]
        );
        let denied = grant_of(serde_json::json!({
            "reach": [{"from": "lab", "to": "10.8.0.0/16"}], "deny": ["10.8.1.5/32"]}));
        let closed = flows.close_disallowed("alice", Some(&denied));
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].owner.as_deref(), Some("lab"));
        assert!(matches!(
            closed[0].why,
            Some(Denial::Deny {
                global: false,
                index: 0
            })
        ));
        assert!(
            flows.close_disallowed("alice", None).is_empty(),
            "a flow is closed once"
        );
    }

    /// Crs-2hc2: a hub flow's entry goes with its stream, however the flow ends, closed by a
    /// reload or not, so the registry never grows past the open flows.
    #[test]
    fn a_hub_flows_entry_goes_with_its_stream() {
        let flows = LiveFlows::default();
        let dst = "10.8.1.5:22".parse().unwrap();
        let first = flows.admit(flows.ticket(), Proto::Tcp, dst, Some("lab"), ());
        let second = flows.admit(flows.ticket(), Proto::Udp, dst, Some("lab"), ());
        assert_eq!(flows.len(), 2);
        drop(first);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows.close_disallowed("alice", None).len(), 1);
        drop(second);
        assert_eq!(flows.len(), 0);
    }

    /// The test egress's queue: beyond it, packets are dropped (0007 §5).
    pub(crate) const QUEUE: usize = 256;

    fn policy(allow: &[&str]) -> VpnPolicy {
        VpnPolicy {
            allow: allow.iter().map(|e| e.parse().unwrap()).collect(),
            ..VpnPolicy::default()
        }
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| p.parse().unwrap()).collect()
    }

    /// 0007 §2.1, §3, §6: the routes are the request narrowed to policy, and the MTU the
    /// packet channel's.
    #[test]
    fn setup_grants_the_requested_routes_within_policy() {
        let allow = policy(&["10.0.0.0/8", "fd00::/8"]);
        let reply = setup(
            Some(&allow),
            None,
            &[],
            |_| true,
            br#"{"Routes":["10.1.0.0/16","172.16.0.0/12"],"Mtu":1500}"#,
        )
        .unwrap();
        assert_eq!(
            reply,
            SetupReply {
                routes: prefixes(&["10.1.0.0/16"]),
                mtu: 1400,
                ..SetupReply::default()
            }
        );
        let all = setup(Some(&allow), None, &[], |_| true, b"{}").unwrap();
        assert_eq!(all.routes, prefixes(&["10.0.0.0/8", "fd00::/8"]));
        assert_eq!(all.mtu, 1400);
    }

    /// 0013 §6: `reach` prefixes are granted as routes beside `allow`, from the identities
    /// file, and an identity that only reaches still gets a setup.
    #[test]
    fn setup_grants_reach_prefixes_as_routes() {
        let mut both = policy(&["10.0.0.0/8"]);
        both.reach = vec!["* -> 192.168.50.0/24".parse().unwrap()];
        let reply = setup(Some(&both), None, &[], |_| true, b"{}").unwrap();
        assert_eq!(reply.routes, prefixes(&["10.0.0.0/8", "192.168.50.0/24"]));
        let reply = setup(
            Some(&both),
            None,
            &[],
            |_| true,
            br#"{"Routes":["192.168.0.0/16"]}"#,
        )
        .unwrap();
        assert_eq!(reply.routes, prefixes(&["192.168.50.0/24"]));
        let only = VpnPolicy {
            reach: both.reach.clone(),
            ..VpnPolicy::default()
        };
        let reply = setup(Some(&only), None, &[], |_| true, b"{}").unwrap();
        assert_eq!(reply.routes, prefixes(&["192.168.50.0/24"]));
        let offers_only = VpnPolicy {
            offer: both.reach.clone(),
            ..VpnPolicy::default()
        };
        assert!(setup(Some(&offers_only), None, &[], |_| true, b"{}").is_err());
    }

    /// 0007 §3: the identity's addresses as host prefixes, and resolvers: the identity's own,
    /// or else the server's that its policy lets the client reach.
    #[test]
    fn setup_grants_the_identitys_addresses_and_resolvers() {
        let allow = policy(&["10.0.0.0/8", "fd00::/8"]);
        let addresses = Addresses {
            v4: "100.70.0.5".parse().unwrap(),
            v6: "fd7a:1::5".parse().unwrap(),
        };
        let ips = |list: &[&str]| -> Vec<std::net::IpAddr> {
            list.iter().map(|a| a.parse().unwrap()).collect()
        };
        let server_dns = ips(&["10.0.0.53", "8.8.8.8", "fd00::53"]);
        let reply = setup(Some(&allow), Some(addresses), &server_dns, |_| true, b"{}").unwrap();
        assert_eq!(reply.address4, Some(prefixes(&["100.70.0.5/32"])[0]));
        assert_eq!(reply.address6, Some(prefixes(&["fd7a:1::5/128"])[0]));
        assert_eq!(
            reply.dns,
            ips(&["10.0.0.53", "fd00::53"]),
            "8.8.8.8 is outside the policy"
        );
        let own = VpnPolicy {
            dns: ips(&["10.1.1.1"]),
            ..allow.clone()
        };
        let reply = setup(Some(&own), Some(addresses), &server_dns, |_| true, b"{}").unwrap();
        assert_eq!(
            reply.dns,
            ips(&["10.1.1.1"]),
            "the identity's own replace the server's"
        );
        let none = setup(Some(&allow), None, &[], |_| true, b"{}").unwrap();
        assert_eq!((none.address4, none.address6), (None, None));
        assert!(none.dns.is_empty());
    }

    /// crs-vsmm: the resolvers a setup grants, the server's and the identity's own, pass the
    /// caller's screen (the deny lists), so a resolver a deny covers is never handed out.
    #[test]
    fn setup_grants_only_the_resolvers_the_screen_passes() {
        let ips = |list: &[&str]| -> Vec<std::net::IpAddr> {
            list.iter().map(|a| a.parse().unwrap()).collect()
        };
        let not_53 = |ip: std::net::IpAddr| ip != "10.0.0.53".parse::<std::net::IpAddr>().unwrap();
        let allow = policy(&["10.0.0.0/8"]);
        let server_dns = ips(&["10.0.0.53", "10.0.0.54"]);
        let reply = setup(Some(&allow), None, &server_dns, not_53, b"{}").unwrap();
        assert_eq!(reply.dns, ips(&["10.0.0.54"]), "the server's resolvers");
        let own = VpnPolicy {
            dns: ips(&["10.0.0.53", "10.0.0.55"]),
            ..allow
        };
        let reply = setup(Some(&own), None, &server_dns, not_53, b"{}").unwrap();
        assert_eq!(reply.dns, ips(&["10.0.0.55"]), "the identity's own");
    }

    /// 0007 §7: no `vpn` entry, or an empty `allow`, is no VPN.
    #[test]
    fn setup_is_refused_without_a_policy() {
        for p in [None, Some(&policy(&[]))] {
            assert_eq!(
                setup(p, None, &[], |_| true, b"{}"),
                Err("vpn not allowed for this user".into())
            );
        }
    }

    #[test]
    fn a_malformed_setup_request_is_refused() {
        let allow = policy(&["10.0.0.0/8"]);
        for payload in [&b"nope"[..], br#"{"Routes":["10.0.0.1/8"]}"#, b""] {
            let err = setup(Some(&allow), None, &[], |_| true, payload).unwrap_err();
            assert!(err.starts_with("invalid vpn-setup request: "), "{err}");
        }
    }

    pub(crate) fn ipv4(proto: u8, dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = proto;
        p[12..16].copy_from_slice(&[100, 64, 0, 1]);
        p[16..20].copy_from_slice(&dst);
        p
    }

    pub(crate) fn ipv6(next: u8, dst: &str) -> Vec<u8> {
        let dst: std::net::Ipv6Addr = dst.parse().unwrap();
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[6] = next;
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    pub(crate) const ICMP: u8 = 1;
    pub(crate) const TCP: u8 = 6;
    pub(crate) const ICMPV6: u8 = 58;

    pub(crate) fn frames(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in packets {
            encode_frame(p, &mut out);
        }
        out
    }

    /// The test's end of an [`Egress`]: what reached it, and a way to answer.
    pub(crate) struct TestEgress {
        pub reached: mpsc::Receiver<Vec<u8>>,
        pub answer: mpsc::Sender<Vec<u8>>,
    }

    impl TestEgress {
        /// The next packet that reached the egress, or `None` if none comes soon.
        pub async fn next(&mut self) -> Option<Vec<u8>> {
            tokio::time::timeout(Duration::from_millis(300), self.reached.recv())
                .await
                .ok()
                .flatten()
        }
    }

    /// An egress for one packet channel, and its test end.
    pub(crate) fn test_egress() -> (Egress, TestEgress) {
        let (to_egress, reached) = mpsc::channel(QUEUE);
        let (answer, from_egress) = mpsc::channel(QUEUE);
        let pipe = Mutex::new(Some(PacketPipe {
            to_egress,
            from_egress,
        }));
        let egress: Egress = Arc::new(move |_| pipe.lock().unwrap().take().expect("one channel"));
        (egress, TestEgress { reached, answer })
    }

    /// Alice may reach 10.0.0.0/8 and fd00::/8; the file is removed on drop.
    fn alice_with_vpn(tag: &str) -> (File, Arc<Identities>) {
        let file = File::new(
            &format!("vpn-{tag}"),
            &serde_json::json!({
                "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8", "fd00::/8"]}},
            }),
        );
        let ids = file.load();
        (file, ids)
    }

    struct Running {
        client: tokio::io::DuplexStream,
        egress: TestEgress,
        served: tokio::task::JoinHandle<Counts>,
    }

    fn run(ids: &Arc<Identities>, mtu: usize) -> Running {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (egress, test) = test_egress();
        let principal = Principal {
            name: "alice".into(),
            fingerprint: alice().fingerprint.clone(),
        };
        let served = tokio::spawn(serve_packets(
            server,
            mtu,
            egress(&principal),
            mpsc::channel(1).1,
            LivePolicy::new(ids.clone(), "alice"),
            crate::log::stderr(),
            "session#1: vpn".into(),
        ));
        Running {
            client,
            egress: test,
            served,
        }
    }

    /// 0007 §2.2, §7: ICMP to an allowed address reaches the egress; anything else is dropped
    /// and counted.
    #[tokio::test]
    async fn only_icmp_within_policy_reaches_the_egress() {
        let (_file, ids) = alice_with_vpn("filter");
        let mut r = run(&ids, 1400);
        let allowed4 = ipv4(ICMP, [10, 0, 0, 5]);
        let allowed6 = ipv6(ICMPV6, "fd00::5");
        r.client
            .write_all(&frames(&[
                ipv4(ICMP, [8, 8, 8, 8]),
                allowed4.clone(),
                ipv4(TCP, [10, 0, 0, 5]),
                vec![0; 20],
                ipv6(ICMPV6, "2001:db8::1"),
                allowed6.clone(),
            ]))
            .await
            .unwrap();
        assert_eq!(r.egress.next().await, Some(allowed4));
        assert_eq!(r.egress.next().await, Some(allowed6));
        assert_eq!(r.egress.next().await, None);
        drop(r.client);
        assert_eq!(
            r.served.await.unwrap(),
            Counts {
                sent: 2,
                received: 0,
                dropped: 4
            }
        );
    }

    /// 0013 §10: a deny on the identity's entry, or in the global policy file, stops an echo
    /// request to the address; a reload of either applies to the next packet.
    #[tokio::test]
    async fn a_deny_stops_a_packet_and_a_reload_of_it_applies() {
        let file = File::new(
            "vpn-deny",
            &serde_json::json!({
                "alice": {"keys": [alice().line], "vpn": {
                    "allow": ["10.0.0.0/8"], "deny": ["10.9.0.0/16"]
                }},
            }),
        );
        let policy = File::policy("vpn-deny-global", r#"{"deny": ["10.8.0.0/16"]}"#);
        let ids = file.load_with_policy(&policy);
        let mut r = run(&ids, 1400);
        let [fine, own, global] =
            [[10, 0, 0, 5], [10, 9, 0, 5], [10, 8, 0, 5]].map(|a| ipv4(ICMP, a));
        r.client
            .write_all(&frames(&[own.clone(), global.clone(), fine.clone()]))
            .await
            .unwrap();
        assert_eq!(r.egress.next().await, Some(fine.clone()));
        assert_eq!(r.egress.next().await, None, "both denied");
        policy.rewrite("{}");
        ids.reload().unwrap();
        r.client
            .write_all(&frames(std::slice::from_ref(&global)))
            .await
            .unwrap();
        assert_eq!(
            r.egress.next().await,
            Some(global),
            "the global deny is gone"
        );
    }

    /// 0013 §8: an echo to an offered or offerable prefix is dropped, not sent out through the
    /// server's own network, though the identity's allow covers it; one to any other allowed
    /// address still goes.
    #[tokio::test]
    async fn an_echo_into_an_offered_or_offerable_prefix_is_dropped() {
        let (_file, ids) = alice_with_vpn("offered");
        let offers = Arc::new(Offers::new(
            Duration::from_secs(600),
            chisel_core::offers::Limits::default(),
        ));
        offers.set_reserved(vec![
            "10.8.0.0/16".parse().unwrap(),
            "fd00:8::/32".parse().unwrap(),
        ]);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (egress, mut test) = test_egress();
        let principal = Principal {
            name: "alice".into(),
            fingerprint: alice().fingerprint.clone(),
        };
        let served = tokio::spawn(serve_packets(
            server,
            1400,
            egress(&principal),
            mpsc::channel(1).1,
            LivePolicy::new(ids.clone(), "alice").refusing_offers(Some(offers)),
            crate::log::stderr(),
            "session#1: vpn".into(),
        ));
        let mut client = client;
        let through4 = ipv4(ICMP, [10, 0, 0, 5]);
        let through6 = ipv6(ICMPV6, "fd00::5");
        client
            .write_all(&frames(&[
                ipv4(ICMP, [10, 8, 0, 5]),
                through4.clone(),
                ipv6(ICMPV6, "fd00:8::5"),
                through6.clone(),
            ]))
            .await
            .unwrap();
        assert_eq!(test.next().await, Some(through4));
        assert_eq!(test.next().await, Some(through6));
        assert_eq!(test.next().await, None);
        drop(client);
        assert_eq!(
            served.await.unwrap(),
            Counts {
                sent: 2,
                received: 0,
                dropped: 2
            }
        );
    }

    /// §2.2: what the egress sends back reaches the client as frames.
    #[tokio::test]
    async fn egress_packets_reach_the_client_framed() {
        let (_file, ids) = alice_with_vpn("reply");
        let mut r = run(&ids, 1400);
        let reply = ipv4(ICMP, [100, 64, 0, 1]);
        r.egress.answer.send(reply.clone()).await.unwrap();
        r.egress.answer.send(reply.clone()).await.unwrap();
        let mut got = vec![0u8; 2 * (4 + reply.len())];
        r.client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, frames(&[reply.clone(), reply]));
    }

    /// §2.2: a frame length outside 20..=MTU ends the channel.
    #[tokio::test]
    async fn a_framing_error_ends_the_channel() {
        let (_file, ids) = alice_with_vpn("framing");
        for len in [19u32, 1301] {
            let mut r = run(&ids, 1300);
            r.client.write_all(&len.to_be_bytes()).await.unwrap();
            let served = tokio::time::timeout(Duration::from_secs(5), r.served).await;
            assert!(served.is_ok(), "length {len}: the channel stayed open");
            let mut rest = Vec::new();
            r.client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }

    /// §7: a reload applies to the next packet.
    #[tokio::test]
    async fn a_reload_applies_to_the_next_packet() {
        let (file, ids) = alice_with_vpn("reload");
        let mut r = run(&ids, 1400);
        let packet = ipv4(ICMP, [10, 0, 0, 5]);
        r.client
            .write_all(&frames(std::slice::from_ref(&packet)))
            .await
            .unwrap();
        assert_eq!(r.egress.next().await, Some(packet.clone()));
        file.rewrite(&serde_json::json!({"alice": {"keys": [alice().line]}}).to_string());
        ids.reload().unwrap();
        r.client
            .write_all(&frames(std::slice::from_ref(&packet)))
            .await
            .unwrap();
        assert_eq!(r.egress.next().await, None, "vpn was taken away");
        file.rewrite(
            &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.5"]}}})
                .to_string(),
        );
        ids.reload().unwrap();
        r.client
            .write_all(&frames(std::slice::from_ref(&packet)))
            .await
            .unwrap();
        assert_eq!(r.egress.next().await, Some(packet), "and given back");
    }

    /// §5: the packet channel never blocks: when the egress queue is full, packets are dropped.
    #[tokio::test]
    async fn a_full_egress_queue_drops_packets() {
        let (_file, ids) = alice_with_vpn("full");
        let mut r = run(&ids, 1400);
        let packet = ipv4(ICMP, [10, 0, 0, 5]);
        let burst = vec![packet; QUEUE + 10];
        r.client.write_all(&frames(&burst)).await.unwrap();
        // Nothing is taken from the egress until the channel has ended.
        drop(r.client);
        let counts = r.served.await.unwrap();
        assert_eq!((counts.sent, counts.dropped), (QUEUE as u64, 10));
        let mut reached = 0;
        while r.egress.reached.try_recv().is_ok() {
            reached += 1;
        }
        assert_eq!(reached, QUEUE);
    }
}

#[cfg(test)]
mod stub_tests {
    use super::tests::{ICMP, frames, ipv4};
    use super::*;
    use crate::identities::test_keys::*;
    use crate::identities::tests::File;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;

    /// 0007 §4: when the egress takes no packets (the stub until crs-10g.2.3, or a platform
    /// without ICMP sockets), the session says so once, and drops them.
    #[tokio::test]
    async fn an_egress_that_takes_nothing_is_logged_once() {
        let file = File::new(
            "vpn-stub",
            &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}}}),
        );
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "server",
            false,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line());
            })),
        );
        let principal = Principal {
            name: "alice".into(),
            fingerprint: alice().fingerprint.clone(),
        };
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_packets(
            server,
            1400,
            stub_egress()(&principal),
            mpsc::channel(1).1,
            LivePolicy::new(file.load(), "alice"),
            log,
            "session#1: vpn".into(),
        ));
        let ping = ipv4(ICMP, [10, 0, 0, 5]);
        client
            .write_all(&frames(&[ping.clone(), ping]))
            .await
            .unwrap();
        drop(client);
        let counts = served.await.unwrap();
        assert_eq!((counts.sent, counts.dropped), (0, 2));
        let lines = lines.lock().unwrap().clone();
        let want = "server: session#1: vpn: no egress takes packets; dropping them";
        assert_eq!(
            lines.iter().filter(|l| l.as_str() == want).count(),
            1,
            "{lines:#?}"
        );
    }
}
