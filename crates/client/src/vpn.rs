//! VPN mode (decision 0007): reach whole networks behind a chisel-rs server, not just the ports
//! of `remotes`. A chisel-rs extension: it needs [`Config::extended`](crate::Config::extended)
//! on the client, and a chisel-rs server started with `--extended --vpn` (or
//! `Config.vpn`) whose identities file gives the client's key identity a `vpn` entry.
//!
//! The client asks the server for [`VpnConfig::routes`] once each connection is up, and the
//! server grants a [`VpnSetup`]: the routes it allows, the client's addresses, the resolvers
//! and the MTU. Connections then reach the server's networks in one of two ways:
//!
//! - **Userspace mode** ([`VpnConfig::default`]), with no device and no privileges: each TCP
//!   connection is a flow the server makes for the client, opened with
//!   [`Client::vpn_connect`](crate::Client::vpn_connect) or through a local proxy: SOCKS5
//!   at [`VpnConfig::socks`] (UDP too) or HTTP `CONNECT` at [`VpnConfig::http`]. Only the bytes
//!   cross the tunnel, so there is no TCP over TCP. The proxies resolve names through the
//!   granted resolvers, else the OS's.
//! - **A packet device** ([`VpnConfig::new`]): the client carries IP packets between a
//!   [`PacketDevice`] and the server. With the `vpn` cargo feature (off by default; it
//!   brings in smoltcp) the client terminates the device's TCP and UDP itself and carries
//!   each connection and flow as in userspace mode, so they reach the server's networks;
//!   without it only ICMP does. Your code owns the device's other end, a
//!   [`DeviceEnd`]: a TUN adapter or a test. It applies each [`VpnSetup`] (addresses,
//!   routes, DNS, MTU) to whatever it drives, again after every reconnect: [`VpnUpdates`]
//!   delivers them.
//!
//! The VPN never stops the client: if it cannot be set up (a Go server, a server without
//! `--vpn`, an identity without a `vpn` entry), [`Client::vpn`](crate::Client::vpn) reports
//! a [`VpnError`] and the `remotes` keep running.
//!
//! ```no_run
//! use chisel_client::vpn::{VpnConfig, packet_device};
//! use chisel_client::{Client, Config};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let (device, mut end) = packet_device(256);
//! let mut vpn = VpnConfig::new(device);
//! vpn.routes = vec!["10.0.0.0/8".parse()?];
//!
//! let mut config = Config::default();
//! config.server = "https://chisel.example.com".into();
//! config.extended = true;
//! config.identity = "/home/me/.chisel/id_ed25519".into();
//! config.vpn = Some(vpn);
//! let client = Client::new(config)?;
//! client.start().await?;
//!
//! let mut updates = client.vpn_updates().expect("a client with a VPN");
//! while let Some(outcome) = updates.next().await {
//!     match outcome {
//!         Ok(setup) => println!("address {:?}, routes {:?}", setup.address4, setup.routes),
//!         Err(e) => eprintln!("no VPN: {e}"),
//!     }
//! }
//! # drop(end.to_tunnel);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use chisel_core::extensions::Extensions;
use chisel_core::log::Logger;
use chisel_core::vpn::l3;
use chisel_core::vpn::{
    CAPABILITY, FlowOpen, PACKETS, Prefix, SETUP, SetupReply, SetupRequest, TCP, UDP, list,
    wire_name,
};
use chisel_tunnel::flow_lanes::{Framing, Laned};
pub use chisel_tunnel::packet_device::{DeviceEnd, PacketDevice, packet_device};
use chisel_tunnel::packets;
use chisel_tunnel::quic_flows::Lane;
use russh::GlobalRequestReply;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::log::{debug, info};

use crate::connect::{Handler, QuicSlot};
use crate::quic::State as QuicState;

mod discovery;
mod dns;
#[cfg(feature = "vpn")]
mod engine;
#[cfg(all(feature = "vpn", target_os = "linux"))]
mod gso;
mod http;
mod l3_lane;
mod offer;
mod packet_lanes;
mod socks;
#[cfg(all(feature = "vpn", target_os = "linux"))]
#[allow(unsafe_code)] // TUN device calls; docs/security/unsafe.md
mod tun;
#[cfg(all(feature = "vpn", target_os = "linux"))]
pub use tun::{Tun, TunError, TunTasks};
#[cfg(all(feature = "vpn", target_os = "linux"))]
mod tun_helper;
#[cfg(all(feature = "vpn", target_os = "linux"))]
pub use tun_helper::TunHelper;

pub use offer::{Offer, OfferError, OfferStatus, RefusedOffer};

/// One SSH connection to the server.
type Session = russh::client::Handle<Handler>;

/// A client's VPN settings, for [`Config::vpn`](crate::Config::vpn).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VpnConfig {
    /// The networks to ask for. The server grants each one narrowed to what the identity's
    /// policy allows. Empty asks for everything the policy allows.
    pub routes: Vec<Route>,
    /// The packet device's MTU, which bounds the packet channel's; `0` for none (1400).
    pub mtu: usize,
    /// Where the VPN's packets come from and go to; `None` for userspace mode, where
    /// connections come from [`socks`](VpnConfig::socks) and
    /// [`Client::vpn_connect`](crate::Client::vpn_connect) only.
    pub device: Option<PacketDevice>,
    /// Userspace mode: serve a SOCKS5 proxy into the VPN on this local address. `None`: no
    /// proxy.
    pub socks: Option<SocketAddr>,
    /// Userspace mode: serve an HTTP proxy into the VPN on this local address, for `CONNECT`
    /// requests. `None`: no proxy.
    pub http: Option<SocketAddr>,
    /// How long a packet device's UDP flow lives without a datagram either way; `None` for
    /// `CHISEL_UDP_DEADLINE` (15 s by default). Only the `vpn` cargo feature's engine has such
    /// flows.
    pub udp_deadline: Option<Duration>,
    /// The networks this client offers to the server (decision 0013): the server may open
    /// flows to addresses inside them, which this client dials. Needs a server started with
    /// `--vpn-offer` and an identity allowed to offer them. Empty: none.
    pub offers: Vec<Offer>,
    /// Consumer of discovery (decision 0013 §16): the address of the local interface to put the
    /// offerers' mDNS and SSDP answers on, and to hear local queries on. `None`: no discovery.
    /// The server's `reach` rule must opt in too.
    pub discover: Option<Ipv4Addr>,
    /// Whether to ask for the L3 packet mode (decision 0019 §3, §8): `off`, the default, never
    /// asks, so a Go-compatible server sees nothing new; `auto` asks when a QUIC connection is
    /// attached and falls back to the stream mode with a log line; `strict` fails the VPN
    /// setup instead of falling back. Needs a server started with `--vpn-l3` and an identity
    /// with `vpn.l3`. Slice L1 negotiates the mode and carries no packets in it.
    pub l3: L3Preference,
}

impl VpnConfig {
    /// A VPN over `device`, asking for every route the server allows.
    pub fn new(device: PacketDevice) -> VpnConfig {
        VpnConfig {
            device: Some(device),
            ..VpnConfig::default()
        }
    }
}

/// Userspace mode with no proxy, asking for every route the server allows: set
/// [`socks`](VpnConfig::socks), or open connections with
/// [`Client::vpn_connect`](crate::Client::vpn_connect).
impl Default for VpnConfig {
    fn default() -> VpnConfig {
        VpnConfig {
            routes: Vec::new(),
            mtu: 0,
            device: None,
            socks: None,
            http: None,
            udp_deadline: None,
            offers: Vec::new(),
            discover: None,
            l3: L3Preference::Off,
        }
    }
}

/// How a VPN session carries its traffic (decision 0019): the stream mode, or L3 packets.
pub type L3Mode = l3::Mode;

/// A client's wish for the L3 mode, from `--vpn-l3` (decision 0019 §3): `off`, `auto` or
/// `strict`.
pub type L3Preference = l3::Preference;

/// A TCP connection through the VPN, from [`Client::vpn_connect`](crate::Client::vpn_connect):
/// the server connected to the destination, and this is the byte stream. Shutting down the
/// write half sends EOF; dropping it closes the connection.
pub struct VpnStream {
    inner: russh::ChannelStream<russh::client::Msg>,
}

impl fmt::Debug for VpnStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VpnStream")
    }
}

impl AsyncRead for VpnStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VpnStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// An IPv4 or IPv6 network: `10.0.0.0/8`, `fd00::/8`. A bare address is a network of one
/// address. Parse one with [`str::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Route(Prefix);

impl Route {
    /// The network's first address.
    pub fn addr(&self) -> IpAddr {
        self.0.addr()
    }

    /// The prefix length: `8` for `10.0.0.0/8`.
    pub fn prefix_len(&self) -> u8 {
        self.0.len()
    }

    /// Whether `ip` is in this network. An IPv4 network holds IPv4 addresses only.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(ip)
    }
}

impl FromStr for Route {
    type Err = RouteError;

    fn from_str(s: &str) -> Result<Route, RouteError> {
        s.parse().map(Route).map_err(RouteError)
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Why a [`Route`] did not parse: not an address, a bad prefix length, or address bits set
/// beyond the prefix length (`10.0.0.1/8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError(String);

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RouteError {}

/// What the server granted on one connection (0007 §2.1): what a TUN adapter, or any other
/// device, applies.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VpnSetup {
    /// The client's IPv4 address on the VPN, from the server's pool.
    pub address4: Option<Ipv4Addr>,
    /// The client's IPv6 address on the VPN, from the server's pool.
    pub address6: Option<Ipv6Addr>,
    /// The networks the client may reach through the VPN.
    pub routes: Vec<Route>,
    /// The packet channel's MTU: the largest packet the VPN carries.
    pub mtu: usize,
    /// Resolvers to use for names, reachable through the VPN; empty for none.
    pub dns: Vec<IpAddr>,
    /// Resolvers for names at or under a suffix (0013 §15.3), asked through the VPN before
    /// `dns`: the names an offering client answers for.
    pub split: Vec<(String, Vec<IpAddr>)>,
    /// How the session carries its traffic (decision 0019): [`L3Mode::Stream`] unless L3 was
    /// asked for and granted.
    pub mode: L3Mode,
}

impl VpnSetup {
    /// The resolvers to ask for `host`: those of the longest `split` suffix it is at or under,
    /// else `dns`.
    pub fn resolvers_for(&self, host: &str) -> &[IpAddr] {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.split
            .iter()
            .filter(|(domain, _)| {
                host == *domain
                    || host
                        .strip_suffix(domain.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            })
            .max_by_key(|(domain, _)| domain.len())
            .map_or(&self.dns[..], |(_, resolvers)| &resolvers[..])
    }

    fn from_reply(reply: SetupReply) -> VpnSetup {
        VpnSetup {
            address4: reply.address4.and_then(|a| match a.addr() {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            }),
            address6: reply.address6.and_then(|a| match a.addr() {
                IpAddr::V6(a) => Some(a),
                IpAddr::V4(_) => None,
            }),
            routes: reply.routes.into_iter().map(Route).collect(),
            mtu: reply.mtu,
            dns: reply.dns,
            split: reply
                .split
                .into_iter()
                .map(|e| (e.domain, e.resolvers))
                .collect(),
            mode: L3Mode::Stream,
        }
    }
}

/// Why the VPN is not up on a connection. The connection and its `remotes` keep running.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VpnError {
    /// The server agreed no `vpn` extension: Go chisel, or chisel-rs without `--extended
    /// --vpn` or without an extension domain.
    NotNegotiated,
    /// The server refused the setup, with its reason, such as `vpn not allowed for this
    /// user`.
    Refused(String),
    /// The setup request or the packet channel failed.
    Failed(String),
}

impl fmt::Display for VpnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VpnError::NotNegotiated => f.write_str(
                "server did not negotiate the vpn extension (Go chisel, or chisel-rs without \
                 --extended --vpn)",
            ),
            VpnError::Refused(why) => write!(f, "vpn-setup refused: {why}"),
            VpnError::Failed(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for VpnError {}

/// The VPN's outcome on each connection, from [`Client::vpn_updates`](crate::Client::vpn_updates).
#[derive(Debug)]
pub struct VpnUpdates {
    rx: watch::Receiver<Option<Result<VpnSetup, VpnError>>>,
}

impl VpnUpdates {
    /// The next outcome: the current one at the first call if there is one, then one per
    /// connection, after each (re)connect. `None` once the client is dropped.
    pub async fn next(&mut self) -> Option<Result<VpnSetup, VpnError>> {
        loop {
            self.rx.changed().await.ok()?;
            if let Some(outcome) = self.rx.borrow_and_update().clone() {
                return Some(outcome);
            }
        }
    }
}

/// What a packet channel carried, for its closing log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    /// Packets from the device written to the server.
    pub sent: u64,
    /// Packets from the server handed to the device.
    pub received: u64,
    /// Packets dropped: outside 20..=MTU, or a full device queue.
    pub dropped: u64,
}

/// The client's VPN across connections.
#[derive(Debug)]
pub(crate) struct Vpn {
    routes: Vec<Prefix>,
    mtu: usize,
    device: Option<PacketDevice>,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    /// The device engine's UDP flow deadline, when the config sets one.
    #[cfg(feature = "vpn")]
    udp_deadline: Option<Duration>,
    /// The networks offered to the server on every connection (decision 0013 §2).
    offers: Vec<chisel_core::offers::Offer>,
    /// What the server decided on the current connection's offers: `None` while
    /// (re)connecting, or with no offers.
    offered: watch::Sender<Option<Result<OfferStatus, OfferError>>>,
    /// The flows the server may open on the current connection.
    incoming: offer::Incoming,
    /// The discovery relays of the accepted offers (0013 §16).
    relays: discovery::Relays,
    /// The interface a consumer of discovery emits on.
    discover: Option<Ipv4Addr>,
    /// The client's wish for the L3 mode (decision 0019 §3).
    l3: L3Preference,
    /// The current connection's outcome: `None` while (re)connecting.
    state: watch::Sender<Option<Result<VpnSetup, VpnError>>>,
    /// Where flows open while the VPN is up: `None` otherwise.
    flows: watch::Sender<Option<Flows>>,
    log: Logger,
}

/// A `vpn-udp@D` flow's stream, with its datagram lanes.
pub(crate) type UdpFlow = Laned<russh::ChannelStream<russh::client::Msg>>;

/// What a flow needs from the connection it opens on.
#[derive(Clone)]
struct Flows {
    session: Arc<Session>,
    domain: String,
    routes: Vec<Prefix>,
    /// The connection's QUIC slot, which gives `vpn-udp@D` flows their lanes (0018 §7).
    quic: Option<QuicSlot>,
}

impl fmt::Debug for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flows")
            .field("domain", &self.domain)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

impl Vpn {
    /// The VPN of `config`.
    pub(crate) fn new(config: &VpnConfig, log: Logger) -> Vpn {
        Vpn {
            routes: config.routes.iter().map(|r| r.0).collect(),
            mtu: config.mtu,
            device: config.device.clone(),
            socks: config.socks,
            http: config.http,
            #[cfg(feature = "vpn")]
            udp_deadline: config.udp_deadline,
            offers: config.offers.iter().map(|o| o.0.clone()).collect(),
            offered: watch::Sender::new(None),
            incoming: offer::Incoming::default(),
            relays: discovery::Relays::default(),
            discover: config.discover,
            l3: config.l3,
            state: watch::Sender::new(None),
            flows: watch::Sender::new(None),
            log,
        }
    }

    fn set(&self, state: Option<Result<VpnSetup, VpnError>>) {
        self.state.send_replace(state);
    }

    /// `vpn-setup@D` (§2.1): what the server grants, or why there is no VPN.
    async fn setup(
        &self,
        session: &Session,
        agreed: &Extensions,
        quic: Option<QuicSlot>,
    ) -> Result<VpnSetup, VpnError> {
        let domain = agreed
            .version(CAPABILITY.name)
            .and(agreed.domain())
            .ok_or(VpnError::NotNegotiated)?;
        let mode = self.requested_mode(agreed, quic).await?;
        let request = SetupRequest {
            routes: self.routes.clone(),
            mtu: self.mtu,
            mode,
        };
        let request = serde_json::to_vec(&request).expect("serialises");
        let reply = session
            .global_request(wire_name(SETUP, domain), &request)
            .await
            .map_err(|e| VpnError::Failed(format!("vpn-setup: {e}")))?;
        match reply {
            GlobalRequestReply::Success(payload) => {
                let reply: SetupReply = serde_json::from_slice(&payload)
                    .map_err(|e| VpnError::Failed(format!("vpn-setup: invalid reply: {e}")))?;
                let granted = l3::settle(self.l3, mode, reply.mode).map_err(VpnError::Failed)?;
                if mode.is_some() && granted == L3Mode::Stream {
                    info!(
                        self.log,
                        "VPN: L3 VPN unavailable (the server did not grant it): using the stream mode"
                    );
                }
                let mut setup = VpnSetup::from_reply(reply);
                setup.mode = granted;
                Ok(setup)
            }
            GlobalRequestReply::Failure(why) => Err(VpnError::Refused(
                String::from_utf8_lossy(&why).into_owned(),
            )),
        }
    }

    /// The `Mode` to ask for in `vpn-setup@D` (decision 0019 §3): `L3` only when the client
    /// wants it, the server offers `vpn-l3` and a QUIC connection is attached (`auto` waits
    /// for one for a moment). Otherwise `None`: stream mode and nothing new on the wire, or
    /// under `strict` the error.
    async fn requested_mode(
        &self,
        agreed: &Extensions,
        quic: Option<QuicSlot>,
    ) -> Result<Option<L3Mode>, VpnError> {
        if self.l3 == L3Preference::Off {
            return Ok(None);
        }
        if self.device.is_none() {
            const WHY: &str = "L3 VPN unavailable (no packet device)";
            if self.l3 == L3Preference::Strict {
                return Err(VpnError::Failed(WHY.into()));
            }
            info!(self.log, "VPN: {WHY}: using the stream mode");
            return Ok(None);
        }
        let available: Result<(), &str> = match (agreed.version(l3::CAPABILITY.name), quic) {
            (None, _) => Err("the server does not offer vpn-l3"),
            (_, None) => Err("not asked for (no --quic)"),
            (Some(_), Some(mut quic)) => {
                let settled = quic.wait_for(|s| !matches!(s, QuicState::Pending));
                match tokio::time::timeout(crate::quic::DEADLINE, settled).await {
                    Ok(Ok(state)) if matches!(*state, QuicState::Up(_)) => Ok(()),
                    _ => Err("no QUIC connection is attached"),
                }
            }
        };
        let mode = l3::request(self.l3, available).map_err(VpnError::Failed)?;
        if let (None, Err(why)) = (mode, available) {
            info!(self.log, "VPN: {}", l3::fallback_note(why));
        }
        Ok(mode)
    }

    /// The current connection's outcome, for [`crate::Client::vpn`].
    pub(crate) fn state(&self) -> Option<Result<VpnSetup, VpnError>> {
        self.state.borrow().clone()
    }

    /// Each connection's outcome, for [`crate::Client::vpn_updates`].
    pub(crate) fn updates(&self) -> VpnUpdates {
        let mut rx = self.state.subscribe();
        rx.mark_changed();
        VpnUpdates { rx }
    }

    /// Set the VPN up on a connection that agreed `agreed`, then serve its packet channel
    /// until the connection ends.
    pub(crate) async fn run(
        self: Arc<Self>,
        session: Arc<Session>,
        agreed: Extensions,
        quic: Option<QuicSlot>,
    ) {
        let fail = |e: VpnError| {
            info!(self.log, "VPN: {e}");
            self.set(Some(Err(e)));
        };
        let lane_quic = quic.clone();
        let setup = self.setup(&session, &agreed, quic).await;
        // The offers stand whether or not this identity may reach anything (0013 §2).
        self.offer(&session, &agreed).await;
        let setup = match setup {
            Ok(setup) => setup,
            Err(e) => return fail(e),
        };
        let addresses: Vec<IpAddr> = [
            setup.address4.map(IpAddr::V4),
            setup.address6.map(IpAddr::V6),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !addresses.is_empty() {
            info!(self.log, "VPN: addresses {}", list(&addresses));
        }
        if !setup.dns.is_empty() {
            info!(self.log, "VPN: resolvers {}", list(&setup.dns));
        }
        info!(
            self.log,
            "VPN: routes {} (mtu {})",
            list(&setup.routes),
            setup.mtu
        );
        // An L3 session's packets ride its lane, and nothing else is opened for it (0019 §8).
        let lane = match setup.mode {
            L3Mode::Stream => None,
            L3Mode::L3 => match l3_lane::open(lane_quic.clone()).await {
                Ok(lane) => Some(lane),
                Err(why) => return fail(VpnError::Failed(format!("L3 VPN: {why}"))),
            },
        };
        let mtu = setup.mtu;
        // `setup` succeeded, so `vpn` was agreed with a domain.
        let domain = agreed.domain().unwrap_or_default();
        if lane.is_none() {
            self.flows.send_replace(Some(Flows {
                session: session.clone(),
                domain: domain.to_owned(),
                routes: setup.routes.iter().map(|r| r.0).collect(),
                quic: lane_quic.clone(),
            }));
        }
        self.consume_discovery(&session, domain, &setup);
        self.set(Some(Ok(setup.clone())));
        // Userspace mode has no packets to carry.
        let Some(device) = &self.device else {
            return;
        };
        if let Some(lane) = lane {
            return l3_lane::run(lane, device, &setup, &self.log).await;
        }
        match session
            .channel_open_custom(wire_name(PACKETS, domain), &[][..])
            .await
        {
            Ok(channel) => {
                // Once QUIC is attached the channel gains a datagram lane (0018 §7).
                let (to_pump, mut lanes) = mpsc::channel(1);
                let stream = channel.into_stream();
                #[cfg(feature = "vpn")]
                let carrying = engine::run(stream, mtu, device, self.clone(), &mut lanes);
                #[cfg(not(feature = "vpn"))]
                let carrying = pump(stream, mtu, device, &mut lanes, &self.log);
                tokio::select! {
                    _ = carrying => {}
                    () = packet_lanes::serve(lane_quic, to_pump, &self.log) => {}
                }
            }
            Err(e) => fail(VpnError::Failed(format!("vpn-packets: {e}"))),
        }
    }

    /// A consumer of discovery (0013 §16): puts what the offerers relay on the local interface.
    fn consume_discovery(&self, session: &Arc<Session>, domain: &str, setup: &VpnSetup) {
        let Some(iface) = self.discover else {
            return;
        };
        let link = discovery::Link {
            session: session.clone(),
            domain: domain.to_owned(),
        };
        let routes = setup.routes.iter().map(|r| r.0).collect();
        self.relays.consume(iface, routes, link, &self.log);
    }

    /// Bind userspace mode's proxies, SOCKS5 and HTTP, and give what serves them until it is
    /// dropped; `None` without either.
    pub(crate) async fn bind_proxies(
        self: &Arc<Self>,
    ) -> io::Result<Option<impl std::future::Future<Output = ()> + Send + 'static>> {
        if self.socks.is_none() && self.http.is_none() {
            return Ok(None);
        }
        let bind = |addr: Option<SocketAddr>| async move {
            match addr {
                Some(addr) => tokio::net::TcpListener::bind(addr).await.map(Some),
                None => Ok(None),
            }
        };
        let socks = bind(self.socks).await?;
        let http = bind(self.http).await?;
        let (for_socks, for_http) = (self.clone(), self.clone());
        Ok(Some(async move {
            let socks = async {
                match socks {
                    Some(l) => socks::serve(l, for_socks).await,
                    None => std::future::pending().await,
                }
            };
            let http = async {
                match http {
                    Some(l) => http::serve(l, for_http).await,
                    None => std::future::pending().await,
                }
            };
            tokio::join!(socks, http);
        }))
    }

    /// A TCP connection to `dst` through the current connection's VPN: a `vpn-tcp@D` flow
    /// (0007 §2.3), opened only to a granted route (§3).
    pub(crate) async fn connect(&self, dst: SocketAddr) -> io::Result<VpnStream> {
        let inner = self.open_flow(TCP, dst).await?;
        Ok(VpnStream { inner })
    }

    /// A UDP flow to `dst`: a `vpn-udp@D` channel, whose stream carries datagrams framed by
    /// [`encode_datagram`](chisel_core::vpn::encode_datagram) both ways, on the channel and on
    /// the datagram lanes it gains (0018 §7).
    pub(crate) async fn udp(&self, dst: SocketAddr) -> io::Result<UdpFlow> {
        let (channel, quic) = self.open_channel(UDP, dst).await?;
        let number = channel.id().into();
        let stream = channel.into_stream();
        Ok(crate::lanes::with_lanes(
            stream,
            number,
            Framing::U16,
            quic,
            &self.log,
        ))
    }

    /// A `vpn-tcp@D` flow to `host` (an address or a name, [`Vpn::resolve`]d) and `port`: what
    /// a proxy's `CONNECT` asks for.
    pub(crate) async fn connect_to(&self, host: &str, port: u16) -> io::Result<VpnStream> {
        let dst = self.resolve(host, port).await?;
        self.connect(dst).await
    }

    /// `host:port` as an address to reach through the VPN (0007 §3): asked of the granted
    /// resolvers (the split ones for an offered suffix, 0013 §15.3) over `vpn-udp@D` flows, or of
    /// the OS resolver when none was granted. Of its
    /// addresses, the first inside the granted routes, else the first.
    pub(crate) async fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let resolvers = match self.state() {
            Some(Ok(setup)) => setup.resolvers_for(host).to_vec(),
            _ => Vec::new(),
        };
        let found: Vec<IpAddr> = if resolvers.is_empty() {
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::NotFound, format!("lookup {host}: {e}"))
                })?
                .map(|a| a.ip())
                .collect()
        } else {
            let mut found = Vec::new();
            for resolver in resolvers {
                let asked = match self.udp(SocketAddr::new(resolver, DNS_PORT)).await {
                    Ok(flow) => dns::lookup(flow, host, DNS_WAIT).await,
                    Err(e) => Err(e),
                };
                match asked {
                    Ok(addrs) if !addrs.is_empty() => {
                        found = addrs;
                        break;
                    }
                    Ok(_) => break,
                    Err(e) => debug!(self.log, "VPN: lookup {host} at {resolver}: {e}"),
                }
            }
            found
        };
        let routes = self
            .flows
            .borrow()
            .as_ref()
            .map(|f| f.routes.clone())
            .unwrap_or_default();
        found
            .iter()
            .find(|ip| routes.iter().any(|r| r.contains(**ip)))
            .or(found.first())
            .map(|ip| SocketAddr::new(*ip, port))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("lookup {host}: no such host"),
                )
            })
    }

    /// A `kind` flow's stream to `dst` on the current connection, to a granted route only.
    async fn open_flow(
        &self,
        kind: &str,
        dst: SocketAddr,
    ) -> io::Result<russh::ChannelStream<russh::client::Msg>> {
        Ok(self.open_channel(kind, dst).await?.0.into_stream())
    }

    /// A `kind` flow channel to `dst` on the current connection, to a granted route only, and
    /// the connection's QUIC slot.
    async fn open_channel(
        &self,
        kind: &str,
        dst: SocketAddr,
    ) -> io::Result<(russh::Channel<russh::client::Msg>, Option<QuicSlot>)> {
        let Some(flows) = self.flows.borrow().clone() else {
            let why = match self.state() {
                Some(Err(e)) => format!("no VPN: {e}"),
                _ => "no VPN: not connected".into(),
            };
            return Err(io::Error::new(io::ErrorKind::NotConnected, why));
        };
        if !flows.routes.iter().any(|r| r.contains(dst.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("no VPN route to {dst}"),
            ));
        }
        let open = serde_json::to_vec(&FlowOpen {
            dst,
            src: None,
            via: None,
        })
        .expect("serialises");
        let channel = flows
            .session
            .channel_open_custom(wire_name(kind, &flows.domain), &open[..])
            .await
            .map_err(|e| open_error(&e))?;
        Ok((channel, flows.quic))
    }

    /// The connection ended.
    pub(crate) fn disconnected(&self) {
        self.flows.send_replace(None);
        self.set(None);
        self.clear_offered();
    }
}

/// The port resolvers answer on.
const DNS_PORT: u16 = 53;
/// How long a lookup waits for one resolver.
const DNS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A refused flow open as the error a local connect would give: the server's policy is
/// [`PermissionDenied`](io::ErrorKind::PermissionDenied), and its dial error keeps its kind
/// where the text names one.
fn open_error(e: &russh::Error) -> io::Error {
    let text = chisel_tunnel::open_error_text(e);
    let kind = match e {
        russh::Error::ChannelOpenFailure(f) if f.code() == 1 => io::ErrorKind::PermissionDenied,
        _ if text.contains("refused") => io::ErrorKind::ConnectionRefused,
        _ if text.contains("timed out") => io::ErrorKind::TimedOut,
        _ if text.contains("unreachable") => io::ErrorKind::HostUnreachable,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, text)
}

/// Serve one packet channel: the device's packets to the server, framed, and the server's
/// frames to the device, until either side ends it or a frame is malformed.
#[cfg(any(test, not(feature = "vpn")))]
pub(crate) async fn pump<S>(
    stream: S,
    mtu: usize,
    device: &PacketDevice,
    lanes: &mut mpsc::Receiver<Lane>,
    log: &Logger,
) -> Counts
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut from_device = device.outgoing().lock().await;
    carry(stream, mtu, &mut from_device, device, lanes, log).await
}

/// Serve one packet channel: the packets from `to_tunnel` to the server, framed, and the
/// server's frames to the device, until either side ends it or a frame is malformed.
pub(crate) async fn carry<S>(
    stream: S,
    mtu: usize,
    to_tunnel: &mut mpsc::Receiver<Vec<u8>>,
    device: &PacketDevice,
    lanes: &mut mpsc::Receiver<Lane>,
    log: &Logger,
) -> Counts
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Never wait for the device: a full queue drops (§5).
    let deliver = |packet| device.incoming().try_send(packet).is_ok();
    let mut pumped = packets::Counts::default();
    let error = packets::pump_lanes(stream, mtu, to_tunnel, lanes, deliver, &mut pumped).await;
    if let Some(e) = error {
        debug!(log, "VPN: {e}; closing the packet channel");
    }
    let counts = Counts {
        sent: pumped.to_peer,
        received: pumped.from_peer,
        dropped: pumped.dropped,
    };
    debug!(
        log,
        "VPN: packet channel closed (sent {}, received {}, dropped {}), over datagrams {}",
        counts.sent,
        counts.received,
        counts.dropped,
        pumped.datagrams
    );
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_core::vpn::encode_frame;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn packet(len: usize, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; len];
        p[0] = 0x45;
        p
    }

    fn frames(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in packets {
            encode_frame(p, &mut out);
        }
        out
    }

    struct Running {
        server: tokio::io::DuplexStream,
        end: DeviceEnd,
        pumped: tokio::task::JoinHandle<Counts>,
    }

    fn run(mtu: usize, capacity: usize) -> Running {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (device, end) = packet_device(capacity);
        let pumped = tokio::spawn(async move {
            let lanes = &mut mpsc::channel(1).1;
            pump(client, mtu, &device, lanes, crate::log::stderr()).await
        });
        Running {
            server,
            end,
            pumped,
        }
    }

    /// §2.2: the device's packets reach the server as frames.
    #[tokio::test]
    async fn device_packets_reach_the_server_framed() {
        let mut r = run(1400, 8);
        let (a, b) = (packet(20, 1), packet(1400, 2));
        r.end.to_tunnel.send(a.clone()).await.unwrap();
        r.end.to_tunnel.send(b.clone()).await.unwrap();
        let want = frames(&[a, b]);
        let mut got = vec![0u8; want.len()];
        r.server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, want);
    }

    /// §2.2, §6: a packet outside 20..=MTU from the device is dropped, not sent.
    #[tokio::test]
    async fn device_packets_outside_the_mtu_are_dropped() {
        let mut r = run(1300, 8);
        for p in [packet(19, 1), packet(1301, 2), packet(64, 3)] {
            r.end.to_tunnel.send(p).await.unwrap();
        }
        let want = frames(&[packet(64, 3)]);
        let mut got = vec![0u8; want.len()];
        r.server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, want);
        drop(r.server);
        let counts = r.pumped.await.unwrap();
        assert_eq!((counts.sent, counts.dropped), (1, 2));
    }

    /// §2.2: the server's frames reach the device, however they are split.
    #[tokio::test]
    async fn server_frames_reach_the_device() {
        let mut r = run(1400, 8);
        let (a, b) = (packet(28, 1), packet(100, 2));
        let stream = frames(&[a.clone(), b.clone()]);
        for chunk in stream.chunks(7) {
            r.server.write_all(chunk).await.unwrap();
        }
        assert_eq!(r.end.from_tunnel.recv().await, Some(a));
        assert_eq!(r.end.from_tunnel.recv().await, Some(b));
    }

    /// §5: when the device does not keep up, the server's packets are dropped, never waited
    /// for.
    #[tokio::test]
    async fn a_full_device_queue_drops_packets() {
        let mut r = run(1400, 4);
        let burst = vec![packet(28, 1); 10];
        r.server.write_all(&frames(&burst)).await.unwrap();
        r.server.shutdown().await.unwrap();
        drop(r.server);
        let counts = tokio::time::timeout(Duration::from_secs(5), r.pumped)
            .await
            .expect("the pump ends with the channel")
            .unwrap();
        assert_eq!((counts.received, counts.dropped), (4, 6));
        let mut reached = 0;
        while r.end.from_tunnel.try_recv().is_ok() {
            reached += 1;
        }
        assert_eq!(reached, 4);
    }

    /// §2.2: a frame length outside 20..=MTU from the server ends the channel.
    #[tokio::test]
    async fn a_framing_error_ends_the_channel() {
        let mut r = run(1400, 8);
        r.server.write_all(&1401u32.to_be_bytes()).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), r.pumped).await;
        assert!(ended.is_ok(), "the channel stayed open");
    }

    /// The device outlives a connection: the next connection's channel takes it over.
    #[tokio::test]
    async fn the_device_passes_to_the_next_channel() {
        let (device, end) = packet_device(8);
        for round in 0..2u8 {
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let d = device.clone();
            let pumped = tokio::spawn(async move {
                let lanes = &mut mpsc::channel(1).1;
                pump(client, 1400, &d, lanes, crate::log::stderr()).await
            });
            let p = packet(20, round);
            end.to_tunnel.send(p.clone()).await.unwrap();
            let want = frames(&[p]);
            let mut got = vec![0u8; want.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, want, "round {round}");
            drop(server);
            pumped.await.unwrap();
        }
    }

    /// 0007 §9: routes parse from text, with the reason when they do not.
    #[test]
    fn routes_parse_print_and_contain() {
        let ten: Route = "10.0.0.0/8".parse().unwrap();
        assert_eq!(ten.to_string(), "10.0.0.0/8");
        assert_eq!(ten.addr(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)));
        assert_eq!(ten.prefix_len(), 8);
        assert!(ten.contains("10.9.8.7".parse().unwrap()));
        assert!(!ten.contains("fd00::1".parse().unwrap()));
        let one: Route = "fd00::1".parse().unwrap();
        assert_eq!(
            (one.to_string(), one.prefix_len()),
            ("fd00::1/128".into(), 128)
        );
        let err = "10.0.0.1/8".parse::<Route>().unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid prefix \"10.0.0.1/8\": address has bits set beyond the prefix length"
        );
        assert!("host/8".parse::<Route>().is_err());
    }

    /// The configured routes are what `vpn-setup@D` asks for.
    #[test]
    fn the_configured_routes_are_requested() {
        let (device, _end) = packet_device(1);
        let mut config = VpnConfig::new(device);
        config.routes = vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()];
        let vpn = Vpn::new(&config, crate::log::stderr().clone());
        let asked: Vec<String> = vpn.routes.iter().map(|r| r.to_string()).collect();
        assert_eq!(asked, ["10.0.0.0/8", "fd00::/8"]);
    }

    /// A setup reply becomes plain addresses, routes, MTU and resolvers.
    #[test]
    fn a_setup_reply_becomes_a_vpn_setup() {
        let reply: SetupReply = serde_json::from_str(
            r#"{"Address4":"100.64.3.7/32","Address6":"fd7a::7/128","Routes":["10.0.0.0/8"],"Mtu":1400,"Dns":["10.0.0.53"]}"#,
        )
        .unwrap();
        let setup = VpnSetup::from_reply(reply);
        assert_eq!(setup.address4, Some(Ipv4Addr::new(100, 64, 3, 7)));
        assert_eq!(setup.address6, Some("fd7a::7".parse().unwrap()));
        assert_eq!(setup.routes, ["10.0.0.0/8".parse::<Route>().unwrap()]);
        assert_eq!(setup.mtu, 1400);
        assert_eq!(setup.dns, ["10.0.0.53".parse::<IpAddr>().unwrap()]);
        let bare = VpnSetup::from_reply(serde_json::from_str(r#"{"Mtu":1400}"#).unwrap());
        assert_eq!((bare.address4, bare.address6), (None, None));
    }

    /// 0013 §15.3: `Split` is read from the reply, and a name goes to the resolvers of the
    /// longest suffix it is at or under, any other to `dns`.
    #[test]
    fn a_split_suffix_picks_the_resolvers_for_a_name() {
        let reply: SetupReply = serde_json::from_str(
            r#"{"Mtu":1400,"Dns":["10.0.0.53"],"Split":[
                {"Domain":"home.lan","Resolvers":["192.168.1.1"]},
                {"Domain":"lab.home.lan","Resolvers":["192.168.2.1"]}]}"#,
        )
        .unwrap();
        let setup = VpnSetup::from_reply(reply);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(setup.resolvers_for("nas.home.lan"), [ip("192.168.1.1")]);
        assert_eq!(setup.resolvers_for("NAS.Home.LAN."), [ip("192.168.1.1")]);
        assert_eq!(setup.resolvers_for("home.lan"), [ip("192.168.1.1")]);
        assert_eq!(setup.resolvers_for("x.lab.home.lan"), [ip("192.168.2.1")]);
        assert_eq!(setup.resolvers_for("example.org"), [ip("10.0.0.53")]);
        // A look-alike is not under the suffix.
        assert_eq!(setup.resolvers_for("evilhome.lan"), [ip("10.0.0.53")]);
        assert_eq!(setup.resolvers_for("home.lan.evil.test"), [ip("10.0.0.53")]);
    }

    /// The error texts are the log lines' (B-190).
    #[test]
    fn vpn_errors_read_as_the_log_lines() {
        assert_eq!(
            VpnError::NotNegotiated.to_string(),
            "server did not negotiate the vpn extension (Go chisel, or chisel-rs without \
             --extended --vpn)"
        );
        assert_eq!(
            VpnError::Refused("vpn not allowed for this user".into()).to_string(),
            "vpn-setup refused: vpn not allowed for this user"
        );
        assert_eq!(
            VpnError::Failed("vpn-packets: closed".into()).to_string(),
            "vpn-packets: closed"
        );
    }

    /// 0007 §8: an adapter re-applies the setup after each reconnect, so updates deliver the
    /// current outcome first, skip the reconnecting gap, and end with the client.
    #[tokio::test]
    async fn updates_deliver_each_connections_outcome() {
        let (device, _end) = packet_device(1);
        let vpn = Vpn::new(&VpnConfig::new(device), crate::log::stderr().clone());
        let setup = |mtu| VpnSetup {
            address4: None,
            address6: None,
            routes: vec![],
            mtu,
            dns: vec![],
            split: vec![],
            mode: L3Mode::Stream,
        };
        vpn.set(Some(Ok(setup(1400))));
        let mut updates = vpn.updates();
        assert_eq!(
            updates.next().await,
            Some(Ok(setup(1400))),
            "the current one"
        );
        vpn.disconnected();
        vpn.set(Some(Err(VpnError::NotNegotiated)));
        assert_eq!(updates.next().await, Some(Err(VpnError::NotNegotiated)));
        vpn.disconnected();
        let mut later = vpn.updates();
        vpn.set(Some(Ok(setup(1300))));
        assert_eq!(updates.next().await, Some(Ok(setup(1300))));
        assert_eq!(
            later.next().await,
            Some(Ok(setup(1300))),
            "subscribed while reconnecting"
        );
        drop(vpn);
        assert_eq!(updates.next().await, None, "the client is gone");
    }
}
