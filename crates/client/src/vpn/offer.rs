//! The reverse VPN on the client (decision 0013 §2 to §4): the networks it offers, the
//! `vpn-offer@D` request that declares them, and the `vpn-tcp@D` and `vpn-udp@D` flows the
//! server opens into them.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::extensions::Extensions;
use chisel_core::mappings::Proto;
use chisel_core::offers::{OfferReply, OfferRequest, check_flow, check_name, screen_resolved};
use chisel_core::vpn::{
    FlowOpen, NameFlowOpen, OFFER, OFFER_CAPABILITY, TCP, UDP, list, wire_name,
};
use chisel_tunnel::ssh::prohibited;
use chisel_tunnel::stats::counted_pipe;
use chisel_tunnel::udp::Limits;
use chisel_tunnel::udp_flows::serve_connected;
use russh::client::{ChannelOpenHandle, Msg};
use russh::{Channel, GlobalRequestReply};

use super::{Session, Vpn, discovery};
use crate::connect::CONNS;
use crate::log::{debug, info};
use chisel_tunnel::quic::Duplex;

/// One network a client offers to the server: `NET[:PORTS][/PROTO]`, such as
/// `192.168.1.0/24:22,443/tcp`. A canonical prefix, IPv4 or IPv6; ports and protocol absent
/// mean all. `REAL=NET` offers the client's range `REAL` as `NET`, of the same size, so two
/// sites with one LAN can both be offered. Parse one with [`str::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer(pub(crate) chisel_core::offers::Offer);

impl Offer {
    /// The offer answering for the DNS suffixes `domains` (such as `home.lan`), whose names
    /// the client resolves with `resolvers`, addresses inside the offered network; with no
    /// resolver it uses the OS's. The server must authorise the suffixes (0013 §15.1).
    #[must_use]
    pub fn with_names(self, resolvers: Vec<IpAddr>, domains: Vec<String>) -> Offer {
        Offer(self.0.with_names(resolvers, domains))
    }
}

impl FromStr for Offer {
    type Err = String;

    fn from_str(s: &str) -> Result<Offer, String> {
        s.parse().map(Offer)
    }
}

impl fmt::Display for Offer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An offer the server refused, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusedOffer {
    pub offer: Offer,
    /// `not-authorised`, `overlap` or `invalid` (0013 §2).
    pub code: String,
    pub reason: String,
}

/// What the server decided on a connection's offers: each is judged on its own, so a partial
/// success is a success.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OfferStatus {
    pub accepted: Vec<Offer>,
    pub refused: Vec<RefusedOffer>,
}

/// Why no offer stands on a connection. The connection and its `remotes` keep running.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OfferError {
    /// The server agreed no `vpn-offer` extension: Go chisel, or chisel-rs without
    /// `--extended --vpn-offer`.
    NotNegotiated,
    /// The server failed the request as a whole, with its reason.
    Refused(String),
    /// The request could not be sent, or its reply was not understood.
    Failed(String),
}

impl fmt::Display for OfferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OfferError::NotNegotiated => f.write_str(
                "server did not negotiate the vpn-offer extension (Go chisel, or chisel-rs \
                 without --extended --vpn-offer)",
            ),
            OfferError::Refused(why) => write!(f, "vpn-offer refused: {why}"),
            OfferError::Failed(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for OfferError {}

/// Why a flow the server opened is not dialled.
struct Refused {
    /// What this client says of it, if anything.
    log: Option<String>,
    /// What the server is told.
    reason: String,
}

impl Refused {
    /// A `proto` flow to `target` refused for `why`; the server is told `to` is not allowed.
    fn flow(
        proto: Proto,
        target: impl fmt::Display,
        why: impl fmt::Display,
        to: String,
    ) -> Refused {
        Refused {
            log: Some(format!("Denied {proto} flow to {target}: {why}")),
            reason: format!("{to} not allowed: {why}"),
        }
    }
}

/// What a connection's server may open flows into: the connection's domain, and the offers it
/// accepted.
#[derive(Debug, Default)]
pub(super) struct Incoming(
    Mutex<Option<(String, Vec<chisel_core::offers::Offer>)>>,
    /// The port the offered resolvers answer on: 0 is 53, anything else is a test's.
    std::sync::atomic::AtomicU16,
);

impl Vpn {
    /// The port the offered resolvers answer on, 53 but for tests (0013 §15.2).
    #[cfg(test)]
    pub(super) fn set_dns_port(&self, port: u16) {
        self.incoming
            .1
            .store(port, std::sync::atomic::Ordering::Relaxed);
    }

    fn dns_port(&self) -> u16 {
        match self.incoming.1.load(std::sync::atomic::Ordering::Relaxed) {
            0 => 53,
            port => port,
        }
    }

    /// The address a name flow dials (0013 §15.2): the name must be one an accepted offer
    /// answers for, and of the addresses this client resolves it to, the first inside the
    /// accepted offers.
    async fn resolved(
        &self,
        offers: &[chisel_core::offers::Offer],
        proto: Proto,
        open: &NameFlowOpen,
        wait: Duration,
    ) -> Result<SocketAddr, String> {
        let offer = check_name(offers, &open.name).map_err(|why| why.to_string())?;
        let found = self.resolve_name(offer, &open.name, open.port, wait).await;
        screen_resolved(offers, &found, open.port, proto)
            .first()
            .copied()
            .ok_or_else(|| "it resolves to nothing inside the accepted offers".to_owned())
    }

    /// The addresses the owner finds for `name` (0013 §15.2): its offer's resolvers in order,
    /// else the OS resolver of this host.
    async fn resolve_name(
        &self,
        offer: &chisel_core::offers::Offer,
        name: &str,
        port: u16,
        wait: Duration,
    ) -> Vec<IpAddr> {
        if offer.resolvers().is_empty() {
            return match tokio::net::lookup_host((name, port)).await {
                Ok(found) => found.map(|a| a.ip()).collect(),
                Err(e) => {
                    debug!(self.log, "VPN: lookup {name}: {e}");
                    Vec::new()
                }
            };
        }
        for resolver in offer.resolvers() {
            let at = SocketAddr::new(offer.to_real(*resolver), self.dns_port());
            match super::dns::lookup_udp(at, name, wait).await {
                Ok(found) if !found.is_empty() => return found,
                Ok(_) => {}
                Err(e) => debug!(self.log, "VPN: lookup {name} at {resolver}: {e}"),
            }
        }
        Vec::new()
    }
}

impl Vpn {
    /// `vpn-offer@D` (0013 §2): declare the configured offers on a connection that agreed
    /// `agreed`, and keep the accepted ones for the flows the server opens.
    pub(super) async fn offer(&self, session: &Arc<Session>, agreed: &Extensions) {
        if self.offers.is_empty() {
            return;
        }
        let outcome = self.declare(session, agreed).await;
        if let Err(e) = &outcome {
            info!(self.log, "VPN: {e}");
        }
        self.offered.send_replace(Some(outcome));
    }

    async fn declare(
        &self,
        session: &Arc<Session>,
        agreed: &Extensions,
    ) -> Result<OfferStatus, OfferError> {
        let domain = agreed
            .version(OFFER_CAPABILITY.name)
            .and(agreed.domain())
            .ok_or(OfferError::NotNegotiated)?;
        // The server may open flows from the moment it has our request, even before its reply.
        self.set_offered(domain, Vec::new());
        let request = OfferRequest {
            offers: self
                .offers
                .iter()
                .map(chisel_core::offers::Offer::to_wire)
                .collect(),
        };
        info!(self.log, "VPN: offering {}", list(&self.offers));
        let request = serde_json::to_vec(&request).expect("serialises");
        let reply = session
            .global_request(wire_name(OFFER, domain), &request)
            .await
            .map_err(|e| OfferError::Failed(format!("vpn-offer: {e}")))?;
        let reply = match reply {
            GlobalRequestReply::Success(payload) => serde_json::from_slice::<OfferReply>(&payload)
                .map_err(|e| OfferError::Failed(format!("vpn-offer: invalid reply: {e}")))?,
            GlobalRequestReply::Failure(why) => {
                return Err(OfferError::Refused(
                    String::from_utf8_lossy(&why).into_owned(),
                ));
            }
        };
        let invalid = |e: String| OfferError::Failed(format!("vpn-offer: invalid reply: {e}"));
        let accepted = reply
            .accepted
            .iter()
            .map(chisel_core::offers::Offer::from_wire)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let refused = reply
            .refused
            .iter()
            .map(|r| {
                let offer = chisel_core::offers::Offer::from_wire(&r.offer).map_err(invalid)?;
                // As configured, when it is one of ours: the user wrote the real range too.
                let offer = match self.offers.iter().find(|o| offer.covered_by(o)) {
                    Some(own) => offer.translated_as(own),
                    None => offer,
                };
                info!(
                    self.log,
                    "VPN: server refused offer {offer}: {} ({})", r.code, r.reason
                );
                Ok(RefusedOffer {
                    offer: Offer(offer),
                    code: r.code.clone(),
                    reason: r.reason.clone(),
                })
            })
            .collect::<Result<Vec<_>, OfferError>>()?;
        let accepted = self.within_configured(accepted);
        for offer in &accepted {
            info!(self.log, "VPN: offer {offer} accepted");
        }
        self.set_offered(domain, accepted.clone());
        let link = discovery::Link {
            session: session.clone(),
            domain: domain.to_owned(),
        };
        self.relays.restart(&accepted, &self.log, Some(link));
        Ok(OfferStatus {
            accepted: accepted.into_iter().map(Offer).collect(),
            refused,
        })
    }

    /// The offers' outcome on the current connection, for [`crate::Client::offers`].
    pub(crate) fn offered(&self) -> Option<Result<OfferStatus, OfferError>> {
        self.offered.borrow().clone()
    }

    /// The offers' outcome on the current connection; `None` clears it, and the flows the
    /// server may open with it.
    pub(super) fn clear_offered(&self) {
        self.offered.send_replace(None);
        self.relays.stop();
        *self.incoming.0.lock().unwrap() = None;
    }

    /// Whether `typ` is a flow channel the server may open on this connection.
    pub(crate) fn claims(&self, typ: &str) -> bool {
        self.flow_proto(typ).is_some()
    }

    fn flow_proto(&self, typ: &str) -> Option<(Proto, Vec<chisel_core::offers::Offer>)> {
        let incoming = self.incoming.0.lock().unwrap();
        let (domain, offers) = incoming.as_ref()?;
        let proto = if typ == wire_name(TCP, domain) {
            Proto::Tcp
        } else if typ == wire_name(UDP, domain) {
            Proto::Udp
        } else {
            return None;
        };
        Some((proto, offers.clone()))
    }

    /// The address a flow with extra data `data` is dialled at, once it passed the checks of
    /// 0013 §4: for a translated offer, the real one behind the address asked for (§17.2).
    async fn destination(
        &self,
        offers: &[chisel_core::offers::Offer],
        proto: Proto,
        data: &[u8],
        wait: Duration,
    ) -> Result<SocketAddr, Refused> {
        let address_err = match serde_json::from_slice::<FlowOpen>(data) {
            Ok(FlowOpen { dst, .. }) => {
                return check_flow(offers, dst, proto)
                    .map_err(|why| Refused::flow(proto, dst, why, format!("vpn flow to {dst}")));
            }
            Err(e) => e,
        };
        // A name: this client resolves it (0013 §15.2).
        let Ok(open) = serde_json::from_slice::<NameFlowOpen>(data) else {
            return Err(Refused {
                log: None,
                reason: format!("invalid vpn flow: {address_err}"),
            });
        };
        self.resolved(offers, proto, &open, wait)
            .await
            .map_err(|why| {
                let to = format!("vpn flow to {}", open.name);
                Refused::flow(proto, &open.name, why, to)
            })
    }

    /// The bytes of a flow dialled at `dst`: for the DNS port of a translated offer, with the
    /// answers rewritten to the addresses consumers know (0013 §17.3).
    fn flow(
        &self,
        channel: Channel<Msg>,
        offers: &[chisel_core::offers::Offer],
        dst: SocketAddr,
    ) -> Box<dyn Duplex> {
        let channel = channel.into_stream();
        let mut translated: Vec<_> = offers
            .iter()
            .filter(|o| o.is_translated())
            .cloned()
            .collect();
        // The resolver's own range first, should two offers share a real range.
        translated.sort_by_key(|o| !o.real_net().contains(dst.ip()));
        let of_dns = dst.port() == self.dns_port()
            && translated
                .first()
                .is_some_and(|o| o.real_net().contains(dst.ip()));
        if !of_dns {
            return Box::new(channel);
        }
        Box::new(super::dns::rewritten(channel, move |ip| {
            translated
                .iter()
                .find(|o| o.real_net().contains(ip))
                .map_or(ip, |o| o.to_virtual(ip))
        }))
    }

    /// A flow the server opened (0013 §4): dialled only when it passes the checks, else
    /// refused `prohibited`.
    pub(crate) async fn serve_incoming(
        &self,
        typ: &str,
        channel: Channel<Msg>,
        data: &[u8],
        reply: ChannelOpenHandle,
        dial_timeout: Duration,
    ) {
        let log = &self.log;
        let Some((proto, offers)) = self.flow_proto(typ) else {
            reply.reject(prohibited("vpn-offer not agreed")).await;
            return;
        };
        let dst = match self.destination(&offers, proto, data, dial_timeout).await {
            Ok(dst) => dst,
            Err(refused) => {
                if let Some(line) = refused.log {
                    info!(log, "VPN: {line}");
                }
                reply.reject(prohibited(&refused.reason)).await;
                return;
            }
        };
        let dest = dst.to_string();
        let flow = |channel: Channel<Msg>| self.flow(channel, &offers, dst);
        match proto {
            Proto::Tcp => match chisel_tunnel::tcp::connect_within(&dest, dial_timeout).await {
                Ok(mut conn) => {
                    reply.accept().await;
                    counted_pipe(&CONNS, &mut flow(channel), &mut conn, None, |l| {
                        debug!(log, "VPN: {l}");
                    })
                    .await;
                }
                Err(e) => {
                    debug!(log, "VPN: Failed to dial {dest}: {e}");
                    reply
                        .reject(chisel_tunnel::tcp::connect_failed(&dest, &e))
                        .await;
                }
            },
            Proto::Udp => match chisel_tunnel::udp::connected(dst).await {
                Ok(socket) => {
                    reply.accept().await;
                    let limits = Limits::from_env(&|k| std::env::var(k).ok());
                    serve_connected(flow(channel), socket, limits).await;
                }
                Err(e) => {
                    debug!(log, "VPN: Failed to reach {dest}: {e}");
                    reply
                        .reject(chisel_tunnel::tcp::connect_failed(&dest, &e))
                        .await;
                }
            },
        }
    }

    /// The entries of the server's `accepted` that one of this client's own offers covers:
    /// nothing the server says can widen what the client dials (0013 §4).
    pub(super) fn within_configured(
        &self,
        accepted: Vec<chisel_core::offers::Offer>,
    ) -> Vec<chisel_core::offers::Offer> {
        accepted
            .into_iter()
            .filter_map(|a| {
                let own = self.offers.iter().find(|o| a.covered_by(o));
                let Some(own) = own else {
                    info!(
                        self.log,
                        "VPN: ignoring offer {a} the server accepted: not one of ours"
                    );
                    return None;
                };
                // The names too: the server never widens what this client answers for.
                let resolvers = a.resolvers().iter().filter(|r| own.resolvers().contains(r));
                let domains = a.domains().iter().filter(|d| own.domains().contains(d));
                // Named while still untranslated, as the server's addresses are.
                let named = a
                    .clone()
                    .with_names(resolvers.copied().collect(), domains.cloned().collect())
                    .translated_as(own);
                // Nor does it switch discovery on, or widen it (0013 §16.2).
                Some(match own.discovery().filter(|d| a.discovery() == Some(d)) {
                    Some(discovery) => named.with_discovery(discovery.clone()),
                    None => named.without_discovery(),
                })
            })
            .collect()
    }

    /// Keep `offers` as the ones the server accepted on a connection of `domain`.
    pub(crate) fn set_offered(&self, domain: &str, offers: Vec<chisel_core::offers::Offer>) {
        *self.incoming.0.lock().unwrap() = Some((domain.to_owned(), offers));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::VpnConfig;
    use chisel_core::log::{LogSink, Logger};
    use chisel_core::vpn::{Datagram, DatagramReader, FlowOpen, encode_datagram};
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::server::{self, Auth};
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    const DOMAIN: &str = "example.test";
    const TIMEOUT: Duration = Duration::from_secs(5);

    /// A raw server: it accepts anyone and hands out its handle, so the test can open
    /// channels toward the client as the real server does.
    struct Raw(Option<tokio::sync::oneshot::Sender<server::Handle>>);

    impl server::Handler for Raw {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn auth_succeeded(
            &mut self,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(session.handle());
            }
            Ok(())
        }
    }

    /// The client's handler, as `connect::Handler` dispatches a server-opened channel.
    struct Acceptor(Arc<Vpn>);

    impl client::Handler for Acceptor {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn server_channel_open_custom(
            &mut self,
            channel: Channel<Msg>,
            typ: &str,
            data: &[u8],
            reply: ChannelOpenHandle,
            _session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            if self.0.claims(typ) {
                let vpn = self.0.clone();
                let (typ, data) = (typ.to_owned(), data.to_vec());
                tokio::spawn(async move {
                    vpn.serve_incoming(&typ, channel, &data, reply, TIMEOUT)
                        .await;
                });
            } else {
                reply
                    .reject(chisel_tunnel::ssh::prohibited("unknown channel"))
                    .await;
            }
            Ok(())
        }
    }

    type Lines = Arc<std::sync::Mutex<Vec<String>>>;

    fn capture() -> (Logger, Lines) {
        let lines = Lines::default();
        let to = lines.clone();
        let sink = LogSink::new(move |r| to.lock().unwrap().push(r.line()));
        (Logger::new("client", true, Some(sink)), lines)
    }

    /// A client VPN that accepted `offers` (none: `None`) on a connection to a raw server,
    /// and the server's handle.
    async fn connected(offers: Option<&[&str]>) -> (server::Handle, Arc<Vpn>, Lines) {
        let (log, lines) = capture();
        let vpn = Arc::new(Vpn::new(&VpnConfig::default(), log));
        let key = chisel_core::keys::PrivateKey::from_seed(b"raw-offer-server").host_key();
        let config = Arc::new(server::Config {
            keys: vec![key.ssh_key().clone()],
            host_key_signer: Some(key.signer()),
            preferred: chisel_tunnel::ssh::preferred(),
            ..Default::default()
        });
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = server::run_stream(config, server_io, Raw(Some(tx)))
                .await
                .unwrap()
                .await;
        });
        let mut session = client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            Acceptor(vpn.clone()),
        )
        .await
        .unwrap();
        assert!(session.authenticate_none("anyone").await.unwrap().success());
        if let Some(offers) = offers {
            vpn.set_offered(DOMAIN, offers.iter().map(|o| o.parse().unwrap()).collect());
        }
        // Keep the client's session alive for the test's length.
        tokio::spawn(async move {
            let _keep = session;
            std::future::pending::<()>().await;
        });
        (rx.await.unwrap(), vpn, lines)
    }

    fn flow(dst: impl std::fmt::Display) -> Vec<u8> {
        serde_json::to_vec(&FlowOpen {
            dst: dst.to_string().parse().unwrap(),
            src: Some("100.64.3.9:51123".into()),
            via: None,
        })
        .unwrap()
    }

    fn tcp() -> String {
        format!("vpn-tcp@{DOMAIN}")
    }

    fn udp() -> String {
        format!("vpn-udp@{DOMAIN}")
    }

    /// The refusal of an open: its code and text.
    fn refusal<T>(opened: Result<T, russh::Error>) -> (u32, String) {
        match opened {
            Err(russh::Error::ChannelOpenFailure(f)) => (
                f.code(),
                chisel_tunnel::open_error_text(&russh::Error::ChannelOpenFailure(f)),
            ),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("the open was accepted"),
        }
    }

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = conn.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    async fn logged(lines: &Lines, want: &str) {
        for _ in 0..250 {
            if lines.lock().unwrap().iter().any(|l| l.contains(want)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no line with {want:?} in {:#?}", lines.lock().unwrap());
    }

    /// 0013 §2, §4: a `vpn-tcp@D` the server opens into an accepted offer is dialled and
    /// piped, though the address is loopback: the offer names it.
    #[tokio::test]
    async fn a_server_opened_tcp_flow_inside_an_offer_is_dialled_and_piped() {
        let target = echo_server().await;
        let offer = format!("127.0.0.1/32:{}/tcp", target.port());
        let (handle, _vpn, _lines) = connected(Some(&[&offer])).await;
        let channel = handle
            .channel_open_custom(tcp(), &flow(target))
            .await
            .expect("accepted");
        let mut stream = channel.into_stream();
        stream.write_all(b"hello through the offer").await.unwrap();
        let mut got = vec![0u8; 23];
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello through the offer");
    }

    /// 0013 §4: whatever the server says, a flow outside the accepted offers is refused
    /// `prohibited`, and the client logs the destination and the reason.
    #[tokio::test]
    async fn a_flow_outside_the_accepted_offers_is_refused_and_logged() {
        let target = echo_server().await;
        let offer = format!("127.0.0.1/32:{}/tcp", target.port());
        let (handle, _vpn, lines) = connected(Some(&[&offer, "192.168.1.0/24:22/tcp"])).await;
        let other_port = SocketAddr::new(target.ip(), target.port() ^ 1);
        for (dst, why) in [
            (
                other_port.to_string(),
                "the port or protocol is not offered",
            ),
            ("8.8.8.8:53".into(), "not inside an accepted offer"),
            (
                "192.168.1.5:80".into(),
                "the port or protocol is not offered",
            ),
            ("127.0.0.2:22".into(), "not inside an accepted offer"),
        ] {
            let (code, text) = refusal(handle.channel_open_custom(tcp(), &flow(&dst)).await);
            assert_eq!(code, 1, "{dst}");
            assert!(text.contains(why), "{dst}: {text}");
            logged(&lines, &format!("VPN: Denied tcp flow to {dst}: {why}")).await;
        }
    }

    /// 0013 §4: a wide offer never reaches loopback or the metadata address.
    #[tokio::test]
    async fn a_wide_offer_never_reaches_an_internal_address() {
        let (handle, _vpn, lines) =
            connected(Some(&["0.0.0.0/1", "128.0.0.0/1", "169.254.0.0/15"])).await;
        for dst in ["127.0.0.1:80", "169.254.169.254:80"] {
            let (code, _) = refusal(handle.channel_open_custom(tcp(), &flow(dst)).await);
            assert_eq!(code, 1, "{dst}");
        }
        logged(
            &lines,
            "Denied tcp flow to 169.254.169.254:80: an internal address no accepted offer names",
        )
        .await;
    }

    /// 0013 §2: until the server accepted offers, it can make the client dial nothing, and a
    /// malformed open is refused too.
    #[tokio::test]
    async fn without_accepted_offers_every_flow_is_refused() {
        let target = echo_server().await;
        let (handle, _vpn, _lines) = connected(None).await;
        let (code, _) = refusal(handle.channel_open_custom(tcp(), &flow(target)).await);
        assert_eq!(code, 1, "no vpn-offer was agreed");
        let offer = format!("127.0.0.1/32:{}/tcp", target.port());
        let (handle, _vpn, _lines) = connected(Some(&[&offer])).await;
        let (code, text) = refusal(handle.channel_open_custom(tcp(), b"not json").await);
        assert_eq!(
            (code, text.contains("invalid vpn flow")),
            (1, true),
            "{text}"
        );
    }

    /// 0013 §4: a dial that fails is `connect failed`, as for any `chisel` channel.
    #[tokio::test]
    async fn a_flow_to_a_closed_port_fails_to_connect() {
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let offer = format!("127.0.0.1/32:{}/tcp", closed.port());
        let (handle, _vpn, _lines) = connected(Some(&[&offer])).await;
        let (code, text) = refusal(handle.channel_open_custom(tcp(), &flow(closed)).await);
        assert_ne!(code, 1, "{text}");
        assert!(
            text.contains("connect failed") || text.contains("refused"),
            "{text}"
        );
    }

    /// 0013 §4: a server cannot widen the client's offers by claiming to have accepted more.
    #[tokio::test]
    async fn an_accepted_list_never_exceeds_the_clients_own_offers() {
        let (log, _) = capture();
        let config = VpnConfig {
            offers: vec!["192.168.1.0/24:22/tcp".parse().unwrap()],
            ..VpnConfig::default()
        };
        let vpn = Vpn::new(&config, log);
        let said: Vec<chisel_core::offers::Offer> =
            ["127.0.0.0/8", "10.0.0.0/8", "192.168.1.0/25:22/tcp"]
                .iter()
                .map(|o| o.parse().unwrap())
                .collect();
        let kept = vpn.within_configured(said);
        assert_eq!(
            kept.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["192.168.1.0/25:22/tcp"]
        );
    }

    /// 0013 §4: a `vpn-udp@D` into an accepted offer relays datagrams, framed as `vpn-udp@D`
    /// frames both ways, through a socket connected to the destination.
    #[tokio::test]
    async fn a_server_opened_udp_flow_inside_an_offer_relays_datagrams() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let offer = format!("127.0.0.1/32:{}/udp", target.port());
        let (handle, _vpn, lines) = connected(Some(&[&offer])).await;
        let mut stream = handle
            .channel_open_custom(udp(), &flow(target))
            .await
            .expect("accepted")
            .into_stream();
        let mut frame = Vec::new();
        encode_datagram(b"dns?", &mut frame);
        stream.write_all(&frame).await.unwrap();
        let mut reader = DatagramReader::new(2048);
        let mut buf = [0u8; 64];
        let reply = tokio::time::timeout(TIMEOUT, async {
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                reader.push(&buf[..n]);
                if let Some(Datagram::Data(d)) = reader.next_datagram() {
                    return d;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(reply, b"dns?");
        // And outside the offer it is refused like a TCP flow.
        let (code, _) = refusal(handle.channel_open_custom(udp(), &flow("8.8.8.8:53")).await);
        assert_eq!(code, 1);
        logged(
            &lines,
            "VPN: Denied udp flow to 8.8.8.8:53: not inside an accepted offer",
        )
        .await;
        // The offer is for UDP: a TCP flow to it is refused for its protocol.
        let (code, text) = refusal(handle.channel_open_custom(tcp(), &flow(target)).await);
        assert_eq!(code, 1);
        assert!(text.contains("port or protocol"), "{text}");
    }

    // ---- names: the owner resolves (0013 §15.2, crs-8q30) ----

    fn name_flow(name: &str, port: u16) -> Vec<u8> {
        serde_json::to_vec(&chisel_core::vpn::NameFlowOpen {
            name: name.into(),
            port,
            src: Some("100.64.3.9:0".into()),
            via: Some("proxy".into()),
        })
        .unwrap()
    }

    /// A resolver on a free loopback port that answers every `A` question with `answer` and
    /// every other type with nothing, and counts the questions it was asked.
    async fn fake_resolver(answer: IpAddr) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                count.fetch_add(1, Ordering::SeqCst);
                let question = &buf[12..n];
                let qtype = u16::from_be_bytes([
                    question[question.len() - 4],
                    question[question.len() - 3],
                ]);
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                let a = qtype == 1;
                reply[7] = u8::from(a);
                if let (true, IpAddr::V4(v4)) = (a, answer) {
                    reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    reply.extend_from_slice(&v4.octets());
                }
                let _ = socket.send_to(&reply, from).await;
            }
        });
        (port, asked)
    }

    /// A client that accepted an offer of `net` answering for home.lan through the resolver
    /// on loopback `dns_port`.
    async fn named(net: &str, dns_port: u16) -> (server::Handle, Arc<Vpn>, Lines) {
        let (handle, vpn, lines) = connected(None).await;
        let offer: chisel_core::offers::Offer = net.parse().unwrap();
        let offer = offer.with_names(vec!["127.0.0.1".parse().unwrap()], vec!["home.lan".into()]);
        vpn.set_offered(DOMAIN, vec![offer]);
        vpn.set_dns_port(dns_port);
        (handle, vpn, lines)
    }

    /// 0013 §15.2: the owner resolves the name with the offer's resolver and dials an address
    /// inside the offer; the server never sees it.
    /// 0013 §15.1: the public `Offer` can name resolvers and suffixes, in code or in the
    /// `--vpn-offer` form, and both say the same.
    #[test]
    fn an_offer_names_its_resolvers_and_suffixes_in_code_or_text() {
        let coded = "10.8.0.0/16"
            .parse::<Offer>()
            .unwrap()
            .with_names(vec!["10.8.0.2".parse().unwrap()], vec!["home.lan".into()]);
        let text: Offer = "10.8.0.0/16@10.8.0.2+home.lan".parse().unwrap();
        assert_eq!(coded, text);
        assert_eq!(coded.to_string(), "10.8.0.0/16@10.8.0.2+home.lan");
    }

    #[tokio::test]
    async fn a_name_flow_is_resolved_by_the_owner_and_dialled() {
        let target = echo_server().await;
        let (dns, _) = fake_resolver("127.0.0.1".parse().unwrap()).await;
        let (handle, _vpn, _lines) =
            named(&format!("127.0.0.1/32:{}/tcp", target.port()), dns).await;
        let channel = handle
            .channel_open_custom(tcp(), &name_flow("nas.home.lan", target.port()))
            .await
            .expect("accepted");
        let mut stream = channel.into_stream();
        stream.write_all(b"by name").await.unwrap();
        let mut got = vec![0u8; 7];
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"by name");
    }

    /// 0013 §15.2: an answer outside the accepted offers is discarded, and with none left the
    /// flow is refused `prohibited` and logged with the name.
    #[tokio::test]
    async fn an_answer_outside_the_offers_is_discarded_and_the_flow_refused() {
        let (dns, _) = fake_resolver("8.8.8.8".parse().unwrap()).await;
        let (handle, _vpn, lines) = named("127.0.0.1/32", dns).await;
        let opened = handle
            .channel_open_custom(tcp(), &name_flow("nas.home.lan", 22))
            .await;
        let (code, text) = refusal(opened);
        assert_eq!(code, 1, "prohibited");
        assert!(text.contains("nas.home.lan"), "{text}");
        logged(&lines, "nas.home.lan").await;
    }

    /// 0013 §15.2: a name outside every accepted offer's domains is refused without asking
    /// any resolver.
    #[tokio::test]
    async fn a_name_outside_the_offered_domains_is_never_resolved() {
        let (dns, asked) = fake_resolver("127.0.0.1".parse().unwrap()).await;
        let (handle, _vpn, _lines) = named("127.0.0.1/32", dns).await;
        let opened = handle
            .channel_open_custom(tcp(), &name_flow("example.org", 22))
            .await;
        assert_eq!(refusal(opened).0, 1);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// 0013 §4, §15.1: the server's accepted list never widens what the client answers for:
    /// a suffix the client did not offer is dropped from the accepted offer.
    #[test]
    fn an_accepted_offer_keeps_only_the_domains_the_client_offered() {
        let (log, _) = capture();
        let own: chisel_core::offers::Offer = "192.168.1.0/24".parse().unwrap();
        let config = VpnConfig {
            offers: vec![Offer(
                own.clone().with_names(Vec::new(), vec!["home.lan".into()]),
            )],
            ..VpnConfig::default()
        };
        let vpn = Vpn::new(&config, log);
        let said = own.with_names(Vec::new(), vec!["home.lan".into(), "evil.example".into()]);
        let kept = vpn.within_configured(vec![said]);
        assert_eq!(kept[0].domains(), ["home.lan"]);
    }

    /// 0013 §16.2: the server never turns discovery on, or widens it, for an offer: the accepted
    /// offer keeps the client's own request or nothing.
    #[test]
    fn an_accepted_offer_keeps_only_the_discovery_the_client_asked_for() {
        let (log, _) = capture();
        let own: chisel_core::offers::Offer = "192.168.1.0/24~mdns".parse().unwrap();
        let plain: chisel_core::offers::Offer = "10.9.0.0/16".parse().unwrap();
        let config = VpnConfig {
            offers: vec![Offer(own.clone()), Offer(plain.clone())],
            ..VpnConfig::default()
        };
        let vpn = Vpn::new(&config, log);
        let wider: chisel_core::offers::Offer = "192.168.1.0/24~mdns,ssdp".parse().unwrap();
        let forced = plain.clone().with_discovery("mdns".parse().unwrap());
        let kept = vpn.within_configured(vec![wider, forced]);
        assert!(
            kept[0].discovery().is_none(),
            "wider than asked: dropped, not kept"
        );
        assert!(kept[1].discovery().is_none(), "never asked for: dropped");
        let exact = vpn.within_configured(vec![own.clone()]);
        assert_eq!(exact[0].discovery(), own.discovery());
    }

    // ---- translated offers (0013 §17, crs-vpg9) ----

    /// The `A` question for `nas.home.lan`.
    fn question() -> Vec<u8> {
        let mut q = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03nas\x04home\x03lan\x00\x00\x01\x00\x01");
        q
    }

    /// The first frame the other end of `stream` sends.
    async fn frame<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut reader = DatagramReader::new(2048);
        let mut buf = [0u8; 512];
        tokio::time::timeout(TIMEOUT, async {
            loop {
                if let Some(Datagram::Data(d)) = reader.next_datagram() {
                    return d;
                }
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0, "the flow ended");
                reader.push(&buf[..n]);
            }
        })
        .await
        .unwrap()
    }

    /// 0013 §17.3: a consumer asking the site's resolver at its virtual address gets
    /// virtual addresses back, over UDP.
    #[tokio::test]
    async fn dns_answers_of_a_translated_offer_name_virtual_addresses() {
        let (dns, _) = fake_resolver("127.0.0.1".parse().unwrap()).await;
        let (handle, vpn, _lines) = connected(Some(&["127.0.0.1/32=10.201.1.1/32"])).await;
        vpn.set_dns_port(dns);
        let mut stream = handle
            .channel_open_custom(udp(), &flow(format!("10.201.1.1:{dns}")))
            .await
            .expect("accepted")
            .into_stream();
        let mut out = Vec::new();
        encode_datagram(&question(), &mut out);
        stream.write_all(&out).await.unwrap();
        let reply = frame(&mut stream).await;
        assert_eq!(reply[reply.len() - 4..], [10, 201, 1, 1]);
    }

    /// The same over TCP, where DNS messages are length-framed the same way.
    #[tokio::test]
    async fn dns_over_tcp_through_a_translated_offer_is_rewritten_too() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let q = frame(&mut conn).await;
            let mut reply = q;
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            let mut out = Vec::new();
            encode_datagram(&reply, &mut out);
            conn.write_all(&out).await.unwrap();
        });
        let (handle, vpn, _lines) = connected(Some(&["127.0.0.1/32=10.201.1.1/32"])).await;
        vpn.set_dns_port(dns);
        let mut stream = handle
            .channel_open_custom(tcp(), &flow(format!("10.201.1.1:{dns}")))
            .await
            .expect("accepted")
            .into_stream();
        let mut out = Vec::new();
        encode_datagram(&question(), &mut out);
        stream.write_all(&out).await.unwrap();
        let reply = frame(&mut stream).await;
        assert_eq!(reply[reply.len() - 4..], [10, 201, 1, 1]);
    }
}
