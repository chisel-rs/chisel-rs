//! Flows into offered networks, opened by the server's own proxies (decision 0013 §5, §8): a
//! destination goes to the client that owns the offer holding it, over a `vpn-tcp@D` channel
//! the server opens towards that client. A destination nobody owns, or whose owner is away,
//! fails at once and never reaches the server's own egress.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chisel_core::mappings::Proto;
use chisel_core::offers::Route;
use chisel_core::policy::{self, Consumer, Lists, Rule};
use chisel_core::prefix::Prefix;
use chisel_core::redact::constant_time_eq;
use chisel_tunnel::socks;
use russh::ChannelOpenFailure;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::identities::VpnGrant;
use crate::vpn::Offers;

/// A channel to a client, whatever carries it.
pub trait OfferIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> OfferIo for T {}

/// The open end of a flow.
pub type OfferStream = Box<dyn OfferIo>;

/// What opening a flow yields.
pub type OpenFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OfferStream, russh::Error>> + Send + 'a>>;

/// A session's way to open `vpn-tcp@D` / `vpn-udp@D` channels towards its client.
pub trait Opener: Send + Sync {
    /// Open a flow to `dst`; `origin` is the VPN client it is for, when the server routes it
    /// between clients (0013 §6), and none for the server's own proxies.
    fn open(&self, proto: Proto, dst: SocketAddr, origin: Option<Origin>) -> OpenFuture<'_>;

    /// Open a flow to the name `name`, which the client resolves itself (0013 §15.2). A
    /// session that cannot says so.
    fn open_name(
        &self,
        _proto: Proto,
        _name: &str,
        _port: u16,
        _origin: Option<Origin>,
    ) -> OpenFuture<'_> {
        Box::pin(async {
            Err(russh::Error::ChannelOpenFailure(
                chisel_tunnel::ssh::prohibited("names are not supported"),
            ))
        })
    }
}

/// The consumer of a flow routed between VPN clients (0013 §6): what the offerer is told,
/// never the consumer's real network address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The consumer's identity.
    pub via: String,
    /// The consumer's pool address, of the family of the destination.
    pub address: Option<IpAddr>,
}

/// A session's channels towards its client: `vpn-tcp@D` and `vpn-udp@D`, opened with the
/// destination as their data (0013 §2, 0007 §2.3).
pub struct HandleOpener {
    pub handle: crate::to_client::ToClient,
    /// The extension domain the session agreed.
    pub domain: String,
}

impl HandleOpener {
    /// Open the flow channel of `proto` with `data` as its extra data.
    async fn channel(&self, proto: Proto, data: Vec<u8>) -> Result<OfferStream, russh::Error> {
        let name = match proto {
            Proto::Tcp => chisel_core::vpn::TCP,
            Proto::Udp => chisel_core::vpn::UDP,
        };
        let channel = self
            .handle
            .channel_open_custom(&chisel_core::vpn::wire_name(name, &self.domain), &data)
            .await?;
        Ok(Box::new(channel.into_stream()) as OfferStream)
    }
}

/// The source address an open names for its origin, and the offerer it came through.
fn origin_parts(origin: Option<Origin>) -> (Option<String>, Option<String>) {
    let src = origin
        .as_ref()
        .and_then(|o| o.address)
        .map(|ip| SocketAddr::new(ip, 0).to_string());
    (src, origin.map(|o| o.via))
}

impl Opener for HandleOpener {
    fn open(&self, proto: Proto, dst: SocketAddr, origin: Option<Origin>) -> OpenFuture<'_> {
        Box::pin(async move {
            let (src, via) = origin_parts(origin);
            let data = serde_json::to_vec(&chisel_core::vpn::FlowOpen { dst, src, via })
                .expect("serialises");
            self.channel(proto, data).await
        })
    }

    fn open_name(
        &self,
        proto: Proto,
        name: &str,
        port: u16,
        origin: Option<Origin>,
    ) -> OpenFuture<'_> {
        let name = name.to_owned();
        Box::pin(async move {
            let (src, via) = origin_parts(origin);
            let data = serde_json::to_vec(&chisel_core::vpn::NameFlowOpen {
                name,
                port,
                src,
                via,
            })
            .expect("serialises");
            self.channel(proto, data).await
        })
    }
}

/// What the server's flows into offered networks are limited by.
#[derive(Debug, Clone)]
pub struct FlowConfig {
    /// Concurrent TCP flows per offering identity (`--vpn-offer-max-flows`).
    pub max_flows: usize,
    /// The allow rules for `@local`, the server's proxies (0013 §5), from `--vpn-offer-local`;
    /// the global policy file's own `@local` rules join them (0013 §10). None: no access.
    pub local: Vec<Rule>,
    /// Named consumers of the proxies, each with its own rules (crs-wwxa.19). `Some`: every
    /// request must authenticate as one of them, and the `@local` rules above are not used.
    pub consumers: Option<HashMap<String, ConsumerEntry>>,
}

/// One named consumer of the server's proxies: its password and what it may reach.
#[derive(Debug, Clone, Default)]
pub struct ConsumerEntry {
    pub password: String,
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
}

impl Default for FlowConfig {
    fn default() -> Self {
        FlowConfig {
            max_flows: 1024,
            local: Vec::new(),
            consumers: None,
        }
    }
}

/// Why a flow into an offered network did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowError {
    /// In no offer, and in no prefix an identity may offer.
    NotOffered,
    /// In a prefix an identity may offer, which nobody owns now.
    Reserved,
    /// Its owner is away, within the hold time.
    Offline,
    /// `@local`'s policy refuses it.
    Denied(String),
    /// The owner is at its flow limit.
    Limit,
    /// The client refused it (0013 §4), with its text.
    Refused(String),
    /// The client could not reach it, with its text.
    Failed(String),
    /// No accepted offer answers for this name (0013 §15.2): the proxy says so in its own
    /// protocol, and the server resolves nothing.
    NameNotOffered,
}

/// An open flow: the channel, and its place among its owner's flows while it lives.
pub struct Flow {
    pub stream: OfferStream,
    /// The identity serving it.
    pub owner: String,
    _slot: Slot,
}

impl AsyncRead for Flow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Flow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// One place among an identity's concurrent flows, given back on drop.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

type Peers = Arc<Mutex<HashMap<String, Vec<(u32, Arc<dyn Opener>)>>>>;

/// `@local`'s policy (0013 §5, §10), as `evaluate` takes it. Its allow rules are
/// `--vpn-offer-local`'s and the global file's that name `@local`; the file's deny rules that
/// name it win. The file's allow list is `@local`'s own, so it does not cut off the flag's rules.
#[derive(Default)]
struct LocalPolicy {
    grant: Vec<Rule>,
    denies: Lists,
}

impl LocalPolicy {
    fn new(flag: &[Rule], global: &Lists) -> LocalPolicy {
        let from_file = global
            .allow
            .iter()
            .flatten()
            .filter(|rule| rule.from.matches(&Consumer::Local));
        LocalPolicy {
            grant: flag.iter().chain(from_file).cloned().collect(),
            denies: Lists {
                allow: None,
                deny: global.deny.clone(),
            },
        }
    }
}

/// The proxies' side of [`Offers`]: who serves each identity's flows, how many are open, and
/// what `@local` may reach.
#[derive(Default)]
pub(crate) struct FlowState {
    config: FlowConfig,
    /// What `@local` is allowed and denied now: the flag's rules and the global file's.
    local: std::sync::RwLock<Arc<LocalPolicy>>,
    /// The named consumers now (crs-3j2z): `config.consumers` at start, then what the last
    /// reload of the consumers file left. `None` without `--vpn-offer-consumers`.
    named: std::sync::RwLock<Option<Arc<HashMap<String, ConsumerEntry>>>>,
    /// Woken after each swap of `named`, so live sessions re-check their consumer.
    named_changed: tokio::sync::Notify,
    peers: Peers,
    counts: Mutex<HashMap<String, Arc<AtomicUsize>>>,
}

impl Offers {
    /// The limits and `@local` rules of the proxies' flows.
    pub fn with_flows(mut self, config: FlowConfig) -> Offers {
        self.flows.local =
            std::sync::RwLock::new(Arc::new(LocalPolicy::new(&config.local, &Lists::default())));
        self.flows.named = std::sync::RwLock::new(config.consumers.clone().map(Arc::new));
        self.flows.config = config;
        self
    }

    /// The consumers file as just reloaded (crs-3j2z): logins and rules change for the next
    /// request, and sessions of a consumer that is gone or has another password end.
    pub fn set_consumers(&self, consumers: HashMap<String, ConsumerEntry>) {
        *self.flows.named.write().unwrap() = Some(Arc::new(consumers));
        self.flows.named_changed.notify_waiters();
    }

    fn consumers(&self) -> Option<Arc<HashMap<String, ConsumerEntry>>> {
        self.flows.named.read().unwrap().clone()
    }

    /// Completes once `name`, as it is now, is no longer a consumer: removed, or with another
    /// password. Race it against the session of a consumer that logged in (crs-3j2z).
    pub fn watch_consumer(&self, name: &str) -> impl Future<Output = ()> + '_ {
        let password_of = |all: Option<Arc<HashMap<String, ConsumerEntry>>>, name: &str| {
            all.and_then(|all| all.get(name).map(|e| e.password.clone()))
        };
        let name = name.to_owned();
        let logged_in = password_of(self.consumers(), &name);
        async move {
            loop {
                let changed = self.flows.named_changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if logged_in.is_none() || password_of(self.consumers(), &name) != logged_in {
                    return;
                }
                changed.await;
            }
        }
    }

    /// Session `session` of `identity` serves new flows from now on, in place of the older
    /// ones (0013 §8: the newest serves, the others finish theirs); until the guard drops.
    pub fn attach(&self, identity: &str, session: u32, opener: Arc<dyn Opener>) -> Attachment {
        self.flows
            .peers
            .lock()
            .unwrap()
            .entry(identity.to_owned())
            .or_default()
            .push((session, opener));
        Attachment {
            peers: self.flows.peers.clone(),
            identity: identity.to_owned(),
            session,
        }
    }

    /// The prefixes some identity may offer, reserved while unowned (0013 §8).
    pub fn set_reserved(&self, reserved: Vec<Prefix>) {
        self.registry.lock().unwrap().set_reserved(reserved);
    }

    /// The global policy file's lists (0013 §10), as of the last reload: `@local`'s own rules
    /// in them join `--vpn-offer-local`'s, and a deny that names `@local` refuses a flow.
    pub fn set_global(&self, global: Arc<Lists>) {
        let local = LocalPolicy::new(&self.flows.config.local, &global);
        *self.flows.local.write().unwrap() = Arc::new(local);
    }

    /// What a proxy's consumer `who` may do: `judge` is given its allow and deny rules and the
    /// global lists, and refuses or not.
    fn screen_consumer(
        &self,
        who: Option<&str>,
        judge: impl Fn(&[Rule], &[Rule], &Lists) -> Result<(), policy::Denial>,
    ) -> Result<(), FlowError> {
        let global = self.flows.local.read().unwrap().clone();
        let denied = |denial: policy::Denial| FlowError::Denied(denial.to_string());
        match (self.consumers(), who) {
            (None, _) => judge(&global.grant, &[], &global.denies).map_err(denied),
            // The global file's deny lists still apply to a named consumer; its allow rules
            // are `@local`'s own, which a consumer's replace (crs-wwxa.19).
            (Some(named), Some(name)) => match named.get(name) {
                Some(entry) => judge(&entry.allow, &entry.deny, &global.denies).map_err(denied),
                None => Err(FlowError::Denied(format!("no consumer {name:?}"))),
            },
            (Some(_), None) => Err(FlowError::Denied("authentication required".into())),
        }
    }

    /// Whether `ip` lies in an offer, owned or not, or in a prefix some identity may offer
    /// (0013 §8), for a server that may have no offers at all (no `--vpn-offer`): nothing is
    /// offered then, so nothing is refused for it.
    pub fn is_offered_in(offers: Option<&Arc<Offers>>, ip: std::net::IpAddr) -> bool {
        offers.is_some_and(|o| {
            !matches!(
                o.registry.lock().unwrap().route(ip, Instant::now()),
                Route::Unoffered
            )
        })
    }

    /// Whether the proxies serve named consumers, so every request must log in.
    pub fn has_consumers(&self) -> bool {
        self.flows.config.consumers.is_some()
    }

    /// The consumer `user` and `pass` are the credentials of. Every consumer is compared, so
    /// the time taken does not say which names exist.
    pub fn authenticate(&self, user: &[u8], pass: &[u8]) -> Option<String> {
        let mut found = None;
        let consumers = self.consumers();
        for (name, entry) in consumers.iter().flat_map(|c| c.iter()) {
            let named = constant_time_eq(name.as_bytes(), user);
            let right = constant_time_eq(entry.password.as_bytes(), pass);
            if named & right {
                found = Some(name.clone());
            }
        }
        found
    }

    /// Open a `proto` flow to `dst` for the consumer `who`: with named consumers set, the
    /// consumer's own rules decide, and `None` reaches nothing; without, `@local`'s do.
    pub async fn open_as(
        &self,
        who: Option<&str>,
        dst: SocketAddr,
        proto: Proto,
    ) -> Result<Flow, FlowError> {
        let owner = self.owner_of(dst)?;
        let flow = policy::Flow {
            consumer: Consumer::Local,
            dst,
            host: None,
            proto,
        };
        self.screen_consumer(who, |grant, deny, global| {
            policy::evaluate(grant, deny, global, &flow)
        })?;
        self.open_to(&owner, proto, Dial::Addr(dst), None).await
    }

    /// Open a `proto` flow to the name `name` for the consumer `who` (0013 §15.2): the owner of
    /// the offer with the longest matching suffix resolves it, never this server.
    pub async fn open_name_as(
        &self,
        who: Option<&str>,
        name: &str,
        port: u16,
        proto: Proto,
    ) -> Result<Flow, FlowError> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let (owner, net) = match self
            .registry
            .lock()
            .unwrap()
            .route_name(&name, Instant::now())
        {
            Route::Owned { owner, offer } => (owner, offer.net),
            Route::Offline { .. } => return Err(FlowError::Offline),
            _ => return Err(FlowError::NameNotOffered),
        };
        let flow = policy::NameFlow {
            consumer: Consumer::Local,
            name: &name,
            port,
            proto,
            net: &net,
        };
        self.screen_consumer(who, |grant, deny, global| {
            policy::evaluate_name(grant, deny, global, &flow)
        })?;
        self.open_to(&owner, proto, Dial::Name(&name, port), None)
            .await
    }

    /// Open a `proto` flow to `dst` for the VPN client `origin`, under its grant `grant`
    /// (0013 §6): the destination must lie in an owned offer, the client must have a `reach`
    /// rule for its owner that no deny, its own or the global one, overrides, the global allow
    /// list (when there is one) must let the client reach it, and the owner is never the
    /// client itself. Anything else fails, and
    /// is never sent to the server's own egress; [`FlowError::NotOffered`] is the caller's cue
    /// that the flow is an ordinary one.
    pub async fn open_hub(
        &self,
        grant: &VpnGrant,
        origin: &Origin,
        dst: SocketAddr,
        proto: Proto,
    ) -> Result<Flow, FlowError> {
        let owner = self.owner_of(dst)?;
        if owner == origin.via {
            return Err(FlowError::Denied("it is the client's own offer".into()));
        }
        grant
            .policy
            .decide_reach(
                &grant.consumer(&origin.via),
                &grant.global,
                &owner,
                dst,
                proto,
            )
            .map_err(|denial| FlowError::Denied(denial.to_string()))?;
        self.open_to(&owner, proto, Dial::Addr(dst), Some(origin.clone()))
            .await
    }

    /// The identity that owns the offer holding `dst`, or why nobody serves it.
    fn owner_of(&self, dst: SocketAddr) -> Result<String, FlowError> {
        match self
            .registry
            .lock()
            .unwrap()
            .route(dst.ip(), Instant::now())
        {
            Route::Owned { owner, .. } => Ok(owner),
            Route::Offline { .. } => Err(FlowError::Offline),
            Route::Reserved => Err(FlowError::Reserved),
            Route::Unoffered => Err(FlowError::NotOffered),
        }
    }

    /// Open the flow through `owner`'s newest session, within its flow limit.
    async fn open_to(
        &self,
        owner: &str,
        proto: Proto,
        dial: Dial<'_>,
        origin: Option<Origin>,
    ) -> Result<Flow, FlowError> {
        let opener = self
            .flows
            .peers
            .lock()
            .unwrap()
            .get(owner)
            .and_then(|sessions| sessions.last())
            .map(|(_, opener)| opener.clone())
            .ok_or(FlowError::Offline)?;
        let count = self
            .flows
            .counts
            .lock()
            .unwrap()
            .entry(owner.to_owned())
            .or_default()
            .clone();
        let slot = Slot(count.clone());
        if count.fetch_add(1, Ordering::AcqRel) >= self.flows.config.max_flows {
            return Err(FlowError::Limit);
        }
        let stream = match dial {
            Dial::Addr(dst) => opener.open(proto, dst, origin).await,
            Dial::Name(name, port) => opener.open_name(proto, name, port, origin).await,
        }
        .map_err(FlowError::from)?;
        Ok(Flow {
            stream,
            owner: owner.to_owned(),
            _slot: slot,
        })
    }
}

/// What a flow is opened to: an address, or a name the owner resolves.
#[derive(Clone, Copy)]
enum Dial<'a> {
    Addr(SocketAddr),
    Name(&'a str, u16),
}

/// A session's place among the openers of its identity.
pub struct Attachment {
    peers: Peers,
    identity: String,
    session: u32,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        let mut peers = self.peers.lock().unwrap();
        if let Some(sessions) = peers.get_mut(&self.identity) {
            sessions.retain(|(id, _)| *id != self.session);
            if sessions.is_empty() {
                peers.remove(&self.identity);
            }
        }
    }
}

impl From<russh::Error> for FlowError {
    /// A channel the client refused or could not dial keeps its text (0013 §5).
    fn from(e: russh::Error) -> FlowError {
        match &e {
            russh::Error::ChannelOpenFailure(failure) => {
                let text = match failure {
                    russh::ChannelOpenFailure::Other { reason, .. } => reason.clone(),
                    _ => chisel_tunnel::open_error_text(&e),
                };
                if failure.code() == 1 {
                    FlowError::Refused(text)
                } else {
                    FlowError::Failed(text)
                }
            }
            _ => FlowError::Failed(e.to_string()),
        }
    }
}

impl FlowError {
    /// The SOCKS5 reply code for it (0013 §5).
    pub fn socks_code(&self) -> u8 {
        match self {
            FlowError::NotOffered | FlowError::Reserved => socks::NETWORK_UNREACHABLE,
            FlowError::Offline | FlowError::Failed(_) => socks::HOST_UNREACHABLE,
            FlowError::Denied(_) | FlowError::Refused(_) => socks::NOT_ALLOWED,
            FlowError::Limit => socks::GENERAL_FAILURE,
            FlowError::NameNotOffered => socks::ADDRESS_NOT_SUPPORTED,
        }
    }

    /// The HTTP status of it (0013 §5).
    pub fn http_status(&self) -> u16 {
        match self {
            FlowError::Denied(_) | FlowError::Refused(_) => 403,
            FlowError::Limit => 503,
            FlowError::NameNotOffered => 400,
            _ => 502,
        }
    }
}

impl FlowError {
    /// Why a client's flow to `dst` was not routed to an owner, for the log, and the
    /// channel-open refusal for the client (0013 §6). Not for [`FlowError::NotOffered`]: such
    /// a flow is an ordinary one.
    pub fn hub_refusal(&self, dst: SocketAddr) -> (&'static str, String, ChannelOpenFailure) {
        use chisel_tunnel::ssh::prohibited;
        match self {
            FlowError::Denied(why) => (
                "policy",
                why.clone(),
                prohibited(&format!("vpn flow to {dst} not allowed")),
            ),
            FlowError::NotOffered
            | FlowError::Offline
            | FlowError::Reserved
            | FlowError::NameNotOffered => (
                "offered network",
                String::new(),
                prohibited(&format!(
                    "vpn flow to {dst} not allowed: in an offered network"
                )),
            ),
            FlowError::Limit => (
                "owner at its flow limit",
                String::new(),
                ChannelOpenFailure::Other {
                    code: 4,
                    reason: format!("too many vpn flows to the client that offers {dst}"),
                },
            ),
            FlowError::Refused(text) => ("refused", text.clone(), prohibited(text)),
            FlowError::Failed(text) => (
                "failed",
                text.clone(),
                ChannelOpenFailure::Other {
                    code: 2,
                    reason: text.clone(),
                },
            ),
        }
    }
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlowError::NotOffered => f.write_str("not in an offered network"),
            FlowError::Reserved => f.write_str("in a network no client offers now"),
            FlowError::Offline => f.write_str("its client is not connected"),
            FlowError::Denied(why) => write!(f, "not allowed for @local: {why}"),
            FlowError::Limit => f.write_str("too many flows to this client"),
            FlowError::Refused(text) | FlowError::Failed(text) => f.write_str(text),
            FlowError::NameNotOffered => f.write_str("no offer answers for this name"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chisel_core::offers::Limits;
    use chisel_core::vpn::VpnPolicy;
    use russh::ChannelOpenFailure;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An opener whose far ends the test keeps, and which can be told to fail.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) opened: Mutex<Vec<(Proto, SocketAddr)>>,
        pub(crate) names: Mutex<Vec<(Proto, String, u16)>>,
        pub(crate) origins: Mutex<Vec<Option<Origin>>>,
        pub(crate) far: Mutex<Vec<tokio::io::DuplexStream>>,
        pub(crate) fail: Mutex<Option<ChannelOpenFailure>>,
    }

    impl Opener for Fake {
        fn open(&self, proto: Proto, dst: SocketAddr, origin: Option<Origin>) -> OpenFuture<'_> {
            Box::pin(async move {
                self.opened.lock().unwrap().push((proto, dst));
                self.origins.lock().unwrap().push(origin);
                if let Some(f) = self.fail.lock().unwrap().clone() {
                    return Err(russh::Error::ChannelOpenFailure(f));
                }
                let (near, far) = tokio::io::duplex(1024);
                self.far.lock().unwrap().push(far);
                Ok(Box::new(near) as OfferStream)
            })
        }

        fn open_name(
            &self,
            proto: Proto,
            name: &str,
            port: u16,
            _origin: Option<Origin>,
        ) -> OpenFuture<'_> {
            let name = name.to_owned();
            Box::pin(async move {
                self.names.lock().unwrap().push((proto, name, port));
                let (near, far) = tokio::io::duplex(1024);
                self.far.lock().unwrap().push(far);
                Ok(Box::new(near) as OfferStream)
            })
        }
    }

    pub(crate) fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn rules(list: &[&str]) -> Vec<Rule> {
        list.iter().map(|r| r.parse().unwrap()).collect()
    }

    /// Offers where `lab` offers `10.8.0.0/16` through `fake`, and `@local` may reach `allow`.
    pub(crate) fn offering(allow: &[&str], max_flows: usize) -> (Offers, Arc<Fake>, Attachment) {
        offering_with(FlowConfig {
            max_flows,
            local: rules(allow),
            ..FlowConfig::default()
        })
    }

    /// Named consumers `(name, password, allow)`, each with its own allow rules.
    pub(crate) fn consumers(list: &[(&str, &str, &[&str])]) -> FlowConfig {
        FlowConfig {
            max_flows: 8,
            consumers: Some(
                list.iter()
                    .map(|(name, password, allow)| {
                        let entry = ConsumerEntry {
                            password: (*password).into(),
                            allow: rules(allow),
                            deny: Vec::new(),
                        };
                        ((*name).into(), entry)
                    })
                    .collect(),
            ),
            ..FlowConfig::default()
        }
    }

    /// [`offering`] over any flow configuration.
    pub(crate) fn offering_with(config: FlowConfig) -> (Offers, Arc<Fake>, Attachment) {
        let offers = Offers::new(Duration::from_secs(600), Limits::default()).with_flows(config);
        offers.connect("lab");
        let policy: VpnPolicy = VpnPolicy {
            offer: rules(&["10.8.0.0/16"]),
            ..VpnPolicy::default()
        };
        let judged = offers
            .declare(
                "lab",
                Some(&policy),
                br#"{"Offers":[{"Net":"10.8.0.0/16"}]}"#,
            )
            .unwrap();
        assert_eq!(judged.accepted, ["10.8.0.0/16"]);
        let fake = Arc::new(Fake::default());
        let attached = offers.attach("lab", 1, fake.clone());
        (offers, fake, attached)
    }

    /// `lab` offers `10.8.0.0/16` with the names under `home.lan`, and `allow` is `@local`'s.
    pub(crate) fn offering_named(allow: &[&str]) -> (Offers, Arc<Fake>, Attachment) {
        let offers =
            Offers::new(Duration::from_secs(600), Limits::default()).with_flows(FlowConfig {
                max_flows: 4,
                local: rules(allow),
                ..FlowConfig::default()
            });
        offers.connect("lab");
        let policy: VpnPolicy = VpnPolicy {
            offer: vec![
                serde_json::from_value(
                    serde_json::json!({"to": "10.8.0.0/16", "domains": ["home.lan"]}),
                )
                .unwrap(),
            ],
            ..VpnPolicy::default()
        };
        let judged = offers
            .declare(
                "lab",
                Some(&policy),
                br#"{"Offers":[{"Net":"10.8.0.0/16","Domains":["home.lan"]}]}"#,
            )
            .unwrap();
        assert_eq!(judged.accepted, ["10.8.0.0/16+home.lan"]);
        let fake = Arc::new(Fake::default());
        let attached = offers.attach("lab", 1, fake.clone());
        (offers, fake, attached)
    }

    /// 0013 §15.2: a name under an offered domain goes to the owner as a name; this server
    /// resolves nothing and never opens an address flow for it.
    #[tokio::test]
    async fn a_name_under_an_offered_domain_is_opened_on_the_owner_by_name() {
        let (offers, fake, _a) = offering_named(&["@local -> *.home.lan"]);
        let mut flow = offers
            .open_name_as(None, "NAS.Home.LAN", 22, Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(
            *fake.names.lock().unwrap(),
            [(Proto::Tcp, "nas.home.lan".to_owned(), 22)]
        );
        assert!(fake.opened.lock().unwrap().is_empty());
        let mut far = fake.far.lock().unwrap().pop().unwrap();
        flow.stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }

    #[tokio::test]
    async fn a_name_no_offer_answers_for_is_refused_and_asks_no_client() {
        let (offers, fake, _a) = offering_named(&["@local -> *"]);
        for name in ["example.com", "home.lan.evil.test", "other.lan"] {
            let e = offers.open_name_as(None, name, 443, Proto::Tcp).await.err();
            assert_eq!(e, Some(FlowError::NameNotOffered), "{name}");
        }
        // An offer without domains answers for no name.
        let (plain, plain_fake, _b) = offering(&["@local -> *"], 4);
        let e = plain
            .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::NameNotOffered));
        assert!(fake.names.lock().unwrap().is_empty());
        assert!(plain_fake.names.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_local_policy_judges_a_name_flow_on_the_name_and_the_offer() {
        let (offers, fake, _a) = offering_named(&["@local -> *.other.lan"]);
        let e = offers
            .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
            .await
            .err();
        assert!(matches!(e, Some(FlowError::Denied(_))), "{e:?}");
        assert!(fake.names.lock().unwrap().is_empty());
        // A rule for the whole offer grants it.
        let (offers, fake, _b) = offering_named(&["@local -> 10.8.0.0/16"]);
        offers
            .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(fake.names.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_offline_owner_fails_a_name_flow_at_once() {
        let (offers, fake, attached) = offering_named(&["@local -> *"]);
        drop(attached);
        offers.disconnect("lab");
        let e = offers
            .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::Offline));
        assert!(fake.names.lock().unwrap().is_empty());
    }

    /// 0013 §15.2: the flow limit counts name flows too.
    #[tokio::test]
    async fn name_flows_count_against_the_flow_limit() {
        let (offers, _fake, _a) = offering_named(&["@local -> *"]);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(
                offers
                    .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
                    .await
                    .unwrap(),
            );
        }
        let e = offers
            .open_name_as(None, "nas.home.lan", 22, Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::Limit));
    }

    /// 0013 §5: a flow to an owned, allowed destination is a channel to its owner.
    #[tokio::test]
    async fn a_flow_into_an_offer_is_a_channel_to_its_owner() {
        let (offers, fake, _a) = offering(&["@local -> 10.8.0.0/16"], 4);
        let mut flow = offers
            .open_as(None, sock("10.8.1.5:22"), Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(
            *fake.opened.lock().unwrap(),
            [(Proto::Tcp, sock("10.8.1.5:22"))]
        );
        let mut far = fake.far.lock().unwrap().pop().unwrap();
        flow.stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }

    /// 0013 §5, §8: nothing outside the offers is reached, and a prefix an identity may offer
    /// is reserved: both fail at once, and neither asks a client.
    #[tokio::test]
    async fn a_destination_outside_the_offers_fails_without_asking_a_client() {
        let (offers, fake, _a) = offering(&["@local -> *"], 4);
        offers.set_reserved(vec!["192.168.0.0/16".parse().unwrap()]);
        let err = |r: Result<Flow, FlowError>| r.err().unwrap();
        assert_eq!(
            err(offers.open_as(None, sock("8.8.8.8:53"), Proto::Tcp).await),
            FlowError::NotOffered
        );
        assert_eq!(
            err(offers
                .open_as(None, sock("192.168.1.1:22"), Proto::Tcp)
                .await),
            FlowError::Reserved
        );
        assert!(fake.opened.lock().unwrap().is_empty());
    }

    /// 0013 §8: an owner that is away fails its flows at once, within the hold time.
    #[tokio::test]
    async fn an_offline_owner_fails_at_once() {
        let (offers, fake, attached) = offering(&["@local -> 10.8.0.0/16"], 4);
        drop(attached);
        offers.disconnect("lab");
        let e = offers
            .open_as(None, sock("10.8.0.9:22"), Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::Offline));
        assert!(fake.opened.lock().unwrap().is_empty());
    }

    /// 0013 §5: `@local` reaches an offer only with an allow rule of its own, and a deny wins.
    #[tokio::test]
    async fn the_local_policy_decides_what_the_proxies_reach() {
        let (offers, fake, _a) = offering(&[], 4);
        let e = offers
            .open_as(None, sock("10.8.0.9:22"), Proto::Tcp)
            .await
            .err();
        assert!(matches!(e, Some(FlowError::Denied(_))), "{e:?}");
        let (offers, fake2, _b) = offering(&["@local -> 10.8.0.0/16:22/tcp"], 4);
        assert!(
            offers
                .open_as(None, sock("10.8.0.9:22"), Proto::Tcp)
                .await
                .is_ok()
        );
        let e = offers
            .open_as(None, sock("10.8.0.9:23"), Proto::Tcp)
            .await
            .err();
        assert!(matches!(e, Some(FlowError::Denied(_))), "{e:?}");
        assert!(fake.opened.lock().unwrap().is_empty());
        assert_eq!(fake2.opened.lock().unwrap().len(), 1);
    }

    /// A consumer VPN client `who`, at pool address `10.99.0.7`, whose `reach` rules are `reach`.
    fn consumer(who: &str, reach: &[&str]) -> (Origin, VpnGrant) {
        let origin = Origin {
            via: who.into(),
            address: Some("10.99.0.7".parse().unwrap()),
        };
        let grant = VpnGrant {
            policy: VpnPolicy {
                reach: rules(reach),
                ..VpnPolicy::default()
            },
            addresses: None,
            global: Default::default(),
        };
        (origin, grant)
    }

    /// 0013 §6: a client with a `reach` rule for the offerer reaches the offer through the
    /// server, and the offerer is told whose flow it is: its pool address and identity.
    #[tokio::test]
    async fn a_hub_flow_with_a_reach_rule_reaches_the_owner_and_names_its_consumer() {
        let (offers, fake, _a) = offering(&[], 4);
        let (origin, policy) = consumer("bob", &["lab -> 10.8.0.0/16:22/tcp"]);
        let mut flow = offers
            .open_hub(&policy, &origin, sock("10.8.1.5:22"), Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(
            *fake.opened.lock().unwrap(),
            [(Proto::Tcp, sock("10.8.1.5:22"))]
        );
        assert_eq!(*fake.origins.lock().unwrap(), [Some(origin)]);
        let mut far = fake.far.lock().unwrap().pop().unwrap();
        flow.stream.write_all(b"hi").await.unwrap();
        let mut got = [0u8; 2];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
    }

    /// 0013 §6: no `reach` rule for that offerer, destination, port or protocol: refused,
    /// and the owner is never asked. The consumer's `deny` wins over its `reach`.
    #[tokio::test]
    async fn a_hub_flow_needs_a_reach_rule_that_covers_it() {
        let (offers, fake, _a) = offering(&[], 4);
        let dst = sock("10.8.1.5:22");
        for (reach, deny, flow_dst, proto) in [
            (vec![], vec![], dst, Proto::Tcp),
            (vec!["other -> 10.8.0.0/16"], vec![], dst, Proto::Tcp),
            (vec!["lab -> 10.9.0.0/16"], vec![], dst, Proto::Tcp),
            (vec!["lab -> 10.8.0.0/16:22/tcp"], vec![], dst, Proto::Udp),
            (
                vec!["lab -> 10.8.0.0/16:22/tcp"],
                vec![],
                sock("10.8.1.5:23"),
                Proto::Tcp,
            ),
            (
                vec!["lab -> 10.8.0.0/16"],
                vec!["* -> 10.8.1.5"],
                dst,
                Proto::Tcp,
            ),
        ] {
            let (origin, mut policy) = consumer("bob", &reach);
            policy.policy.deny = rules(&deny);
            let e = offers
                .open_hub(&policy, &origin, flow_dst, proto)
                .await
                .err();
            assert!(matches!(e, Some(FlowError::Denied(_))), "{reach:?} {e:?}");
        }
        assert!(fake.opened.lock().unwrap().is_empty());
    }

    /// 0013 §6: a client reaching its own offer through the server is refused, not hairpinned.
    #[tokio::test]
    async fn a_hub_flow_to_the_consumers_own_offer_is_refused() {
        let (offers, fake, _a) = offering(&[], 4);
        let (origin, policy) = consumer("lab", &["lab -> 10.8.0.0/16"]);
        let e = offers
            .open_hub(&policy, &origin, sock("10.8.1.5:22"), Proto::Tcp)
            .await
            .err();
        assert!(matches!(e, Some(FlowError::Denied(_))), "{e:?}");
        assert!(fake.opened.lock().unwrap().is_empty());
    }

    /// 0013 §6, §8: a hub flow to an offer whose owner is away, or to a reserved prefix, fails
    /// at once, and one outside the offers is for the caller's egress.
    #[tokio::test]
    async fn a_hub_flow_fails_at_once_when_the_owner_is_away_and_leaves_other_flows_alone() {
        let (offers, fake, attached) = offering(&[], 4);
        offers.set_reserved(vec!["192.168.0.0/16".parse().unwrap()]);
        let (origin, policy) = consumer("bob", &["* -> *"]);
        let open = |dst: &'static str| offers.open_hub(&policy, &origin, sock(dst), Proto::Tcp);
        assert_eq!(open("8.8.8.8:53").await.err(), Some(FlowError::NotOffered));
        assert_eq!(
            open("192.168.1.1:22").await.err(),
            Some(FlowError::Reserved)
        );
        drop(attached);
        offers.disconnect("lab");
        assert_eq!(open("10.8.0.9:22").await.err(), Some(FlowError::Offline));
        assert!(fake.opened.lock().unwrap().is_empty());
    }

    /// 0013 §5, §6: hub flows count against the owner's flow limit with the proxies' flows.
    #[tokio::test]
    async fn hub_flows_share_the_owners_flow_limit() {
        let (offers, _fake, _a) = offering(&["@local -> 10.8.0.0/16"], 1);
        let (origin, policy) = consumer("bob", &["lab -> 10.8.0.0/16"]);
        let first = offers
            .open_hub(&policy, &origin, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .unwrap();
        let e = offers
            .open_hub(&policy, &origin, sock("10.8.0.2:22"), Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::Limit));
        drop(first);
        assert!(
            offers
                .open_as(None, sock("10.8.0.2:22"), Proto::Tcp)
                .await
                .is_ok()
        );
    }

    fn lists(json: &str) -> Arc<Lists> {
        Arc::new(policy::parse_lists(json).unwrap())
    }

    async fn opens(offers: &Offers, dst: &str) -> bool {
        offers.open_as(None, sock(dst), Proto::Tcp).await.is_ok()
    }

    /// 0013 §10: `@local`'s allow rules may come from the global policy file, with no flag.
    #[tokio::test]
    async fn the_global_file_allows_the_proxies_without_the_flag() {
        let (offers, _fake, _a) = offering(&[], 4);
        assert!(!opens(&offers, "10.8.0.9:22").await);
        offers.set_global(lists(
            r#"{"allow": [{"from": "@local", "to": "10.8.0.0/16", "ports": "22"}]}"#,
        ));
        assert!(opens(&offers, "10.8.0.9:22").await);
        assert!(!opens(&offers, "10.8.0.9:23").await, "its ports hold");
    }

    /// 0013 §10: a rule for an identity, or a deny that does not name `@local`, is not
    /// `@local`'s; a deny that names it, or `@any`, wins over the flag's allow.
    #[tokio::test]
    async fn only_the_global_rules_that_name_local_are_the_proxies() {
        let (offers, _fake, _a) = offering(&["@local -> 10.8.0.0/16"], 8);
        offers.set_global(lists(
            r#"{"allow": [{"from": "ops", "to": "10.8.0.0/16"}]}"#,
        ));
        assert!(
            opens(&offers, "10.8.0.9:22").await,
            "an allow list for ops does not cut @local off"
        );
        offers.set_global(lists(r#"{"deny": [{"to": "10.8.0.9"}]}"#));
        assert!(
            opens(&offers, "10.8.0.9:22").await,
            "a deny from `*` is for identities"
        );
        offers.set_global(lists(r#"{"deny": [{"from": "@local", "to": "10.8.0.9"}]}"#));
        assert!(!opens(&offers, "10.8.0.9:22").await);
        assert!(opens(&offers, "10.8.0.10:22").await);
        offers.set_global(lists(
            r#"{"deny": [{"from": "@any", "to": "10.8.0.0/24"}]}"#,
        ));
        assert!(!opens(&offers, "10.8.0.10:22").await);
    }

    /// 0013 §10: a reload changes what the proxies reach at once, without a restart.
    #[tokio::test]
    async fn a_reload_of_the_global_file_changes_the_proxies_reach() {
        let (offers, _fake, _a) = offering(&[], 8);
        let allow = lists(r#"{"allow": [{"from": "@local", "to": "10.8.0.0/16"}]}"#);
        offers.set_global(allow);
        assert!(opens(&offers, "10.8.0.9:22").await);
        offers.set_global(lists("{}"));
        assert!(!opens(&offers, "10.8.0.9:22").await, "the allow is gone");
    }

    /// 0013 §5: beyond `--vpn-offer-max-flows` a new flow is refused, and a closed one
    /// frees its place.
    #[tokio::test]
    async fn flows_beyond_the_limit_are_refused_not_queued() {
        let (offers, _fake, _a) = offering(&["@local -> 10.8.0.0/16"], 1);
        let first = offers
            .open_as(None, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .unwrap();
        let e = offers
            .open_as(None, sock("10.8.0.2:22"), Proto::Tcp)
            .await
            .err();
        assert_eq!(e, Some(FlowError::Limit));
        drop(first);
        assert!(
            offers
                .open_as(None, sock("10.8.0.2:22"), Proto::Tcp)
                .await
                .is_ok()
        );
    }

    /// 0013 §8: with two sessions of one identity the newest serves new flows, and the older
    /// serves again when it goes.
    #[tokio::test]
    async fn the_newest_session_serves_new_flows() {
        let (offers, first, _a) = offering(&["@local -> 10.8.0.0/16"], 4);
        let second = Arc::new(Fake::default());
        let attached = offers.attach("lab", 2, second.clone());
        offers
            .open_as(None, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(
            (
                first.opened.lock().unwrap().len(),
                second.opened.lock().unwrap().len()
            ),
            (0, 1)
        );
        drop(attached);
        offers
            .open_as(None, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .unwrap();
        assert_eq!(first.opened.lock().unwrap().len(), 1);
    }

    /// 0013 §5: a client's refusal and a dial failure keep their texts, and each has its SOCKS5
    /// reply and HTTP status.
    #[tokio::test]
    async fn a_clients_answer_reaches_the_app_in_its_own_protocol() {
        let (offers, fake, _a) = offering(&["@local -> 10.8.0.0/16"], 4);
        *fake.fail.lock().unwrap() = Some(ChannelOpenFailure::Other {
            code: 1,
            reason: "vpn flow not allowed".into(),
        });
        let e = offers
            .open_as(None, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .err()
            .unwrap();
        assert_eq!(e, FlowError::Refused("vpn flow not allowed".into()));
        *fake.fail.lock().unwrap() = Some(ChannelOpenFailure::Other {
            code: 2,
            reason: "dial tcp 10.8.0.1:22: connect: connection refused".into(),
        });
        let e = offers
            .open_as(None, sock("10.8.0.1:22"), Proto::Tcp)
            .await
            .err()
            .unwrap();
        assert!(matches!(&e, FlowError::Failed(t) if t.contains("connection refused")));
        let table = [
            (FlowError::NotOffered, 3, 502),
            (FlowError::Reserved, 3, 502),
            (FlowError::Offline, 4, 502),
            (FlowError::Denied("x".into()), 2, 403),
            (FlowError::Limit, 1, 503),
            (FlowError::Refused("x".into()), 2, 403),
            (FlowError::Failed("x".into()), 4, 502),
        ];
        for (error, socks, http) in table {
            assert_eq!(
                (error.socks_code(), error.http_status()),
                (socks, http),
                "{error:?}"
            );
        }
    }

    /// crs-wwxa.19: with named consumers, credentials pick the consumer, each has its own
    /// rules, and a request that is not one of them reaches nothing.
    #[tokio::test]
    async fn named_consumers_have_their_own_rules_and_nobody_else_reaches_anything() {
        let (offers, fake, _a) = offering_with(consumers(&[
            ("ann", "s3cret", &["@local -> 10.8.0.0/16:22/tcp"]),
            ("bob", "hunter2", &["@local -> 10.8.0.0/16:80/tcp"]),
        ]));
        assert_eq!(
            offers.authenticate(b"ann", b"s3cret").as_deref(),
            Some("ann")
        );
        assert_eq!(
            offers.authenticate(b"bob", b"hunter2").as_deref(),
            Some("bob")
        );
        assert_eq!(offers.authenticate(b"ann", b"hunter2"), None);
        assert_eq!(offers.authenticate(b"eve", b"s3cret"), None);
        let open = |who: Option<&'static str>, dst: &'static str| {
            let offers = &offers;
            async move { offers.open_as(who, sock(dst), Proto::Tcp).await.err() }
        };
        assert!(open(Some("ann"), "10.8.0.9:22").await.is_none());
        assert!(matches!(
            open(Some("ann"), "10.8.0.9:80").await,
            Some(FlowError::Denied(_))
        ));
        assert!(matches!(
            open(Some("bob"), "10.8.0.9:22").await,
            Some(FlowError::Denied(_))
        ));
        assert!(matches!(
            open(None, "10.8.0.9:22").await,
            Some(FlowError::Denied(_))
        ));
        assert_eq!(fake.opened.lock().unwrap().len(), 1);
    }

    /// crs-wwxa.19 with crs-pj0a: the policy file's `@local` allow rules are replaced by a
    /// consumer's own, and its deny rules that name `@local` still refuse a consumer.
    #[tokio::test]
    async fn the_global_file_does_not_grant_named_consumers_but_still_denies_them() {
        let (offers, _fake, _a) = offering_with(consumers(&[(
            "ann",
            "s3cret",
            &["@local -> 10.8.0.0/16:22/tcp"],
        )]));
        let opens = |dst: &'static str| {
            let offers = &offers;
            async move {
                offers
                    .open_as(Some("ann"), sock(dst), Proto::Tcp)
                    .await
                    .is_ok()
            }
        };
        offers.set_global(lists(
            r#"{"allow": [{"from": "@local", "to": "10.8.0.0/16"}]}"#,
        ));
        assert!(opens("10.8.0.9:22").await, "her own rule");
        assert!(!opens("10.8.0.9:80").await, "the file's allow is not hers");
        offers.set_global(lists(r#"{"deny": [{"from": "@local", "to": "10.8.0.9"}]}"#));
        assert!(!opens("10.8.0.9:22").await, "the file's deny wins");
        assert!(opens("10.8.0.10:22").await, "and only where it names");
    }

    fn entry(password: &str, allow: &[&str]) -> ConsumerEntry {
        ConsumerEntry {
            password: password.into(),
            allow: rules(allow),
            deny: Vec::new(),
        }
    }

    /// crs-3j2z, B-390: a swapped consumer set decides the next login and the next flow.
    #[tokio::test]
    async fn swapping_the_consumers_changes_logins_and_rules_for_the_next_request() {
        // Made up at run time, so no password is a literal in the source (CodeQL).
        let (old, new, bobs) = (
            chisel_test_keys::password(),
            chisel_test_keys::password(),
            chisel_test_keys::password(),
        );
        let (offers, _fake, _a) = offering_with(consumers(&[(
            "ann",
            &old,
            &["@local -> 10.8.0.0/16:22/tcp"],
        )]));
        offers.set_consumers(HashMap::from([
            (
                "ann".to_owned(),
                entry(&new, &["@local -> 10.8.0.0/16:80/tcp"]),
            ),
            ("bob".to_owned(), entry(&bobs, &["@local -> 10.8.0.0/16"])),
        ]));
        assert_eq!(offers.authenticate(b"ann", old.as_bytes()), None);
        assert_eq!(
            offers.authenticate(b"ann", new.as_bytes()).as_deref(),
            Some("ann")
        );
        assert_eq!(
            offers.authenticate(b"bob", bobs.as_bytes()).as_deref(),
            Some("bob")
        );
        let opens = |dst: &'static str| {
            let offers = &offers;
            async move {
                offers
                    .open_as(Some("ann"), sock(dst), Proto::Tcp)
                    .await
                    .is_ok()
            }
        };
        assert!(!opens("10.8.0.9:22").await, "her old rule is gone");
        assert!(opens("10.8.0.9:80").await, "her new rule");
    }

    /// crs-3j2z, B-390: a consumer's live sessions end when it is removed or its password
    /// changes, and survive a change to anything else.
    #[tokio::test]
    async fn a_removed_or_re_passworded_consumer_is_revoked_and_the_others_are_not() {
        let (ann_pw, bob_pw, cy_pw, changed) = (
            chisel_test_keys::password(),
            chisel_test_keys::password(),
            chisel_test_keys::password(),
            chisel_test_keys::password(),
        );
        let (offers, _fake, _a) = offering_with(consumers(&[
            ("ann", &ann_pw, &["@local -> 10.8.0.0/16"]),
            ("bob", &bob_pw, &["@local -> 10.8.0.0/16"]),
            ("cy", &cy_pw, &["@local -> 10.8.0.0/16"]),
        ]));
        let (mut ann, mut bob, mut cy) = (
            Box::pin(offers.watch_consumer("ann")),
            Box::pin(offers.watch_consumer("bob")),
            Box::pin(offers.watch_consumer("cy")),
        );
        offers.set_consumers(HashMap::from([
            (
                "ann".to_owned(),
                entry(&changed, &["@local -> 10.8.0.0/16"]),
            ),
            (
                "cy".to_owned(),
                entry(&cy_pw, &["@local -> 10.8.0.0/16:22"]),
            ),
        ]));
        async fn ended(f: &mut (impl Future<Output = ()> + Unpin)) -> bool {
            tokio::time::timeout(Duration::from_millis(200), f)
                .await
                .is_ok()
        }
        assert!(ended(&mut ann).await, "a new password ends the session");
        assert!(ended(&mut bob).await, "a removed consumer's session ends");
        assert!(
            !ended(&mut cy).await,
            "a rules change leaves the session up"
        );
    }
}
