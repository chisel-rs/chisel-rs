//! The fleet admin's transport (decision 0015 §4, §11; crs-rdqf.6.2): [`FleetAdmin`] fills the
//! core's [`Describe`] and [`Admin`] seams over a real session's `admin@D` channel.
//!
//! Each call is one short conversation: dial the route the fleet file gives, check every hop's
//! host key against its pin in the SSH handshake (before the admin's key or any request is
//! sent), sign in by key, agree `admin` in `config`, open `admin@D`, send one request and read
//! one answer. A node reached `via` another is dialled through a `chisel` channel of the hop's
//! session, as a chain hop is (decision 0012): every hop authenticates and pins on its own, and
//! no hop the file does not pin is ever used. The answer is bounded in bytes and in JSON depth
//! before it is parsed, the whole call is bounded in time, and node-written text leaves here
//! cut and with the characters that drive a terminal or reorder text shown as `?`.
//!
//! The transport is extended mode only (it needs the extension domain) and is used only by the
//! admin side (`chisel admin`, crs-rdqf.6.4); a node serves `admin` only with `--extended
//! --admin` and a live grant for the key. Role symmetry (decision 0017 §3.8): the node may be a
//! server or an accepting client alike; a node with no address of its own, reached through the
//! session it holds (decision 0020), is not dialled by this client yet.

use std::sync::Arc;
use std::time::Duration;

use chisel_core::admin::{self, MAX_FRAME, Refusal, Request, read_frame_within, write_frame};
use chisel_core::extensions::{Negotiation, Offer, validate_domain};
use chisel_core::fleet::push::{Admin, Call, CallFuture, Failure};
use chisel_core::fleet::topology::{Describe, DescribeFuture, Route};
use chisel_core::log::{LogSink, Logger};
use russh::Channel;
use russh::keys::PrivateKey;
use serde_json::Value;

use crate::connect::{self, Options, Session, SessionError};
use crate::reload::Reloaded;
use crate::server_url::{ServerUrl, parse_server_url};

/// The deepest JSON an answer may nest; a deeper one is refused before it is parsed.
const MAX_DEPTH: usize = 32;

/// How long one call may take, dial to answer, unless [`FleetAdmin::timeout`] says otherwise.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The admin's client of a fleet's nodes: the bounded, pinned [`Describe`] and [`Admin`].
#[derive(Clone)]
pub struct FleetAdmin {
    /// The admin's login key; nodes grant `admin` to it (0015 §2).
    identity: Arc<PrivateKey>,
    /// The extension domain: the channel is `admin@<domain>`.
    domain: String,
    timeout: Duration,
    max_answer: usize,
    tls: Option<Arc<rustls::ClientConfig>>,
    log: Logger,
}

impl FleetAdmin {
    /// A client signing in with `identity`, on the extension `domain`; quiet, with a 30-second
    /// limit per call and answers of at most 1 MiB.
    pub fn new(identity: PrivateKey, domain: &str) -> Result<FleetAdmin, String> {
        validate_domain(domain)?;
        Ok(FleetAdmin {
            identity: Arc::new(identity),
            domain: domain.to_owned(),
            timeout: DEFAULT_TIMEOUT,
            max_answer: MAX_FRAME,
            tls: None,
            log: Logger::new("admin", false, Some(LogSink::new(|_| {}))),
        })
    }

    /// How long one call may take, from the dial to the answer.
    pub fn timeout(mut self, limit: Duration) -> FleetAdmin {
        self.timeout = limit;
        self
    }

    /// The largest answer read, in bytes; never more than one frame (1 MiB).
    pub fn max_answer(mut self, bytes: usize) -> FleetAdmin {
        self.max_answer = bytes.min(MAX_FRAME);
        self
    }

    /// The TLS settings for `https` and `wss` nodes; the system roots otherwise.
    pub fn tls(mut self, config: Arc<rustls::ClientConfig>) -> FleetAdmin {
        self.tls = Some(config);
        self
    }

    /// Where the sessions' log lines go; none by default.
    pub fn log(mut self, log: Logger) -> FleetAdmin {
        self.log = log;
        self
    }

    /// Sends `request` to the node at the end of `route`, within the time limit.
    async fn ask(self, route: Route, request: Request) -> Result<Value, Failure> {
        let limit = self.timeout;
        let answer = match tokio::time::timeout(limit, self.exchange(&route, &request)).await {
            Ok(answer) => answer,
            Err(_) => Err(Failure::Unreachable(format!("no answer within {limit:?}"))),
        };
        answer.map_err(|failure| shown(route.name(), failure))
    }

    /// Dials `route`, then asks its node.
    async fn exchange(&self, route: &Route, request: &Request) -> Result<Value, Failure> {
        let hops = hops(route)?;
        let identity = Reloaded::fixed("admin key", self.identity.clone(), self.log.clone());
        let tls = match hops.iter().any(|h| h.url.tls) {
            true => Some(Reloaded::fixed("TLS", self.tls_config()?, self.log.clone())),
            false => None,
        };
        let offers = Offers::new(&self.domain);
        let mut sessions: Vec<Session> = Vec::with_capacity(hops.len());
        let answer = self
            .through(&hops, &identity, tls.as_ref(), &offers, &mut sessions)
            .await;
        let answer = match answer {
            Ok(target) => self.request(target, &offers.target, request).await,
            Err(failure) => Err(failure),
        };
        for session in sessions.iter().rev() {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }
        answer
    }

    /// Signs in to every hop in turn, each next one through a `chisel` channel of the one before
    /// it, and gives back the target's session. The sessions stay in `sessions`.
    async fn through<'s>(
        &self,
        hops: &[Hop<'_>],
        identity: &Reloaded<PrivateKey>,
        tls: Option<&Reloaded<rustls::ClientConfig>>,
        offers: &Offers,
        sessions: &'s mut Vec<Session>,
    ) -> Result<&'s Session, Failure> {
        let mut carrier = None;
        for (i, hop) in hops.iter().enumerate() {
            let target = i + 1 == hops.len();
            let opts = Options {
                log: &self.log,
                identity: Some(identity),
                fingerprint: &hop.pin,
                tls: tls.filter(|_| hop.url.tls),
                extensions: Some(if target { &offers.target } else { &offers.hop }),
                ..Options::default()
            };
            let session = match carrier.take() {
                None => {
                    connect::bare_session(&hop.url, opts, connect::dial_tcp(&hop.url, opts)).await
                }
                Some(stream) => connect::bare_session(&hop.url, opts, async { Ok(stream) }).await,
            }
            .map_err(|e| signed_in(hop.name, e))?;
            sessions.push(session);
            let session = sessions.last().expect("just pushed");
            if let Some(next) = hops.get(i + 1) {
                let jump = connect::jump_remotes(&next.url);
                let offer = Offer::of(&offers.hop.capabilities);
                connect::send_config(session, &jump, Some((&offers.hop, &offer)), &self.log)
                    .await
                    .map_err(|e| Failure::Unreachable(format!("hop {}: {e}", hop.name)))?;
                let stream = session
                    .channel_open_custom("chisel", next.url.host_port.as_bytes())
                    .await
                    .map(Channel::into_stream)
                    .map_err(|e| {
                        Failure::Unreachable(format!(
                            "through hop {}: {}",
                            hop.name,
                            chisel_tunnel::open_error_text(&e)
                        ))
                    })?;
                carrier = Some(stream);
            }
        }
        Ok(sessions.last().expect("a route has its target"))
    }

    /// Agrees `admin` with the target, sends `request` on `admin@D` and reads its answer.
    async fn request(
        &self,
        target: &Session,
        negotiation: &Negotiation,
        request: &Request,
    ) -> Result<Value, Failure> {
        let offer = Offer::of(&negotiation.capabilities);
        let agreed = connect::send_config(target, &[], Some((negotiation, &offer)), &self.log)
            .await
            .map_err(|e| Failure::Unreachable(format!("config: {e}")))?;
        if agreed.version(admin::CAPABILITY.name).is_none() {
            return Err(Failure::Error(
                "the node did not agree admin for this key (no --extended --admin, no live \
                 admin grant for the key, or another extension domain)"
                    .into(),
            ));
        }
        let channel = format!("{}@{}", admin::CHANNEL, self.domain);
        let mut stream = target
            .channel_open_custom(channel.as_str(), &[])
            .await
            .map(Channel::into_stream)
            .map_err(|e| Failure::Unreachable(chisel_tunnel::open_error_text(&e)))?;
        let body = serde_json::to_vec(request).map_err(|e| Failure::Error(e.to_string()))?;
        write_frame(&mut stream, &body)
            .await
            .map_err(|e| Failure::Unreachable(format!("sending the request: {e}")))?;
        let answer = read_bounded(&mut stream, self.max_answer).await?;
        read_answer(request.id, &answer, self.max_answer)
    }

    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, Failure> {
        match &self.tls {
            Some(config) => Ok(config.clone()),
            None => crate::tls::client_config(crate::tls::TlsOptions::default(), &self.log)
                .map_err(Failure::Error),
        }
    }
}

impl Describe for FleetAdmin {
    fn describe(&self, route: &Route) -> DescribeFuture {
        let ask = self.clone().ask(route.clone(), request("describe"));
        Box::pin(async move { ask.await.map_err(|failure| failure.to_string()) })
    }
}

impl Admin for FleetAdmin {
    fn call(&self, route: &Route, call: Call) -> CallFuture {
        let request = match call {
            Call::ConfigGet => request("config.get"),
            Call::Plan { bundle } => Request {
                bundle: Some(bundle),
                ..request("plan")
            },
            Call::Apply {
                bundle,
                confirm_secs,
            } => Request {
                bundle: Some(bundle),
                confirm_secs,
                ..request("apply")
            },
            Call::Confirm => request("confirm"),
            Call::Rollback => request("rollback"),
            other => {
                let error = Failure::Error(format!("{other:?} is not a call this client sends"));
                return Box::pin(async move { Err(error) });
            }
        };
        Box::pin(self.clone().ask(route.clone(), request))
    }
}

/// The admin's key from the file at `path`: an unencrypted OpenSSH ed25519 key, private to
/// its owner, as a client's `--identity` (decision 0006 §3). It signs in to the nodes and signs
/// their bundles, so unlike `--identity` it is never taken inline, where the process list and
/// the shell's history would show it.
pub fn load_key(path: &str) -> Result<PrivateKey, String> {
    if path.trim_start().starts_with("-----BEGIN") {
        return Err("the admin key is read from a file, never given inline".into());
    }
    crate::identity::load(path).map(|key| (*key).clone())
}

/// What the admin offers: `identity` to a hop, so its key identity's remotes allow the jump;
/// `identity` and `admin` to the target.
struct Offers {
    hop: Negotiation,
    target: Negotiation,
}

impl Offers {
    fn new(domain: &str) -> Offers {
        let offer = |capabilities| Negotiation {
            capabilities,
            domain: Some(domain.to_owned()),
        };
        Offers {
            hop: offer(vec![chisel_core::identities::CAPABILITY]),
            target: offer(vec![chisel_core::identities::CAPABILITY, admin::CAPABILITY]),
        }
    }
}

/// One request of `op`. The id is always 1: each call is one fresh session, pinned, with one
/// channel and one request on it, so no other answer can be in flight, and `read_answer`
/// still checks the echo.
fn request(op: &str) -> Request {
    Request {
        id: 1,
        op: op.to_owned(),
        after: None,
        limit: None,
        bundle: None,
        confirm_secs: None,
    }
}

/// One node on a route, ready to dial.
struct Hop<'a> {
    name: &'a str,
    url: ServerUrl,
    /// The pin, in the form the handshake's check takes: padded base64.
    pin: String,
}

/// The hops of `route`, each with its url and pin. Every node after the first is dialled at its
/// url through the one before it, so each needs one.
fn hops(route: &Route) -> Result<Vec<Hop<'_>>, Failure> {
    route
        .hops()
        .iter()
        .map(|(name, entry)| {
            let url = entry.url.as_deref().ok_or_else(|| {
                Failure::Error(format!(
                    "{name} has no url: reaching a node through the session it holds \
                     (decision 0020) is not supported by this client yet"
                ))
            })?;
            let url = parse_server_url(url).map_err(|e| Failure::Error(format!("{name}: {e}")))?;
            let pin = entry
                .fingerprint
                .strip_prefix("SHA256:")
                .ok_or_else(|| Failure::Error(format!("{name}: a pin that is not SHA256")))?;
            Ok(Hop {
                name,
                url,
                pin: format!("{pin}="),
            })
        })
        .collect()
}

/// A sign-in to hop `name` that failed: a host key other than the pin (as the handshake's key
/// check says, never as a text says) is final, anything else is worth retrying.
fn signed_in(name: &str, error: SessionError) -> Failure {
    match error {
        SessionError::HostKey(text) => Failure::Error(format!(
            "{name}: the host key is not the pinned fingerprint; nothing was sent ({text})"
        )),
        SessionError::Other(text) => Failure::Unreachable(format!("{name}: {text}")),
    }
}

/// The answer's frame, at most `max` bytes: a longer one is refused at its length header, before
/// its body is read, and is final; a stream that fails or ends is unreachable.
async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    from: &mut R,
    max: usize,
) -> Result<Vec<u8>, Failure> {
    match read_frame_within(from, max).await {
        Ok(Some(body)) => Ok(body),
        Ok(None) => Err(Failure::Unreachable(
            "the node closed the channel unanswered".into(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err(Failure::Error(format!(
            "an answer over the {max} bytes this client reads: {e}"
        ))),
        Err(e) => Err(Failure::Unreachable(format!("reading the answer: {e}"))),
    }
}

/// Reads the node's answer to request `id`: at most `max` bytes and 32 levels deep (`MAX_DEPTH`),
/// both checked before it is parsed; it must echo `id` and say `ok` or `error`. The `ok` value
/// comes back as it is (the caller reads it strictly); a refusal's text is made safe to show.
pub fn read_answer(id: u64, body: &[u8], max: usize) -> Result<Value, Failure> {
    let malformed = |what: &str| Failure::Error(format!("a malformed answer: {what}"));
    if body.len() > max {
        return Err(Failure::Error(format!(
            "an answer of {} bytes, over the {max} bytes this client reads",
            body.len()
        )));
    }
    if !within_depth(body, MAX_DEPTH) {
        return Err(Failure::Error(format!(
            "an answer nested deeper than {MAX_DEPTH} levels"
        )));
    }
    let mut answer: Value = serde_json::from_slice(body).map_err(|e| malformed(&e.to_string()))?;
    if answer.get("id").and_then(Value::as_u64) != Some(id) {
        return Err(malformed("not the request's id"));
    }
    if let Some(ok) = answer.get_mut("ok") {
        return Ok(ok.take());
    }
    let refusal = answer
        .get_mut("error")
        .map(Value::take)
        .ok_or_else(|| malformed("neither ok nor error"))?;
    let refusal: Refusal =
        serde_json::from_value(refusal).map_err(|_| malformed("an error that is not a refusal"))?;
    Err(Failure::Refused(refusal).safe())
}

/// Whether the JSON text `body` nests at most `max` arrays and objects deep; brackets inside
/// strings are text. A scan of the bytes, so nothing is parsed first.
fn within_depth(body: &[u8], max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in body {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// `failure` with the node's name in front of an error, and its text made safe to show.
fn shown(name: &str, failure: Failure) -> Failure {
    match failure {
        Failure::Error(e) if !e.starts_with(name) => Failure::Error(format!("{name}: {e}")),
        other => other,
    }
    .safe()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_test_keys::TempFile;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn a_refused_host_key_is_final_whatever_its_wording() {
        let refused = SessionError::HostKey("ssh: some new wording".into());
        assert!(
            matches!(signed_in("gw", refused), Failure::Error(_)),
            "a mismatch is never retried"
        );
        let other = SessionError::Other("Invalid fingerprint, but not from the key check".into());
        assert!(
            matches!(signed_in("gw", other), Failure::Unreachable(_)),
            "only the key check says the key was refused"
        );
    }

    /// Whether `session` may open a channel of type `typ` with `data`.
    async fn opens(session: &Session, typ: &str, data: &[u8]) -> bool {
        session.channel_open_custom(typ, data).await.is_ok()
    }

    const DOMAIN: &str = "jlcodesource.github.io";

    /// A started admin node with an admin listener on loopback and `--socks5`, whose identities
    /// file gives `key` the identity `ops`, a reader that may tunnel anywhere.
    async fn listening_node(seed: &str, key: &PrivateKey) -> (chisel_server::Server, TempFile) {
        let ops = serde_json::json!({"ops": {
            "keys": [key.public_key().to_openssh().unwrap()],
            "remotes": ["*"],
            "admin": {"role": "reader"},
        }});
        let ids = TempFile::new("identities.json", &ops.to_string());
        let mut config = chisel_server::Config::default();
        config.key_seed = seed.into();
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = ids.path().to_owned();
        config.admin = true;
        config.socks5 = true;
        config.admin_listen = "127.0.0.1:0".into();
        let server = chisel_server::Server::new(config).unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        (server, ids)
    }

    /// A configured session of `server` at `addr`, signed in by `key` and agreeing `admin`.
    async fn admin_session(
        server: &chisel_server::Server,
        addr: std::net::SocketAddr,
        key: &PrivateKey,
    ) -> Session {
        let admin = FleetAdmin::new(key.clone(), DOMAIN).unwrap();
        let identity = Reloaded::fixed("admin key", admin.identity.clone(), admin.log.clone());
        let offers = Offers::new(DOMAIN);
        let url = parse_server_url(&format!("http://{addr}")).unwrap();
        let opts = Options {
            log: &admin.log,
            identity: Some(&identity),
            fingerprint: server.fingerprint(),
            extensions: Some(&offers.target),
            ..Options::default()
        };
        let Ok(session) = connect::bare_session(&url, opts, connect::dial_tcp(&url, opts)).await
        else {
            panic!("signs in at {addr}");
        };
        let offer = Offer::of(&offers.target.capabilities);
        let agreed =
            connect::send_config(&session, &[], Some((&offers.target, &offer)), &admin.log)
                .await
                .unwrap();
        assert!(agreed.version(admin::CAPABILITY.name).is_some(), "{addr}");
        session
    }

    /// crs-rdqf.9.5 (0015 §2): a session on the node's own admin listener agrees `admin` and
    /// opens `admin@D`, and nothing else: no tunnel and no SOCKS session, where the same key on
    /// the main listener gets both.
    #[tokio::test]
    async fn a_session_on_the_admin_listener_opens_admin_and_no_tunnel_or_socks() {
        let key = chisel_test_keys::ed25519();
        let (server, _ids) = listening_node("admin-listen-channels", &key).await;
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target.local_addr().unwrap().to_string();
        let admin_channel = format!("{}@{DOMAIN}", admin::CHANNEL);
        let main = server.local_addr().unwrap();
        let own = server.admin_local_addr().unwrap();
        for (addr, admin_only) in [(main, false), (own, true)] {
            let session = admin_session(&server, addr, &key).await;
            let tunnel = opens(&session, "chisel", target.as_bytes()).await;
            let socks = opens(&session, "chisel", b"socks").await;
            let admin = opens(&session, &admin_channel, &[]).await;
            let got = (tunnel, socks, admin);
            match admin_only {
                false => assert_eq!(got, (true, true, true), "main listener"),
                true => assert_eq!(got, (false, false, true), "admin listener"),
            }
        }
        server.close();
    }

    /// One numbering for every listener of a node: two sessions at once, one on each, are
    /// listed apart, and ending one leaves the other listed (and audited) as itself.
    #[tokio::test]
    async fn sessions_on_both_listeners_are_numbered_apart() {
        let key = chisel_test_keys::ed25519();
        let (server, _ids) = listening_node("admin-listen-ids", &key).await;
        let main = admin_session(&server, server.local_addr().unwrap(), &key).await;
        let own = admin_session(&server, server.admin_local_addr().unwrap(), &key).await;
        let mut ids: Vec<u64> = server.sessions().iter().map(|s| s.id).collect();
        ids.sort_unstable();
        assert_eq!(ids.len(), 2, "both listed: {ids:?}");
        assert_ne!(ids[0], ids[1]);
        let _ = own
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        let mut left = Vec::new();
        for _ in 0..50 {
            left = server.sessions();
            if left.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(left.len(), 1, "the main session is still listed");
        assert_eq!(
            left[0].id, ids[0],
            "the first session, the main one, is left"
        );
        drop(main);
        server.close();
    }

    #[tokio::test]
    async fn an_answer_over_the_cap_is_refused_at_its_length_header() {
        let (mut node, mut admin) = tokio::io::duplex(64);
        // The header only: a reader that waited for the body would never finish.
        node.write_all(&2048u32.to_be_bytes()).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), read_bounded(&mut admin, 1024))
            .await
            .expect("refused without waiting for the body");
        match read {
            Err(Failure::Error(text)) => assert!(text.contains("bytes"), "{text}"),
            other => panic!("{other:?}"),
        }
        let (mut node, mut admin) = tokio::io::duplex(64);
        node.write_all(&2u32.to_be_bytes()).await.unwrap();
        node.write_all(b"{}").await.unwrap();
        assert_eq!(read_bounded(&mut admin, 1024).await.unwrap(), b"{}");
        drop(node);
        assert!(matches!(
            read_bounded(&mut admin, 1024).await,
            Err(Failure::Unreachable(_))
        ));
    }
}
