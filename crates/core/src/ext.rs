//! The shared types of the extension API (decision 0016 §2, §4), behind the `ext` feature.
//! Experimental: re-exported as `chisel_rs::ext`; use them from there.
//!
//! These are plain data: no registration, negotiation or traffic yet (later steps). The
//! constructors the core calls are `#[doc(hidden)]`, so embedders only read values.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

mod audit;
mod counters;
mod host;
mod lifecycle;
pub mod policy;
mod sections;
use crate::extensions::is_identifier;
use audit::Auditor;
pub use audit::{AuditEvent, AuditOutcome, AuditSink};
#[doc(hidden)]
pub use audit::{AuditWriter, ExtAudit};
pub(crate) use counters::report as counter_report;
pub use counters::{Counter, Counters};
#[doc(hidden)]
pub use host::{Admitted, Dialing, Host, Link, Session, Who};
use lifecycle::Cancel;
pub use lifecycle::{Breaker, ExtensionInfo, OnDisable, contain};
use sections::Sections;
pub use sections::{ExtPolicy, Globals, PolicyHandle, PolicyStore, Staged};

/// Bumped on every breaking change of the extension API (0016 §2). Independent of the
/// capability versions an extension negotiates on the wire.
pub const API_LEVEL: u32 = 2;

/// The most bytes of a request or channel-open payload the core hands an extension (0016 §5);
/// an extension may lower it for itself, never raise it.
pub const MAX_PAYLOAD: usize = 64 * 1024;

/// The most channels one session may hold for one extension (0016 §5); lowerable likewise.
pub const MAX_CHANNELS: usize = 8;

/// The most requests one session may have unanswered for one extension (0016 §5).
const MAX_REQUESTS: usize = 4;

/// The future of a trait method: boxed, because the traits are used as `dyn` objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a session authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthMethod {
    /// A public key.
    Key,
    /// A password.
    Password,
    /// A client certificate alone (decision 0006 §11.2): no key was used. A certificate that
    /// was one of two factors leaves the method `Key`; see [`Principal::certificate_fingerprint`].
    Certificate,
}

/// Who authenticated: a snapshot, never a cached permission (0006 §8). Holds no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Principal {
    identity: String,
    fingerprint: String,
    algorithm: String,
    auth: AuthMethod,
    certificate: Option<String>,
    has_remotes: bool,
    has_vpn: bool,
    has_mappings: bool,
}

impl Principal {
    #[doc(hidden)]
    pub fn new(
        identity: impl Into<String>,
        fingerprint: impl Into<String>,
        algorithm: impl Into<String>,
        auth: AuthMethod,
    ) -> Principal {
        Principal {
            identity: identity.into(),
            fingerprint: fingerprint.into(),
            algorithm: algorithm.into(),
            auth,
            certificate: None,
            has_remotes: false,
            has_vpn: false,
            has_mappings: false,
        }
    }

    /// An identity that signed in by its client certificate alone.
    #[doc(hidden)]
    pub fn certificate(identity: impl Into<String>, fingerprint: impl Into<String>) -> Principal {
        let fingerprint = fingerprint.into();
        Principal::new(
            identity,
            fingerprint.clone(),
            "x509",
            AuthMethod::Certificate,
        )
        .with_certificate(fingerprint)
    }

    /// The session's client certificate also bound the identity (a second factor).
    #[doc(hidden)]
    #[must_use]
    pub fn with_certificate(mut self, fingerprint: impl Into<String>) -> Principal {
        self.certificate = Some(fingerprint.into());
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_grants(mut self, remotes: bool, vpn: bool, mappings: bool) -> Principal {
        (self.has_remotes, self.has_vpn, self.has_mappings) = (remotes, vpn, mappings);
        self
    }

    /// The identity's name.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The public key fingerprint, `SHA256:…`; for a [`AuthMethod::Certificate`] login, the
    /// certificate's.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The key algorithm, such as `ssh-ed25519`; `x509` for a [`AuthMethod::Certificate`] login.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// How the session authenticated.
    pub fn auth_method(&self) -> AuthMethod {
        self.auth
    }

    /// The `SHA256:…` fingerprint of the client certificate that bound this identity (decision
    /// 0006 §11.2), whether it signed in alone or as one of two factors; `None` if no
    /// certificate bound it.
    pub fn certificate_fingerprint(&self) -> Option<&str> {
        self.certificate.as_deref()
    }

    /// The identity may ask for port-forwarding remotes.
    pub fn has_remotes(&self) -> bool {
        self.has_remotes
    }

    /// The identity has a `vpn` grant.
    pub fn has_vpn(&self) -> bool {
        self.has_vpn
    }

    /// The identity has a `mappings` grant.
    pub fn has_mappings(&self) -> bool {
        self.has_mappings
    }
}

/// Which end of the SSH session this node is (decision 0017 §2): the dialer offers, the
/// acceptor answers. Everything after negotiation is the same on both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// Opened the connection: a chisel client.
    Dialer,
    /// Accepted it: a chisel server.
    Acceptor,
}

/// What this node saw of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionFacts {
    peer: Option<SocketAddr>,
    version: u32,
    post_quantum: bool,
    mtls_identity: Option<String>,
}

impl SessionFacts {
    #[doc(hidden)]
    pub fn new(peer: Option<SocketAddr>, version: u32) -> SessionFacts {
        SessionFacts {
            peer,
            version,
            post_quantum: false,
            mtls_identity: None,
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_post_quantum(mut self, post_quantum: bool) -> SessionFacts {
        self.post_quantum = post_quantum;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_mtls_identity(mut self, identity: impl Into<String>) -> SessionFacts {
        self.mtls_identity = Some(identity.into());
        self
    }

    /// The peer address as this node sees it; `None` on a dialer.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// The version of the extension agreed for this session.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The key exchange was the post-quantum hybrid.
    pub fn post_quantum(&self) -> bool {
        self.post_quantum
    }

    /// The identity string of a verified mTLS client certificate, if one was presented.
    pub fn mtls_identity(&self) -> Option<&str> {
        self.mtls_identity.as_deref()
    }
}

/// An extension's failure to start or to run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The settings or registration are invalid.
    Config(String),
    /// The extension failed.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(m) => write!(f, "invalid extension configuration: {m}"),
            Error::Failed(m) => write!(f, "extension failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Why a request was refused: a stable code, as 0011's errors have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalCode {
    Denied,
    Invalid,
    Limit,
    Unavailable,
    Internal,
}

/// `text` without control characters, cut to `max` bytes at a character boundary: what the
/// core lets an extension put in front of a peer or into a log.
fn clean(text: &str, max: usize) -> String {
    let mut clean = String::new();
    for c in text.chars().filter(|c| !c.is_control()) {
        if clean.len() + c.len_utf8() > max {
            break;
        }
        clean.push(c);
    }
    clean
}

/// The most bytes of a refusal's message that reach the peer.
const PEER_MESSAGE_MAX: usize = 200;

/// A refused request. The peer message goes to the peer; the detail only to the log. Neither
/// may quote a secret or another identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    code: RefusalCode,
    peer_message: String,
    detail: Option<String>,
}

impl Refusal {
    /// A refusal; the message is stripped of control characters and cut to 200 bytes.
    pub fn new(code: RefusalCode, peer_message: impl AsRef<str>) -> Refusal {
        Refusal {
            code,
            peer_message: clean(peer_message.as_ref(), PEER_MESSAGE_MAX),
            detail: None,
        }
    }

    /// A detailed message for the log only.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Refusal {
        self.detail = Some(detail.into());
        self
    }

    pub fn code(&self) -> RefusalCode {
        self.code
    }

    /// The message the peer receives.
    pub fn peer_message(&self) -> &str {
        &self.peer_message
    }

    /// The message for the log only.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.peer_message)
    }
}

impl std::error::Error for Refusal {}

/// The payload of a successful global request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    payload: Vec<u8>,
}

impl Reply {
    pub fn new(payload: Vec<u8>) -> Reply {
        Reply { payload }
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

/// What an extension agrees on the wire: its name, the versions it implements, and the local
/// names of the SSH requests and channel types it owns (0016 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    name: String,
    versions: Vec<u32>,
    wire_names: Vec<String>,
    max_payload: usize,
    max_channels: usize,
}

impl Capability {
    /// A capability with no wire names of its own.
    pub fn new(name: &str, versions: &[u32]) -> Capability {
        Capability {
            name: name.to_owned(),
            versions: versions.to_vec(),
            wire_names: Vec::new(),
            max_payload: MAX_PAYLOAD,
            max_channels: MAX_CHANNELS,
        }
    }

    /// The local names of its requests and channels; the core composes `<local>@<domain>`.
    #[must_use]
    pub fn with_wire_names<I, S>(mut self, names: I) -> Capability
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.wire_names = names.into_iter().map(Into::into).collect();
        self
    }

    /// Lower the payload cap for this extension, to `bytes` at most [`MAX_PAYLOAD`].
    #[must_use]
    pub fn with_max_payload(mut self, bytes: usize) -> Capability {
        self.max_payload = bytes.min(MAX_PAYLOAD);
        self
    }

    /// Lower the channels one session may hold, to `n` at most [`MAX_CHANNELS`].
    #[must_use]
    pub fn with_max_channels(mut self, n: usize) -> Capability {
        self.max_channels = n.min(MAX_CHANNELS);
        self
    }

    /// The most payload bytes of a request or channel open this extension is given.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// The most channels a session may hold for this extension.
    pub fn max_channels(&self) -> usize {
        self.max_channels
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn versions(&self) -> &[u32] {
        &self.versions
    }

    pub fn wire_names(&self) -> &[String] {
        &self.wire_names
    }
}

/// What an extension answers when a session offers its capability (0016 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// Agree `version`, with optional data for the answer's `Data` (0006 §6).
    Accept {
        version: u32,
        data: Option<serde_json::Value>,
    },
    /// Leave the capability out of the answer; the reason goes to the log (0005 §3).
    Decline(String),
}

impl Decision {
    /// Agree `version`.
    pub fn accept(version: u32) -> Decision {
        Decision::Accept {
            version,
            data: None,
        }
    }

    /// With `data` in the answer; no effect on a decline.
    #[must_use]
    pub fn with_data(self, data: serde_json::Value) -> Decision {
        match self {
            Decision::Accept { version, .. } => Decision::Accept {
                version,
                data: Some(data),
            },
            declined => declined,
        }
    }

    /// Decline, for `reason`.
    pub fn decline(reason: impl Into<String>) -> Decision {
        Decision::Decline(reason.into())
    }
}

/// The identity fields the core owns: no extension may take one for a section.
const BUILT_IN_FIELDS: [&str; 4] = ["keys", "remotes", "mappings", "vpn"];

/// The keys of an identity's `vpn` object that the core owns.
const VPN_KEYS: [&str; 8] = [
    "allow", "offer", "reach", "deny", "address4", "address6", "dns", "l3",
];

/// One of an extension's own command-line flags (decision 0016 §8, amendment A13): `chisel
/// server` and `chisel client` offer it as `--<capability>-<name>`, valid with `--extended`
/// and the extension enabled. Its value reaches [`Extension::init`] as the settings object's
/// key `name`, over the settings file's: text as a string, a switch as `true`, a list as an
/// array of strings.
///
/// A flag that takes a secret is marked [`secret`](Flag::secret): its value is never shown in
/// an error, the command line warns about it (`ps` shows it to every user of the machine), and
/// it can be set from the environment instead, as `CHISEL_EXT_<CAPABILITY>_<NAME>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    name: &'static str,
    help: &'static str,
    kind: FlagKind,
    secret: bool,
}

/// What a [`Flag`] takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlagKind {
    /// One value: the settings key holds a string.
    Text,
    /// No value: given, the settings key holds `true`.
    Switch,
    /// One value each time it is given: the settings key holds an array of strings.
    List,
}

impl Flag {
    fn new(name: &'static str, help: &'static str, kind: FlagKind) -> Flag {
        Flag {
            name,
            help,
            kind,
            secret: false,
        }
    }

    /// A flag that takes one value. `name` is a short lowercase identifier.
    pub fn text(name: &'static str, help: &'static str) -> Flag {
        Flag::new(name, help, FlagKind::Text)
    }

    /// A flag that takes no value: it turns its setting on.
    pub fn switch(name: &'static str, help: &'static str) -> Flag {
        Flag::new(name, help, FlagKind::Switch)
    }

    /// A flag that may be given many times, one value each time.
    pub fn list(name: &'static str, help: &'static str) -> Flag {
        Flag::new(name, help, FlagKind::List)
    }

    /// This flag takes a secret (see [`Flag`]).
    #[must_use]
    pub fn secret(mut self) -> Flag {
        self.secret = true;
        self
    }

    /// The name after the capability's: `taps` of `--vpn-l2-taps`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The help line.
    pub fn help(&self) -> &'static str {
        self.help
    }

    /// What it takes.
    pub fn kind(&self) -> FlagKind {
        self.kind
    }

    /// Whether it takes a secret.
    pub fn is_secret(&self) -> bool {
        self.secret
    }
}

/// Where an extension's section sits in an identity (0016 §6): `["vpn", "l2"]` is a sub-key of
/// the `vpn` object, the one built-in that reserves slots for extensions; `["<name>"]` is an
/// identity-level field named after the extension's capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSpec {
    path: Vec<String>,
}

impl SectionSpec {
    /// A section at `path`. Registration checks it (0016 §3): a path of another shape is a start
    /// error, not a panic here.
    pub fn new(path: &[&str]) -> SectionSpec {
        SectionSpec {
            path: path.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    /// The path, outermost key first.
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// Whether this is a legal place for a section of the extension `capability`.
    pub(super) fn check(&self, capability: &str) -> Result<(), String> {
        let shown = self.to_string();
        match self.path.as_slice() {
            [name] if name != capability => Err(format!(
                "section \"{shown}\" must be named after the extension"
            )),
            [name] if BUILT_IN_FIELDS.contains(&name.as_str()) => {
                Err(format!("section \"{shown}\" is a built-in identity field"))
            }
            [_] => Ok(()),
            [parent, _] if parent != "vpn" => {
                Err(format!("section \"{shown}\": only vpn has extension slots"))
            }
            [_, key] if VPN_KEYS.contains(&key.as_str()) => Err(format!(
                "section \"{shown}\": \"{key}\" is a built-in key of vpn"
            )),
            [_, key] if !is_identifier(key) => {
                Err(format!("section \"{shown}\": \"{key}\" is not a valid key"))
            }
            [_, _] => Ok(()),
            _ => Err(format!(
                "section \"{shown}\": a section path has one or two parts"
            )),
        }
    }

    /// Take this section out of an identity's object, if it is there. A `vpn` object that held
    /// nothing else goes with it: it is then no VPN grant, not an empty one.
    fn take(&self, entry: &mut Map<String, Value>) -> Option<Value> {
        match self.path.as_slice() {
            [name] => entry.remove(name),
            [parent, key] => {
                let object = entry.get_mut(parent)?.as_object_mut()?;
                let raw = object.remove(key)?;
                if object.is_empty() {
                    entry.remove(parent);
                }
                Some(raw)
            }
            _ => None,
        }
    }
}

impl fmt::Display for SectionSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path.join("."))
    }
}

/// A section as the extension validated it: its own type, behind a cheap handle. The core
/// stores it and never looks inside.
#[derive(Clone)]
pub struct Section(Arc<dyn Any + Send + Sync>);

impl Section {
    /// Wrap the extension's validated `value`.
    pub fn new<T: Send + Sync + 'static>(value: T) -> Section {
        Section(Arc::new(value))
    }

    fn downcast<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.0.clone().downcast::<T>().ok()
    }
}

impl fmt::Debug for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Section")
    }
}

/// What an extension is shown of the policy: its own sections of one load, and that load's
/// generation (0016 §6.5, §6.6). Handed to `validate_all` before a reload publishes, and to
/// `policy_changed` after.
#[derive(Debug, Clone)]
pub struct PolicyView {
    sections: Arc<Sections>,
    global: Arc<crate::policy::Lists>,
    globals: Arc<Globals>,
    extension: Arc<str>,
    generation: u64,
}

impl PolicyView {
    /// Decide `flow` for `grant` against the global lists of this view (0016 §7): the shared
    /// order of 0013 §10, which an extension can tighten but not loosen.
    pub fn evaluate(
        &self,
        grant: &policy::Lists,
        flow: &policy::Flow<'_>,
    ) -> Result<(), policy::Denial> {
        policy::evaluate_against(grant, &self.global, flow)
    }

    /// The load's generation: it grows with every successful reload.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// `identity`'s section of this extension, if it has one of type `T`.
    pub fn section_of<T: Send + Sync + 'static>(&self, identity: &str) -> Option<Arc<T>> {
        self.sections.of(&self.extension, identity)
    }

    /// Every identity's section of type `T` of this extension, in identity-name order.
    pub fn sections<T: Send + Sync + 'static>(&self) -> Vec<(String, Arc<T>)> {
        self.sections.all(&self.extension)
    }

    /// This extension's global section, from the policy file's `"ext"` object, if it has one of
    /// type `T` (0016 §6). Published with the global lists of the same load.
    pub fn global_section<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.globals.of(&self.extension)
    }
}

/// One session, as an extension sees it: a cheap handle, cloned per call (0016 §4).
#[derive(Debug, Clone)]
pub struct SessionCtx {
    id: u32,
    principal: Option<Principal>,
    facts: Arc<SessionFacts>,
    role: Role,
    offer_data: Option<Arc<Value>>,
    outbound: Option<Arc<std::panic::AssertUnwindSafe<host::Outbound>>>,
    policy: Option<PolicyHandle>,
    auditor: Option<Auditor>,
    counters: Option<Arc<Counters>>,
    cancel: Option<Cancel>,
}

impl SessionCtx {
    #[doc(hidden)]
    pub fn new(id: u32, principal: Option<Principal>, facts: SessionFacts) -> SessionCtx {
        SessionCtx {
            id,
            principal,
            facts: Arc::new(facts),
            role: Role::Acceptor,
            offer_data: None,
            outbound: None,
            policy: None,
            auditor: None,
            counters: None,
            cancel: None,
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_role(mut self, role: Role) -> SessionCtx {
        self.role = role;
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_offer_data(mut self, data: Option<Value>) -> SessionCtx {
        self.offer_data = data.map(Arc::new);
        self
    }

    fn with_outbound(mut self, outbound: host::Outbound) -> SessionCtx {
        self.outbound = Some(Arc::new(std::panic::AssertUnwindSafe(outbound)));
        self
    }

    /// Which end of the session this node is.
    pub fn role(&self) -> Role {
        self.role
    }

    /// On an acceptor, the data the dialer offered the capability with
    /// ([`Extension::offer`]); `None` on a dialer, or when it sent none.
    pub fn offer_data(&self) -> Option<&Value> {
        self.offer_data.as_deref()
    }

    /// Send the peer a request of one of this extension's own names (`local`, as declared),
    /// and wait for its reply. Refused for a name it did not declare, a payload over the cap,
    /// more than four unanswered ones, a session that did not agree it or is over, and what
    /// the peer refuses. Before the capability is agreed it waits for that.
    ///
    /// A handler must not await it for its own session's request (replies follow request
    /// order, so it would wait for itself): spawn a task, or use a channel.
    pub async fn request(&self, local: &str, payload: &[u8]) -> Result<Reply, Refusal> {
        match &self.outbound {
            Some(outbound) => outbound.request(local, payload).await,
            None => Err(host::unavailable("no session")),
        }
    }

    /// Open a channel of one of this extension's own types to the peer. Dropping it closes
    /// it; the limits are those of channels the peer opens.
    pub async fn open_channel(&self, local: &str, payload: &[u8]) -> Result<ExtChannel, Refusal> {
        match &self.outbound {
            Some(outbound) => outbound.open_channel(local, payload).await,
            None => Err(host::unavailable("no session")),
        }
    }

    /// Close this session, for `reason` (0016 §6.7): for a grant that changed or vanished for
    /// a live principal, typically from [`Extension::policy_changed`]. The core logs it, writes
    /// a `close-session` audit line with the session's identity, and closes the SSH session;
    /// the extension then sees `cancelled()` and `session_closed` as for any close.
    ///
    /// Only an extension the session agreed may close it, and only while its part runs:
    /// refused (`Unavailable`) before agreement, once the part is over or the extension is
    /// disabled, and for a context with no session. `reason` is stripped of control
    /// characters and cut, like an audit detail. A second call succeeds and closes nothing more.
    ///
    /// On a dialer this is a close like any other, so the client reconnects after its backoff
    /// (which resets only once a session has stayed up). To stay down, decline the next offer,
    /// or the embedder calls `disable_extension` or closes the client.
    pub fn close_session(&self, reason: &str) -> Result<(), Refusal> {
        let outbound = self
            .outbound
            .as_ref()
            .ok_or_else(|| host::unavailable("no session"))?;
        let event = AuditEvent::new("close-session", AuditOutcome::Ok).with_detail(reason);
        outbound.close_session(event.detail().unwrap_or_default())?;
        self.audit(event);
        Ok(())
    }

    /// Cancel the context when `session` or `disabled` turns true.
    #[doc(hidden)]
    #[must_use]
    pub fn with_cancel(
        mut self,
        session: tokio::sync::watch::Receiver<bool>,
        disabled: tokio::sync::watch::Receiver<bool>,
    ) -> SessionCtx {
        self.cancel = Some(Cancel::new(session, disabled));
        self
    }

    /// Completes when the session ends or the extension is disabled (0016 §5): release what
    /// the session holds. The core drops a handler still running after the grace period.
    /// Without a host it never completes. Owns its data, so it may be moved into a task.
    pub fn cancelled(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        let cancel = self.cancel.clone();
        async move {
            match cancel {
                Some(cancel) => cancel.wait().await,
                None => std::future::pending().await,
            }
        }
    }

    /// Read sections through `policy`: where the loader publishes this extension's.
    #[doc(hidden)]
    #[must_use]
    pub fn with_policy(mut self, policy: PolicyHandle) -> SessionCtx {
        self.policy = Some(policy);
        self
    }

    /// Write audit events through `sink`, as the extension `extension`.
    #[doc(hidden)]
    #[must_use]
    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>, extension: &str) -> SessionCtx {
        self.auditor = Some(Auditor {
            sink,
            extension: extension.into(),
        });
        self
    }

    /// Record `event` in the audit log (0016 §7). The core fills in the session, the identity,
    /// its fingerprint and the extension's name.
    pub fn audit(&self, event: AuditEvent) {
        if let Some(auditor) = &self.auditor {
            auditor
                .sink
                .record(self.id, self.principal.as_ref(), &auditor.extension, &event);
        }
    }

    /// Count in `counters`, the extension's own.
    #[doc(hidden)]
    #[must_use]
    pub fn with_counters(mut self, counters: Arc<Counters>) -> SessionCtx {
        self.counters = Some(counters);
        self
    }

    /// The extension's counter `name` (lowercase letters, digits and `-`), shared by its
    /// sessions and shown with the process stats (0016 §7). Without a host, or past 32
    /// names, one that reports nothing.
    pub fn counter(&self, name: &str) -> Counter {
        match &self.counters {
            Some(counters) => counters.counter(name),
            None => Counter::default(),
        }
    }

    /// The session number of the log lines, `session#N`.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Who authenticated by key; `None` for a password session.
    pub fn principal(&self) -> Option<&Principal> {
        self.principal.as_ref()
    }

    /// What the server saw of the session.
    pub fn facts(&self) -> &SessionFacts {
        &self.facts
    }

    /// This extension's section of the session's principal, from the live policy; `None` is no
    /// grant (deny by default, 0006 §8). A password session has no principal and so no section.
    pub fn section<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.section_of(self.principal.as_ref()?.identity())
    }

    /// This extension's section of another identity, for an extension that must look at several
    /// (an address pool, say). Only its own sections, and never keys (0016 §6).
    pub fn section_of<T: Send + Sync + 'static>(&self, identity: &str) -> Option<Arc<T>> {
        self.policy
            .as_ref()?
            .section_of(self.principal.as_ref(), identity)
    }

    /// The live policy: this extension's sections and the global lists, as of now. Take it
    /// again after [`Self::generation`] moves. Without an identities file it is empty.
    pub fn policy(&self) -> PolicyView {
        match &self.policy {
            Some(handle) => handle.view(),
            None => Arc::new(PolicyStore::default()).handle("").view(),
        }
    }

    /// How many policy loads have been published: it moves with every successful reload, so an
    /// extension holding live state compares it with one relaxed load and re-reads its section
    /// only when it changed. 0 before the first load, or without an identities file.
    pub fn generation(&self) -> u64 {
        self.policy.as_ref().map_or(0, PolicyHandle::generation)
    }
}

/// What an [`ExtChannel`] wraps: any duplex byte stream.
trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

/// An extension's channel: a byte stream. A write completes only when SSH has window for it,
/// so a slow reader makes the peer wait; there is no queue in the core (0016 §5). Dropping it
/// closes the channel.
pub struct ExtChannel {
    io: Box<dyn Duplex>,
    /// The places a channel we opened holds under the limits, given back when it is dropped.
    held: Option<Box<dyn Any + Send>>,
}

impl ExtChannel {
    #[doc(hidden)]
    pub fn new<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(stream: S) -> ExtChannel {
        ExtChannel {
            io: Box::new(stream),
            held: None,
        }
    }

    fn holding(mut self, held: impl Any + Send) -> ExtChannel {
        self.held = Some(Box::new(held));
        self
    }

    /// Read and write halves, to use from two tasks.
    pub fn split(self) -> (ReadHalf<ExtChannel>, WriteHalf<ExtChannel>) {
        tokio::io::split(self)
    }
}

impl fmt::Debug for ExtChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtChannel")
    }
}

impl AsyncRead for ExtChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for ExtChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

/// An extension, for either role (0016 §3). Registered with `server::Config::extensions` or
/// `client::Config::extensions` and run only if also named in `enabled_extensions`. Everything after `init` has a default,
/// so later steps of the API add methods without breaking an extension (0016 §2).
pub trait Extension: Send + Sync + 'static {
    /// The capability: name, versions implemented, local wire names.
    fn capability(&self) -> Capability;

    /// The API level this extension was written against; the library refuses another.
    fn api_level(&self) -> u32 {
        API_LEVEL
    }

    /// Other capabilities that must also be available, such as `identity`.
    fn requires(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Called once at `Server::new` if the extension is enabled, with its settings object
    /// (`{}` when none were given). An error refuses the start.
    fn init(&self, settings: &serde_json::Value) -> Result<(), Error>;

    /// Its own command-line flags (amendment A13), each `--<capability>-<name>` on `chisel
    /// server` and `chisel client`; a value given reaches [`init`](Extension::init) in the
    /// settings object. The default declares none.
    fn flags(&self) -> Vec<Flag> {
        Vec::new()
    }

    /// Called per session when its client offered this capability and shares a version with
    /// it, after authentication: agree one of `offered` (the versions both sides implement,
    /// never empty) with optional answer data, or decline with a reason (0016 §3). Past the
    /// request deadline it is a decline. The default agrees the highest.
    fn accept<'a>(&'a self, ctx: &'a SessionCtx, offered: &'a [u32]) -> BoxFuture<'a, Decision> {
        let _ = ctx;
        Box::pin(async move {
            match offered.iter().max() {
                Some(v) => Decision::accept(*v),
                None => Decision::decline("no common version"),
            }
        })
    }

    /// The places in an identity where this extension keeps a policy section (0016 §6). Checked
    /// at registration; a section of an extension that is not enabled fails the identities
    /// load, as one nobody registered does.
    fn sections(&self) -> Vec<SectionSpec> {
        Vec::new()
    }

    /// Validate `identity`'s raw JSON at `section` into the extension's own type, wrapped in a
    /// [`Section`]. An `Err` fails the whole load or reload and is logged with the extension's
    /// name. Called only for a key identity, and only for a section it declared.
    fn parse_section(
        &self,
        identity: &str,
        section: &SectionSpec,
        raw: &serde_json::Value,
    ) -> Result<Section, String> {
        let _ = (identity, raw);
        Err(format!("section {section} is not supported"))
    }

    /// Validate this extension's entry in the global policy file's `"ext"` object
    /// (`"ext": {"<capability>": raw}`, 0016 §6) into its own type, read back with
    /// [`PolicyView::global_section`]. An `Err` fails the load or reload like `parse_section`.
    /// By default an extension takes none, so an entry for it fails the load: a grant is never
    /// silently ignored.
    fn parse_global(&self, raw: &serde_json::Value) -> Result<Section, String> {
        let _ = raw;
        Err("the extension takes no global section".into())
    }

    /// A check across every identity's sections, after each parsed (such as: no two identities
    /// share a static address). An `Err` fails the load or reload like `parse_section`.
    fn validate_all(&self, view: &PolicyView) -> Result<(), String> {
        let _ = view;
        Ok(())
    }

    /// Called after a load or reload of the identities has been published, only for an
    /// extension that declares sections or has a global section (now or before the load). A
    /// section that changed or vanished for a live principal is the extension's to act on,
    /// with [`SessionCtx::close_session`] where the session must go.
    fn policy_changed(&self, view: &PolicyView) {
        let _ = view;
    }

    /// What happens to this extension's sessions when it is disabled; read once at
    /// `Server::new`.
    fn on_disable(&self) -> OnDisable {
        OnDisable::CloseSession
    }

    /// The session ended, or the extension was disabled: release everything the session held.
    /// Called once per session that agreed the extension, after its handlers have returned.
    fn session_closed(&self, ctx: &SessionCtx) {
        let _ = ctx;
    }

    /// A global request `<local>@<domain>`, only for the local names this extension declared
    /// and only in a session that agreed it. Awaited in order; past the request deadline the
    /// Negotiation, dialer: extra data for this session's offer.
    fn offer(&self, ctx: &SessionCtx) -> Option<Value> {
        let _ = ctx;
        None
    }

    /// Negotiation, dialer: called once with the agreed version (in `ctx.facts()`) and the
    /// acceptor's answer data. It runs beside the session, until it returns or the session
    /// ends.
    fn on_negotiated<'a>(
        &'a self,
        ctx: &'a SessionCtx,
        data: Option<&'a Value>,
    ) -> BoxFuture<'a, ()> {
        let _ = (ctx, data);
        Box::pin(async {})
    }

    /// reply is a failure. The default refuses.
    fn on_request<'a>(
        &'a self,
        ctx: &'a SessionCtx,
        local: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<Reply, Refusal>> {
        let _ = (ctx, local, payload);
        Box::pin(async { Err(Refusal::new(RefusalCode::Unavailable, "not supported")) })
    }

    /// A channel of a declared type, already confirmed; the extension owns it until this
    /// returns (the channel then closes). An `Err` is logged: the open cannot be refused any
    /// more (amendment A3). The default closes it.
    fn on_channel<'a>(
        &'a self,
        ctx: &'a SessionCtx,
        local: &'a str,
        payload: &'a [u8],
        channel: ExtChannel,
    ) -> BoxFuture<'a, Result<(), Refusal>> {
        let _ = (ctx, local, payload, channel);
        Box::pin(async { Err(Refusal::new(RefusalCode::Unavailable, "not supported")) })
    }
}

/// `cap` as the negotiation lists it (`extensions::Capability` holds `'static` names). The
/// names are interned, so a process that builds many servers leaks each distinct capability
/// once, not once per server.
#[doc(hidden)]
pub fn negotiation_capability(cap: &Capability) -> crate::extensions::Capability {
    type Interned = (&'static str, &'static [u32]);
    static CACHE: Mutex<BTreeMap<(String, Vec<u32>), Interned>> = Mutex::new(BTreeMap::new());
    let (name, versions) = *CACHE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((cap.name.clone(), cap.versions.clone()))
        .or_insert_with(|| {
            (
                Box::leak(cap.name.clone().into_boxed_str()),
                Box::leak(cap.versions.clone().into_boxed_slice()),
            )
        });
    crate::extensions::Capability {
        name,
        versions,
        wire_names: !cap.wire_names.is_empty(),
    }
}

/// The capability names of the built-in extensions and the planned ones: an extension may not
/// take them (0016 §3).
const RESERVED_NAMES: [&str; 8] = [
    "identity",
    "vpn",
    "vpn-offer",
    "vpn-l3",
    "mappings",
    "quic",
    "masque",
    "admin",
];

/// The SSH names the core already uses; no extension's local name may equal one.
const RESERVED_WIRE_NAMES: [&str; 12] = [
    "config",
    "ping",
    "chisel",
    "mapping-add",
    "mapping-remove",
    "mapping-list",
    "mapping-conn",
    "vpn-offer",
    "vpn-setup",
    "vpn-packets",
    "vpn-tcp",
    "vpn-udp",
];

/// A start-time error naming `extension`, escaped: the name may come from an embedder's
/// settings or enabled list unchecked, and must not carry a control character into the log.
fn config_error(extension: &str, message: impl fmt::Display) -> Error {
    Error::Config(format!("extension {extension:?}: {message}"))
}

/// Check one registered extension on its own (§3).
fn check_registered(ext: &dyn Extension) -> Result<Capability, Error> {
    let cap = ext.capability();
    let name = cap.name().to_owned();
    if !is_identifier(&name) {
        return Err(config_error(
            &name,
            "invalid capability name (1 to 32 of a-z, 0-9, -, starting with a letter)",
        ));
    }
    if RESERVED_NAMES.contains(&name.as_str()) {
        return Err(config_error(&name, "the capability name is a built-in's"));
    }
    if cap.versions().is_empty() {
        return Err(config_error(&name, "it implements no version"));
    }
    if ext.api_level() != API_LEVEL {
        return Err(config_error(
            &name,
            format!(
                "declares API level {}, but this library supports {API_LEVEL}",
                ext.api_level()
            ),
        ));
    }
    let mut declared = Vec::new();
    for spec in ext.sections() {
        spec.check(&name).map_err(|m| config_error(&name, m))?;
        if declared.contains(&spec) {
            return Err(config_error(
                &name,
                format!("section \"{spec}\" is declared twice"),
            ));
        }
        declared.push(spec);
    }
    for local in cap.wire_names() {
        if !is_identifier(local) || RESERVED_WIRE_NAMES.contains(&local.as_str()) {
            return Err(config_error(
                &name,
                format!("invalid or reserved wire name {local:?}"),
            ));
        }
    }
    Ok(cap)
}

type Registered<'a> = BTreeMap<String, &'a Arc<dyn Extension>>;
type Enabled<'a> = Vec<(&'a str, &'a Arc<dyn Extension>)>;

/// Check every registered extension, whether enabled or not, and index them by name.
fn check_all_registered(registered: &[Arc<dyn Extension>]) -> Result<Registered<'_>, Error> {
    let mut by_name = BTreeMap::new();
    let mut local_names = BTreeSet::new();
    let mut section_owners = BTreeMap::new();
    for ext in registered {
        let cap = check_registered(ext.as_ref())?;
        if by_name.insert(cap.name().to_owned(), ext).is_some() {
            return Err(config_error(cap.name(), "registered twice"));
        }
        for spec in ext.sections() {
            if section_owners
                .insert(spec.to_string(), cap.name().to_owned())
                .is_some_and(|owner| owner != cap.name())
            {
                return Err(config_error(
                    cap.name(),
                    format!("section \"{spec}\" is another extension's"),
                ));
            }
        }
        if let Some(local) = cap
            .wire_names()
            .iter()
            .find(|l| !local_names.insert((*l).clone()))
        {
            return Err(config_error(
                cap.name(),
                format!("wire name {local:?} is another extension's"),
            ));
        }
    }
    for (name, ext) in &by_name {
        if let Some(missing) = ext
            .requires()
            .into_iter()
            .find(|r| !RESERVED_NAMES.contains(r) && !by_name.contains_key(*r))
        {
            return Err(config_error(
                name,
                format!("requires {missing}, which does not exist"),
            ));
        }
    }
    Ok(by_name)
}

/// The enabled extensions, each once, in the order named; one that is not registered is an
/// error (§8).
fn resolve_enabled<'a>(
    by_name: &Registered<'a>,
    enabled: &'a [String],
) -> Result<Enabled<'a>, Error> {
    let mut run = Enabled::new();
    for name in enabled {
        let ext = by_name
            .get(name)
            .ok_or_else(|| config_error(name, "no such extension compiled into this binary"))?;
        if !run.iter().any(|(n, _)| n == name) {
            run.push((name, ext));
        }
    }
    Ok(run)
}

/// Registration and enabling (0016 §3, §8), before anything starts: every registered
/// extension is checked, whether enabled or not; every enabled one must be registered,
/// have what it `requires` (a built-in in `active_built_ins`, or another enabled
/// extension) and accept its settings in `init`. Returns the enabled extensions in the
/// order enabled. Nothing is `init`ed unless every check passes. A registered but not
/// enabled extension is checked and otherwise left alone. An enabled extension with wire
/// names needs `has_domain` (0016 amendment A1).
#[doc(hidden)]
pub fn plan_registration(
    registered: &[Arc<dyn Extension>],
    enabled: &[String],
    settings: &BTreeMap<String, serde_json::Value>,
    active_built_ins: &[&str],
    has_domain: bool,
) -> Result<Vec<Arc<dyn Extension>>, Error> {
    let by_name = check_all_registered(registered)?;
    if let Some(name) = settings.keys().find(|k| !by_name.contains_key(*k)) {
        return Err(config_error(
            name,
            "settings for an extension that is not registered",
        ));
    }
    let run = resolve_enabled(&by_name, enabled)?;
    for (name, ext) in &run {
        if let Some(missing) = ext
            .requires()
            .into_iter()
            .find(|r| !active_built_ins.contains(r) && !run.iter().any(|(n, _)| n == r))
        {
            return Err(config_error(
                name,
                format!("requires {missing}, which this server does not run"),
            ));
        }
    }
    if !has_domain
        && let Some((name, _)) = run
            .iter()
            .find(|(_, ext)| !ext.capability().wire_names().is_empty())
    {
        return Err(config_error(
            name,
            "it has wire names, which need extension_domain",
        ));
    }
    let empty = serde_json::json!({});
    for (name, ext) in &run {
        ext.init(settings.get(*name).unwrap_or(&empty))
            .map_err(|e| config_error(name, format!("init failed: {e}")))?;
    }
    Ok(run.into_iter().map(|(_, ext)| Arc::clone(ext)).collect())
}
