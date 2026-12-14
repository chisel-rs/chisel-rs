//! The control API (decision 0010 §4): one typed, versioned JSON API that every shell speaks, the
//! same over Tauri IPC, the web UI's HTTP and WebSocket, and an engine host's local socket. The
//! frontend's TypeScript types are generated from these types ([`crate::typescript`]), and
//! `fixtures/control_api.json` holds every message in its exact form.
//!
//! **The messages.** A [`Request`] is `{"v", "id", "cmd", …arguments}`. Its [`Response`] carries
//! the same `id`, with `{"ok": {"cmd", …}}` or a refusal `{"error": {"code", "text"}}` (the
//! control plane's and the control socket's shape, 0011 §8). After `watch`, the endpoint sends
//! [`Event`]s, `{"v", "event", …}`, unasked. Times are Unix seconds and durations milliseconds.
//!
//! **Versions.** Every message carries `v`, the API version it is written in. Within a version
//! changes are additive only: a new command, event, error code or enum value, or a new optional
//! field. So a reader ignores fields it does not know ([`decode_request`] does), and treats an
//! enum value, event or error code it does not know as unknown rather than as a fault. Anything
//! else (a field removed, renamed or retyped, a meaning changed) is a new version, which an
//! endpoint may speak beside the old one; `hello` says which it speaks, and a request in any
//! other is refused with `unsupported-version`.

mod fleet;
mod node;
mod profiles;
mod vpn;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ts_rs::TS;

use crate::profile::{Profile, Vpn};

pub use fleet::{
    ApplyOutcome, Approval, Exception, Fleet, FleetsReply, GroupChange, Halt, HaltAction,
    HaltReply, LastApply, Node, NodeEvent, NodeReply, NodeReport, NodeState, NodesReply, Release,
    ReleaseEvent, ReleaseReply, ReleaseState, ReleasesReply, Risk, Rollout, RolloutCounts,
    RolloutEvent, RolloutReply, Wave, WaveEnforcement,
};
pub use node::{
    ClientStatus, FingerprintEvent, Mapping, MappingState, MappingTraffic, MappingsReply,
    ServerStatus, Session, SessionTraffic, SessionsReply, StatusReply, Traffic,
};
pub use profiles::{
    ExportReply, ImportReply, Keep, ProfileDeleted, ProfileEntry, ProfilesReply, SecretRef,
    SecretState, SecretText,
};
pub use vpn::{OfferDecision, OfferState, SkipReason, SkippedRoute, SplitDns, VpnReply, VpnState};

/// The version this crate writes.
pub const VERSION: u32 = 1;

/// The versions this crate reads.
pub const VERSIONS: &[u32] = &[VERSION];

/// A request: `{"v", "id", "cmd", …arguments}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Request {
    /// The API version the request is written in.
    pub v: u32,
    /// Chosen by the caller, and echoed in the response.
    pub id: u64,
    #[serde(flatten)]
    pub command: Command,
}

/// What a request asks for, by its `cmd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "cmd")]
pub enum Command {
    /// The versions and commands this endpoint serves.
    #[serde(rename = "hello")]
    Hello,
    /// The engine's status, as each role sees it.
    #[serde(rename = "status.get")]
    StatusGet,
    /// The client's mappings and their counters.
    #[serde(rename = "mappings.list")]
    MappingsList,
    /// The server's sessions and their counters.
    #[serde(rename = "sessions.list")]
    SessionsList,
    /// Send events on this channel from now on: the engine's, and those of these fleets.
    #[serde(rename = "watch")]
    Watch { fleets: Vec<String> },
    /// The fleets the caller may see.
    #[serde(rename = "fleets.list")]
    FleetsList,
    /// A fleet's nodes, with each one's latest status report.
    #[serde(rename = "nodes.list")]
    NodesList { fleet: String },
    /// One node, with its reports over the retention period.
    #[serde(rename = "node.get")]
    NodeGet { fleet: String, node: String },
    /// A fleet's releases, newest first.
    #[serde(rename = "releases.list")]
    ReleasesList { fleet: String },
    /// One release or candidate, with the service's compile of what it changes, and its risk.
    #[serde(rename = "release.get")]
    ReleaseGet { fleet: String, release: u64 },
    /// A release's rollout: its waves and their counts, and each exception.
    #[serde(rename = "rollout.get")]
    RolloutGet { fleet: String, release: u64 },
    /// Stop handing a release to nodes that have not fetched it (0023 §6.4). No signature.
    #[serde(rename = "rollout.pause")]
    RolloutPause { fleet: String, release: u64 },
    /// Undo a pause.
    #[serde(rename = "rollout.resume")]
    RolloutResume { fleet: String, release: u64 },
    /// Ask approvers to halt a release; a signer completes it from the CLI (0023 §6.4).
    #[serde(rename = "halt.request")]
    HaltRequest {
        fleet: String,
        release: u64,
        action: HaltAction,
    },
    /// The saved profiles, each with the state of its secrets.
    #[serde(rename = "profiles.list")]
    ProfilesList,
    /// Saves a profile, new or in place of the one with its id; a link of it reconnects with
    /// the new settings.
    #[serde(rename = "profile.save")]
    ProfileSave { profile: Box<Profile> },
    /// Deletes a profile and its secrets, and stops its link.
    #[serde(rename = "profile.delete")]
    ProfileDelete { profile: String },
    /// Imports a node config file's client section (decision 0015 §17) as a new profile; its
    /// secrets are left out.
    #[serde(rename = "profile.import")]
    ProfileImport {
        profile: String,
        name: String,
        config: String,
    },
    /// A profile as a node config file, without secrets.
    #[serde(rename = "profile.export")]
    ProfileExport { profile: String },
    /// Pins the fingerprint the user confirmed (decision 0010 §5.7).
    #[serde(rename = "profile.pin")]
    ProfilePin {
        profile: String,
        fingerprint: String,
        /// The user checked this key another way (out of band): it may differ from the one
        /// the server last presented.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        verified: Option<bool>,
    },
    /// Sets one of a profile's secrets, kept in the keychain or for the session. Write only.
    #[serde(rename = "secret.set")]
    SecretSet {
        profile: String,
        secret: SecretRef,
        #[ts(type = "string")]
        value: SecretText,
        keep: Keep,
    },
    /// Forgets one of a profile's secrets, from the keychain and the session.
    #[serde(rename = "secret.forget")]
    SecretForget { profile: String, secret: SecretRef },
    /// Connects a profile's link, in place of the link there is.
    #[serde(rename = "link.connect")]
    LinkConnect { profile: String },
    /// Stops the link.
    #[serde(rename = "link.disconnect")]
    LinkDisconnect,
    /// The link's VPN: what was asked, granted and left out, and the offers.
    #[serde(rename = "vpn.get")]
    VpnGet,
    /// Saves a profile's VPN settings (turning it on or off, its mode, its lists); a link of
    /// the profile reconnects with them.
    #[serde(rename = "vpn.set")]
    VpnSet { profile: String, vpn: Vpn },
}

impl Command {
    /// Every command's `cmd`.
    pub const NAMES: &[&str] = &[
        "hello",
        "status.get",
        "mappings.list",
        "sessions.list",
        "watch",
        "fleets.list",
        "nodes.list",
        "node.get",
        "releases.list",
        "release.get",
        "rollout.get",
        "rollout.pause",
        "rollout.resume",
        "halt.request",
        "profiles.list",
        "profile.save",
        "profile.delete",
        "profile.import",
        "profile.export",
        "profile.pin",
        "secret.set",
        "secret.forget",
        "link.connect",
        "link.disconnect",
        "vpn.get",
        "vpn.set",
    ];

    /// Whether the command changes anything: a profile, a secret, a link or a rollout. A
    /// read-only session refuses these (decision 0010 §5.6) and serves every other.
    pub fn changes_state(&self) -> bool {
        match self {
            Command::Hello
            | Command::StatusGet
            | Command::MappingsList
            | Command::SessionsList
            | Command::Watch { .. }
            | Command::FleetsList
            | Command::NodesList { .. }
            | Command::NodeGet { .. }
            | Command::ReleasesList { .. }
            | Command::ReleaseGet { .. }
            | Command::RolloutGet { .. }
            | Command::ProfilesList
            | Command::ProfileExport { .. }
            | Command::VpnGet => false,
            Command::RolloutPause { .. }
            | Command::RolloutResume { .. }
            | Command::HaltRequest { .. }
            | Command::ProfileSave { .. }
            | Command::ProfileDelete { .. }
            | Command::ProfileImport { .. }
            | Command::ProfilePin { .. }
            | Command::SecretSet { .. }
            | Command::SecretForget { .. }
            | Command::LinkConnect { .. }
            | Command::LinkDisconnect
            | Command::VpnSet { .. } => true,
        }
    }
}

/// A response: the request's `id`, and `{"ok": …}` or `{"error": …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Response {
    /// The API version the response is written in.
    pub v: u32,
    /// The request's `id`; 0 when the request had none that could be read.
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

impl Response {
    /// A request's answer.
    pub fn ok(id: u64, reply: Reply) -> Response {
        Response {
            v: VERSION,
            id,
            outcome: Outcome::Ok(reply),
        }
    }

    /// A request's refusal.
    pub fn error(id: u64, error: ApiError) -> Response {
        Response {
            v: VERSION,
            id,
            outcome: Outcome::Error(error),
        }
    }
}

/// A request's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub enum Outcome {
    #[serde(rename = "ok")]
    Ok(Reply),
    #[serde(rename = "error")]
    Error(ApiError),
}

/// An answer, by the `cmd` it answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "cmd")]
pub enum Reply {
    #[serde(rename = "hello")]
    Hello(HelloReply),
    #[serde(rename = "status.get")]
    StatusGet(StatusReply),
    #[serde(rename = "mappings.list")]
    MappingsList(MappingsReply),
    #[serde(rename = "sessions.list")]
    SessionsList(SessionsReply),
    #[serde(rename = "watch")]
    Watch,
    #[serde(rename = "fleets.list")]
    FleetsList(FleetsReply),
    #[serde(rename = "nodes.list")]
    NodesList(NodesReply),
    #[serde(rename = "node.get")]
    NodeGet(NodeReply),
    #[serde(rename = "releases.list")]
    ReleasesList(ReleasesReply),
    #[serde(rename = "release.get")]
    ReleaseGet(ReleaseReply),
    #[serde(rename = "rollout.get")]
    RolloutGet(RolloutReply),
    #[serde(rename = "rollout.pause")]
    RolloutPause(RolloutReply),
    #[serde(rename = "rollout.resume")]
    RolloutResume(RolloutReply),
    #[serde(rename = "halt.request")]
    HaltRequest(HaltReply),
    #[serde(rename = "profiles.list")]
    ProfilesList(ProfilesReply),
    #[serde(rename = "profile.save")]
    ProfileSave(Box<ProfileEntry>),
    #[serde(rename = "profile.delete")]
    ProfileDelete(ProfileDeleted),
    #[serde(rename = "profile.import")]
    ProfileImport(Box<ImportReply>),
    #[serde(rename = "profile.export")]
    ProfileExport(ExportReply),
    #[serde(rename = "profile.pin")]
    ProfilePin(Box<ProfileEntry>),
    #[serde(rename = "secret.set")]
    SecretSet(SecretState),
    #[serde(rename = "secret.forget")]
    SecretForget(SecretState),
    #[serde(rename = "link.connect")]
    LinkConnect(StatusReply),
    #[serde(rename = "link.disconnect")]
    LinkDisconnect(StatusReply),
    #[serde(rename = "vpn.get")]
    VpnGet(Box<VpnReply>),
    #[serde(rename = "vpn.set")]
    VpnSet(Box<VpnReply>),
}

/// What an endpoint speaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct HelloReply {
    /// The API versions it reads.
    pub versions: Vec<u32>,
    /// Its build version.
    pub build: String,
    /// The commands it serves: an engine's, a control plane's, or both. A shell offers only
    /// these (decision 0010 §4, capability-driven).
    pub commands: Vec<String>,
}

/// A refusal: a stable code to act on and a text to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ApiError {
    pub code: ErrorCode,
    pub text: String,
    /// For `rate-limited`: the seconds until a retry can succeed. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub retry_after: Option<u64>,
    /// For `secret-required`: the secrets to ask the user for. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub missing: Option<Vec<SecretRef>>,
}

impl ApiError {
    pub fn new(code: ErrorCode, text: impl Into<String>) -> ApiError {
        ApiError {
            code,
            text: text.into(),
            retry_after: None,
            missing: None,
        }
    }

    /// `secret-required`: the link needs these secrets, which are neither saved nor held.
    pub fn secret_required(missing: Vec<SecretRef>) -> ApiError {
        ApiError {
            missing: Some(missing),
            ..ApiError::new(
                ErrorCode::SecretRequired,
                "the profile needs secrets that are not saved: ask for them, then connect again",
            )
        }
    }

    /// `rate-limited`: try again in `retry_after` seconds.
    pub fn rate_limited(retry_after: u64) -> ApiError {
        ApiError {
            retry_after: Some(retry_after),
            ..ApiError::new(
                ErrorCode::RateLimited,
                format!("too many requests: try again in {retry_after} s"),
            )
        }
    }
}

/// Why a request was refused. A reader treats a code it does not know as a plain failure and
/// shows the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The request is malformed: not JSON, no id, a missing or mistyped argument.
    BadRequest,
    /// It is written in a version this endpoint does not speak.
    UnsupportedVersion,
    /// This endpoint has no such command.
    UnknownCommand,
    /// No such fleet, node or release, or one the caller may not see.
    NotFound,
    /// This endpoint does not serve the command here (no engine, no fleet, a capability the node
    /// did not negotiate); the text says why.
    NotAvailable,
    /// The caller's role does not allow it.
    Forbidden,
    /// The caller has not signed in.
    SignInRequired,
    /// It conflicts with the current state (a release already halted, a channel already
    /// watching).
    Conflict,
    /// The endpoint failed to do it.
    Internal,
    /// The caller's request rate is spent; `retry_after` says when to try again. Nothing was
    /// done, so the same request may be sent again then.
    RateLimited,
    /// The link needs secrets that are neither saved nor held for the session; `missing` names
    /// them, for the shell to ask the user and send with `secret.set`.
    SecretRequired,
}

/// An event: `{"v", "event", …}`, sent after `watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct Event {
    /// The API version the event is written in.
    pub v: u32,
    #[serde(flatten)]
    pub event: EventKind,
}

impl Event {
    pub fn new(event: EventKind) -> Event {
        Event { v: VERSION, event }
    }
}

/// What happened, by its `event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "event")]
pub enum EventKind {
    /// The engine's status changed.
    #[serde(rename = "status")]
    Status(StatusReply),
    /// A mapping came, went, or changed state.
    #[serde(rename = "mappings")]
    Mappings(MappingsReply),
    /// A session came or went.
    #[serde(rename = "sessions")]
    Sessions(SessionsReply),
    /// The counters' change over the last interval.
    #[serde(rename = "traffic")]
    Traffic(Traffic),
    /// A profile's server presented a host key other than the pinned one: the link was
    /// refused and stopped, never retried or re-pinned (decision 0010 §5.7).
    #[serde(rename = "fingerprint.mismatch")]
    FingerprintMismatch(FingerprintEvent),
    /// A profile with no pinned fingerprint connected: the key its server presented, for the
    /// user to confirm and pin.
    #[serde(rename = "fingerprint.unpinned")]
    FingerprintUnpinned(FingerprintEvent),
    /// A node of a watched fleet sent a status report.
    #[serde(rename = "node.report")]
    NodeReport(NodeEvent),
    /// A rollout of a watched fleet moved.
    #[serde(rename = "rollout")]
    Rollout(RolloutEvent),
    /// A release of a watched fleet changed state.
    #[serde(rename = "release")]
    Release(ReleaseEvent),
    /// The link's VPN changed: turned on or off, granted, refused, or an offer decided.
    #[serde(rename = "vpn")]
    Vpn(Box<VpnReply>),
}

impl EventKind {
    /// Every event's `event`.
    pub const NAMES: &[&str] = &[
        "status",
        "mappings",
        "sessions",
        "traffic",
        "fingerprint.mismatch",
        "fingerprint.unpinned",
        "node.report",
        "rollout",
        "release",
        "vpn",
    ];
}

/// The id of a request, read without decoding it, for a refusal decided before it is read (a
/// rate limit); 0 when it has none that [`decode_request`] would read. The other fields are
/// skipped, not kept, so it allocates nothing for them.
pub fn request_id(body: &[u8]) -> u64 {
    #[derive(Deserialize)]
    struct Id {
        id: Option<u64>,
    }
    serde_json::from_slice::<Id>(body)
        .ok()
        .and_then(|i| i.id)
        .unwrap_or(0)
}

/// Read one request, or the response that refuses it, with the request's id when it has one.
/// Fields this version does not know are ignored, so a newer client's optional arguments do no
/// harm.
pub fn decode_request(body: &[u8]) -> Result<Request, Box<Response>> {
    let refuse = |id, code, text: String| Box::new(Response::error(id, ApiError::new(code, text)));
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| refuse(0, ErrorCode::BadRequest, format!("not JSON: {e}")))?;
    let Some(object) = value.as_object() else {
        return Err(refuse(
            0,
            ErrorCode::BadRequest,
            "a request is a JSON object".into(),
        ));
    };
    let id = object.get("id").and_then(Value::as_u64);
    let v = object.get("v").and_then(Value::as_u64);
    if !v.is_some_and(|v| VERSIONS.iter().any(|&known| u64::from(known) == v)) {
        let spoken: Vec<String> = VERSIONS.iter().map(u32::to_string).collect();
        let text = format!(
            "this endpoint speaks control API version {}",
            spoken.join(", ")
        );
        return Err(refuse(id.unwrap_or(0), ErrorCode::UnsupportedVersion, text));
    }
    let Some(id) = id else {
        return Err(refuse(
            0,
            ErrorCode::BadRequest,
            "a request needs a numeric id".into(),
        ));
    };
    match object.get("cmd").and_then(Value::as_str) {
        Some(cmd) if Command::NAMES.contains(&cmd) => {}
        Some(cmd) => {
            let text = format!("unknown command {cmd:?}");
            return Err(refuse(id, ErrorCode::UnknownCommand, text));
        }
        None => {
            return Err(refuse(
                id,
                ErrorCode::BadRequest,
                "a request needs a cmd".into(),
            ));
        }
    }
    serde_json::from_value(value).map_err(|e| refuse(id, ErrorCode::BadRequest, e.to_string()))
}
