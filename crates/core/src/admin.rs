//! The node admin API shared by both roles (decision 0015): the `admin` capability, the
//! identity grant and the wire shapes of the `admin@D` channel.
//!
//! A frame is a 4-byte big-endian length and one JSON object (the framing of 0011 §4). The
//! side that administers sends `Request`s; the node answers each with `{"id", "ok"}` or
//! `{"id", "error"}`, and after `watch` sends `{"id", "event"}` frames.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::extensions::Capability;

/// The `admin` extension (0015 §4): it opens channels of its own, so it needs a domain.
pub const CAPABILITY: Capability = Capability {
    name: "admin",
    versions: &[1],
    wire_names: true,
};

/// The channel type's local name: `admin@<domain>` on the wire.
pub const CHANNEL: &str = "admin";

/// One frame is at most 1 MiB (0015 §4).
pub const MAX_FRAME: usize = 1024 * 1024;

/// The scopes a grant may name (0015 §15).
pub const SCOPES: [&str; 10] = [
    "identities",
    "identities.remotes",
    "identities.mappings",
    "identities.vpn",
    "vpn",
    "policy",
    "extensions",
    "listen",
    "forwards",
    "limits.session",
];

/// The scopes a node without an `--admin-limits` file lets an admin touch (0015 §7).
pub const DEFAULT_SCOPES: [&str; 3] = ["identities.vpn", "identities.mappings", "policy"];

/// The `admin` field of an identity (0015 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminGrant {
    /// `reader`, `operator` or `owner`; `None` is no admin.
    pub role: Option<String>,
    pub scopes: Vec<String>,
    pub not_after: Option<jiff::Timestamp>,
    /// Fingerprints of the keys whose bundle signatures the node accepts for this grant.
    pub signers: Vec<String>,
    /// How many distinct signers a bundle needs.
    pub approvals: u32,
}

impl AdminGrant {
    /// Whether the grant's time has passed at `now`.
    pub fn expired(&self, now: jiff::Timestamp) -> bool {
        self.not_after.is_some_and(|t| t <= now)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    role: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    not_after: Option<String>,
    #[serde(default)]
    signers: Vec<String>,
    approvals: Option<u32>,
}

/// Read an identity's `admin` object; the error says what is wrong with it.
pub fn parse_grant(value: Value) -> Result<AdminGrant, String> {
    let raw: RawGrant = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if let Some(role) = &raw.role {
        if !["reader", "operator", "owner"].contains(&role.as_str()) {
            return Err(format!(
                "role is {role:?}, not \"reader\", \"operator\" or \"owner\""
            ));
        }
        if role != "reader" && raw.not_after.is_none() {
            return Err(format!("role {role:?} needs not_after"));
        }
    }
    if let Some(scope) = raw.scopes.iter().find(|s| !SCOPES.contains(&s.as_str())) {
        return Err(format!("unknown scope {scope:?}"));
    }
    let not_after = raw
        .not_after
        .map(|t| t.parse().map_err(|e| format!("not_after {t:?}: {e}")))
        .transpose()?;
    if let Some(signer) = raw
        .signers
        .iter()
        .find(|s| s.strip_prefix("SHA256:").is_none_or(str::is_empty))
    {
        return Err(format!("signer {signer:?} is not a SHA256: fingerprint"));
    }
    let approvals = raw.approvals.unwrap_or(1);
    if approvals == 0 {
        return Err("approvals must be at least 1".into());
    }
    Ok(AdminGrant {
        role: raw.role,
        scopes: raw.scopes,
        not_after,
        signers: raw.signers,
        approvals,
    })
}

/// The data of the answer's `Data.admin`: what the session may do (0015 §4).
pub fn grant_data(grant: &AdminGrant) -> Value {
    json!({"role": grant.role, "scopes": grant.scopes})
}

/// One request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub op: String,
    /// `audit.get`: entries after this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// `audit.get`: at most this many entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `plan`: the bundle document, as text, so its bytes are the ones signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    /// `apply`: keep the previous generation, and roll back unless a `confirm` arrives within
    /// this many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_secs: Option<u64>,
}

/// Why a request was refused: the stable codes of 0015 §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Code {
    Denied,
    Invalid,
    Limit,
    Conflict,
    NotInScope,
    NeedApprovals,
    Stale,
    RateLimited,
    NotYet,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Denied => "denied",
            Code::Invalid => "invalid",
            Code::Limit => "limit",
            Code::Conflict => "conflict",
            Code::NotInScope => "not-in-scope",
            Code::NeedApprovals => "need-approvals",
            Code::Stale => "stale",
            Code::RateLimited => "rate-limited",
            Code::NotYet => "not-yet",
        }
    }
}

/// A refusal, in 0011's shape: `{"Code":"denied","Text":"…"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    #[serde(rename = "Code")]
    pub code: Code,
    #[serde(rename = "Text")]
    pub text: String,
}

impl Refusal {
    pub fn new(code: Code, text: impl Into<String>) -> Refusal {
        Refusal {
            code,
            text: text.into(),
        }
    }
}

/// The next frame's body; `None` at the end of the stream. A frame over [`MAX_FRAME`] is an
/// error, and nothing after it can be read.
pub async fn read_frame<R: AsyncRead + Unpin>(from: &mut R) -> io::Result<Option<Vec<u8>>> {
    read_frame_within(from, MAX_FRAME).await
}

/// [`read_frame`] with a frame of at most `max` bytes (never more than [`MAX_FRAME`]): a longer
/// one is refused at its length, before its body is read, as `InvalidData`.
pub async fn read_frame_within<R: AsyncRead + Unpin>(
    from: &mut R,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let max = max.min(MAX_FRAME);
    let mut length = [0; 4];
    match from.read_exact(&mut length).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > max {
        let text = match max {
            MAX_FRAME => "frame over 1 MiB".to_owned(),
            _ => format!("a frame of {length} bytes, over {max}"),
        };
        return Err(io::Error::new(io::ErrorKind::InvalidData, text));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Write `body`, at most [`MAX_FRAME`] bytes, as one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(to: &mut W, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame over 1 MiB"))?;
    to.write_all(&length.to_be_bytes()).await?;
    to.write_all(body).await?;
    to.flush().await
}
