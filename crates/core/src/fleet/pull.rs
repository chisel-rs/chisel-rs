//! The node-side pull (decision 0015 §11, question 6): a node whose local admin-limits name
//! `pull` also fetches its bundle, and treats what it gets exactly like a pushed one. Pure: a
//! server node and a client node read the setting alike (decision 0017).

use std::time::Duration;

use serde::Deserialize;

use crate::duration::parse_duration;

/// The shortest interval a node pulls at.
pub const MIN_EVERY: Duration = Duration::from_secs(30);
/// The interval of a `pull` that names none.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(300);
/// The longest interval: a node that pulls less than daily is better served by a push.
pub const MAX_EVERY: Duration = Duration::from_secs(86_400);
/// The longest endpoint, fleet or identity the setting takes.
const MAX_TEXT: usize = 256;

/// What `pull` in admin-limits says. Local only, never pushable (0015 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pull {
    /// The admin endpoint the node asks.
    pub endpoint: String,
    /// The endpoint's pinned host key, `SHA256:<base64>`.
    pub fingerprint: String,
    pub every: Duration,
    /// The fleet a pulled document must be for.
    pub fleet: String,
    /// The identity whose admin grant a pulled document is checked under: its signers, its
    /// approvals and its scopes, as if that identity had pushed it.
    pub identity: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawPull {
    endpoint: String,
    fingerprint: String,
    every: Option<String>,
    fleet: String,
    identity: String,
}

impl RawPull {
    /// The setting `value` names: an object, strictly.
    pub(crate) fn from_value(value: serde_json::Value) -> Result<Pull, String> {
        if !value.is_object() {
            return Err("pull is not an object".into());
        }
        let raw: RawPull = serde_json::from_value(value).map_err(|e| e.to_string())?;
        raw.read()
    }

    fn read(self) -> Result<Pull, String> {
        let every = match self.every.as_deref() {
            None => DEFAULT_EVERY,
            Some(text) => parse_duration(text).map_err(|e| format!("pull every: {e}"))?,
        };
        if !(MIN_EVERY..=MAX_EVERY).contains(&every) {
            return Err("pull every must be from 30s to 24h".into());
        }
        if !is_fingerprint(&self.fingerprint) {
            return Err("pull fingerprint is not a SHA256: key fingerprint".into());
        }
        let text = |name: &str, value: String, extra: fn(char) -> bool| {
            let bad = value.is_empty()
                || value.len() > MAX_TEXT
                || value.chars().any(|c| c.is_control() || extra(c));
            if bad {
                return Err(format!(
                    "pull {name} must be 1 to {MAX_TEXT} printable characters"
                ));
            }
            Ok(value)
        };
        Ok(Pull {
            endpoint: text("endpoint", self.endpoint, char::is_whitespace)?,
            fingerprint: self.fingerprint,
            every,
            fleet: text("fleet", self.fleet, char::is_whitespace)?,
            // An identity name may hold anything but ':' (0006 §5).
            identity: text("identity", self.identity, |c| c == ':')?,
        })
    }
}

/// `SHA256:` and the 43 unpadded base64 characters of a 32-byte digest.
fn is_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|b64| {
        b64.len() == 43
            && b64
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}
