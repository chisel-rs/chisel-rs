//! The node-side pull (decision 0015 §11, question 6): a node whose local admin-limits name
//! `pull` also fetches its bundle, and treats what it gets exactly like a pushed one. Pure: a
//! server node and a client node read the setting alike (decision 0017).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::Deserialize;

use crate::control::hides_or_moves_text;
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
                || value.chars().any(|c| hides_or_moves_text(c) || extra(c));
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

/// What a node asks the admin side for: the newest document for its id in its fleet.
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The node's own id, its host-key fingerprint.
    pub node: &'a str,
    pub fleet: &'a str,
    pub endpoint: &'a str,
    /// The endpoint's pinned host key: a fetch that cannot authenticate it fetches nothing.
    pub fingerprint: &'a str,
    /// What the node has, so the endpoint can answer "nothing new" (0021 §5).
    pub have: Have<'a>,
}

/// What a node has in force, as a pull reports it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Have<'a> {
    /// The generation in force and its hash; `None` before any.
    pub generation: Option<(u64, &'a str)>,
    /// The release accepted last and the node's leaf in it, while its view is the one in force.
    pub release: Option<(u64, &'a str)>,
}

/// What a fetch found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A document, written into the sink.
    Document,
    /// The endpoint has nothing newer for the node.
    Nothing,
}

/// A fetch in flight: what it found, or why the endpoint could not be asked.
pub type Fetched<'a> = Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>>;

/// How a node fetches its document (decision 0021 §5: stores, mirrors and `fleet-fetch@D`). The
/// fetch writes what it receives into `into`, which the node sizes to the most it reads: the
/// bound is kept there, whatever the fetch does, so a fetch should stop at the first refused
/// write. The result is untrusted: the node checks it as it would a pushed one, so a fetch
/// decides only what is offered, never what is applied.
pub trait Fetch: Send + Sync {
    fn fetch<'a>(&'a self, wanted: Wanted<'a>, into: &'a mut Sink) -> Fetched<'a>;
}

/// A write that would take a [`Sink`] past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge {
    pub max: usize,
}

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a document over {} bytes", self.max)
    }
}

/// The buffer a fetch writes a document into, never holding more than its limit. A write that
/// would pass it is refused whole, and every write after it too, so a document cut short is
/// never taken for a whole one.
#[derive(Debug)]
pub struct Sink {
    bytes: Vec<u8>,
    max: usize,
    over: bool,
}

impl Sink {
    pub fn new(max: usize) -> Sink {
        Sink {
            bytes: Vec::new(),
            max,
            over: false,
        }
    }

    /// The most it holds.
    pub fn max(&self) -> usize {
        self.max
    }

    /// What it holds now.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Append `chunk`, unless that would pass the limit or a write already did.
    pub fn write(&mut self, chunk: &[u8]) -> Result<(), TooLarge> {
        if self.over || chunk.len() > self.max - self.bytes.len() {
            self.over = true;
            return Err(TooLarge { max: self.max });
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// The document, if no write was refused.
    pub fn into_document(self) -> Result<Vec<u8>, TooLarge> {
        if self.over {
            return Err(TooLarge { max: self.max });
        }
        Ok(self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sink is the bound a fetch cannot get wrong: a write that would take it past its
    /// limit is refused whole, and every write after it too, so it never holds more than its
    /// limit and a document cut short is never taken for a whole one.
    #[test]
    fn a_sink_holds_no_more_than_its_limit() {
        let mut sink = Sink::new(10);
        assert_eq!(sink.max(), 10);
        sink.write(b"0123").unwrap();
        sink.write(b"456789").unwrap();
        assert_eq!(sink.len(), 10);
        assert!(sink.write(b"x").is_err());
        assert_eq!(sink.len(), 10);
        assert!(sink.write(b"").is_err(), "refused for good once over");
        assert!(sink.into_document().is_err());

        let mut sink = Sink::new(10);
        assert!(sink.write(&[0; 11]).is_err());
        assert_eq!(sink.len(), 0);
        let mut sink = Sink::new(10);
        sink.write(b"{}").unwrap();
        assert_eq!(sink.into_document().unwrap(), b"{}");
    }
}
