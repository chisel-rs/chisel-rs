//! Audit from an extension (decision 0016 §7): the extension says what happened, and the core
//! adds which session, who and which extension, so no extension can write a line in another
//! identity's name.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, RefUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{Principal, RefusalCode, clean, is_identifier};
use crate::log::Logger;
use crate::log_info as info;

/// The most bytes of an event's detail or remote.
const TEXT_MAX: usize = 200;

/// How an audited operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditOutcome {
    Ok,
    Refused(RefusalCode),
}

/// What an extension audits. Neither text may quote a secret or another identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditEvent {
    op: String,
    outcome: AuditOutcome,
    detail: Option<String>,
    remote: Option<String>,
}

impl AuditEvent {
    /// `op` is a short lowercase word the extension picks (`attach`, `refused`); anything else
    /// is recorded as `invalid`.
    pub fn new(op: &str, outcome: AuditOutcome) -> AuditEvent {
        AuditEvent {
            op: if is_identifier(op) { op } else { "invalid" }.to_owned(),
            outcome,
            detail: None,
            remote: None,
        }
    }

    /// Why, or what happened: stripped of control characters and cut to 200 bytes.
    #[must_use]
    pub fn with_detail(mut self, detail: impl AsRef<str>) -> AuditEvent {
        self.detail = Some(clean(detail.as_ref(), TEXT_MAX));
        self
    }

    /// What the operation was about, such as a destination: cleaned like the detail.
    #[must_use]
    pub fn with_remote(mut self, remote: impl AsRef<str>) -> AuditEvent {
        self.remote = Some(clean(remote.as_ref(), TEXT_MAX));
        self
    }

    pub fn op(&self) -> &str {
        &self.op
    }

    pub fn outcome(&self) -> AuditOutcome {
        self.outcome
    }

    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    pub fn remote(&self) -> Option<&str> {
        self.remote.as_deref()
    }
}

/// Where a host writes audit events. `RefUnwindSafe`, so that holding one does not take the
/// trait from [`SessionCtx`](super::SessionCtx).
#[doc(hidden)]
pub trait AuditSink: Send + Sync + RefUnwindSafe {
    fn record(
        &self,
        session: u32,
        principal: Option<&Principal>,
        extension: &str,
        event: &AuditEvent,
    );
}

/// A context's sink and the extension it speaks for.
#[derive(Clone)]
pub(super) struct Auditor {
    pub(super) sink: Arc<dyn AuditSink>,
    pub(super) extension: Arc<str>,
}

impl std::fmt::Debug for Auditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Auditor")
    }
}

/// Where [`ExtAudit`] writes each event as a JSON object, beside the log: the server's
/// audit file. The writer fills in `time`, which is null.
#[doc(hidden)]
pub trait AuditWriter: Send + Sync + std::panic::RefUnwindSafe {
    fn write(&self, object: serde_json::Value) -> std::io::Result<()>;
}

/// How long an identical extension event is counted instead of written (the rule of 0013
/// §10 for repeats).
const REPEAT_WINDOW: Duration = Duration::from_secs(60);

/// How many distinct events are remembered for that. Past it, new ones are all written.
const REMEMBERED: usize = 1024;

/// What makes two extension events identical: everything but the session and the time.
type Key = (
    Option<String>,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

/// Writes extensions' events: the attribution is the core's, an identical event within a
/// minute is only counted, and the count goes with the next one written.
#[doc(hidden)]
pub struct ExtAudit {
    /// Asserted unwind-safe because a `config.log` callback need not be, and every context
    /// holds this sink (see `AuditSink`). Sound: nothing here is left half-written by a panic
    /// in the callback. It is called with no lock held, and the logger is only read.
    log: AssertUnwindSafe<Logger>,
    file: Option<Arc<dyn AuditWriter>>,
    /// What the log calls the other end when it has no principal.
    anonymous: &'static str,
    /// When each event was last written, and how many repeats were held back since.
    seen: Mutex<HashMap<Key, (Instant, u64)>>,
}

impl ExtAudit {
    pub fn new(
        log: Logger,
        file: Option<Arc<dyn AuditWriter>>,
        anonymous: &'static str,
    ) -> ExtAudit {
        ExtAudit {
            log: AssertUnwindSafe(log),
            file,
            anonymous,
            seen: Mutex::default(),
        }
    }

    /// Whether to write `key` now: `Some(n)` with the repeats held back since it was last
    /// written, `None` for a repeat within the window.
    fn admit(&self, key: Key, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((written, held)) = seen.get_mut(&key) {
            if now.duration_since(*written) < REPEAT_WINDOW {
                *held += 1;
                return None;
            }
            *written = now;
            return Some(std::mem::take(held));
        }
        if seen.len() >= REMEMBERED {
            seen.retain(|_, (written, _)| now.duration_since(*written) < REPEAT_WINDOW);
        }
        if seen.len() < REMEMBERED {
            seen.insert(key, (now, 0));
        }
        Some(0)
    }
}

impl AuditSink for ExtAudit {
    fn record(
        &self,
        session: u32,
        principal: Option<&Principal>,
        extension: &str,
        event: &AuditEvent,
    ) {
        let identity = principal.map(|p| p.identity().to_owned());
        let fingerprint = principal.map(|p| p.fingerprint().to_owned());
        let result = match event.outcome() {
            AuditOutcome::Refused(code) => code_name(code),
            _ => "ok",
        };
        let key = (
            identity.clone(),
            extension.to_owned(),
            event.op().to_owned(),
            result.to_owned(),
            event.detail().map(str::to_owned),
            event.remote().map(str::to_owned),
        );
        let Some(repeated) = self.admit(key, Instant::now()) else {
            return;
        };
        let who = match (&identity, &fingerprint) {
            (Some(name), Some(key)) => format!("{name} ({key})"),
            _ => self.anonymous.to_owned(),
        };
        let mut line = event.op().to_owned();
        if let Some(remote) = event.remote() {
            line.push_str(&format!(" {remote}"));
        }
        line.push_str(&format!(" by {who}: {result}"));
        if let Some(detail) = event.detail() {
            line.push_str(&format!(": {detail}"));
        }
        if repeated > 0 {
            line.push_str(&format!(" ({repeated} repeats not logged)"));
        }
        info!(
            super::host::extension_log(&self.log, session, extension),
            "{line}"
        );
        let Some(file) = &self.file else {
            return;
        };
        let mut object = serde_json::json!({
            "time": null,
            "session": session,
            "identity": identity,
            "fingerprint": fingerprint,
            "ext": extension,
            "op": event.op(),
            "remote": event.remote(),
            "result": result,
            "reason": event.detail(),
        });
        if repeated > 0 {
            object["repeated"] = repeated.into();
        }
        if let Err(e) = file.write(object) {
            info!(self.log, "Failed to write the audit file: {e}");
        }
    }
}

/// A refusal code as the audit and 0011's replies spell it.
fn code_name(code: RefusalCode) -> &'static str {
    match code {
        RefusalCode::Denied => "denied",
        RefusalCode::Invalid => "invalid",
        RefusalCode::Limit => "limit",
        RefusalCode::Unavailable => "unavailable",
        _ => "internal",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of an extension event that differs from others by `op` alone.
    fn key(op: &str) -> Key {
        let (ext, ok) = ("demo".into(), "ok".into());
        (None, ext, op.into(), ok, None, None)
    }

    /// A repeat is held back for a minute, and the next one written carries the count.
    #[test]
    fn repeats_are_counted_and_go_with_the_next_event_after_the_window() {
        let audit = ExtAudit::new(Logger::new("server", false, None), None, "nobody");
        let start = Instant::now();
        assert_eq!(audit.admit(key("a"), start), Some(0));
        assert_eq!(audit.admit(key("a"), start + REPEAT_WINDOW / 2), None);
        assert_eq!(audit.admit(key("a"), start + REPEAT_WINDOW / 2), None);
        // Another event is not a repeat of it.
        assert_eq!(audit.admit(key("b"), start), Some(0));
        assert_eq!(audit.admit(key("a"), start + REPEAT_WINDOW), Some(2));
        assert_eq!(audit.admit(key("a"), start + 3 * REPEAT_WINDOW), Some(0));
    }

    /// Past the memory's bound a new event is written every time; old ones make room.
    #[test]
    fn the_memory_of_events_is_bounded() {
        let audit = ExtAudit::new(Logger::new("server", false, None), None, "nobody");
        let start = Instant::now();
        for n in 0..REMEMBERED {
            audit.admit(key(&n.to_string()), start);
        }
        assert_eq!(audit.admit(key("one-too-many"), start), Some(0));
        assert_eq!(audit.admit(key("one-too-many"), start), Some(0));
        let later = start + REPEAT_WINDOW;
        assert_eq!(audit.admit(key("one-too-many"), later), Some(0));
        assert_eq!(audit.admit(key("one-too-many"), later), None);
    }
}
