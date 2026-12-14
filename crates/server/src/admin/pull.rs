//! The node-side pull (decision 0015 §11, question 6): under `pull` in its admin-limits the node
//! asks the admin side for its newest document through a [`Fetch`], and treats what it gets
//! exactly like a pushed one, under the grant of the identity `pull` names. The channel proves
//! nothing about the content: a hostile endpoint can withhold a document or serve an old one,
//! never a forged one.

use std::sync::Arc;
use std::time::Duration;

use chisel_core::admin::{AdminGrant, Code, Refusal};
use chisel_core::control::safe_text;
use chisel_core::fleet::bundle;
use chisel_core::fleet::pull::{MIN_EVERY, Pull, Wanted};
use serde_json::{Value, json};

use super::Hub;
use super::apply::Window;
use crate::log::info;

/// The longest one fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// The most of a fetch's error a log line shows: the endpoint wrote it.
const SHOWN_MAX: usize = 200;

impl Hub {
    /// Pull at once and then every `every`, until the task is dropped. The limits file is live:
    /// without `pull` the node fetches nothing and looks again every [`MIN_EVERY`], and a new
    /// interval counts from the next pull.
    pub(crate) async fn pull_every(self: Arc<Self>) {
        loop {
            let every = match self.limits().pull.as_ref().map(|p| p.every) {
                Some(every) => {
                    self.pull_once().await;
                    every
                }
                None => MIN_EVERY,
            };
            tokio::time::sleep(every).await;
        }
    }

    /// One pull: `None` when there is nothing to do (no `pull`, nothing new, the endpoint not
    /// reached), else what became of the document fetched, audited `via: pull`.
    pub(crate) async fn pull_once(self: &Arc<Self>) -> Option<Result<Value, Refusal>> {
        let limits = self.limits();
        let pull = limits.pull.clone()?;
        let fetch = self.fetch.clone()?;
        let grant = match self.pull_grant(&pull) {
            Ok(grant) => grant,
            Err(refused) => {
                self.record_pull(&pull, "pull", Some(&refused), None);
                return Some(Err(refused));
            }
        };
        let largest = limits.max_bundle_bytes.max(bundle::MAX_BYTES);
        let wanted = Wanted {
            node: &self.node,
            fleet: &pull.fleet,
            endpoint: &pull.endpoint,
            fingerprint: &pull.fingerprint,
            max_bytes: largest,
        };
        let document = match tokio::time::timeout(FETCH_TIMEOUT, fetch.fetch(wanted)).await {
            Ok(Ok(Some(document))) => document,
            Ok(Ok(None)) => return None,
            Ok(Err(why)) => {
                let why = safe_text(&why, SHOWN_MAX);
                info!(self.log, "admin: pull from {}: {why}", pull.endpoint);
                return None;
            }
            Err(_) => {
                info!(self.log, "admin: pull from {}: timed out", pull.endpoint);
                return None;
            }
        };
        let mut detail = None;
        let result = self.apply_pulled(&document, &grant, &pull, &mut detail);
        self.record_pull(&pull, "apply", result.as_ref().err(), detail);
        Some(result)
    }

    /// The live grant of the identity `pull` names, if it may apply: operator or owner.
    fn pull_grant(&self, pull: &Pull) -> Result<AdminGrant, Refusal> {
        let grant = self
            .grant_of(&pull.identity)
            .map_err(|why| Refusal::new(Code::Denied, why))?;
        if !matches!(grant.role.as_deref(), Some("operator" | "owner")) {
            return Err(Refusal::new(Code::Denied, "pull needs the operator role"));
        }
        Ok(grant)
    }

    /// `document` through every check of a pushed one, bounded before it is read.
    fn apply_pulled(
        self: &Arc<Self>,
        document: &[u8],
        grant: &AdminGrant,
        pull: &Pull,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
        let largest = self.limits().max_bundle_bytes.max(bundle::MAX_BYTES);
        if document.len() > largest {
            let why = format!("a document over {largest} bytes");
            return Err(Refusal::new(Code::Limit, why));
        }
        let document = std::str::from_utf8(document)
            .map_err(|_| Refusal::new(Code::Invalid, "the document is not UTF-8"))?;
        let fleet = Some(pull.fleet.as_str());
        self.apply_document(
            document,
            grant,
            &pull.identity,
            fleet,
            Window::Never,
            detail,
        )
    }

    /// One audit entry of a pull, and its log line: the endpoint and its pin in place of a
    /// session, and the identity whose grant it was checked under.
    fn record_pull(&self, pull: &Pull, op: &str, refusal: Option<&Refusal>, detail: Option<Value>) {
        match refusal {
            Some(r) => info!(
                self.log,
                "admin: pulled {op} from {} as {}: {}: {}",
                pull.endpoint,
                pull.identity,
                r.code.as_str(),
                safe_text(&r.text, SHOWN_MAX)
            ),
            None => info!(
                self.log,
                "admin: pulled {op} from {} as {}: ok", pull.endpoint, pull.identity
            ),
        }
        let who = json!({
            "via": "pull",
            "identity": pull.identity,
            "endpoint": pull.endpoint,
            "fingerprint": pull.fingerprint,
        });
        if let Err(e) = self.audit.record(who, op, refusal, detail) {
            info!(self.log, "admin: cannot write the admin audit file: {e}");
        }
    }
}
