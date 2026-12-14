//! The node-side pull (decision 0015 §11, question 6): under `pull` in its admin-limits the node
//! asks the admin side for its newest document through a [`Fetch`], and treats what it gets
//! exactly like a pushed one, under the grant of the identity `pull` names. The channel proves
//! nothing about the content: a hostile endpoint can withhold a document or serve an old one,
//! never a forged one.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use chisel_core::admin::{AdminGrant, Code, Refusal};
use chisel_core::control::safe_text;
use chisel_core::fleet::bundle::Bundle;
use chisel_core::fleet::canonical;
use chisel_core::fleet::pull::{Answer, Have, Pull, Sink, Wanted};
use chisel_core::fleet::release::{self, Form, Part};
use chisel_core::fleet::store;
use serde_json::{Value, json};

use super::apply::Window;
use super::{Hub, writer};
use crate::log::{debug, info};

/// What the node has in force: the generation and its hash, and the release record while it
/// speaks for that generation.
struct Applied {
    generation: Option<(u64, String)>,
    release: Option<store::Release>,
}

impl Applied {
    fn have(&self) -> Have<'_> {
        Have {
            generation: self.generation.as_ref().map(|(n, h)| (*n, h.as_str())),
            release: self.release.as_ref().map(|r| (r.release, r.leaf.as_str())),
        }
    }
}

/// The longest one fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// The most of a fetch's error a log line shows: the endpoint wrote it.
const SHOWN_MAX: usize = 200;

impl Hub {
    /// Pull at once and then every `every`, until the task is dropped. The limits file is live,
    /// and a reload wakes the timer: the next pull is due `every` after the last one, at once if
    /// that has passed; without `pull` the node fetches nothing, and setting it pulls at once.
    pub(crate) async fn pull_every(self: Arc<Self>) {
        let mut last: Option<Instant> = None;
        loop {
            let every = self.limits().pull.as_ref().map(|p| p.every);
            let wait = match (every, last) {
                (None, _) => {
                    last = None;
                    None
                }
                (Some(every), Some(at)) if at.elapsed() < every => Some(every - at.elapsed()),
                (Some(_), _) => {
                    self.pull_once().await;
                    last = Some(Instant::now());
                    continue;
                }
            };
            let changed = self.limits_changed.notified();
            match wait {
                Some(wait) => {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = changed => {}
                    }
                }
                None => changed.await,
            }
        }
    }

    /// One pull: `None` when there is nothing to do (no `pull`, nothing new, the endpoint not
    /// reached), else what became of the document fetched, audited `via: pull`.
    pub(crate) async fn pull_once(self: &Arc<Self>) -> Option<Result<Value, Refusal>> {
        let limits = self.limits();
        let pull = limits.pull.clone()?;
        let fetch = self.fetch.clone()?;
        if let Err(refused) = self.pull_grant(&pull) {
            return Some(Err(refused));
        }
        let largest = limits.largest_document();
        let in_force = self.pull_in_force();
        let wanted = Wanted {
            node: &self.node,
            fleet: &pull.fleet,
            endpoint: &pull.endpoint,
            fingerprint: &pull.fingerprint,
            have: in_force.have(),
        };
        let mut sink = Sink::new(largest);
        let fetched = tokio::time::timeout(FETCH_TIMEOUT, fetch.fetch(wanted, &mut sink)).await;
        match fetched {
            Ok(Ok(Answer::Document)) => {}
            Ok(Ok(Answer::Nothing)) => return None,
            Ok(Err(why)) => {
                let why = safe_text(&why, SHOWN_MAX);
                info!(
                    self.log,
                    "admin: pull from {}: {why}",
                    shown(&pull.endpoint)
                );
                return None;
            }
            Err(_) => {
                info!(
                    self.log,
                    "admin: pull from {}: timed out",
                    shown(&pull.endpoint)
                );
                return None;
            }
        }
        let document = match sink.into_document() {
            Ok(document) => document,
            Err(too_large) => {
                let refused = Refusal::new(Code::Limit, too_large.to_string());
                self.record_pull(&pull, "apply", Err((&refused, "")), None);
                return Some(Err(refused));
            }
        };
        if in_force.holds(&document, limits.max_bundle_bytes) {
            debug!(
                self.log,
                "admin: pull from {}: nothing new",
                shown(&pull.endpoint)
            );
            return None;
        }
        // The grant again: it may have been revoked while the fetch was in flight.
        let grant = match self.pull_grant(&pull) {
            Ok(grant) => grant,
            Err(refused) => return Some(Err(refused)),
        };
        let mut detail = None;
        let result = self.apply_pulled(&document, &grant, &pull, &mut detail);
        let digest = canonical::digest(&document);
        let outcome = result
            .as_ref()
            .map(|_| ())
            .map_err(|r| (r, digest.as_str()));
        self.record_pull(&pull, "apply", outcome, detail);
        Some(result)
    }

    /// What is in force now, for [`Wanted::have`] and to tell a document already applied.
    fn pull_in_force(&self) -> Applied {
        let store = self.store();
        let current = store.current().ok().flatten();
        let generation = current.as_ref().map(|g| (g.seq, g.hash.clone()));
        let release = store.release().ok().flatten().filter(|r| {
            current
                .as_ref()
                .is_some_and(|g| g.seq == r.generation && g.hash == r.view)
        });
        Applied {
            generation,
            release,
        }
    }

    /// The live grant of the identity `pull` names, if it may apply: operator or owner. A
    /// refusal is audited (once while it repeats).
    fn pull_grant(&self, pull: &Pull) -> Result<AdminGrant, Refusal> {
        let grant = self
            .grant_of(&pull.identity)
            .map_err(|why| Refusal::new(Code::Denied, why))
            .and_then(|grant| writer(grant, "pull"));
        if let Err(refused) = &grant {
            self.record_pull(pull, "pull", Err((refused, "")), None);
        }
        grant
    }

    /// `document`, held within the node's bound by its sink, through every check of a pushed
    /// one.
    fn apply_pulled(
        self: &Arc<Self>,
        document: &[u8],
        grant: &AdminGrant,
        pull: &Pull,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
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
    /// session, and the identity whose grant it was checked under. A refusal the same as the
    /// last one audited (the same op, code, reason and document, by its digest) is logged at
    /// debug only, so a refusal met every interval is audited once; a success resets that.
    fn record_pull(
        &self,
        pull: &Pull,
        op: &str,
        outcome: Result<(), (&Refusal, &str)>,
        detail: Option<Value>,
    ) {
        let refusal = outcome.err().map(|(r, _)| r);
        {
            let mut last = self.pull_refused.lock().unwrap_or_else(|e| e.into_inner());
            match outcome {
                Ok(()) => *last = None,
                Err((r, document)) => {
                    let key = format!("{op}\0{}\0{}\0{document}", r.code.as_str(), r.text);
                    if last.as_deref() == Some(key.as_str()) {
                        debug!(self.log, "admin: pulled {op}: {} again", r.code.as_str());
                        return;
                    }
                    *last = Some(key);
                }
            }
        }
        match refusal {
            Some(r) => info!(
                self.log,
                "admin: pulled {op} from {} as {}: {}: {}",
                shown(&pull.endpoint),
                shown(&pull.identity),
                r.code.as_str(),
                safe_text(&r.text, SHOWN_MAX)
            ),
            None => info!(
                self.log,
                "admin: pulled {op} from {} as {}: ok",
                shown(&pull.endpoint),
                shown(&pull.identity)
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

impl Applied {
    /// Whether `document` is what is in force: the bundle of the generation in force, or the
    /// release part of the release accepted last. Nothing it says is acted on: a document taken
    /// for one in force is only not applied again.
    fn holds(&self, document: &[u8], max_part_bytes: usize) -> bool {
        match release::form(document) {
            Some(Form::Bundle) => Bundle::parse(document).ok().is_some_and(|bundle| {
                let hash = bundle.hash().ok();
                self.generation
                    .as_ref()
                    .is_some_and(|(seq, h)| *seq == bundle.body.seq && hash.as_ref() == Some(h))
            }),
            Some(Form::Release) => Part::parse(document, max_part_bytes)
                .ok()
                .is_some_and(|part| {
                    self.release.as_ref().is_some_and(|r| {
                        r.release == part.header.release && r.root == part.header.root.to_string()
                    })
                }),
            None => false,
        }
    }
}

/// Pull setting text for the log: the setting refuses what would draw or hide a line, and the
/// log shows it through the same filter as any other untrusted text.
fn shown(text: &str) -> String {
    safe_text(text, SHOWN_MAX)
}
