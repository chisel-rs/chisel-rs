//! Pushing config to a fleet (decision 0015 §11, §12): [`Fleet::plan`] and [`Fleet::push`], the
//! admin's side of the node's `config.get`, `plan`, `apply` and `confirm`.
//!
//! A push is N independent conversations, never a distributed transaction: each node gets its
//! own bundle, signed for its id and built on its own chain (`seq` past its highest generation,
//! `prev` the hash it applied), and partial success is a normal result. Nodes go in **waves**
//! (`1,3,rest`), each finished, confirms included, before the next starts; with
//! `stop_on_failure` a failure stops the later waves. A node reached `via` another goes before
//! the node it is reached through, so a push to the hop cannot cut the path to it first. An
//! unreachable node (a call unanswered for `call_timeout` counts) is retried with back-off
//! until its bundle's validity ends; then it is expired, and the admin plans again against its
//! current state. A retry resends the bundle signed the first time, and only while the node
//! still has the hash it was built on: a node that moved meanwhile is a `Conflict`, never
//! overwritten. A confirm that does not arrive is retried within its window, and a push is
//! called rolled back only once the node shows it.
//!
//! The transport and the key are seams, [`Admin`] and [`Signer`]: the engine never dials and
//! never holds a private key unless the caller gives it one ([`KeySigner`]). Role symmetry
//! (decision 0017): a node of the fleet is a server or a client alike.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use russh::keys::PrivateKey;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::time::Instant;

use super::MAX_TEXT;
use super::bundle::{Body, Bundle};
use super::drift::{Drift, DriftFile, Observed, Pushed, applied_hash, judge, refusal};
use super::release::{Digest, Header};
use super::topology::{Fleet, FleetFile, NodeEntry, Route};
use crate::admin::{Code, Refusal};
use crate::control::safe_text;

/// One request to a node's `admin@D` channel (0015 §4).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Call {
    /// `config.get`: the node's pushable config and its chain.
    ConfigGet,
    /// `plan`: what the bundle would do; changes nothing.
    Plan {
        /// The bundle document.
        bundle: String,
    },
    /// `apply`: put the bundle in force.
    Apply {
        /// The bundle document.
        bundle: String,
        /// The confirm window asked for, if any.
        confirm_secs: Option<u64>,
    },
    /// `confirm`: keep the generation the last apply put in force.
    Confirm,
    /// `rollback`: re-apply the previous generation as a new one (0015 §8).
    Rollback,
}

/// Why a call did not answer `ok`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The node could not be reached, or the answer was lost: worth retrying.
    Unreachable(String),
    /// The node refused, with its code and reason.
    Refused(Refusal),
    /// Something on the admin's side: a malformed answer, a signer that failed.
    Error(String),
}

impl Failure {
    /// The failure with its text cut to [`MAX_TEXT`] characters and the characters that drive a
    /// terminal or reorder text shown as `?`: node-written text reaches a terminal or a UI.
    pub fn safe(self) -> Failure {
        let safe = |text: String| safe_text(&text, MAX_TEXT);
        match self {
            Failure::Unreachable(e) => Failure::Unreachable(safe(e)),
            Failure::Refused(r) => Failure::Refused(Refusal::new(r.code, safe(r.text))),
            Failure::Error(e) => Failure::Error(safe(e)),
        }
    }
}

/// One line: `unreachable: …`, `refused (code): …`, or the error.
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Unreachable(e) => write!(f, "unreachable: {e}"),
            Failure::Refused(r) => write!(f, "refused ({}): {}", r.code.as_str(), r.text),
            Failure::Error(e) => f.write_str(e),
        }
    }
}

/// What an [`Admin`] call answers: the node's `ok` value, or why there is none.
pub type CallFuture = Pin<Box<dyn Future<Output = Result<Value, Failure>> + Send>>;

/// Sends one request to a pinned node: the seam the admin's client fills (crs-rdqf.6.2), over
/// the route the fleet file gives. It must check each hop's host key against its pin before it
/// sends anything, and bound what it reads before it parses it.
pub trait Admin: Send + Sync {
    /// Send `call` to the node at the end of `route`.
    fn call(&self, route: &Route, call: Call) -> CallFuture;
}

/// What a [`Signer`] answers: the bundle with one more signature.
pub type SignFuture = Pin<Box<dyn Future<Output = Result<Bundle, String>> + Send>>;

/// What a [`Signer`] answers for a release: the header with one more signature.
pub type SignReleaseFuture = Pin<Box<dyn Future<Output = Result<Header, String>> + Send>>;

/// Adds the admin's signature to a bundle or a release header, in the namespace of `domain`: a
/// key in memory, an SSH agent or a hardware token (0015 §12). It never gives out the key.
pub trait Signer: Send + Sync {
    /// Sign `bundle` and give it back.
    fn sign(&self, bundle: Bundle, domain: &str) -> SignFuture;

    /// Sign a release `header` (0021 §4) and give it back. A signer that cannot says so.
    fn sign_release(&self, header: Header, domain: &str) -> SignReleaseFuture {
        let _ = (header, domain);
        Box::pin(async { Err("this signer does not sign releases".to_owned()) })
    }

    /// The `SHA256:` fingerprint of the key it signs with, when it knows it without signing:
    /// lets the caller refuse a key it would not accept before a hardware key is touched.
    fn fingerprint(&self) -> Option<String> {
        None
    }
}

/// A [`Signer`] holding the private key itself.
pub struct KeySigner {
    key: PrivateKey,
}

impl KeySigner {
    pub fn new(key: PrivateKey) -> KeySigner {
        KeySigner { key }
    }
}

impl Signer for KeySigner {
    fn sign(&self, mut bundle: Bundle, domain: &str) -> SignFuture {
        let signed = bundle
            .sign(&self.key, domain)
            .map(|()| bundle)
            .map_err(|e| e.to_string());
        Box::pin(async move { signed })
    }

    fn sign_release(&self, mut header: Header, domain: &str) -> SignReleaseFuture {
        let signed = header
            .sign(&self.key, domain)
            .map(|()| header)
            .map_err(|e| e.to_string());
        Box::pin(async move { signed })
    }

    fn fingerprint(&self) -> Option<String> {
        Some(crate::identities::fingerprint(self.key.public_key()))
    }
}

/// How many nodes each wave takes (0015 §11): counts, then optionally `rest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Waves {
    counts: Vec<usize>,
}

impl Waves {
    /// Reads `1,3,rest`: positive counts, and `rest` only last. The nodes no count takes go in
    /// one last wave, whether `rest` is written or not.
    pub fn parse(spec: &str) -> Result<Waves, String> {
        let parts: Vec<&str> = spec.split(',').collect();
        let mut counts = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            if *part == "rest" && i + 1 == parts.len() {
                break;
            }
            let count = Some(part)
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse::<usize>().ok())
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    format!(
                        "waves {spec:?}: {part:?} is not a positive count, and `rest` may only come last"
                    )
                })?;
            counts.push(count);
        }
        Ok(Waves { counts })
    }

    /// The sizes of the waves over `nodes` nodes.
    pub fn split(&self, nodes: usize) -> Vec<usize> {
        let mut left = nodes;
        let mut sizes = Vec::new();
        for &count in &self.counts {
            if left == 0 {
                break;
            }
            let size = count.min(left);
            sizes.push(size);
            left -= size;
        }
        if left > 0 {
            sizes.push(left);
        }
        sizes
    }
}

/// How a push runs: the defaults, each settable.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PushOptions {
    /// The extension domain: bundles are signed in its namespace.
    pub domain: String,
    /// The waves; the default is one wave of every node.
    pub waves: Waves,
    /// Whether a failure in a wave stops the later waves. Default: no.
    pub stop_on_failure: bool,
    /// How long a bundle is valid (its `not_after`), and so how long an unreachable node is
    /// retried. Default: 15 minutes (0015 §5).
    pub valid_for: Duration,
    /// The confirm window to ask for; `None` leaves it to the node (0015 §8).
    pub confirm_secs: Option<u64>,
    /// The first wait before retrying an unreachable node; it doubles. Default: 1 second.
    pub retry_first: Duration,
    /// The longest wait between retries. Default: 1 minute.
    pub retry_max: Duration,
    /// How long one call may go unanswered before it counts as unreachable. Default: 30
    /// seconds.
    pub call_timeout: Duration,
    /// The nodes, by name, to push to even if they drifted (0015 §11): the admin's explicit
    /// re-push over what changed on them. Only matters while drift is tracked
    /// ([`Fleet::track_drift`]). Default: none.
    pub repush: BTreeSet<String>,
}

impl PushOptions {
    pub fn new(domain: impl Into<String>) -> PushOptions {
        PushOptions {
            domain: domain.into(),
            waves: Waves::default(),
            stop_on_failure: false,
            valid_for: Duration::from_secs(15 * 60),
            confirm_secs: None,
            retry_first: Duration::from_secs(1),
            retry_max: Duration::from_secs(60),
            call_timeout: Duration::from_secs(30),
            repush: BTreeSet::new(),
        }
    }

    /// The longest `valid_for`: a day.
    pub const MAX_VALID: Duration = Duration::from_secs(24 * 3600);

    /// Why these options cannot run a push, if they cannot.
    fn check(&self) -> Result<(), String> {
        if self.valid_for.is_zero() || self.valid_for > PushOptions::MAX_VALID {
            return Err(format!(
                "valid_for {:?} is not between 0 and {:?}",
                self.valid_for,
                PushOptions::MAX_VALID
            ));
        }
        if self.retry_first.is_zero() || self.retry_max < self.retry_first {
            return Err(format!(
                "retry_first {:?} must be above 0 and at most retry_max {:?}",
                self.retry_first, self.retry_max
            ));
        }
        if self.call_timeout.is_zero() {
            return Err("call_timeout must be above 0".into());
        }
        Ok(())
    }
}

/// How the push to one node ended (0015 §11).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Outcome {
    /// In force as `generation`; `confirmed` when the node asked for a confirm and got it.
    Applied { generation: u64, confirmed: bool },
    /// Held for the node's local operator (`apply: "local-approval"`).
    Pending,
    /// The node refused it.
    Refused(Refusal),
    /// It went in, the confirm did not, and the node shows it rolled back.
    RolledBack { text: String },
    /// It went in, the confirm did not, and the node still shows it: it may yet roll back.
    Unknown { text: String },
    /// The node stayed unreachable until the bundle expired: plan again.
    Expired { last: String },
    /// Something on the admin's side, or a malformed answer.
    Error { text: String },
    /// Not tried: an earlier wave failed.
    Skipped,
}

impl Outcome {
    /// Whether it counts as a failure for `stop_on_failure`.
    pub fn failed(&self) -> bool {
        matches!(
            self,
            Outcome::Refused(_)
                | Outcome::RolledBack { .. }
                | Outcome::Unknown { .. }
                | Outcome::Expired { .. }
                | Outcome::Error { .. }
        )
    }
}

/// One node's result.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct NodeResult {
    /// The admin's name for it.
    pub name: String,
    /// Its node id.
    pub id: String,
    /// The wave it was in, from 0.
    pub wave: usize,
    pub outcome: Outcome,
}

/// What a push reports as it goes.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PushEvent {
    /// Wave `index` starts with these nodes.
    Wave { index: usize, nodes: Vec<String> },
    /// One node is done.
    Node(NodeResult),
    /// Wave `wave` failed and the later waves are skipped.
    Stopped { wave: usize, reason: String },
    /// A push to node `name` went in, and could not be recorded in the drift file.
    Unrecorded { name: String, reason: String },
}

/// What a push did.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PushReport {
    /// The nodes in the order they were pushed.
    pub order: Vec<String>,
    /// Every node's result, in that order.
    pub results: Vec<NodeResult>,
    /// The wave that stopped the push, if one did.
    pub stopped: Option<usize>,
    /// The nodes whose push went in and could not be recorded in the drift file, and why: their
    /// drift shows as such until the admin adopts them.
    pub unrecorded: BTreeMap<String, String>,
}

/// One node's plan: the bundle the admin signed, and the node's answer (0015 §5).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NodePlan {
    /// The signed bundle; push it with `apply` before it expires.
    pub bundle: Bundle,
    /// The node's own diff, refusals and effects.
    pub plan: Value,
    /// The node's drift as the plan read it, while drift is tracked (0015 §11).
    pub drift: Option<Drift>,
}

impl Fleet {
    /// The order a push goes in: a node reached `via` another before the node it is reached
    /// through (deepest first), then by name.
    pub fn push_order(&self, names: &[String]) -> Vec<String> {
        let file = self.file();
        let mut order = names.to_vec();
        order.sort_by(|a, b| file.hops(b).cmp(&file.hops(a)).then_with(|| a.cmp(b)));
        order
    }

    /// Builds and signs node `name`'s bundle of `desired` on its own chain, and asks the node to
    /// plan it. Nothing changes on the node.
    pub async fn plan(
        &self,
        admin: Arc<dyn Admin>,
        signer: Arc<dyn Signer>,
        name: &str,
        desired: &Map<String, Value>,
        options: &PushOptions,
    ) -> Result<NodePlan, Failure> {
        options.check().map_err(Failure::Error)?;
        let node = Conversation::new(admin, signer, &self.file(), name, desired, options)
            .ok_or_else(|| Failure::Refused(Refusal::new(Code::Invalid, stranger(name))))?;
        let chain = node.chain().await?;
        let drift = self.drift_file().map(|file| {
            judge(
                &file.get(name),
                &node.route.entry().fingerprint,
                chain.seen(),
            )
        });
        let bundle = node.bundle(&chain, options.valid_for).await?;
        let document = seal(&bundle, chain.local)?.document;
        let plan = node.ask(Call::Plan { bundle: document }).await?;
        Ok(NodePlan {
            bundle,
            plan,
            drift,
        })
    }

    /// Pushes `desired` to each of its nodes, in waves (0015 §11), telling `on` as it goes. A
    /// name the fleet file does not pin is refused before any node is asked.
    pub async fn push(
        &self,
        admin: Arc<dyn Admin>,
        signer: Arc<dyn Signer>,
        desired: &BTreeMap<String, Map<String, Value>>,
        options: &PushOptions,
        mut on: impl FnMut(&PushEvent),
    ) -> Result<PushReport, String> {
        options.check()?;
        let file = self.file();
        if let Some(stranger_name) = desired.keys().find(|n| !file.nodes.contains_key(*n)) {
            return Err(stranger(stranger_name));
        }
        let names: Vec<String> = desired.keys().cloned().collect();
        let order = self.push_order(&names);
        let mut report = PushReport {
            order: order.clone(),
            results: Vec::new(),
            stopped: None,
            unrecorded: BTreeMap::new(),
        };
        let mut queue = order.iter();
        for (index, size) in options.waves.split(order.len()).into_iter().enumerate() {
            let wave: Vec<&String> = queue.by_ref().take(size).collect();
            on(&PushEvent::Wave {
                index,
                nodes: wave.iter().map(|n| n.to_string()).collect(),
            });
            let mut outcomes = BTreeMap::new();
            if report.stopped.is_none() {
                let run = Run {
                    file: &file,
                    admin: &admin,
                    signer: &signer,
                    desired,
                    options,
                    drift: self.drift_file(),
                };
                for level in by_depth(&file, &wave) {
                    run.level(level, |name, ended| {
                        let Ended { outcome, pushed } = ended;
                        on(&PushEvent::Node(result(
                            &file.nodes[&name],
                            &name,
                            index,
                            &outcome,
                        )));
                        if let Some(reason) = self.record(&name, &outcome, pushed) {
                            on(&PushEvent::Unrecorded {
                                name: name.clone(),
                                reason: reason.clone(),
                            });
                            report.unrecorded.insert(name.clone(), reason);
                        }
                        outcomes.insert(name, outcome);
                    })
                    .await;
                }
            }
            let failed = outcomes.values().filter(|o| o.failed()).count();
            for name in &wave {
                let outcome = outcomes.remove(*name).unwrap_or_else(|| {
                    let skipped = Outcome::Skipped;
                    on(&PushEvent::Node(result(
                        &file.nodes[*name],
                        name,
                        index,
                        &skipped,
                    )));
                    skipped
                });
                report
                    .results
                    .push(result(&file.nodes[*name], name, index, &outcome));
            }
            if options.stop_on_failure && failed > 0 && report.stopped.is_none() {
                report.stopped = Some(index);
                on(&PushEvent::Stopped {
                    wave: index,
                    reason: format!("{failed} of {} nodes failed", wave.len()),
                });
            }
        }
        Ok(report)
    }
}

impl Fleet {
    /// Asks node `name` to roll back to its previous generation, once: a rollback is never
    /// retried, so an unreachable node is the admin's to try again. A name the fleet file does
    /// not pin is refused before any node is asked. The answer is the node's (`generation`,
    /// `to`, …); the drift record is left as it was, so the node shows drifted until the admin
    /// adopts it or re-pushes it (0015 §11).
    pub async fn rollback(
        &self,
        admin: Arc<dyn Admin>,
        name: &str,
        call_timeout: Duration,
    ) -> Result<Value, Failure> {
        let route = self
            .file()
            .route(name)
            .ok_or_else(|| Failure::Refused(Refusal::new(Code::Invalid, stranger(name))))?;
        ask(&*admin, &route, Call::Rollback, call_timeout).await
    }

    /// Records in the drift file, while drift is tracked, what an applied push put in force;
    /// why it could not, if it could not.
    fn record(&self, name: &str, outcome: &Outcome, pushed: Option<Pushed>) -> Option<String> {
        let drift = self.drift_file()?;
        if !matches!(outcome, Outcome::Applied { .. }) {
            return None;
        }
        let Some(pushed) = pushed else {
            return Some("the node gave no hash of its own config".into());
        };
        drift.record(name, pushed).err()
    }
}

/// A wave's nodes by `via` depth, deepest first: a node is done, confirm included, before the
/// node that reaches it is touched (0015 §11, reach-through-self).
fn by_depth<'a>(file: &FleetFile, wave: &[&'a String]) -> Vec<Vec<&'a String>> {
    let mut levels: BTreeMap<Reverse<usize>, Vec<&String>> = BTreeMap::new();
    for name in wave {
        levels
            .entry(Reverse(file.hops(name)))
            .or_default()
            .push(name);
    }
    levels.into_values().collect()
}

/// What every node of a push shares.
struct Run<'a> {
    file: &'a FleetFile,
    admin: &'a Arc<dyn Admin>,
    signer: &'a Arc<dyn Signer>,
    desired: &'a BTreeMap<String, Map<String, Value>>,
    options: &'a PushOptions,
    /// The drift file, while drift is tracked.
    drift: Option<&'a DriftFile>,
}

impl Run<'_> {
    /// Pushes to `level`'s nodes at once, telling `done` of each as it ends; a node whose task
    /// panicked ends in an error, and the others still finish.
    async fn level(&self, level: Vec<&String>, mut done: impl FnMut(String, Ended)) {
        let mut running = tokio::task::JoinSet::new();
        let mut names = HashMap::new();
        for name in level {
            let mut node = Conversation::new(
                self.admin.clone(),
                self.signer.clone(),
                self.file,
                name,
                &self.desired[name],
                self.options,
            )
            .expect("every name was checked against the file");
            node.tracked = self.drift.is_some();
            if !self.options.repush.contains(name) {
                node.record = self.drift.map(|drift| drift.get(name));
            }
            names.insert(running.spawn(node.push()).id(), name.clone());
        }
        while let Some(ended) = running.join_next_with_id().await {
            match ended {
                Ok((id, outcome)) => done(names[&id].clone(), outcome),
                Err(e) => done(
                    names[&e.id()].clone(),
                    Ended {
                        outcome: Outcome::Error {
                            text: format!("the push to this node panicked: {e}"),
                        },
                        pushed: None,
                    },
                ),
            }
        }
    }
}

fn result(entry: &NodeEntry, name: &str, wave: usize, outcome: &Outcome) -> NodeResult {
    NodeResult {
        name: name.to_owned(),
        id: entry.fingerprint.clone(),
        wave,
        outcome: outcome.clone(),
    }
}

/// What a node's `config.get` says its chain is.
struct Chain {
    /// One past the node's highest generation.
    next: u64,
    /// The hash of the bundle in force.
    applied: Option<Digest>,
    /// The hash of the node's own pushable config, if it gave a well-formed one.
    local: Option<Digest>,
}

impl Chain {
    /// The hashes the node gave, for the drift check.
    fn seen(&self) -> Observed {
        Observed {
            applied: self.applied,
            local: self.local,
        }
    }
}

/// How the push to one node ended, and what it put in force there.
struct Ended {
    outcome: Outcome,
    /// What the drift file records for an applied push.
    pushed: Option<Pushed>,
}

/// The admin's conversation with one node.
struct Conversation {
    admin: Arc<dyn Admin>,
    signer: Arc<dyn Signer>,
    route: Route,
    fleet: String,
    desired: Map<String, Value>,
    options: PushOptions,
    /// While drift is tracked and the node is not re-pushed: its record, or why there is none.
    /// The push goes ahead only over what it records.
    record: Option<Result<Option<Pushed>, String>>,
    /// Whether drift is tracked: then a retry goes ahead only while the node's own config is
    /// still what the push read, re-pushed or not.
    tracked: bool,
}

/// The bundle a push sends a node, signed once and resent on every retry.
struct Sealed {
    document: String,
    hash: Digest,
    seq: u64,
    /// The hash it was built on: the node must still have it in force.
    prev: Option<Digest>,
    /// The hash of the node's own config when it was built.
    local: Option<Digest>,
}

/// One attempt's end: an outcome, or unreachable and worth retrying.
enum Attempt {
    Done(Outcome),
    Retry(String),
}

/// Waits that double from `retry_first` to `retry_max`, until a deadline.
struct Backoff {
    wait: Duration,
    max: Duration,
    until: Instant,
}

impl Backoff {
    fn new(options: &PushOptions, until: Instant) -> Backoff {
        Backoff {
            wait: options.retry_first,
            max: options.retry_max,
            until,
        }
    }

    /// Waits before the next try; `false` once the deadline has come.
    async fn pause(&mut self) -> bool {
        let now = Instant::now();
        if now >= self.until {
            return false;
        }
        tokio::time::sleep(self.wait.min(self.until - now)).await;
        self.wait = self.wait.saturating_mul(2).min(self.max);
        Instant::now() < self.until
    }
}

impl Conversation {
    /// The conversation with node `name`; `None` if the fleet file does not pin it.
    fn new(
        admin: Arc<dyn Admin>,
        signer: Arc<dyn Signer>,
        file: &FleetFile,
        name: &str,
        desired: &Map<String, Value>,
        options: &PushOptions,
    ) -> Option<Conversation> {
        Some(Conversation {
            admin,
            signer,
            route: file.route(name)?,
            fleet: file.fleet.clone(),
            desired: desired.clone(),
            options: options.clone(),
            record: None,
            tracked: false,
        })
    }

    /// One call, bounded in time and in the text it brings back.
    async fn ask(&self, call: Call) -> Result<Value, Failure> {
        ask(&*self.admin, &self.route, call, self.options.call_timeout).await
    }

    /// `config.get`, read strictly.
    async fn chain(&self) -> Result<Chain, Failure> {
        let answer = self.ask(Call::ConfigGet).await?;
        let malformed = |what: &str| Failure::Error(format!("a malformed config.get: {what}"));
        let seq = answer
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| malformed("no seq"))?;
        let applied = applied_hash(&answer).map_err(malformed)?;
        let mut high = seq;
        if let Some(generations) = answer.get("generations") {
            let generations = generations
                .as_array()
                .ok_or_else(|| malformed("generations is not a list"))?;
            for generation in generations {
                let generation = generation
                    .as_u64()
                    .ok_or_else(|| malformed("a generation is not a number"))?;
                high = high.max(generation);
            }
        }
        let next = high
            .checked_add(1)
            .ok_or_else(|| malformed("seq at its maximum"))?;
        let local = answer
            .get("hash")
            .and_then(Value::as_str)
            .and_then(Digest::parse);
        Ok(Chain {
            next,
            applied,
            local,
        })
    }

    /// The node's bundle of `desired` on `chain`, valid for `valid_for`, signed.
    async fn bundle(&self, chain: &Chain, valid_for: Duration) -> Result<Bundle, Failure> {
        let issued = Timestamp::now();
        let not_after = SignedDuration::try_from(valid_for)
            .ok()
            .and_then(|d| issued.checked_add(d).ok())
            .ok_or_else(|| Failure::Error(format!("a validity of {valid_for:?} is too long")))?;
        let body = Body {
            fleet: self.fleet.clone(),
            target: self.route.entry().fingerprint.clone(),
            seq: chain.next,
            prev: chain.applied.map(|hash| hash.to_string()),
            issued,
            not_after,
            config: self.desired.clone(),
            overrides: None,
        };
        self.signer
            .sign(Bundle::new(body), &self.options.domain)
            .await
            .map_err(|e| Failure::Error(format!("signing: {e}")))
    }

    /// Pushes to the node, retrying while it is unreachable, until the bundle would expire.
    async fn push(self) -> Ended {
        let deadline = Instant::now() + self.options.valid_for;
        let mut backoff = Backoff::new(&self.options, deadline);
        let mut sealed = None;
        let mut sent = false;
        let outcome = loop {
            let error = match self.attempt(deadline, &mut sealed, &mut sent).await {
                Attempt::Done(outcome) => break outcome,
                Attempt::Retry(error) => error,
            };
            if !backoff.pause().await {
                break Outcome::Expired { last: error };
            }
        };
        let pushed = sealed.and_then(|sealed| {
            Some(Pushed {
                id: self.route.entry().fingerprint.clone(),
                bundle: Some(sealed.hash),
                local: sealed.local?,
            })
        });
        Ended { outcome, pushed }
    }

    /// Why the push must not go over what the node has now, while drift is tracked: it
    /// drifted from the record, or nothing records what is in force there (0015 §11).
    fn drifted(&self, chain: &Chain) -> Option<Refusal> {
        let record = self.record.as_ref()?;
        let seen = chain.seen();
        let drift = judge(record, &self.route.entry().fingerprint, seen);
        refusal(&drift, seen.applied)
    }

    /// One try: read the chain, sign the bundle on the first, apply it, confirm it if asked.
    /// `sent` says an apply may have gone in without its answer.
    async fn attempt(
        &self,
        deadline: Instant,
        sealed: &mut Option<Sealed>,
        sent: &mut bool,
    ) -> Attempt {
        let chain = match self.chain().await {
            Ok(chain) => chain,
            Err(failure) => return failed(failure),
        };
        let bundle = match sealed {
            Some(bundle) => {
                if *sent && chain.applied == Some(bundle.hash) {
                    // The apply went in and its answer was lost: a confirm may wait for it.
                    return Attempt::Done(self.confirm(bundle, false, deadline).await);
                }
                if chain.applied != bundle.prev {
                    return Attempt::Done(Outcome::Refused(Refusal::new(
                        Code::Conflict,
                        "the node moved since the push read it: plan again",
                    )));
                }
                if self.tracked && chain.local != bundle.local {
                    // Edited while the retry waited: the admin never saw it (0015 §11).
                    let edited = Drift::Drifted {
                        bundle: false,
                        local: true,
                    };
                    let refusal = refusal(&edited, None).expect("drifted is refused");
                    return Attempt::Done(Outcome::Refused(refusal));
                }
                &*bundle
            }
            None => {
                if let Some(refusal) = self.drifted(&chain) {
                    return Attempt::Done(Outcome::Refused(refusal));
                }
                let left = deadline.saturating_duration_since(Instant::now());
                match self
                    .bundle(&chain, left)
                    .await
                    .and_then(|b| seal(&b, chain.local))
                {
                    Ok(bundle) => &*sealed.insert(bundle),
                    Err(failure) => return failed(failure),
                }
            }
        };
        let apply = Call::Apply {
            bundle: bundle.document.clone(),
            confirm_secs: self.options.confirm_secs,
        };
        let answer = match self.ask(apply).await {
            Ok(answer) => answer,
            Err(failure) => {
                *sent = true;
                return failed(failure);
            }
        };
        if answer.get("pending").and_then(Value::as_bool) == Some(true) {
            return Attempt::Done(Outcome::Pending);
        }
        match answer.get("generation").and_then(Value::as_u64) {
            Some(generation) if generation == bundle.seq => {}
            other => {
                return Attempt::Done(Outcome::Error {
                    text: format!(
                        "a malformed apply answer: generation {other:?}, not the bundle's {}",
                        bundle.seq
                    ),
                });
            }
        }
        let window = answer
            .get("confirm_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if window == 0 {
            return Attempt::Done(Outcome::Applied {
                generation: bundle.seq,
                confirmed: false,
            });
        }
        let window = Duration::from_secs(window).min(self.options.valid_for);
        Attempt::Done(self.confirm(bundle, true, Instant::now() + window).await)
    }

    /// Confirms `bundle`, retrying a confirm that does not arrive until `until`. `windowed`: the
    /// node said a confirm waits; otherwise one may (an apply whose answer was lost).
    async fn confirm(&self, bundle: &Sealed, windowed: bool, until: Instant) -> Outcome {
        let mut backoff = Backoff::new(&self.options, until);
        let error = loop {
            match self.ask(Call::Confirm).await {
                Ok(_) => {
                    return Outcome::Applied {
                        generation: bundle.seq,
                        confirmed: true,
                    };
                }
                Err(Failure::Refused(refusal)) => {
                    let nothing_waits = refusal.code == Code::Stale;
                    return self
                        .settled(bundle, refusal.text, nothing_waits, windowed)
                        .await;
                }
                Err(Failure::Unreachable(e) | Failure::Error(e)) => {
                    if !backoff.pause().await {
                        break e;
                    }
                }
            }
        };
        let text = format!("the confirm could not be sent: {error}");
        self.settled(bundle, text, false, windowed).await
    }

    /// What became of `bundle` after a confirm that did not go through, by what the node has in
    /// force: rolled back only once it shows another hash. `nothing_waits`: the node said no
    /// confirm was waiting, so a bundle in force stays (`confirmed` if a window was asked for:
    /// an earlier confirm landed).
    async fn settled(
        &self,
        bundle: &Sealed,
        text: String,
        nothing_waits: bool,
        windowed: bool,
    ) -> Outcome {
        match self.chain().await {
            Ok(chain) if chain.applied != Some(bundle.hash) => Outcome::RolledBack { text },
            Ok(_) if nothing_waits => Outcome::Applied {
                generation: bundle.seq,
                confirmed: windowed,
            },
            Ok(_) => Outcome::Unknown { text },
            Err(failure) => Outcome::Unknown {
                text: format!("{text}; and then {}", failure),
            },
        }
    }
}

/// The signed `bundle`, ready to send: its document, hash (the next bundle's `prev`), `seq` and
/// `prev`, built when the node's own config hashed to `local`.
fn seal(bundle: &Bundle, local: Option<Digest>) -> Result<Sealed, Failure> {
    let error = |e: String| Failure::Error(format!("the bundle: {e}"));
    let digest = |hash: &str| {
        Digest::parse(hash).ok_or_else(|| error(format!("{hash:?} is not a sha256 hash")))
    };
    let document = bundle.to_json().map_err(|e| error(e.to_string()))?;
    Ok(Sealed {
        document: String::from_utf8(document).map_err(|e| error(e.to_string()))?,
        hash: digest(&bundle.hash().map_err(|e| error(e.to_string()))?)?,
        seq: bundle.body.seq,
        prev: bundle.body.prev.as_deref().map(digest).transpose()?,
        local,
    })
}

/// Sends `call` to the node at the end of `route`, bounded in time (`limit`) and in the text it
/// brings back.
pub(super) async fn ask(
    admin: &dyn Admin,
    route: &Route,
    call: Call,
    limit: Duration,
) -> Result<Value, Failure> {
    match tokio::time::timeout(limit, admin.call(route, call)).await {
        Ok(answer) => answer.map_err(Failure::safe),
        Err(_) => Err(Failure::Unreachable(format!("no answer within {limit:?}"))),
    }
}

pub(super) fn stranger(name: &str) -> String {
    format!("{name:?} is not a node of the fleet file")
}

/// A failed step as an attempt's end: unreachable is retried, the rest is final.
fn failed(failure: Failure) -> Attempt {
    match failure {
        Failure::Unreachable(error) => Attempt::Retry(error),
        Failure::Refused(refusal) => Attempt::Done(Outcome::Refused(refusal)),
        Failure::Error(text) => Attempt::Done(Outcome::Error { text }),
    }
}
