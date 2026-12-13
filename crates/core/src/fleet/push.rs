//! Pushing config to a fleet (decision 0015 §11, §12): [`Fleet::plan`] and [`Fleet::push`], the
//! admin's side of the node's `config.get`, `plan`, `apply` and `confirm`.
//!
//! A push is N independent conversations, never a distributed transaction: each node gets its
//! own bundle, signed for its id and built on its own chain (`seq` past its highest generation,
//! `prev` the hash it applied), and partial success is a normal result. Nodes go in **waves**
//! (`1,3,rest`), each finished, confirms included, before the next starts; with
//! `stop_on_failure` a failure stops the later waves. A node reached `via` another goes before
//! the node it is reached through, so a push to the hop cannot cut the path to it first. An
//! unreachable node is retried with back-off until its bundle's validity ends; then it is
//! expired, and the admin plans again against its current state.
//!
//! The transport and the key are seams, [`Admin`] and [`Signer`]: the engine never dials and
//! never holds a private key unless the caller gives it one ([`KeySigner`]). Role symmetry
//! (decision 0017): a node of the fleet is a server or a client alike.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use russh::keys::PrivateKey;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::time::Instant;

use super::bundle::{Body, Bundle};
use super::topology::{Fleet, FleetFile, NodeEntry};
use crate::admin::{Code, Refusal};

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

/// What an [`Admin`] call answers: the node's `ok` value, or why there is none.
pub type CallFuture = Pin<Box<dyn Future<Output = Result<Value, Failure>> + Send>>;

/// Sends one request to a pinned node: the seam the admin's client fills (crs-rdqf.6.2), over
/// whichever route reaches the node. It must check the node's host key against
/// `entry.fingerprint` and bound what it reads before it parses it.
pub trait Admin: Send + Sync {
    /// Send `call` to node `name`, pinned by `entry`.
    fn call(&self, name: &str, entry: &NodeEntry, call: Call) -> CallFuture;
}

/// What a [`Signer`] answers: the bundle with one more signature.
pub type SignFuture = Pin<Box<dyn Future<Output = Result<Bundle, String>> + Send>>;

/// Adds the admin's signature to a bundle, in the namespace of `domain`: a key in memory, an SSH
/// agent or a hardware token (0015 §12).
pub trait Signer: Send + Sync {
    /// Sign `bundle` and give it back.
    fn sign(&self, bundle: Bundle, domain: &str) -> SignFuture;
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
        }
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
    /// It went in, but the confirm failed, so the node rolls it back.
    RolledBack { text: String },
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
}

/// One node's plan: the bundle the admin signed, and the node's answer (0015 §5).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NodePlan {
    /// The signed bundle; push it with `apply` before it expires.
    pub bundle: Bundle,
    /// The node's own diff, refusals and effects.
    pub plan: Value,
}

/// The longest text from a node kept: a refusal's reason, an error.
const MAX_TEXT: usize = 256;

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
        let node = Conversation::new(admin, signer, &self.file(), name, desired, options)
            .ok_or_else(|| Failure::Refused(Refusal::new(Code::Invalid, stranger(name))))?;
        let chain = node.chain().await?;
        let bundle = node.bundle(&chain, options.valid_for).await?;
        let (document, _) = sealed(&bundle)?;
        let plan = node.ask(Call::Plan { bundle: document }).await?;
        Ok(NodePlan { bundle, plan })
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
        };
        let mut queue = order.iter();
        for (index, size) in options.waves.split(order.len()).into_iter().enumerate() {
            let wave: Vec<&String> = queue.by_ref().take(size).collect();
            on(&PushEvent::Wave {
                index,
                nodes: wave.iter().map(|n| n.to_string()).collect(),
            });
            let mut outcomes = BTreeMap::new();
            if report.stopped.is_some() {
                for name in &wave {
                    outcomes.insert(name.to_string(), Outcome::Skipped);
                }
            } else {
                let mut running = tokio::task::JoinSet::new();
                for name in &wave {
                    let node = Conversation::new(
                        admin.clone(),
                        signer.clone(),
                        &file,
                        name,
                        &desired[*name],
                        options,
                    )
                    .expect("every name was checked against the file");
                    running.spawn(async move { (node.name.clone(), node.push().await) });
                }
                while let Some(done) = running.join_next().await {
                    let (name, outcome) = done.map_err(|e| format!("a push task failed: {e}"))?;
                    on(&PushEvent::Node(result(
                        &file.nodes[&name],
                        &name,
                        index,
                        &outcome,
                    )));
                    outcomes.insert(name, outcome);
                }
            }
            let failed = outcomes.values().filter(|o| o.failed()).count();
            for name in &wave {
                let outcome = outcomes.remove(*name).unwrap_or(Outcome::Skipped);
                if outcome == Outcome::Skipped {
                    on(&PushEvent::Node(result(
                        &file.nodes[*name],
                        name,
                        index,
                        &outcome,
                    )));
                }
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
    applied: Option<String>,
    /// The generation in force.
    seq: u64,
}

/// The admin's conversation with one node.
struct Conversation {
    admin: Arc<dyn Admin>,
    signer: Arc<dyn Signer>,
    name: String,
    entry: NodeEntry,
    fleet: String,
    desired: Map<String, Value>,
    options: PushOptions,
}

/// One attempt's end: an outcome, or unreachable (with the hash of a bundle that may have gone
/// in) and worth retrying.
enum Attempt {
    Done(Outcome),
    Unreachable { error: String, sent: Option<String> },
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
            name: name.to_owned(),
            entry: file.nodes.get(name)?.clone(),
            fleet: file.fleet.clone(),
            desired: desired.clone(),
            options: options.clone(),
        })
    }

    async fn ask(&self, call: Call) -> Result<Value, Failure> {
        self.admin
            .call(&self.name, &self.entry, call)
            .await
            .map_err(bounded)
    }

    /// `config.get`, read strictly.
    async fn chain(&self) -> Result<Chain, Failure> {
        let answer = self.ask(Call::ConfigGet).await?;
        let malformed = |what: &str| Failure::Error(format!("a malformed config.get: {what}"));
        let seq = answer
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| malformed("no seq"))?;
        let applied = match answer.get("applied") {
            None | Some(Value::Null) => None,
            Some(Value::String(hash)) if hash.len() <= MAX_TEXT => Some(hash.clone()),
            Some(_) => return Err(malformed("applied is not a hash")),
        };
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
        Ok(Chain { next, applied, seq })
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
            target: self.entry.fingerprint.clone(),
            seq: chain.next,
            prev: chain.applied.clone(),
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
    async fn push(self) -> Outcome {
        let deadline = Instant::now() + self.options.valid_for;
        let mut wait = self.options.retry_first;
        let mut sent: Option<String> = None;
        loop {
            let error = match self.attempt(deadline, sent.as_deref()).await {
                Attempt::Done(outcome) => return outcome,
                Attempt::Unreachable { error, sent: maybe } => {
                    sent = maybe.or(sent);
                    error
                }
            };
            let now = Instant::now();
            if now >= deadline {
                return Outcome::Expired { last: error };
            }
            tokio::time::sleep(wait.min(deadline - now)).await;
            if Instant::now() >= deadline {
                return Outcome::Expired { last: error };
            }
            wait = (wait * 2).min(self.options.retry_max);
        }
    }

    /// One try: read the chain, sign a bundle on it, apply it, confirm it if asked.
    async fn attempt(&self, deadline: Instant, sent: Option<&str>) -> Attempt {
        let chain = match self.chain().await {
            Ok(chain) => chain,
            Err(failure) => return failed(failure, None),
        };
        if sent.is_some() && chain.applied.as_deref() == sent {
            // The last apply went in and its answer was lost.
            return Attempt::Done(Outcome::Applied {
                generation: chain.seq,
                confirmed: false,
            });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let bundle = match self.bundle(&chain, left).await {
            Ok(bundle) => bundle,
            Err(failure) => return failed(failure, None),
        };
        let (document, hash) = match sealed(&bundle) {
            Ok(both) => both,
            Err(failure) => return failed(failure, None),
        };
        let apply = Call::Apply {
            bundle: document,
            confirm_secs: self.options.confirm_secs,
        };
        let answer = match self.ask(apply).await {
            Ok(answer) => answer,
            Err(failure) => return failed(failure, Some(hash)),
        };
        if answer.get("pending").and_then(Value::as_bool) == Some(true) {
            return Attempt::Done(Outcome::Pending);
        }
        let Some(generation) = answer.get("generation").and_then(Value::as_u64) else {
            return Attempt::Done(Outcome::Error {
                text: "a malformed apply answer: no generation".into(),
            });
        };
        let window = answer
            .get("confirm_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if window == 0 {
            return Attempt::Done(Outcome::Applied {
                generation,
                confirmed: false,
            });
        }
        Attempt::Done(match self.ask(Call::Confirm).await {
            Ok(_) => Outcome::Applied {
                generation,
                confirmed: true,
            },
            Err(Failure::Refused(refusal)) => Outcome::RolledBack { text: refusal.text },
            Err(Failure::Unreachable(e) | Failure::Error(e)) => Outcome::RolledBack {
                text: format!("the confirm could not be sent: {e}"),
            },
        })
    }
}

/// The signed bundle's document, and its hash (the next bundle's `prev`).
fn sealed(bundle: &Bundle) -> Result<(String, String), Failure> {
    let error = |e: String| Failure::Error(format!("the bundle: {e}"));
    let document = bundle.to_json().map_err(|e| error(e.to_string()))?;
    let document = String::from_utf8(document).map_err(|e| error(e.to_string()))?;
    let hash = bundle.hash().map_err(|e| error(e.to_string()))?;
    Ok((document, hash))
}

fn stranger(name: &str) -> String {
    format!("{name:?} is not a node of the fleet file")
}

/// A failed step as an attempt's end: unreachable is retried, the rest is final.
fn failed(failure: Failure, sent: Option<String>) -> Attempt {
    match failure {
        Failure::Unreachable(error) => Attempt::Unreachable { error, sent },
        Failure::Refused(refusal) => Attempt::Done(Outcome::Refused(refusal)),
        Failure::Error(text) => Attempt::Done(Outcome::Error { text }),
    }
}

/// `failure` with its node-written text cut to [`MAX_TEXT`].
fn bounded(failure: Failure) -> Failure {
    match failure {
        Failure::Unreachable(e) => Failure::Unreachable(cut(e)),
        Failure::Refused(r) => Failure::Refused(Refusal::new(r.code, cut(r.text))),
        Failure::Error(e) => Failure::Error(cut(e)),
    }
}

fn cut(text: String) -> String {
    if text.len() <= MAX_TEXT {
        return text;
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}
