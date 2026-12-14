//! The fleet admin's operations (decision 0015 §12), one implementation for `chisel admin` and
//! its control socket: a [`Request`] runs on [`Ops`], which sends event lines as it goes and
//! ends in one [`Reply`]. The CLI prints them, `--json` and the socket send them as they are.
//!
//! Every line leaves here with each string made safe to show (`safe_text`: control and
//! invisible format characters as `?`, at most 256 characters), keys included: a node's answer,
//! its refusals and errors reach a terminal or a UI only that way.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chisel_core::control::safe_text;
use chisel_core::duration::parse_duration;
use chisel_core::fleet::drift::Drift;
use chisel_core::fleet::limits::Ceiling;
use chisel_core::fleet::push::{
    Admin, Failure, Outcome, PushEvent, PushOptions, PushReport, Signer, Waves,
};
use chisel_core::fleet::releases::Error as ReleaseError;
use chisel_core::fleet::topology::{Describe, Fleet, NodeState};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::release::Desk;

/// The most characters of one string a line carries.
pub const MAX_TEXT: usize = 256;

/// How often `watch` asks by default, and the bounds of what it may be asked for.
const WATCH_DEFAULT: Duration = Duration::from_secs(10);
const WATCH_MIN: Duration = Duration::from_secs(1);
const WATCH_MAX: Duration = Duration::from_secs(3600);

/// The desired config of each node, by its name in the fleet file.
pub type Desired = BTreeMap<String, Map<String, Value>>;

/// One request line. Unknown fields and commands are refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", deny_unknown_fields)]
pub enum Request {
    /// The map of the fleet, or one node's `describe`.
    #[serde(rename = "fleet.describe")]
    Describe {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node: Option<String>,
    },
    /// Each node's plan of its desired config, its drift, and the waves a push would take.
    #[serde(rename = "fleet.plan")]
    Plan {
        desired: Desired,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        waves: Option<String>,
    },
    /// Push each node's desired config, in waves.
    #[serde(rename = "fleet.push")]
    Push {
        desired: Desired,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        waves: Option<String>,
        #[serde(default)]
        stop_on_failure: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        valid_for: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        repush: Vec<String>,
    },
    /// Roll one node back to its previous generation.
    #[serde(rename = "fleet.rollback")]
    Rollback { node: String },
    /// Show what one node has in force against its desired config, and only when confirmed
    /// make it the base of the next push.
    #[serde(rename = "fleet.adopt")]
    Adopt {
        node: String,
        desired: Desired,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        confirm: bool,
    },
    /// Tell each node's state and drift, then whatever changes, until the caller stops.
    #[serde(rename = "fleet.watch")]
    Watch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interval: Option<String>,
    },
    /// The release a build would make now: what changes, who must sign. Writes nothing.
    #[serde(rename = "release.plan")]
    ReleasePlan {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        signers: Vec<String>,
    },
    /// Build the next release from the model, unsigned, into the archive, if it changes no
    /// more than `max_changed` nodes.
    #[serde(rename = "release.build")]
    ReleaseBuild {
        max_changed: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        signers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        valid_for: Option<String>,
    },
    /// Recompile the model and sign the release only if the roots agree.
    #[serde(rename = "release.sign")]
    ReleaseSign { release: u64, max_changed: usize },
    /// A release from the archive, and what one node was told in it.
    #[serde(rename = "release.show")]
    ReleaseShow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        release: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node: Option<String>,
    },
    /// One node's whole part of a release: what proves what it was told.
    #[serde(rename = "release.prove")]
    ReleaseProve { release: u64, node: String },
    /// The releases the archive keeps.
    #[serde(rename = "release.list")]
    ReleaseList {},
}

impl Request {
    /// Whether it changes what nodes run or what the admin keeps: a push, a rollback, an adopt
    /// (which changes the drift record), or a release build or signature (which change the
    /// archive). Once started, one of these runs to its end, and only one runs at a time. Asked
    /// only by the control socket's server, which is unix-only.
    #[cfg(unix)]
    pub fn changes_nodes(&self) -> bool {
        matches!(
            self,
            Request::Push { .. }
                | Request::Rollback { .. }
                | Request::Adopt { .. }
                | Request::ReleaseBuild { .. }
                | Request::ReleaseSign { .. }
        )
    }

    /// Whether it is one of `chisel admin release`'s, which need no fleet file or node.
    pub fn is_release(&self) -> bool {
        self.cmd().starts_with("release.")
    }

    /// The request's `cmd`.
    pub fn cmd(&self) -> &'static str {
        match self {
            Request::Describe { .. } => "fleet.describe",
            Request::Plan { .. } => "fleet.plan",
            Request::Push { .. } => "fleet.push",
            Request::Rollback { .. } => "fleet.rollback",
            Request::Adopt { .. } => "fleet.adopt",
            Request::Watch { .. } => "fleet.watch",
            Request::ReleasePlan { .. } => "release.plan",
            Request::ReleaseBuild { .. } => "release.build",
            Request::ReleaseSign { .. } => "release.sign",
            Request::ReleaseShow { .. } => "release.show",
            Request::ReleaseProve { .. } => "release.prove",
            Request::ReleaseList {} => "release.list",
        }
    }
}

/// How an operation ended over its nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Every node did what was asked.
    Ok,
    /// Some did and some did not, or a push went in and could not be recorded.
    Partial,
    /// No node did what was asked: each refused, was unreachable or failed.
    Refused,
}

impl Status {
    /// The status of `done` nodes doing what was asked out of `of`.
    fn of(done: usize, of: usize) -> Status {
        match done {
            _ if done == of => Status::Ok,
            0 => Status::Refused,
            _ => Status::Partial,
        }
    }
}

/// Why a request was not run: an error of the admin's side, before any node is asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub text: String,
}

/// The last line of a request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl Reply {
    pub(super) fn done(cmd: &str, status: Status, result: Value) -> Reply {
        Reply {
            ok: true,
            cmd: Some(cmd.to_owned()),
            status: Some(status),
            result: Some(safe_value(result)),
            error: None,
        }
    }

    /// A request not run, and why.
    pub fn failed(cmd: Option<&str>, code: &str, text: &str) -> Reply {
        Reply {
            ok: false,
            cmd: cmd.map(str::to_owned),
            error: Some(ErrorBody {
                code: code.to_owned(),
                text: safe_text(text, MAX_TEXT),
            }),
            ..Reply::default()
        }
    }

    /// The reply to release request `cmd`: done, or failed with the release error's code.
    pub fn of_release(cmd: &str, ran: Result<Value, ReleaseError>) -> Reply {
        match ran {
            Ok(result) => Reply::done(cmd, Status::Ok, result),
            Err(e) => Reply::failed(Some(cmd), e.code(), &e.to_string()),
        }
    }

    /// The exit code `chisel admin` ends with: 0 done, 3 partial, 4 refused, 1 not run.
    pub fn exit_code(&self) -> u8 {
        match (self.ok, self.status) {
            (false, _) => 1,
            (true, Some(Status::Partial)) => 3,
            (true, Some(Status::Refused)) => 4,
            (true, _) => 0,
        }
    }
}

/// `value` with every string, keys included, made safe to show.
pub fn safe_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(safe_text(&s, MAX_TEXT)),
        Value::Array(items) => Value::Array(items.into_iter().map(safe_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (safe_text(&k, MAX_TEXT), safe_value(v)))
                .collect(),
        ),
        other => other,
    }
}

/// A failure as a line carries it: `kind` (`unreachable`, `refused`, `error`), the refusal's
/// `code`, and the `text`.
fn failure(failure: &Failure) -> Value {
    match failure {
        Failure::Unreachable(text) => json!({"kind": "unreachable", "text": text}),
        Failure::Refused(r) => json!({"kind": "refused", "code": r.code.as_str(), "text": r.text}),
        Failure::Error(text) => json!({"kind": "error", "text": text}),
        other => json!({"kind": "error", "text": other.to_string()}),
    }
}

fn to_value(value: &impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// The waves a push of `order` takes under `spec`, each with its nodes; the wave of the nodes
/// no count takes is marked `rest`, whether `rest` was written or not.
fn waves(spec: Option<&str>, order: &[String]) -> Result<Vec<Value>, String> {
    let parsed = spec.map(Waves::parse).transpose()?.unwrap_or_default();
    let counted = spec.map_or(0, |s| s.split(',').filter(|p| *p != "rest").count());
    let mut queue = order.iter();
    Ok(parsed
        .split(order.len())
        .into_iter()
        .enumerate()
        .map(|(index, size)| {
            let nodes: Vec<&String> = queue.by_ref().take(size).collect();
            json!({"index": index, "nodes": nodes, "rest": spec.is_some() && index >= counted})
        })
        .collect())
}

/// The fleet admin's operations over a fleet, its transport and its signer.
pub struct Ops {
    fleet: Fleet,
    admin: Arc<dyn Admin>,
    describer: Arc<dyn Describe>,
    signer: Arc<dyn Signer>,
    domain: String,
    call_timeout: Duration,
    retry: (Duration, Duration),
    ceiling: Ceiling,
    releases: Option<Desk>,
}

impl Ops {
    /// The operations on `fleet`, its nodes reached through `transport`, bundles signed by
    /// `signer` in the namespace of `domain`. Each call waits 30 seconds at most; adopt checks
    /// against the default ceiling.
    pub fn new<T: Admin + Describe + 'static>(
        fleet: Fleet,
        transport: Arc<T>,
        signer: Arc<dyn Signer>,
        domain: impl Into<String>,
    ) -> Ops {
        Ops {
            fleet,
            admin: transport.clone(),
            describer: transport,
            signer,
            domain: domain.into(),
            call_timeout: Duration::from_secs(30),
            retry: (Duration::from_secs(1), Duration::from_secs(60)),
            ceiling: Ceiling::default(),
            releases: None,
        }
    }

    /// The release desk `release.*` requests run on.
    pub fn releases(mut self, desk: Desk) -> Ops {
        self.releases = Some(desk);
        self
    }

    /// How long one call to a node may go unanswered.
    pub fn call_timeout(mut self, limit: Duration) -> Ops {
        self.call_timeout = limit;
        self
    }

    /// The first and the longest wait between retries of an unreachable node.
    #[cfg(all(test, unix))]
    pub fn retry(mut self, first: Duration, max: Duration) -> Ops {
        self.retry = (first, max);
        self
    }

    /// The ceiling a node's claimed config must fit to be adopted.
    pub fn ceiling(mut self, ceiling: Ceiling) -> Ops {
        self.ceiling = ceiling;
        self
    }

    #[cfg(all(test, unix))]
    pub fn fleet(&self) -> &Fleet {
        &self.fleet
    }

    /// Runs `request`, sending its event lines to `events` as it goes, and gives its reply.
    pub async fn run(&self, request: Request, events: &mpsc::Sender<Value>) -> Reply {
        let cmd = request.cmd();
        if request.is_release() {
            let ran = match &self.releases {
                Some(desk) => desk.run(&request).await,
                None => None,
            };
            return Reply::of_release(
                cmd,
                ran.unwrap_or_else(|| {
                    Err(ReleaseError::Invalid(
                        "no release desk here: give --model <dir> and --archive <dir>".into(),
                    ))
                }),
            );
        }
        let ran = match request {
            Request::Describe { node } => self.describe(node.as_deref()).await,
            Request::Plan { desired, waves } => self.plan(&desired, waves.as_deref()).await,
            Request::Push {
                desired,
                waves,
                stop_on_failure,
                confirm_secs,
                valid_for,
                repush,
            } => {
                let options = PushRequest {
                    waves,
                    stop_on_failure,
                    confirm_secs,
                    valid_for,
                    repush,
                };
                self.push(&desired, options, events).await
            }
            Request::Rollback { node } => self.rollback(&node).await,
            Request::Adopt {
                node,
                desired,
                confirm,
            } => self.adopt(&node, &desired, confirm).await,
            Request::Watch { interval } => self.watch(interval.as_deref(), events).await,
            _ => Err("a release request is answered by the release desk".into()),
        };
        match ran {
            Ok((status, result)) => Reply::done(cmd, status, result),
            Err(text) => Reply::failed(Some(cmd), "invalid", &text),
        }
    }

    /// Each of `names` is a node of the fleet file, or the first that is not.
    fn pinned<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> Result<(), String> {
        let file = self.fleet.file();
        match names.into_iter().find(|n| !file.nodes.contains_key(*n)) {
            Some(name) => Err(format!("{name:?} is not a node of the fleet file")),
            None => Ok(()),
        }
    }

    fn options(&self) -> PushOptions {
        let mut options = PushOptions::new(self.domain.clone());
        options.call_timeout = self.call_timeout;
        options.retry_first = self.retry.0;
        options.retry_max = self.retry.0.max(self.retry.1);
        options
    }

    async fn describe(&self, node: Option<&str>) -> Result<(Status, Value), String> {
        let Some(name) = node else {
            let topology = self.fleet.topology().await;
            let up = topology
                .nodes
                .iter()
                .filter(|n| n.state == NodeState::Up)
                .count();
            let status = Status::of(up, topology.nodes.len());
            return Ok((status, json!({"topology": to_value(&topology)})));
        };
        let file = self.fleet.file();
        let route = file
            .route(name)
            .ok_or_else(|| format!("{name:?} is not a node of the fleet file"))?;
        let id = route.entry().fingerprint.clone();
        let asked = tokio::time::timeout(self.call_timeout, self.describer.describe(&route)).await;
        let error = match asked {
            Ok(Ok(info)) if info.get("node").and_then(Value::as_str) == Some(id.as_str()) => {
                return Ok((Status::Ok, json!({"node": name, "id": id, "info": info})));
            }
            Ok(Ok(_)) => "it answered as another node: nothing it said is shown".to_owned(),
            Ok(Err(error)) => error,
            Err(_) => format!("unreachable: no answer within {:?}", self.call_timeout),
        };
        Ok((
            Status::Refused,
            json!({"node": name, "id": id, "error": {"kind": "error", "text": error}}),
        ))
    }

    async fn plan(&self, desired: &Desired, spec: Option<&str>) -> Result<(Status, Value), String> {
        self.pinned(desired.keys())?;
        let names: Vec<String> = desired.keys().cloned().collect();
        let order = self.fleet.push_order(&names);
        let waves = waves(spec, &order)?;
        let mut asks = tokio::task::JoinSet::new();
        for name in &order {
            let (fleet, admin, signer) =
                (self.fleet.clone(), self.admin.clone(), self.signer.clone());
            let (name, config, options) = (name.clone(), desired[name].clone(), self.options());
            asks.spawn(async move {
                let plan = fleet.plan(admin, signer, &name, &config, &options).await;
                (name, plan)
            });
        }
        let mut plans = BTreeMap::new();
        while let Some(done) = asks.join_next().await {
            if let Ok((name, plan)) = done {
                plans.insert(name, plan);
            }
        }
        let file = self.fleet.file();
        let mut ok = 0;
        let nodes: Vec<Value> = order
            .iter()
            .map(|name| {
                let id = &file.nodes[name].fingerprint;
                let mut node = json!({"name": name, "id": id});
                match plans.remove(name) {
                    Some(Ok(plan)) => {
                        if plan.plan.get("ok") == Some(&Value::Bool(true)) {
                            ok += 1;
                        }
                        if let Some(drift) = &plan.drift {
                            node["drift"] = to_value(drift);
                        }
                        node["bundle"] = json!({"seq": plan.bundle.body.seq,
                                                "hash": plan.bundle.hash().ok()});
                        node["plan"] = plan.plan;
                    }
                    Some(Err(f)) => node["error"] = failure(&f),
                    None => node["error"] = json!({"kind": "error", "text": "the plan panicked"}),
                }
                node
            })
            .collect();
        let status = Status::of(ok, nodes.len());
        Ok((
            status,
            json!({"order": order, "waves": waves, "nodes": nodes}),
        ))
    }

    async fn push(
        &self,
        desired: &Desired,
        request: PushRequest,
        events: &mpsc::Sender<Value>,
    ) -> Result<(Status, Value), String> {
        self.pinned(desired.keys().chain(request.repush.iter()))?;
        if let Some(name) = request.repush.iter().find(|n| !desired.contains_key(*n)) {
            return Err(format!(
                "--repush {name:?}: not in the desired file, so nothing would be pushed to it"
            ));
        }
        let mut options = self.options();
        if let Some(spec) = &request.waves {
            options.waves = Waves::parse(spec)?;
        }
        options.stop_on_failure = request.stop_on_failure;
        options.confirm_secs = request.confirm_secs;
        if let Some(valid_for) = &request.valid_for {
            options.valid_for = parse_duration(valid_for)?;
        }
        options.repush = request.repush.iter().cloned().collect::<BTreeSet<_>>();
        let names: Vec<String> = desired.keys().cloned().collect();
        let rest: Vec<bool> = waves(request.waves.as_deref(), &self.fleet.push_order(&names))?
            .iter()
            .map(|w| w["rest"] == true)
            .collect();
        let report = self
            .fleet
            .push(
                self.admin.clone(),
                self.signer.clone(),
                desired,
                &options,
                |event| {
                    let mut line = to_value(event);
                    if let PushEvent::Wave { index, .. } = event {
                        line["rest"] = Value::Bool(rest.get(*index).copied().unwrap_or(false));
                    }
                    // The report holds every result: a line lost to a full queue loses no news.
                    let _ = events.try_send(json!({"event": safe_value(line)}));
                },
            )
            .await?;
        Ok((push_status(&report), to_value(&report)))
    }

    async fn rollback(&self, name: &str) -> Result<(Status, Value), String> {
        self.pinned([&name.to_owned()])?;
        let rolled = self
            .fleet
            .rollback(self.admin.clone(), name, self.call_timeout)
            .await;
        Ok(match rolled {
            Ok(answer) => {
                // A rollback leaves the drift record as it was: the node now runs something
                // other than what it says was last pushed.
                let drifted = self.fleet.drift_file().is_some();
                let result = json!({"node": name, "answer": answer, "drifted": drifted});
                (Status::Ok, result)
            }
            Err(f) => (Status::Refused, json!({"node": name, "error": failure(&f)})),
        })
    }

    async fn adopt(
        &self,
        name: &str,
        desired: &Desired,
        confirm: bool,
    ) -> Result<(Status, Value), String> {
        if self.fleet.drift_file().is_none() {
            return Err(
                "adopt records what a node has in force, so it needs drift tracking: \
                        leave out --no-drift"
                    .into(),
            );
        }
        self.pinned([&name.to_owned()])?;
        let (admin, ceiling, limit) = (self.admin.clone(), &self.ceiling, self.call_timeout);
        let adopted = if confirm {
            self.fleet.adopt(admin, name, ceiling, limit).await
        } else {
            self.fleet.claim(admin, name, ceiling, limit).await
        };
        let adopted = match adopted {
            Ok(adopted) => adopted,
            Err(f) => {
                return Ok((Status::Refused, json!({"node": name, "error": failure(&f)})));
            }
        };
        let nothing = Map::new();
        let want = desired.get(name);
        let diff: Vec<Value> = adopted
            .config
            .diff(want.unwrap_or(&nothing))
            .into_iter()
            .map(|c| json!({"path": c.path, "from": c.from, "to": c.to}))
            .collect();
        Ok((
            Status::Ok,
            json!({
                "node": name,
                "pushed": to_value(&adopted.pushed),
                "diff": diff,
                "claimed": adopted.config.unverified(),
                "desired": want.is_some(),
                "recorded": confirm,
            }),
        ))
    }

    async fn watch(
        &self,
        interval: Option<&str>,
        events: &mpsc::Sender<Value>,
    ) -> Result<(Status, Value), String> {
        let every = interval
            .map(parse_duration)
            .transpose()?
            .unwrap_or(WATCH_DEFAULT);
        if !(WATCH_MIN..=WATCH_MAX).contains(&every) {
            return Err(format!(
                "interval {every:?} is not between {WATCH_MIN:?} and {WATCH_MAX:?}"
            ));
        }
        let mut seen: BTreeMap<String, Value> = BTreeMap::new();
        loop {
            for (name, state) in self.states().await {
                if seen.get(&name) == Some(&state) {
                    continue;
                }
                let line = json!({"event": safe_value(state.clone())});
                if events.send(line).await.is_err() {
                    return Ok((Status::Ok, json!({})));
                }
                seen.insert(name, state);
            }
            tokio::time::sleep(every).await;
        }
    }

    /// Each node's state on the map and, while drift is tracked, its drift, as `watch` tells it.
    async fn states(&self) -> BTreeMap<String, Value> {
        let topology = self.fleet.topology().await;
        let drifts = match self.fleet.drift_file() {
            Some(_) => self
                .fleet
                .drift(self.admin.clone(), self.call_timeout)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let mut drifts: BTreeMap<String, Drift> =
            drifts.into_iter().map(|d| (d.name, d.drift)).collect();
        topology
            .nodes
            .iter()
            .map(|node| {
                let mut state = json!({"event": "node", "name": node.name, "id": node.id});
                if let Value::Object(fields) = to_value(&node.state) {
                    state.as_object_mut().unwrap().extend(fields);
                }
                if let Some(drift) = drifts.remove(&node.name) {
                    state["drift"] = to_value(&drift);
                }
                (node.name.clone(), state)
            })
            .collect()
    }
}

/// What a push request asks beyond its desired configs.
struct PushRequest {
    waves: Option<String>,
    stop_on_failure: bool,
    confirm_secs: Option<u64>,
    valid_for: Option<String>,
    repush: Vec<String>,
}

/// Applied and held count as done; a push that went in unrecorded makes it partial at best.
fn push_status(report: &PushReport) -> Status {
    let done = report
        .results
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Applied { .. } | Outcome::Pending))
        .count();
    match Status::of(done, report.results.len()) {
        Status::Ok if !report.unrecorded.is_empty() => Status::Partial,
        status => status,
    }
}
