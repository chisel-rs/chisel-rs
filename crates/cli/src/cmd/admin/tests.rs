//! `chisel admin` and its control-socket mirror (decision 0015 §12, crs-rdqf.6.4), over fake
//! nodes behind the `Admin` and `Describe` seams: the operations, what they show, their exit
//! codes, and the socket's bounds.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::admin::{Code, Refusal};
use chisel_core::fleet::bundle::Bundle;
use chisel_core::fleet::canonical;
use chisel_core::fleet::push::{Admin, Call, CallFuture, Failure, KeySigner};
use chisel_core::fleet::topology::{Describe, DescribeFuture, Fleet, Route};
use chisel_test_keys::TempFile;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use super::ops::{Ops, Reply, Request, Status};
use super::render;
use super::serve::{Bounds, session};

const DOMAIN: &str = "chisel.test";

/// Text a hostile node writes: a terminal escape, a bidi override, a C1 control.
const HOSTILE: &str = "evil\u{1b}[2J\u{202e}gnp.exe\u{9b}31m";

fn fp(n: u8) -> String {
    let c = (b'A' + n) as char;
    format!("SHA256:{}", c.to_string().repeat(43))
}

const NAMES: [&str; 3] = ["a", "b", "c"];

/// One fake node.
#[derive(Clone)]
struct FakeNode {
    id: String,
    seq: u64,
    applied: Option<String>,
    local: String,
    /// The pushed config it claims (`config.get`'s `fleet`).
    fleet: Map<String, Value>,
    refuse_apply: Option<Refusal>,
    refuse_plan: Option<Refusal>,
    unreachable: bool,
    hang: bool,
    /// Holds its answer to an `apply` it has already put in force until a permit comes.
    hold: Option<Arc<tokio::sync::Semaphore>>,
    /// Its `describe` label, and a string in its plan answer.
    label: String,
}

#[derive(Clone)]
struct Fake {
    nodes: Arc<Mutex<BTreeMap<String, FakeNode>>>,
    calls: Arc<Mutex<Vec<(String, &'static str)>>>,
}

impl Fake {
    fn new() -> Fake {
        let nodes = NAMES
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let node = FakeNode {
                    id: fp(i as u8),
                    seq: 0,
                    applied: None,
                    local: canonical::digest(format!("{n}-files-1").as_bytes()),
                    fleet: Map::new(),
                    refuse_apply: None,
                    refuse_plan: None,
                    unreachable: false,
                    hang: false,
                    hold: None,
                    label: n.to_string(),
                };
                (n.to_string(), node)
            })
            .collect();
        Fake {
            nodes: Arc::new(Mutex::new(nodes)),
            calls: Arc::default(),
        }
    }

    fn with(self, name: &str, change: impl FnOnce(&mut FakeNode)) -> Fake {
        change(self.nodes.lock().unwrap().get_mut(name).unwrap());
        self
    }

    fn edit(&self, name: &str, change: impl FnOnce(&mut FakeNode)) {
        change(self.nodes.lock().unwrap().get_mut(name).unwrap());
    }

    fn calls(&self) -> Vec<(String, &'static str)> {
        self.calls.lock().unwrap().clone()
    }

    fn handle(&self, name: &str, call: Call) -> Result<Value, Failure> {
        let op = match &call {
            Call::ConfigGet => "config.get",
            Call::Plan { .. } => "plan",
            Call::Apply { .. } => "apply",
            Call::Confirm => "confirm",
            Call::Rollback => "rollback",
            _ => "other",
        };
        self.calls.lock().unwrap().push((name.to_owned(), op));
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(name).unwrap();
        if node.unreachable {
            return Err(Failure::Unreachable("connection refused".into()));
        }
        match call {
            Call::ConfigGet => Ok(json!({
                "seq": node.seq,
                "hash": node.local,
                "applied": node.applied,
                "generations": (1..=node.seq).collect::<Vec<u64>>(),
                "config": {"identities": {"bob": {}}},
                "fleet": node.fleet,
            })),
            Call::Plan { bundle } => {
                if let Some(refusal) = node.refuse_plan.clone() {
                    return Err(Failure::Refused(refusal));
                }
                let bundle = Bundle::parse(bundle.as_bytes()).unwrap();
                Ok(json!({
                    "ok": true, "seq": bundle.body.seq, "hash": bundle.hash().unwrap(),
                    "diff": [{"path": "identities.bob.mappings", "from": null,
                              "to": {"max": 2, "note": node.label}}],
                    "refused": [], "needs": {"approvals": 1, "have": 1},
                    "effects": [format!("re-checks {}", node.label)], "confirm_secs": 0,
                }))
            }
            Call::Apply { bundle, .. } => {
                if let Some(refusal) = node.refuse_apply.clone() {
                    return Err(Failure::Refused(refusal));
                }
                let bundle = Bundle::parse(bundle.as_bytes()).unwrap();
                node.seq = bundle.body.seq;
                node.applied = Some(bundle.hash().unwrap());
                node.fleet = bundle.body.config.clone();
                Ok(json!({"generation": node.seq, "hash": node.applied, "confirm_secs": 0}))
            }
            Call::Confirm => Err(Failure::Refused(Refusal::new(Code::Stale, "nothing waits"))),
            Call::Rollback => {
                let to = node.seq.saturating_sub(1);
                node.seq += 1;
                node.applied = Some(canonical::digest(format!("{name}-rolled").as_bytes()));
                Ok(json!({"generation": node.seq, "to": to, "note": node.label}))
            }
            _ => Err(Failure::Refused(Refusal::new(Code::Invalid, "unknown op"))),
        }
    }
}

impl Admin for Fake {
    fn call(&self, route: &Route, call: Call) -> CallFuture {
        let name = route.name().to_owned();
        if self.nodes.lock().unwrap()[&name].hang {
            return Box::pin(std::future::pending());
        }
        let fake = self.clone();
        let hold = match call {
            Call::Apply { .. } => self.nodes.lock().unwrap()[&name].hold.clone(),
            _ => None,
        };
        Box::pin(async move {
            tokio::task::yield_now().await;
            let answer = fake.handle(&name, call);
            if let Some(hold) = hold {
                let _ = hold.acquire().await.unwrap();
            }
            answer
        })
    }
}

impl Describe for Fake {
    fn describe(&self, route: &Route) -> DescribeFuture {
        let node = self.nodes.lock().unwrap()[route.name()].clone();
        Box::pin(async move {
            if node.unreachable {
                return Err(format!("unreachable: {HOSTILE}"));
            }
            Ok(
                json!({"node": node.id, "name": node.label, "version": "0.4.1",
                      "extensions": ["admin"], "listen": ["127.0.0.1:1"]}),
            )
        })
    }
}

/// The fleet file of nodes a, b and c, and the fake behind it.
struct Setup {
    ops: Arc<Ops>,
    fake: Fake,
    _file: TempFile,
}

fn setup(fake: Fake, drift: bool) -> Setup {
    let nodes: Map<String, Value> = NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let entry =
                json!({"url": format!("http://{n}.example:8080"), "fingerprint": fp(i as u8)});
            (n.to_string(), entry)
        })
        .collect();
    let file = TempFile::new(
        "fleet.json",
        &json!({"fleet": "lab", "nodes": nodes}).to_string(),
    );
    let mut fleet = Fleet::load(file.path(), Arc::new(fake.clone())).unwrap();
    if drift {
        fleet = fleet.track_drift();
    }
    let signer = Arc::new(KeySigner::new(chisel_test_keys::ed25519()));
    let ops = Ops::new(fleet, Arc::new(fake.clone()), signer, DOMAIN)
        .call_timeout(Duration::from_secs(5))
        .retry(Duration::from_millis(5), Duration::from_millis(20));
    Setup {
        ops: Arc::new(ops),
        fake,
        _file: file,
    }
}

fn desired(names: &[&str]) -> Value {
    let map: Map<String, Value> = names
        .iter()
        .map(|n| {
            let config = json!({"identities": {"bob": {"mappings": {"max": 2}}}});
            (n.to_string(), config)
        })
        .collect();
    Value::Object(map)
}

fn request(line: Value) -> Request {
    serde_json::from_value(line).expect("a request")
}

/// Runs `line`, giving the reply and every event line, as the CLI and the socket see them.
async fn run(ops: &Ops, line: Value) -> (Reply, Vec<Value>) {
    let (tx, mut rx) = mpsc::channel(1024);
    let reply = ops.run(request(line), &tx).await;
    drop(tx);
    let mut events = Vec::new();
    while let Some(event) = rx.recv().await {
        events.push(event);
    }
    (reply, events)
}

/// Everything the CLI would print for `reply` and `events`, stdout and stderr.
fn shown(reply: &Reply, events: &[Value]) -> (String, String) {
    let (mut out, mut err) = (String::new(), String::new());
    for event in events {
        let s = render::event(event);
        out.push_str(&s.out);
        err.push_str(&s.err);
    }
    let s = render::reply(reply);
    out.push_str(&s.out);
    err.push_str(&s.err);
    (out, err)
}

/// No character that drives a terminal or reorders text: what `safe_text` turns into `?`.
fn assert_safe(text: &str) {
    for c in ['\u{1b}', '\u{202e}', '\u{9b}'] {
        assert!(!text.contains(c), "{c:?} reached the output: {text:?}");
    }
}

#[tokio::test]
async fn plan_shows_each_nodes_drift_its_diff_and_the_waves_with_the_rest_named() {
    let s = setup(Fake::new(), true);
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.plan", "desired": desired(&NAMES), "waves": "1"}),
    )
    .await;
    assert!(reply.ok, "{reply:?}");
    assert_eq!(reply.status, Some(Status::Ok));
    let result = reply.result.clone().unwrap();
    assert_eq!(
        result["waves"],
        json!([
            {"index": 0, "nodes": ["a"], "rest": false},
            {"index": 1, "nodes": ["b", "c"], "rest": true},
        ]),
        "the leftover nodes are a wave of their own, named as such: {result}"
    );
    let nodes = result["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);
    for node in nodes {
        assert_eq!(node["drift"]["drift"], "unknown", "{node}");
        assert_eq!(node["plan"]["ok"], true, "{node}");
    }
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("wave 2 (the rest): b, c"), "{out}");
    assert!(out.contains("identities.bob.mappings"), "{out}");
    assert!(out.contains("drift: unknown"), "{out}");
    assert!(
        s.fake.calls().iter().all(|(_, op)| *op != "apply"),
        "a plan applies nothing"
    );

    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.plan", "desired": desired(&NAMES), "waves": "1,2"}),
    )
    .await;
    let waves = &reply.result.unwrap()["waves"];
    assert_eq!(
        waves[1]["rest"], false,
        "every node in a counted wave: {waves}"
    );
}

#[tokio::test]
async fn push_applies_and_records_and_the_next_plan_is_in_sync() {
    let s = setup(Fake::new(), true);
    let (reply, events) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&NAMES), "waves": "1,rest"}),
    )
    .await;
    assert_eq!(reply.status, Some(Status::Ok), "{reply:?}");
    assert_eq!(reply.exit_code(), 0);
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| e["event"]["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["wave", "node", "wave", "node", "node"],
        "{events:?}"
    );
    let (out, _) = shown(&reply, &events);
    assert!(out.contains("applied generation 1"), "{out}");

    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.plan", "desired": desired(&NAMES)}),
    )
    .await;
    for node in reply.result.clone().unwrap()["nodes"].as_array().unwrap() {
        assert_eq!(node["drift"]["drift"], "in-sync", "{node}");
    }
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("drift: in-sync"), "{out}");
}

#[tokio::test]
async fn exit_codes_say_success_partial_failure_and_refusal() {
    let s = setup(Fake::new(), false);
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&NAMES)}),
    )
    .await;
    assert_eq!((reply.status, reply.exit_code()), (Some(Status::Ok), 0));

    let refuse = |n: &mut FakeNode| {
        n.refuse_apply = Some(Refusal::new(Code::Denied, "the node is frozen"));
    };
    let s = setup(Fake::new().with("b", refuse), false);
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&NAMES)}),
    )
    .await;
    assert_eq!(
        (reply.status, reply.exit_code()),
        (Some(Status::Partial), 3)
    );

    let s = setup(
        Fake::new()
            .with("a", refuse)
            .with("b", refuse)
            .with("c", refuse),
        false,
    );
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&NAMES)}),
    )
    .await;
    assert_eq!(
        (reply.status, reply.exit_code()),
        (Some(Status::Refused), 4)
    );
    let (_, err) = shown(&reply, &[]);
    assert!(
        err.contains("refused (denied): the node is frozen"),
        "{err}"
    );

    let (reply, _) = run(&s.ops, json!({"cmd": "fleet.rollback", "node": "a"})).await;
    assert_eq!((reply.status, reply.exit_code()), (Some(Status::Ok), 0));
}

#[tokio::test]
async fn a_name_outside_the_fleet_file_is_an_error_before_any_node_is_asked() {
    let s = setup(Fake::new(), true);
    for line in [
        json!({"cmd": "fleet.push", "desired": desired(&["a", "stranger"])}),
        json!({"cmd": "fleet.plan", "desired": desired(&["stranger"])}),
        json!({"cmd": "fleet.rollback", "node": "stranger"}),
        json!({"cmd": "fleet.adopt", "node": "stranger", "desired": desired(&["a"])}),
        json!({"cmd": "fleet.push", "desired": desired(&["a"]), "repush": ["stranger"]}),
        json!({"cmd": "fleet.describe", "node": "stranger"}),
        json!({"cmd": "fleet.push", "desired": desired(&["a"]), "waves": "0,rest"}),
        json!({"cmd": "fleet.push", "desired": desired(&["a"]), "valid_for": "48h"}),
    ] {
        let (reply, _) = run(&s.ops, line.clone()).await;
        assert!(!reply.ok, "{line}: {reply:?}");
        assert_eq!(reply.exit_code(), 1, "{line}");
    }
    assert!(s.fake.calls().is_empty(), "{:?}", s.fake.calls());
}

#[tokio::test]
async fn node_written_text_is_escaped_in_every_output() {
    let fake = Fake::new()
        .with("a", |n| n.label = HOSTILE.into())
        .with("b", |n| {
            n.refuse_apply = Some(Refusal::new(Code::Conflict, HOSTILE));
            n.label = HOSTILE.into();
        })
        .with("c", |n| n.unreachable = true);
    let s = setup(fake, true);
    let mut all = Vec::new();
    for line in [
        json!({"cmd": "fleet.plan", "desired": desired(&["a", "b"])}),
        json!({"cmd": "fleet.push", "desired": desired(&["a", "b"])}),
        json!({"cmd": "fleet.rollback", "node": "a"}),
        json!({"cmd": "fleet.describe"}),
        json!({"cmd": "fleet.describe", "node": "a"}),
    ] {
        all.push(run(&s.ops, line).await);
    }
    for (reply, events) in &all {
        // The lines the socket and `--json` give, and what the CLI prints.
        assert_safe(&serde_json::to_string(reply).unwrap());
        for event in events {
            assert_safe(&event.to_string());
        }
        let (out, err) = shown(reply, events);
        assert_safe(&out);
        assert_safe(&err);
    }
    let (out, _) = shown(&all[0].0, &all[0].1);
    assert!(
        out.contains("evil?[2J?gnp.exe?31m"),
        "shown, made safe: {out}"
    );
}

#[tokio::test]
async fn a_drifted_node_is_pushed_over_only_when_named_with_repush() {
    let s = setup(Fake::new(), true);
    let push = json!({"cmd": "fleet.push", "desired": desired(&["a"])});
    let (reply, _) = run(&s.ops, push.clone()).await;
    assert_eq!(reply.status, Some(Status::Ok));
    s.fake.edit("a", |n| {
        n.local = canonical::digest(b"a-files-2");
    });

    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.plan", "desired": desired(&["a"])}),
    )
    .await;
    let node = &reply.result.clone().unwrap()["nodes"][0];
    assert_eq!(node["drift"]["drift"], "drifted", "{node}");
    let (out, _) = shown(&reply, &[]);
    assert!(
        out.contains("--repush a"),
        "the plan says how to push over it: {out}"
    );

    let (reply, _) = run(&s.ops, push).await;
    assert_eq!(reply.status, Some(Status::Refused), "{reply:?}");
    let (_, err) = shown(&reply, &[]);
    assert!(err.contains("drifted"), "{err}");

    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&["a"]), "repush": ["a"]}),
    )
    .await;
    assert_eq!(reply.status, Some(Status::Ok), "{reply:?}");
}

#[tokio::test]
async fn a_push_that_went_in_unrecorded_is_loud_and_partial() {
    let s = setup(Fake::new(), true);
    let drift = s.ops.fleet().drift_file().unwrap().path().to_owned();
    std::fs::write(&drift, "not json").unwrap();
    s.ops.fleet().reload_drift().unwrap_err();
    let (reply, events) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&["a"])}),
    )
    .await;
    assert_eq!(reply.status, Some(Status::Partial), "{reply:?}");
    assert_eq!(reply.exit_code(), 3);
    let (_, err) = shown(&reply, &events);
    assert!(err.contains("WARNING"), "{err}");
    assert!(err.contains("not recorded"), "{err}");
}

#[tokio::test]
async fn adopt_shows_the_claimed_config_as_a_diff_against_the_desired_one() {
    let s = setup(Fake::new(), true);
    let mut want = desired(&["a"]);
    want["a"] = json!({"identities": {"bob": {"mappings": {"max": 3}}}});
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.adopt", "node": "a", "desired": want}),
    )
    .await;
    assert_eq!(reply.status, Some(Status::Ok), "{reply:?}");
    let result = reply.result.clone().unwrap();
    assert_eq!(
        result["diff"],
        json!([{"path": "identities", "from": null,
                "to": {"bob": {"mappings": {"max": 3}}}}]),
        "{result}"
    );
    assert_eq!(result["recorded"], false, "unconfirmed: {result}");
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("unverified"), "{out}");
    assert!(out.contains("identities"), "{out}");
    assert!(
        out.contains("not adopted") && out.contains("--yes"),
        "says nothing was recorded, and how to: {out}"
    );

    // Unconfirmed, nothing is recorded: the node is no base yet.
    let plan = json!({"cmd": "fleet.plan", "desired": desired(&["a"])});
    let (reply, _) = run(&s.ops, plan.clone()).await;
    assert_eq!(
        reply.result.unwrap()["nodes"][0]["drift"]["drift"],
        "unknown"
    );

    // Confirmed, it is recorded, and the next plan is in sync: what it has is the base now.
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.adopt", "node": "a", "desired": want, "confirm": true}),
    )
    .await;
    assert_eq!(reply.result.clone().unwrap()["recorded"], true, "{reply:?}");
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("adopted"), "{out}");
    assert!(!out.contains("not adopted"), "{out}");
    let (reply, _) = run(&s.ops, plan).await;
    assert_eq!(
        reply.result.unwrap()["nodes"][0]["drift"]["drift"],
        "in-sync"
    );

    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.adopt", "node": "b", "desired": desired(&["a"])}),
    )
    .await;
    let (out, _) = shown(&reply, &[]);
    assert!(
        out.contains("no desired config for b"),
        "a node missing from the desired file is diffed against nothing, and said so: {out}"
    );
}

#[tokio::test]
async fn adopt_needs_drift_tracking() {
    let s = setup(Fake::new(), false);
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.adopt", "node": "a", "desired": desired(&["a"])}),
    )
    .await;
    assert!(!reply.ok, "{reply:?}");
    assert_eq!(reply.exit_code(), 1);
}

#[tokio::test]
async fn rollback_reports_the_generation_it_went_back_to() {
    let s = setup(Fake::new(), true);
    run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&["a"])}),
    )
    .await;
    run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&["a"])}),
    )
    .await;
    let (reply, _) = run(&s.ops, json!({"cmd": "fleet.rollback", "node": "a"})).await;
    assert_eq!(reply.status, Some(Status::Ok), "{reply:?}");
    let (out, _) = shown(&reply, &[]);
    assert!(
        out.contains("a: rolled back to generation 1, as generation 3"),
        "{out}"
    );
    assert!(
        out.contains("a: now DRIFTED: adopt it or re-push it"),
        "the drift record still holds the push it went back from: {out}"
    );
    let s2 = setup(Fake::new().with("a", |n| n.unreachable = true), false);
    let (reply, _) = run(&s2.ops, json!({"cmd": "fleet.rollback", "node": "a"})).await;
    assert_eq!(
        (reply.status, reply.exit_code()),
        (Some(Status::Refused), 4)
    );
}

#[tokio::test]
async fn describe_maps_the_fleet_or_shows_one_node() {
    let s = setup(Fake::new().with("c", |n| n.unreachable = true), false);
    let (reply, _) = run(&s.ops, json!({"cmd": "fleet.describe"})).await;
    assert_eq!(
        reply.status,
        Some(Status::Partial),
        "one node down: {reply:?}"
    );
    let topology = &reply.result.clone().unwrap()["topology"];
    assert_eq!(topology["nodes"].as_array().unwrap().len(), 3, "{topology}");
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("a (SHA256:"), "{out}");
    assert!(out.contains("unreachable"), "{out}");

    let (reply, _) = run(&s.ops, json!({"cmd": "fleet.describe", "node": "a"})).await;
    assert_eq!(reply.status, Some(Status::Ok));
    assert_eq!(reply.result.unwrap()["info"]["name"], "a");
}

#[tokio::test]
async fn watch_tells_each_node_once_and_then_only_what_changed() {
    let s = setup(Fake::new(), true);
    run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&NAMES)}),
    )
    .await;
    let (tx, mut rx) = mpsc::channel(64);
    let ops = s.ops.clone();
    let watch = tokio::spawn(async move {
        ops.run(
            request(json!({"cmd": "fleet.watch", "interval": "1s"})),
            &tx,
        )
        .await
    });
    let mut first = Vec::new();
    for _ in 0..3 {
        first.push(rx.recv().await.unwrap());
    }
    let names: Vec<&str> = first
        .iter()
        .map(|e| e["event"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, NAMES, "{first:?}");
    for event in &first {
        assert_eq!(event["event"]["event"], "node", "{event}");
        assert_eq!(event["event"]["state"], "up", "{event}");
        assert_eq!(event["event"]["drift"]["drift"], "in-sync", "{event}");
    }
    s.fake
        .edit("b", |n| n.local = canonical::digest(b"b-files-2"));
    let next = rx.recv().await.unwrap();
    assert_eq!(
        next["event"]["name"], "b",
        "only the node that changed: {next}"
    );
    assert_eq!(next["event"]["drift"]["drift"], "drifted", "{next}");
    s.fake.edit("c", |n| n.unreachable = true);
    let next = rx.recv().await.unwrap();
    assert_eq!(next["event"]["name"], "c", "{next}");
    assert_eq!(next["event"]["state"], "unreachable", "{next}");
    let (out, _) = shown(&Reply::default(), &[next]);
    assert!(out.contains("c unreachable"), "{out}");
    watch.abort();
}

#[test]
fn a_request_with_an_unknown_field_or_command_is_refused() {
    for line in [
        r#"{"cmd":"fleet.describe","nodee":"a"}"#,
        r#"{"cmd":"fleet.push","desired":{},"wave":"1"}"#,
        r#"{"cmd":"fleet.explode"}"#,
        r#"{"desired":{}}"#,
    ] {
        assert!(serde_json::from_str::<Request>(line).is_err(), "{line}");
    }
    assert!(serde_json::from_str::<Request>(r#"{"cmd":"fleet.describe"}"#).is_ok());
}

/// The bounds the socket tests use: small, so they are reached quickly.
fn bounds() -> Arc<Bounds> {
    Arc::new(Bounds::new(256, 2, Duration::from_secs(60)))
}

/// One socket connection to `ops`, served on a duplex pipe.
fn connect(
    ops: &Arc<Ops>,
    bounds: &Arc<Bounds>,
) -> (
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    connect_with(ops, bounds, 1 << 16)
}

/// One socket connection to `ops` through a pipe that buffers `buffer` bytes each way.
fn connect_with(
    ops: &Arc<Ops>,
    bounds: &Arc<Bounds>,
    buffer: usize,
) -> (
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
) {
    let (client, server) = tokio::io::duplex(buffer);
    tokio::spawn(session(server, ops.clone(), bounds.clone()));
    let (read, write) = tokio::io::split(client);
    (BufReader::new(read).lines(), write)
}

async fn send(write: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, line: &str) {
    write.write_all(line.as_bytes()).await.unwrap();
    write.write_all(b"\n").await.unwrap();
}

async fn next(
    lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
) -> Option<Value> {
    let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
        .await
        .expect("an answer in time")
        .unwrap()?;
    Some(serde_json::from_str(&line).unwrap())
}

#[tokio::test]
async fn the_socket_answers_a_line_with_the_same_lines_as_the_cli() {
    let s = setup(Fake::new(), true);
    let (mut lines, mut write) = connect(&s.ops, &bounds());
    send(&mut write, r#"{"cmd":"fleet.push","desired":{"a":{}}}"#).await;
    let wave = next(&mut lines).await.unwrap();
    assert_eq!(wave["event"]["event"], "wave", "{wave}");
    let node = next(&mut lines).await.unwrap();
    assert_eq!(node["event"]["event"], "node", "{node}");
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["cmd"], "fleet.push", "{reply}");

    send(&mut write, r#"{"cmd":"fleet.describe","nodee":"a"}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["error"]["code"], "bad-request", "{reply}");
    assert!(
        reply["error"]["text"].as_str().unwrap().contains("nodee"),
        "{reply}"
    );
}

#[tokio::test]
async fn a_line_over_the_cap_is_refused_and_the_connection_closed() {
    let s = setup(Fake::new(), true);
    let (mut lines, mut write) = connect(&s.ops, &bounds());
    let long = format!(
        r#"{{"cmd":"fleet.describe","node":"{}"}}"#,
        "a".repeat(1000)
    );
    send(&mut write, &long).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["error"]["code"], "bad-request", "{reply}");
    assert!(
        reply["error"]["text"].as_str().unwrap().contains("256"),
        "{reply}"
    );
    assert!(next(&mut lines).await.is_none(), "the connection is closed");
    assert!(s.fake.calls().is_empty());
}

#[tokio::test]
async fn operations_past_the_limit_are_busy_and_one_push_runs_at_a_time() {
    let s = setup(Fake::new().with("c", |n| n.hang = true), true);
    let bounds = bounds();
    let (mut l1, mut w1) = connect(&s.ops, &bounds);
    send(&mut w1, r#"{"cmd":"fleet.push","desired":{"c":{}}}"#).await;
    let wave = next(&mut l1).await.unwrap();
    assert_eq!(
        wave["event"]["event"], "wave",
        "the push is running: {wave}"
    );

    let (mut l2, mut w2) = connect(&s.ops, &bounds);
    send(&mut w2, r#"{"cmd":"fleet.push","desired":{"a":{}}}"#).await;
    let reply = next(&mut l2).await.unwrap();
    assert_eq!(
        reply["error"]["code"], "busy",
        "one push at a time: {reply}"
    );

    let (l3, mut w3) = connect(&s.ops, &bounds);
    send(&mut w3, r#"{"cmd":"fleet.plan","desired":{"c":{}}}"#).await;
    let (mut l4, mut w4) = connect(&s.ops, &bounds);
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut w4, r#"{"cmd":"fleet.describe","node":"a"}"#).await;
    let reply = next(&mut l4).await.unwrap();
    assert_eq!(
        reply["error"]["code"], "busy",
        "two operations at most: {reply}"
    );
    drop((l3, w3));
}

#[tokio::test]
async fn a_request_past_its_timeout_is_answered_and_the_next_one_runs() {
    let s = setup(Fake::new().with("c", |n| n.hang = true), true);
    let bounds = Arc::new(Bounds::new(1 << 16, 4, Duration::from_millis(200)));
    let (mut lines, mut write) = connect(&s.ops, &bounds);
    send(&mut write, r#"{"cmd":"fleet.plan","desired":{"c":{}}}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["error"]["code"], "timeout", "{reply}");
    send(&mut write, r#"{"cmd":"fleet.rollback","node":"a"}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["status"], "ok", "{reply}");
}

#[tokio::test]
async fn a_peer_that_half_closes_after_its_request_still_gets_the_reply() {
    let s = setup(Fake::new(), true);
    let (mut lines, mut write) = connect(&s.ops, &bounds());
    send(&mut write, r#"{"cmd":"fleet.rollback","node":"a"}"#).await;
    // As `nc -N` or a script piping one request does: nothing more to send.
    write.shutdown().await.unwrap();
    let reply = next(&mut lines)
        .await
        .expect("the reply, not a closed connection");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert!(s.fake.calls().contains(&("a".to_owned(), "rollback")));
}

#[tokio::test]
async fn a_watch_ends_when_its_peer_goes_away() {
    let s = setup(Fake::new(), true);
    let bounds = Arc::new(Bounds::new(1 << 16, 1, Duration::from_secs(60)));
    let (mut lines, mut write) = connect(&s.ops, &bounds);
    send(&mut write, r#"{"cmd":"fleet.watch","interval":"1h"}"#).await;
    for _ in 0..3 {
        next(&mut lines).await.unwrap();
    }
    drop((lines, write));
    // Its slot comes back: the one operation the bounds allow can run again.
    let describe = r#"{"cmd":"fleet.describe","node":"a"}"#;
    let reply = until_not_busy(&s.ops, &bounds, describe, "the watch still holds its slot").await;
    assert_eq!(reply["status"], "ok", "{reply}");
}

/// The first answer to `line` on a fresh connection once it is not `busy`, asking again every
/// 50 ms for 5 seconds at most; past that, `what` is what went wrong.
async fn until_not_busy(ops: &Arc<Ops>, bounds: &Arc<Bounds>, line: &str, what: &str) -> Value {
    let started = std::time::Instant::now();
    loop {
        let (mut lines, mut write) = connect(ops, bounds);
        send(&mut write, line).await;
        let first = next(&mut lines).await.unwrap();
        if first["error"]["code"] != "busy" {
            return first;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits for `check` to hold, asking again every 20 ms for 5 seconds at most; past that, `what`
/// is what went wrong.
async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !check() {
        assert!(started.elapsed() < Duration::from_secs(5), "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_push_runs_to_its_end_and_records_every_node_after_its_client_goes_away() {
    let hold_b = Arc::new(tokio::sync::Semaphore::new(0));
    let hold_c = Arc::new(tokio::sync::Semaphore::new(0));
    let fake = Fake::new()
        .with("b", |n| n.hold = Some(hold_b.clone()))
        .with("c", |n| n.hold = Some(hold_c.clone()));
    let s = setup(fake, true);
    let bounds = bounds();
    let (mut lines, mut write) = connect(&s.ops, &bounds);
    let push = json!({"cmd": "fleet.push", "desired": desired(&NAMES), "waves": "1"});
    send(&mut write, &push.to_string()).await;
    for want in ["wave", "node", "wave"] {
        let line = next(&mut lines).await.unwrap();
        assert_eq!(line["event"]["event"], want, "{line}");
    }
    // b and c have the bundle in force, their answers on the way: the client hangs up (^C).
    drop((lines, write));
    // b's answer comes, and its line finds the client gone; then c's.
    hold_b.add_permits(1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    hold_c.add_permits(1);

    let drift = s.ops.fleet().drift_file().unwrap();
    for name in NAMES {
        let applied = s.fake.nodes.lock().unwrap()[name].applied.clone();
        assert!(applied.is_some(), "{name} applied");
        let recorded = || drift.get(name).unwrap().and_then(|p| p.bundle);
        let what = format!("{name} has the push in force and it was never recorded");
        eventually(&what, || recorded().map(|d| d.to_string()) == applied).await;
    }
    // And the push lock is free again: the next push runs.
    let (mut lines, mut write) = connect(&s.ops, &bounds);
    send(&mut write, r#"{"cmd":"fleet.push","desired":{"a":{}}}"#).await;
    let first = next(&mut lines).await.unwrap();
    assert_eq!(first["event"]["event"], "wave", "{first}");
}

#[tokio::test]
async fn a_rollback_or_an_adopt_waits_for_no_push_it_is_busy() {
    let s = setup(Fake::new().with("c", |n| n.hang = true), true);
    let bounds = bounds();
    let (mut l1, mut w1) = connect(&s.ops, &bounds);
    send(&mut w1, r#"{"cmd":"fleet.push","desired":{"c":{}}}"#).await;
    let wave = next(&mut l1).await.unwrap();
    assert_eq!(
        wave["event"]["event"], "wave",
        "the push is running: {wave}"
    );
    for line in [
        r#"{"cmd":"fleet.rollback","node":"a"}"#,
        r#"{"cmd":"fleet.adopt","node":"a","desired":{}}"#,
    ] {
        let (mut lines, mut write) = connect(&s.ops, &bounds);
        send(&mut write, line).await;
        let reply = next(&mut lines).await.unwrap();
        assert_eq!(reply["error"]["code"], "busy", "{line}: {reply}");
    }
    assert!(
        !s.fake.calls().iter().any(|(n, _)| n == "a"),
        "nothing reached a mid-push: {:?}",
        s.fake.calls()
    );
}

#[tokio::test]
async fn watches_have_a_cap_of_their_own_and_leave_the_operations_free() {
    let s = setup(Fake::new(), true);
    let bounds = Arc::new(Bounds::new(1 << 16, 1, Duration::from_secs(60)).watches(2));
    let mut watching = Vec::new();
    for _ in 0..2 {
        let (mut lines, mut write) = connect(&s.ops, &bounds);
        send(&mut write, r#"{"cmd":"fleet.watch","interval":"1h"}"#).await;
        let first = next(&mut lines).await.unwrap();
        assert_eq!(first["event"]["event"], "node", "{first}");
        watching.push((lines, write));
    }
    let (mut lines, mut write) = connect(&s.ops, &bounds);
    send(&mut write, r#"{"cmd":"fleet.watch","interval":"1h"}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(
        reply["error"]["code"], "busy",
        "two watches at most: {reply}"
    );
    send(&mut write, r#"{"cmd":"fleet.rollback","node":"a"}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(
        reply["status"], "ok",
        "the one operation slot is not a watch's: {reply}"
    );
}

#[tokio::test]
async fn a_connection_that_sends_nothing_is_closed_when_idle() {
    let s = setup(Fake::new(), true);
    let bounds = Arc::new(
        Bounds::new(1 << 16, 1, Duration::from_secs(60))
            .idle(Duration::from_millis(200), Duration::from_secs(60)),
    );
    let (mut lines, _write) = connect(&s.ops, &bounds);
    assert!(
        next(&mut lines).await.is_none(),
        "closed after its idle time"
    );
}

#[tokio::test]
async fn a_client_that_stops_reading_is_dropped_and_its_watch_ends() {
    let s = setup(Fake::new(), true);
    let bounds = Arc::new(
        Bounds::new(1 << 16, 1, Duration::from_secs(60))
            .watches(1)
            .idle(Duration::from_secs(60), Duration::from_millis(200)),
    );
    // A pipe too small for the watch's first lines, and a client that never reads them.
    let (_stalled, mut write) = connect_with(&s.ops, &bounds, 64);
    send(&mut write, r#"{"cmd":"fleet.watch","interval":"1h"}"#).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let watch = r#"{"cmd":"fleet.watch","interval":"1h"}"#;
    let what = "the stalled client still holds the watch";
    let first = until_not_busy(&s.ops, &bounds, watch, what).await;
    assert_eq!(first["event"]["event"], "node", "{first}");
}

#[tokio::test]
async fn an_adopt_over_the_socket_records_only_when_confirmed() {
    let s = setup(Fake::new(), true);
    let (mut lines, mut write) = connect(&s.ops, &bounds());
    send(
        &mut write,
        r#"{"cmd":"fleet.adopt","node":"a","desired":{}}"#,
    )
    .await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["result"]["recorded"], false, "{reply}");
    assert!(
        s.ops
            .fleet()
            .drift_file()
            .unwrap()
            .get("a")
            .unwrap()
            .is_none()
    );
    send(
        &mut write,
        r#"{"cmd":"fleet.adopt","node":"a","desired":{},"confirm":true}"#,
    )
    .await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["result"]["recorded"], true, "{reply}");
    assert!(
        s.ops
            .fleet()
            .drift_file()
            .unwrap()
            .get("a")
            .unwrap()
            .is_some()
    );
}

/// The longest socket path every unix we build for takes: `sun_path` is 104 bytes on macOS and
/// the BSDs (108 on Linux), counting the terminating NUL.
const SUN_PATH_MAX: usize = 103;

/// A fresh directory of mode `mode` under `/tmp`, removed when dropped. Not under the system
/// temp dir: on macOS that is a long per-user path, and a socket inside it outgrows `sun_path`.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(tag: &str, mode: u32) -> Dir {
        use std::os::unix::fs::PermissionsExt;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = std::path::Path::new("/tmp")
            .join(format!("chs-{tag}-{}-{nanos:x}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_socket_in_a_scratch_directory_fits_sun_path_on_every_unix() {
    let dir = Dir::new("private", 0o700);
    let socket = dir.0.join("admin.sock");
    assert!(dir.0.starts_with("/tmp"), "{}", dir.0.display());
    assert!(
        socket.as_os_str().len() <= SUN_PATH_MAX,
        "{}",
        socket.display()
    );
}

#[test]
fn the_cli_sends_nothing_to_a_socket_in_a_directory_others_can_write() {
    let dir = Dir::new("open", 0o777);
    let socket = dir.0.join("admin.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let request = Request::Describe { node: None };
    let refused = super::through(socket.to_str().unwrap(), request, true)
        .expect_err("a socket anyone could have put there");
    assert!(refused.contains("other users"), "{refused}");
    assert!(
        listener.accept().is_err(),
        "not even connected to: nothing reached it"
    );
}

#[test]
fn the_cli_connects_to_a_socket_this_user_serves_from_a_private_directory() {
    let dir = Dir::new("private", 0o700);
    let socket = dir.0.join("admin.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(super::super::control::connect_owned(socket.to_str().unwrap()).is_ok());
}

#[tokio::test]
async fn a_repush_name_missing_from_the_desired_file_is_an_error_before_any_node_is_asked() {
    let s = setup(Fake::new(), true);
    let (reply, _) = run(
        &s.ops,
        json!({"cmd": "fleet.push", "desired": desired(&["a"]), "repush": ["b"]}),
    )
    .await;
    assert!(!reply.ok, "b would be pushed nothing: {reply:?}");
    assert_eq!(reply.exit_code(), 1);
    let text = reply.error.unwrap().text;
    assert!(text.contains("\"b\"") && text.contains("desired"), "{text}");
    assert!(s.fake.calls().is_empty(), "{:?}", s.fake.calls());
}

// --- `chisel admin release` (decision 0021 §4 and §8, crs-rdqf.13) -------------------------

/// A model of a hub and edge nodes e0..e3 in its own directory, every group signed for by
/// `signers`, and an archive directory beside it.
struct Desk {
    _dir: TempFile,
    model: std::path::PathBuf,
    archive: std::path::PathBuf,
}

impl Desk {
    fn new(signers: &[String]) -> Desk {
        let dir = TempFile::new("fleet.json", &json!({"fleet": "lab"}).to_string());
        let root = std::path::Path::new(dir.path())
            .parent()
            .unwrap()
            .to_owned();
        let model = root.join("model");
        std::fs::create_dir_all(&model).unwrap();
        let desk = Desk {
            _dir: dir,
            archive: root.join("releases"),
            model,
        };
        desk.put("fleet.json", json!({"fleet": "lab"}));
        desk.put("groups/site.json", json!({"signers": signers}));
        desk.put(
            "nodes/hub.json",
            json!({"fingerprint": fp(10), "url": "https://hub.example", "group": "site"}),
        );
        for i in 0..4u8 {
            desk.put(
                &format!("nodes/e{i}.json"),
                json!({"fingerprint": fp(i), "url": format!("https://e{i}.example"),
                       "group": "site"}),
            );
        }
        desk.put(
            "relations/edges.json",
            json!({"kind": "link", "from": ["node:e0", "node:e1", "node:e2", "node:e3"],
                   "to": ["node:hub"], "remotes": ["^R:0.0.0.0:80$"]}),
        );
        desk
    }

    fn put(&self, path: &str, value: Value) {
        let path = self.model.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value.to_string()).unwrap();
    }

    /// The operations over this desk, signing with `key`.
    fn ops(&self, key: &chisel_test_keys::PrivateKey) -> Ops {
        let signer = Arc::new(KeySigner::new(key.clone()));
        let desk = super::release::Desk::new(&self.model, &self.archive)
            .signer(signer)
            .domain(DOMAIN);
        setup(Fake::new(), false).ops_with_releases(desk)
    }
}

impl Setup {
    fn ops_with_releases(self, desk: super::release::Desk) -> Ops {
        Arc::into_inner(self.ops)
            .expect("only this setup holds the operations")
            .releases(desk)
    }
}

fn print(key: &chisel_test_keys::PrivateKey) -> String {
    chisel_core::identities::fingerprint(key.public_key())
}

fn error_code(reply: &Reply) -> &str {
    reply.error.as_ref().map_or("", |e| e.code.as_str())
}

#[tokio::test]
async fn release_plan_build_sign_and_cosign_through_the_operations() {
    let (a, b) = (chisel_test_keys::ed25519(), chisel_test_keys::ed25519());
    let desk = Desk::new(&[print(&a), print(&b)]);
    let ops = desk.ops(&a);

    let (reply, _) = run(&ops, json!({"cmd": "release.plan"})).await;
    assert!(reply.ok, "{reply:?}");
    let (out, _) = shown(&reply, &[]);
    assert!(
        out.contains("release 1") && out.contains("5 changed"),
        "{out}"
    );
    assert!(!desk.archive.exists(), "a plan writes nothing");

    // The build is refused until the width is confirmed.
    let build = json!({"cmd": "release.build", "max_changed": 4,
                       "signers": [print(&a), print(&b)]});
    let (reply, _) = run(&ops, build.clone()).await;
    assert_eq!(error_code(&reply), "too_wide", "{reply:?}");
    assert_eq!(reply.exit_code(), 1);
    let (_, err) = shown(&reply, &[]);
    assert!(err.contains("--max-changed 5"), "{err}");
    let mut build = build;
    build["max_changed"] = json!(5);
    let (reply, _) = run(&ops, build).await;
    assert!(reply.ok, "{reply:?}");
    let (out, _) = shown(&reply, &[]);
    assert!(
        out.contains("built release 1") && out.contains("unsigned"),
        "{out}"
    );

    let sign = json!({"cmd": "release.sign", "release": 1, "max_changed": 5});
    let (reply, _) = run(&ops, sign.clone()).await;
    assert!(reply.ok, "{reply:?}");
    assert_eq!(reply.result.as_ref().unwrap()["signed"], json!([print(&a)]));

    // A co-signer whose model moved cannot sign; once it has the same model, it can.
    let cosigner = desk.ops(&b);
    desk.put(
        "nodes/e2.json",
        json!({"fingerprint": fp(2), "url": "https://moved.example", "group": "site"}),
    );
    let (reply, _) = run(&cosigner, sign.clone()).await;
    assert_eq!(error_code(&reply), "model_mismatch", "{reply:?}");
    desk.put(
        "nodes/e2.json",
        json!({"fingerprint": fp(2), "url": "https://e2.example", "group": "site"}),
    );
    let (reply, _) = run(&cosigner, sign.clone()).await;
    assert!(reply.ok, "{reply:?}");
    assert_eq!(
        reply.result.as_ref().unwrap()["signed"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let (reply, _) = run(&cosigner, sign).await;
    assert_eq!(error_code(&reply), "already_signed", "{reply:?}");

    let (reply, _) = run(&ops, json!({"cmd": "release.list"})).await;
    assert!(reply.ok, "{reply:?}");
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("release 1: 2 signature(s)"), "{out}");
}

#[tokio::test]
async fn release_show_and_prove_answer_what_a_node_was_told() {
    let a = chisel_test_keys::ed25519();
    let desk = Desk::new(&[print(&a)]);
    let ops = desk.ops(&a);
    for line in [
        json!({"cmd": "release.build", "max_changed": 5}),
        json!({"cmd": "release.sign", "release": 1, "max_changed": 5}),
    ] {
        let (reply, _) = run(&ops, line).await;
        assert!(reply.ok, "{reply:?}");
    }

    let (reply, _) = run(
        &ops,
        json!({"cmd": "release.show", "release": 1, "node": "e1"}),
    )
    .await;
    assert!(reply.ok, "{reply:?}");
    let told = &reply.result.as_ref().unwrap()["node"];
    assert_eq!(told["id"], fp(1));
    assert_eq!(told["changed"], true);
    assert_eq!(told["signers"], json!([print(&a)]));

    let (reply, _) = run(
        &ops,
        json!({"cmd": "release.prove", "release": 1, "node": "e1"}),
    )
    .await;
    assert!(reply.ok, "{reply:?}");
    let bytes = super::release::part_bytes(reply.result.as_ref().unwrap()).unwrap();
    let part = chisel_core::fleet::release::Part::parse(&bytes, 1 << 20).unwrap();
    chisel_core::fleet::releases::check_proof(&part, DOMAIN, &[print(&a)], &fp(1)).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    for other in [0u8, 2, 3, 10] {
        assert!(
            !text.contains(&fp(other)),
            "node {other} is named in e1's proof"
        );
    }
    let (out, _) = shown(&reply, &[]);
    assert!(out.contains("e1") && out.contains("proof"), "{out}");
}

#[tokio::test]
async fn release_output_is_made_safe_and_carries_no_key() {
    let a = chisel_test_keys::ed25519();
    let desk = Desk::new(&[print(&a)]);
    let ops = desk.ops(&a);
    // Model-written text in an error: a signer that is not a fingerprint.
    desk.put("groups/site.json", json!({"signers": [HOSTILE]}));
    let (reply, _) = run(&ops, json!({"cmd": "release.plan"})).await;
    assert!(!reply.ok);
    let (out, err) = shown(&reply, &[]);
    assert_safe(&out);
    assert_safe(&err);

    desk.put("groups/site.json", json!({"signers": [print(&a)]}));
    let openssh = chisel_test_keys::openssh(&a);
    let secret = openssh.lines().nth(1).unwrap();
    for line in [
        json!({"cmd": "release.build", "max_changed": 5}),
        json!({"cmd": "release.sign", "release": 1, "max_changed": 5}),
        json!({"cmd": "release.show", "release": 1}),
        json!({"cmd": "release.list"}),
    ] {
        let (reply, _) = run(&ops, line).await;
        assert!(reply.ok, "{reply:?}");
        let whole = serde_json::to_string(&reply).unwrap();
        assert!(!whole.contains(secret) && !whole.contains("PRIVATE KEY"));
    }
    for entry in std::fs::read_dir(&desk.archive).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains(secret) && !text.contains("PRIVATE KEY"));
    }
}

#[tokio::test]
async fn release_operations_need_a_desk_and_the_socket_mirrors_them() {
    let s = setup(Fake::new(), false);
    let (reply, _) = run(&s.ops, json!({"cmd": "release.list"})).await;
    assert!(!reply.ok);
    assert!(
        reply.error.as_ref().unwrap().text.contains("--model"),
        "{reply:?}"
    );

    let a = chisel_test_keys::ed25519();
    let desk = Desk::new(&[print(&a)]);
    let ops = Arc::new(desk.ops(&a));
    let (mut lines, mut write) = connect(&ops, &bounds());
    send(&mut write, r#"{"cmd":"release.plan"}"#).await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["cmd"], "release.plan", "{reply}");
    send(
        &mut write,
        r#"{"cmd":"release.build","max_changed":5,"wide":true}"#,
    )
    .await;
    let reply = next(&mut lines).await.unwrap();
    assert_eq!(reply["error"]["code"], "bad-request", "{reply}");
}
