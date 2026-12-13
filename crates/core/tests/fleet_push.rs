//! The push engine (decision 0015 §11, §12, crs-rdqf.6.1): `Fleet::plan` and `Fleet::push`
//! over the `Admin` and `Signer` seams. Each node is a fake that holds a bundle to the checks a
//! real node makes (`Bundle::verify`), so a bundle the engine builds on the wrong chain, for the
//! wrong node or unsigned is refused here as it would be there. Every private key is made at run
//! time.

// Only the run-time keys of the shared helpers are used here.
#[path = "common/sshsig.rs"]
#[allow(dead_code)]
mod sshsig;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::admin::{Code, Refusal};
use chisel_core::fleet::bundle::{Applied, Bundle, Expect};
use chisel_core::fleet::push::{
    Admin, Call, CallFuture, Failure, KeySigner, Outcome, PushEvent, PushOptions, Waves,
};
use chisel_core::fleet::topology::{Describe, DescribeFuture, Fleet, NodeEntry};
use serde_json::{Map, Value, json};
use sshsig::{key, print};

const DOMAIN: &str = "chisel.test";

/// A SHA256 fingerprint of 43 base64 characters: `n` picks one.
fn fp(n: u8) -> String {
    let c = (b'A' + n) as char;
    format!("SHA256:{}", c.to_string().repeat(43))
}

/// `gw-a` holds `lab-b` and `laptop`; `pi` sits behind `lab-b`; `nas` stands alone.
fn home() -> String {
    format!(
        r#"{{
          "fleet": "home",
          "nodes": {{
            "gw-a": {{ "url": "https://gw-a.example:443", "fingerprint": "{}" }},
            "lab-b": {{ "url": "http://10.9.0.2:8080", "fingerprint": "{}", "via": "gw-a" }},
            "laptop": {{ "fingerprint": "{}", "via": "gw-a" }},
            "nas": {{ "url": "https://nas.example", "fingerprint": "{}" }},
            "pi": {{ "fingerprint": "{}", "via": "lab-b" }}
          }}
        }}"#,
        fp(0),
        fp(1),
        fp(2),
        fp(3),
        fp(4)
    )
}

struct NoDescribe;

impl Describe for NoDescribe {
    fn describe(&self, _: &str, _: &NodeEntry) -> DescribeFuture {
        Box::pin(async { Err("not asked here".to_owned()) })
    }
}

fn fleet(test: &str) -> Fleet {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fleet-push-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fleet.json");
    std::fs::write(&path, home()).unwrap();
    Fleet::load(&path, Arc::new(NoDescribe)).expect("the fleet file loads")
}

/// How a fake node behaves.
#[derive(Clone, Default)]
struct Script {
    /// Answer `Unreachable` to this many calls first.
    unreachable: usize,
    /// Refuse `apply` with this.
    refuse_apply: Option<Refusal>,
    /// Ask for a confirm window of this many seconds.
    confirm_secs: u64,
    /// Refuse `confirm` (the window passed: the node rolls back by itself).
    refuse_confirm: bool,
    /// Hold applies for the local operator (`apply: "local-approval"`).
    local_approval: bool,
    /// Answer `config.get` with this instead.
    config_get: Option<Value>,
}

/// One fake node: what it applied, and its behaviour.
struct Node {
    id: String,
    script: Script,
    seq: u64,
    applied: Option<String>,
    generations: Vec<u64>,
    config: Map<String, Value>,
}

/// The fake fleet: every node by name, the signer the grants trust, and a log of every call.
#[derive(Clone)]
struct Nodes {
    signer: String,
    nodes: Arc<Mutex<BTreeMap<String, Node>>>,
    log: Arc<Mutex<Vec<(String, &'static str)>>>,
}

impl Nodes {
    fn new(signer: String, scripts: &[(&str, Script)]) -> Nodes {
        let file: Value = serde_json::from_str(&home()).unwrap();
        let mut nodes = BTreeMap::new();
        for (name, entry) in file["nodes"].as_object().unwrap() {
            let script = scripts
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
            nodes.insert(
                name.clone(),
                Node {
                    id: entry["fingerprint"].as_str().unwrap().to_owned(),
                    script,
                    // Every node has applied generation 3 already.
                    seq: 3,
                    applied: Some(format!("sha256:{name}-3")),
                    generations: vec![1, 2, 3],
                    config: Map::new(),
                },
            );
        }
        Nodes {
            signer,
            nodes: Arc::new(Mutex::new(nodes)),
            log: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<(String, &'static str)> {
        self.log.lock().unwrap().clone()
    }

    fn calls_to(&self, name: &str) -> Vec<&'static str> {
        self.calls()
            .into_iter()
            .filter(|(n, _)| n == name)
            .map(|(_, op)| op)
            .collect()
    }

    fn config(&self, name: &str) -> Map<String, Value> {
        self.nodes.lock().unwrap()[name].config.clone()
    }

    fn handle(&self, name: &str, call: Call) -> Result<Value, Failure> {
        let op = match &call {
            Call::ConfigGet => "config.get",
            Call::Plan { .. } => "plan",
            Call::Apply { .. } => "apply",
            Call::Confirm => "confirm",
            _ => "other",
        };
        self.log.lock().unwrap().push((name.to_owned(), op));
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(name).expect("a node of the file");
        if node.script.unreachable > 0 {
            node.script.unreachable -= 1;
            return Err(Failure::Unreachable("connection refused".into()));
        }
        match call {
            Call::ConfigGet => Ok(node.script.config_get.clone().unwrap_or_else(|| {
                json!({
                    "seq": node.seq,
                    "hash": "sha256:pushable",
                    "applied": node.applied,
                    "generations": node.generations,
                    "config": {},
                    "fleet": node.config,
                    "pending": null,
                })
            })),
            Call::Plan { bundle } => {
                let bundle = node.verify(&bundle, &self.signer)?;
                Ok(
                    json!({"ok": true, "diff": [{"path": "vpn.allow", "to": bundle.body.config["vpn"]["allow"]}], "refused": [], "effects": []}),
                )
            }
            Call::Apply {
                bundle,
                confirm_secs,
            } => {
                if let Some(refusal) = node.script.refuse_apply.clone() {
                    return Err(Failure::Refused(refusal));
                }
                let bundle = node.verify(&bundle, &self.signer)?;
                let seq = bundle.body.seq;
                let hash = bundle.hash().unwrap();
                if node.script.local_approval {
                    return Ok(json!({"pending": true, "seq": seq, "hash": hash}));
                }
                node.seq = seq;
                node.applied = Some(hash.clone());
                node.generations.push(seq);
                node.config = bundle.body.config.clone();
                let window = confirm_secs.unwrap_or(node.script.confirm_secs);
                Ok(json!({"generation": seq, "hash": hash, "confirm_secs": window}))
            }
            Call::Confirm => {
                if node.script.refuse_confirm {
                    return Err(Failure::Refused(Refusal::new(
                        Code::Stale,
                        "nothing waits for a confirm",
                    )));
                }
                Ok(json!({"generation": node.seq}))
            }
            _ => Err(Failure::Refused(Refusal::new(Code::Invalid, "unknown op"))),
        }
    }
}

impl Node {
    /// The checks a real node makes before it looks at the config (0015 §5).
    fn verify(&self, document: &str, signer: &str) -> Result<Bundle, Failure> {
        let invalid = |e: String| Failure::Refused(Refusal::new(Code::Invalid, e));
        let bundle = Bundle::parse(document.as_bytes()).map_err(|e| invalid(e.to_string()))?;
        let signers = [signer.to_owned()];
        let applied = self.applied.as_deref().map(|hash| Applied {
            seq: *self.generations.iter().max().unwrap(),
            hash,
        });
        let expect = Expect {
            node: &self.id,
            fleet: Some("home"),
            domain: DOMAIN,
            signers: &signers,
            approvals: 1,
            applied,
            now: jiff::Timestamp::now(),
        };
        bundle.verify(&expect).map_err(|e| {
            let code = match e.code() {
                "Stale" => Code::Stale,
                "Conflict" => Code::Conflict,
                _ => Code::Invalid,
            };
            Failure::Refused(Refusal::new(code, e.to_string()))
        })?;
        Ok(bundle)
    }
}

impl Admin for Nodes {
    fn call(&self, name: &str, _: &NodeEntry, call: Call) -> CallFuture {
        let answer = self.handle(name, call);
        Box::pin(async move { answer })
    }
}

fn desired(names: &[&str]) -> BTreeMap<String, Map<String, Value>> {
    names
        .iter()
        .map(|n| {
            let config = json!({"vpn": {"allow": ["10.99.0.0/24"]}, "for": n});
            (n.to_string(), config.as_object().unwrap().clone())
        })
        .collect()
}

fn options() -> PushOptions {
    let mut options = PushOptions::new(DOMAIN);
    options.retry_first = Duration::from_millis(5);
    options.retry_max = Duration::from_millis(20);
    options
}

/// A fleet, its fake nodes and a signer the nodes trust.
fn setup(test: &str, scripts: &[(&str, Script)]) -> (Fleet, Nodes, Arc<KeySigner>) {
    let key = key();
    let nodes = Nodes::new(print(&key), scripts);
    (fleet(test), nodes, Arc::new(KeySigner::new(key)))
}

fn refusal(code: Code, text: &str) -> Option<Refusal> {
    Some(Refusal::new(code, text))
}

#[test]
fn waves_read_counts_then_rest() {
    let waves = Waves::parse("1,3,rest").expect("reads");
    assert_eq!(waves.split(10), vec![1, 3, 6]);
    assert_eq!(waves.split(2), vec![1, 1], "a short fleet ends early");
    assert_eq!(Waves::parse("rest").unwrap().split(4), vec![4]);
    assert_eq!(
        Waves::parse("2").unwrap().split(5),
        vec![2, 3],
        "without rest, the nodes left go last"
    );
    assert_eq!(
        Waves::default().split(3),
        vec![3],
        "the default is one wave"
    );
    for bad in ["", "0", "1,,2", "rest,1", "a", "-1", "1,rest,rest", " 1"] {
        assert!(Waves::parse(bad).is_err(), "{bad:?} is refused");
    }
}

#[test]
fn the_push_order_puts_a_node_before_the_node_it_is_reached_through() {
    let fleet = fleet("order");
    let all: Vec<String> = ["gw-a", "lab-b", "laptop", "nas", "pi"]
        .map(String::from)
        .to_vec();
    assert_eq!(
        fleet.push_order(&all),
        ["pi", "lab-b", "laptop", "gw-a", "nas"],
        "deepest first: pi (via lab-b via gw-a), then lab-b and laptop (via gw-a), then the rest by name"
    );
    let some = ["gw-a", "pi"].map(String::from).to_vec();
    assert_eq!(fleet.push_order(&some), ["pi", "gw-a"]);
}

#[tokio::test]
async fn plan_signs_a_bundle_on_the_nodes_own_chain_and_changes_nothing() {
    let (fleet, nodes, signer) = setup("plan", &[]);
    let want = desired(&["lab-b"]).remove("lab-b").unwrap();
    let plan = fleet
        .plan(Arc::new(nodes.clone()), signer, "lab-b", &want, &options())
        .await
        .expect("the node plans it");
    assert_eq!(plan.plan["ok"], true);
    assert_eq!(plan.plan["diff"][0]["path"], "vpn.allow");
    let body = &plan.bundle.body;
    assert_eq!(body.target, fp(1), "for lab-b's own id");
    assert_eq!(body.fleet, "home");
    assert_eq!(body.seq, 4, "one past the node's highest generation");
    assert_eq!(body.prev.as_deref(), Some("sha256:lab-b-3"));
    assert_eq!(body.config, want);
    assert_eq!(plan.bundle.signatures.len(), 1);
    assert_eq!(nodes.calls_to("lab-b"), ["config.get", "plan"]);
    assert!(nodes.config("lab-b").is_empty(), "plan changes nothing");
}

#[tokio::test]
async fn plan_of_a_node_not_in_the_fleet_file_is_refused_before_any_call() {
    let (fleet, nodes, signer) = setup("plan-unknown", &[]);
    let error = fleet
        .plan(
            Arc::new(nodes.clone()),
            signer,
            "ghost",
            &Map::new(),
            &options(),
        )
        .await
        .expect_err("refused");
    assert!(
        matches!(error, Failure::Refused(ref r) if r.code == Code::Invalid),
        "{error:?}"
    );
    assert!(nodes.calls().is_empty());
}

#[tokio::test]
async fn push_applies_one_signed_bundle_per_node() {
    let (fleet, nodes, signer) = setup("apply", &[]);
    let want = desired(&["gw-a", "nas"]);
    let report = fleet
        .push(Arc::new(nodes.clone()), signer, &want, &options(), |_| {})
        .await
        .expect("pushes");
    assert_eq!(report.stopped, None);
    assert_eq!(report.results.len(), 2);
    for result in &report.results {
        assert_eq!(
            result.outcome,
            Outcome::Applied {
                generation: 4,
                confirmed: false
            },
            "{}",
            result.name
        );
        assert_eq!(nodes.config(&result.name), want[&result.name]);
        assert_eq!(nodes.calls_to(&result.name), ["config.get", "apply"]);
    }
    assert_eq!(report.results[0].id, fp(0));
}

#[tokio::test]
async fn push_of_a_node_not_in_the_fleet_file_is_refused_before_any_call() {
    let (fleet, nodes, signer) = setup("push-unknown", &[]);
    let error = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas", "ghost"]),
            &options(),
            |_| {},
        )
        .await
        .expect_err("refused");
    assert!(error.contains("ghost"), "{error}");
    assert!(nodes.calls().is_empty());
}

#[tokio::test]
async fn a_confirm_window_is_confirmed_and_a_refused_confirm_is_a_roll_back() {
    let confirmed = Script {
        confirm_secs: 60,
        ..Script::default()
    };
    let lost = Script {
        confirm_secs: 60,
        refuse_confirm: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("confirm", &[("gw-a", confirmed), ("nas", lost)]);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(
        report.results[0].outcome,
        Outcome::Applied {
            generation: 4,
            confirmed: true
        }
    );
    assert_eq!(nodes.calls_to("gw-a"), ["config.get", "apply", "confirm"]);
    assert!(
        matches!(&report.results[1].outcome, Outcome::RolledBack { text } if text.contains("nothing waits")),
        "{:?}",
        report.results[1].outcome
    );
    assert!(report.results[1].outcome.failed());
}

#[tokio::test]
async fn the_confirm_window_asked_for_is_sent_with_the_apply() {
    let (fleet, nodes, signer) = setup("confirm-secs", &[]);
    let mut options = options();
    options.confirm_secs = Some(30);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas"]),
            &options,
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(
        report.results[0].outcome,
        Outcome::Applied {
            generation: 4,
            confirmed: true
        },
        "the node echoed the window, so the engine confirmed"
    );
}

#[tokio::test]
async fn a_held_apply_is_pending_and_not_a_failure() {
    let held = Script {
        local_approval: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("pending", &[("nas", held)]);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(report.results[0].outcome, Outcome::Pending);
    assert!(!report.results[0].outcome.failed());
}

#[tokio::test]
async fn waves_run_in_order_and_each_finishes_before_the_next_starts() {
    let (fleet, nodes, signer) = setup("waves", &[]);
    let mut options = options();
    options.waves = Waves::parse("1,2,rest").unwrap();
    let mut events = Vec::new();
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "lab-b", "laptop", "nas", "pi"]),
            &options,
            |e| events.push(e.clone()),
        )
        .await
        .unwrap();
    assert_eq!(report.order, ["pi", "lab-b", "laptop", "gw-a", "nas"]);
    let waves: Vec<Vec<String>> = events
        .iter()
        .filter_map(|e| match e {
            PushEvent::Wave { nodes, .. } => Some(nodes.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        waves,
        [vec!["pi"], vec!["lab-b", "laptop"], vec!["gw-a", "nas"]]
    );
    let waves_of: BTreeMap<&str, usize> = report
        .results
        .iter()
        .map(|r| (r.name.as_str(), r.wave))
        .collect();
    let mut last_wave = 0;
    for (name, _) in nodes.calls() {
        let wave = waves_of[name.as_str()];
        assert!(
            wave >= last_wave,
            "a call to {name} of wave {wave} after wave {last_wave}"
        );
        last_wave = wave;
    }
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, PushEvent::Node(_)))
            .count(),
        5,
        "one event per node"
    );
}

#[tokio::test]
async fn a_failed_canary_stops_the_later_waves_with_stop_on_failure() {
    let canary = Script {
        refuse_apply: refusal(Code::Denied, "the grant is not an operator"),
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("stop", &[("pi", canary)]);
    let mut options = options();
    options.waves = Waves::parse("1,rest").unwrap();
    options.stop_on_failure = true;
    let mut events = Vec::new();
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas", "pi"]),
            &options,
            |e| events.push(e.clone()),
        )
        .await
        .unwrap();
    assert_eq!(report.stopped, Some(0));
    assert_eq!(
        report.results[0].outcome,
        Outcome::Refused(Refusal::new(Code::Denied, "the grant is not an operator"))
    );
    for later in &report.results[1..] {
        assert_eq!(later.outcome, Outcome::Skipped, "{}", later.name);
        assert!(
            nodes.calls_to(&later.name).is_empty(),
            "{} never asked",
            later.name
        );
    }
    assert!(
        events
            .iter()
            .any(|e| matches!(e, PushEvent::Stopped { wave: 0, .. }))
    );
}

#[tokio::test]
async fn without_stop_on_failure_the_later_waves_go_on() {
    let canary = Script {
        refuse_apply: refusal(Code::Denied, "no"),
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("go-on", &[("pi", canary)]);
    let mut options = options();
    options.waves = Waves::parse("1,rest").unwrap();
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas", "pi"]),
            &options,
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(report.stopped, None);
    assert!(matches!(report.results[1].outcome, Outcome::Applied { .. }));
}

#[tokio::test]
async fn an_unreachable_node_is_retried_until_it_answers() {
    let flaky = Script {
        unreachable: 3,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("retry", &[("nas", flaky)]);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert!(matches!(report.results[0].outcome, Outcome::Applied { .. }));
    assert_eq!(
        nodes.calls_to("nas"),
        [
            "config.get",
            "config.get",
            "config.get",
            "config.get",
            "apply"
        ]
    );
}

#[tokio::test]
async fn an_unreachable_node_expires_with_its_bundle_and_is_never_applied() {
    let gone = Script {
        unreachable: usize::MAX,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("expire", &[("nas", gone)]);
    let mut options = options();
    options.valid_for = Duration::from_millis(150);
    let started = std::time::Instant::now();
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["nas"]),
            &options,
            |_| {},
        )
        .await
        .unwrap();
    assert!(
        matches!(&report.results[0].outcome, Outcome::Expired { last } if last.contains("connection refused")),
        "{:?}",
        report.results[0].outcome
    );
    assert!(report.results[0].outcome.failed());
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "it stops at the deadline"
    );
    assert!(!nodes.calls_to("nas").contains(&"apply"));
    assert!(nodes.calls_to("nas").len() > 1, "it was retried");
}

#[tokio::test]
async fn a_node_that_answered_the_apply_but_lost_it_is_not_applied_twice() {
    // The apply lands, then the answer is lost: the retry sees the bundle in force.
    let (fleet, nodes, signer) = setup("lost-answer", &[]);
    struct LoseFirstApply(Nodes, Mutex<bool>);
    impl Admin for LoseFirstApply {
        fn call(&self, name: &str, entry: &NodeEntry, call: Call) -> CallFuture {
            let is_apply = matches!(call, Call::Apply { .. });
            let answer = self.0.call(name, entry, call);
            let lose = is_apply && !std::mem::replace(&mut *self.1.lock().unwrap(), true);
            Box::pin(async move {
                let answer = answer.await;
                if lose {
                    return Err(Failure::Unreachable("connection reset".into()));
                }
                answer
            })
        }
    }
    let admin = Arc::new(LoseFirstApply(nodes.clone(), Mutex::new(false)));
    let report = fleet
        .push(admin, signer, &desired(&["nas"]), &options(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        report.results[0].outcome,
        Outcome::Applied {
            generation: 4,
            confirmed: false
        }
    );
    assert_eq!(nodes.calls_to("nas"), ["config.get", "apply", "config.get"]);
}

#[tokio::test]
async fn a_malformed_config_get_is_an_error_and_a_long_refusal_is_cut() {
    let malformed = Script {
        config_get: Some(json!({"seq": "four", "applied": 7})),
        ..Script::default()
    };
    let wordy = Script {
        refuse_apply: refusal(Code::Invalid, &"x".repeat(10_000)),
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("bounded", &[("gw-a", malformed), ("nas", wordy)]);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert!(
        matches!(&report.results[0].outcome, Outcome::Error { text } if text.contains("config.get")),
        "{:?}",
        report.results[0].outcome
    );
    match &report.results[1].outcome {
        Outcome::Refused(r) => assert!(r.text.len() <= 260, "cut to {} bytes", r.text.len()),
        other => panic!("{other:?}"),
    }
}
