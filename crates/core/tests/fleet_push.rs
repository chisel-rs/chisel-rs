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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::admin::{Code, Refusal};
use chisel_core::fleet::bundle::{Applied, Bundle, Expect};
use chisel_core::fleet::canonical;
use chisel_core::fleet::drift::{Drift, DriftFile, NodeDrift};
use chisel_core::fleet::limits::{Ceiling, Limits};
use chisel_core::fleet::plan::Change;
use chisel_core::fleet::push::{
    Admin, Call, CallFuture, Failure, KeySigner, Outcome, PushEvent, PushOptions, SignFuture,
    Signer, Waves,
};
use chisel_core::fleet::topology::{Describe, DescribeFuture, Fleet, Route};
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
    fn describe(&self, _: &Route) -> DescribeFuture {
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
    /// Never answer.
    hang: bool,
    /// Panic when called.
    panic: bool,
    /// Lose every `confirm` on the way (it never arrives).
    confirm_unreachable: bool,
    /// Roll back when a confirm is lost (its window passes).
    roll_back_on_lost_confirm: bool,
    /// Answer `apply` with a generation other than the bundle's `seq`.
    generation_off: bool,
    /// Start with nothing pushed: no generation, no bundle in force.
    fresh: bool,
}

/// What a node was in before an apply that waits for its confirm.
#[derive(Clone)]
struct Before {
    seq: u64,
    applied: Option<String>,
    config: Map<String, Value>,
}

/// One fake node: what it applied, and its behaviour.
struct Node {
    id: String,
    script: Script,
    seq: u64,
    applied: Option<String>,
    generations: Vec<u64>,
    config: Map<String, Value>,
    /// The state an unconfirmed apply rolls back to.
    unconfirmed: Option<Before>,
    /// The hash of the node's own pushable config (`config.get`'s `hash`): its files.
    local: String,
}

impl Node {
    /// The window passed: back to what was in force before.
    fn roll_back(&mut self) {
        if let Some(before) = self.unconfirmed.take() {
            self.seq = before.seq;
            self.applied = before.applied;
            self.config = before.config;
        }
    }
}

/// The hash a node of the file has in force before the tests push: its generation 3.
fn base(name: &str) -> String {
    canonical::digest(format!("{name}-3").as_bytes())
}

/// The hash of a node's own files at their `edit`th version.
fn files(name: &str, edit: u32) -> String {
    canonical::digest(format!("{name}-files-{edit}").as_bytes())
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
            // Every node has applied generation 3 already, unless it is fresh.
            let fresh = script.fresh;
            nodes.insert(
                name.clone(),
                Node {
                    id: entry["fingerprint"].as_str().unwrap().to_owned(),
                    script,
                    seq: if fresh { 0 } else { 3 },
                    applied: (!fresh).then(|| base(name)),
                    generations: if fresh { vec![] } else { vec![1, 2, 3] },
                    config: Map::new(),
                    unconfirmed: None,
                    local: files(name, 1),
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
            Call::Rollback => "rollback",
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
                    "hash": node.local,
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
                let window = confirm_secs.unwrap_or(node.script.confirm_secs);
                if window > 0 {
                    node.unconfirmed = Some(Before {
                        seq: node.seq,
                        applied: node.applied.clone(),
                        config: node.config.clone(),
                    });
                }
                node.seq = seq;
                node.applied = Some(hash.clone());
                node.generations.push(seq);
                node.config = bundle.body.config.clone();
                let generation = seq + u64::from(node.script.generation_off);
                Ok(json!({"generation": generation, "hash": hash, "confirm_secs": window}))
            }
            Call::Confirm => {
                if node.script.confirm_unreachable {
                    if node.script.roll_back_on_lost_confirm {
                        node.roll_back();
                    }
                    return Err(Failure::Unreachable("connection reset".into()));
                }
                if node.script.refuse_confirm {
                    node.roll_back();
                }
                if node.unconfirmed.take().is_none() {
                    return Err(Failure::Refused(Refusal::new(
                        Code::Stale,
                        "nothing waits for a confirm",
                    )));
                }
                Ok(json!({"generation": node.seq}))
            }
            Call::Rollback => {
                // Back to generation 3 as a new generation, as a real node does (0015 §8).
                let to = 3;
                let generation = node.generations.iter().max().copied().unwrap_or(0) + 1;
                node.generations.push(generation);
                node.seq = generation;
                node.applied = Some(base(name));
                Ok(json!({"generation": generation, "to": to, "hash": base(name)}))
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
    fn call(&self, route: &Route, call: Call) -> CallFuture {
        let name = route.name();
        let script = self.nodes.lock().unwrap()[name].script.clone();
        assert!(!script.panic, "the admin client of {name} panicked");
        if script.hang {
            return Box::pin(std::future::pending());
        }
        // Yield first, as a real round trip would, so nodes pushed at once interleave.
        let (nodes, name) = (self.clone(), name.to_owned());
        Box::pin(async move {
            tokio::task::yield_now().await;
            nodes.handle(&name, call)
        })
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

/// Loses applies on the way: the first `dropped` never arrive (and `meanwhile` runs on the node
/// as each is lost), then the next `lost` arrive and lose their answer.
struct Lossy {
    nodes: Nodes,
    dropped: Mutex<usize>,
    lost: Mutex<usize>,
    meanwhile: Option<fn(&mut Node)>,
}

impl Lossy {
    fn new(
        nodes: &Nodes,
        dropped: usize,
        lost: usize,
        meanwhile: Option<fn(&mut Node)>,
    ) -> Arc<Lossy> {
        Arc::new(Lossy {
            nodes: nodes.clone(),
            dropped: Mutex::new(dropped),
            lost: Mutex::new(lost),
            meanwhile,
        })
    }
}

/// Takes one from `count`, if there is one left.
fn take(count: &Mutex<usize>) -> bool {
    let mut count = count.lock().unwrap();
    let left = *count > 0;
    *count = count.saturating_sub(1);
    left
}

impl Admin for Lossy {
    fn call(&self, route: &Route, call: Call) -> CallFuture {
        let name = route.name();
        let is_apply = matches!(call, Call::Apply { .. });
        if is_apply && take(&self.dropped) {
            if let Some(meanwhile) = self.meanwhile {
                meanwhile(self.nodes.nodes.lock().unwrap().get_mut(name).unwrap());
            }
            return Box::pin(async { Err(Failure::Unreachable("connection refused".into())) });
        }
        let lose = is_apply && take(&self.lost);
        let answer = self.nodes.call(route, call);
        Box::pin(async move {
            let answer = answer.await;
            if lose {
                return Err(Failure::Unreachable("connection reset".into()));
            }
            answer
        })
    }
}

/// A [`KeySigner`] that counts what it signs.
struct Counting(KeySigner, AtomicUsize);

impl Signer for Counting {
    fn sign(&self, bundle: Bundle, domain: &str) -> SignFuture {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign(bundle, domain)
    }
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
    assert_eq!(body.prev, Some(base("lab-b")));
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
    assert_eq!(
        nodes.calls_to("nas"),
        ["config.get", "apply", "confirm", "config.get"],
        "a refused confirm is checked against what is in force before it is called a roll-back"
    );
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
    let admin = Lossy::new(&nodes, 0, 1, None);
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
    assert_eq!(
        nodes.calls_to("nas"),
        ["config.get", "apply", "config.get", "confirm", "config.get"],
        "the engine asks for a confirm in case one waits; the node has none, and the bundle is in force"
    );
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

/// Where `name`'s calls are in the log: its first and last index.
fn span(calls: &[(String, &'static str)], name: &str) -> (usize, usize) {
    let at: Vec<usize> = calls
        .iter()
        .enumerate()
        .filter(|(_, (n, _))| n == name)
        .map(|(i, _)| i)
        .collect();
    (at[0], *at.last().unwrap())
}

#[tokio::test]
async fn within_a_wave_a_node_is_pushed_and_confirmed_before_the_node_it_is_reached_through() {
    let windowed = Script {
        confirm_secs: 60,
        ..Script::default()
    };
    let scripts: Vec<(&str, Script)> = ["gw-a", "lab-b", "laptop", "nas", "pi"]
        .into_iter()
        .map(|n| (n, windowed.clone()))
        .collect();
    let (fleet, nodes, signer) = setup("via-in-a-wave", &scripts);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "lab-b", "laptop", "nas", "pi"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert!(report.results.iter().all(|r| r.outcome
        == Outcome::Applied {
            generation: 4,
            confirmed: true
        }));
    let calls = nodes.calls();
    let (pi, lab, laptop, gw) = (
        span(&calls, "pi"),
        span(&calls, "lab-b"),
        span(&calls, "laptop"),
        span(&calls, "gw-a"),
    );
    assert!(
        pi.1 < lab.0,
        "pi (via lab-b) is done, confirm included, before lab-b starts: {calls:?}"
    );
    assert!(
        lab.1 < gw.0 && laptop.1 < gw.0,
        "lab-b and laptop (via gw-a) before gw-a: {calls:?}"
    );
}

#[tokio::test]
async fn a_lost_apply_answer_with_a_confirm_window_is_confirmed() {
    let windowed = Script {
        confirm_secs: 60,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("lost-confirm", &[("nas", windowed)]);
    let report = fleet
        .push(
            Lossy::new(&nodes, 0, 1, None),
            signer,
            &desired(&["nas"]),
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
    assert_eq!(
        nodes.calls_to("nas"),
        ["config.get", "apply", "config.get", "confirm"]
    );
    assert!(
        nodes.nodes.lock().unwrap()["nas"].unconfirmed.is_none(),
        "nothing left to roll back"
    );
}

#[tokio::test]
async fn a_node_that_moved_since_the_first_read_is_a_conflict_and_not_overwritten() {
    let (fleet, nodes, signer) = setup("moved", &[]);
    // The first apply never arrives; meanwhile the node's operator changes its config.
    let moved: fn(&mut Node) = |node| node.applied = Some(canonical::digest(b"local change"));
    let report = fleet
        .push(
            Lossy::new(&nodes, 1, 0, Some(moved)),
            signer,
            &desired(&["nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    match &report.results[0].outcome {
        Outcome::Refused(r) => assert_eq!(r.code, Code::Conflict, "{r:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        nodes.calls_to("nas"),
        ["config.get", "config.get"],
        "never applied over it"
    );
}

#[tokio::test]
async fn a_retry_sends_the_bundle_signed_the_first_time() {
    let (fleet, nodes, _) = setup("signed-once", &[]);
    // The fake trusts the setup's signer; this test trusts the counting one instead.
    let own = key();
    let nodes = Nodes {
        signer: print(&own),
        ..nodes
    };
    let counting = Arc::new(Counting(KeySigner::new(own), AtomicUsize::new(0)));
    let report = fleet
        .push(
            Lossy::new(&nodes, 2, 0, None),
            counting.clone(),
            &desired(&["nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    assert!(
        matches!(report.results[0].outcome, Outcome::Applied { .. }),
        "{:?}",
        report.results[0]
    );
    assert_eq!(
        counting.1.load(Ordering::SeqCst),
        1,
        "signed once, sent three times"
    );
}

#[tokio::test]
async fn a_node_that_never_answers_times_out_and_does_not_hold_up_the_others() {
    let silent = Script {
        hang: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("hang", &[("nas", silent)]);
    let mut options = options();
    options.call_timeout = Duration::from_millis(30);
    options.valid_for = Duration::from_millis(200);
    let started = std::time::Instant::now();
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas"]),
            &options,
            |_| {},
        )
        .await
        .unwrap();
    assert!(matches!(report.results[0].outcome, Outcome::Applied { .. }));
    assert!(
        matches!(&report.results[1].outcome, Outcome::Expired { last } if last.contains("no answer")),
        "{:?}",
        report.results[1].outcome
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_lost_confirm_is_retried_within_its_window() {
    let (fleet, nodes, signer) = setup("confirm-retry", &[]);
    struct LoseFirstConfirm(Nodes, Mutex<usize>);
    impl Admin for LoseFirstConfirm {
        fn call(&self, route: &Route, call: Call) -> CallFuture {
            if matches!(call, Call::Confirm) && take(&self.1) {
                return Box::pin(async { Err(Failure::Unreachable("connection reset".into())) });
            }
            self.0.call(route, call)
        }
    }
    let mut options = options();
    options.confirm_secs = Some(60);
    let admin = Arc::new(LoseFirstConfirm(nodes.clone(), Mutex::new(2)));
    let report = fleet
        .push(admin, signer, &desired(&["nas"]), &options, |_| {})
        .await
        .unwrap();
    assert_eq!(
        report.results[0].outcome,
        Outcome::Applied {
            generation: 4,
            confirmed: true
        }
    );
}

#[tokio::test]
async fn a_confirm_that_never_arrives_is_a_roll_back_only_once_the_node_shows_one() {
    let rolls_back = Script {
        confirm_secs: 60,
        confirm_unreachable: true,
        roll_back_on_lost_confirm: true,
        ..Script::default()
    };
    let stays = Script {
        confirm_secs: 60,
        confirm_unreachable: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("confirm-lost", &[("gw-a", rolls_back), ("nas", stays)]);
    let mut options = options();
    options.valid_for = Duration::from_millis(200);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas"]),
            &options,
            |_| {},
        )
        .await
        .unwrap();
    assert!(
        matches!(report.results[0].outcome, Outcome::RolledBack { .. }),
        "{:?}",
        report.results[0].outcome
    );
    assert!(
        matches!(report.results[1].outcome, Outcome::Unknown { .. }),
        "the node still shows the new generation, so nobody knows yet: {:?}",
        report.results[1].outcome
    );
    assert!(report.results[1].outcome.failed());
}

#[tokio::test]
async fn a_panicking_node_task_is_that_nodes_error_and_the_others_finish() {
    let broken = Script {
        panic: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("panic", &[("nas", broken)]);
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer,
            &desired(&["gw-a", "nas"]),
            &options(),
            |_| {},
        )
        .await
        .expect("the push reports");
    assert!(matches!(report.results[0].outcome, Outcome::Applied { .. }));
    assert!(
        matches!(&report.results[1].outcome, Outcome::Error { text } if text.contains("panicked")),
        "{:?}",
        report.results[1].outcome
    );
}

#[tokio::test]
async fn options_out_of_range_are_refused_before_any_call() {
    let (fleet, nodes, signer) = setup("options", &[]);
    let bad: [fn(&mut PushOptions); 5] = [
        |o| o.retry_first = Duration::ZERO,
        |o| o.call_timeout = Duration::ZERO,
        |o| o.valid_for = Duration::ZERO,
        |o| o.valid_for = Duration::from_secs(25 * 3600),
        |o| o.retry_max = Duration::from_millis(1),
    ];
    for (i, spoil) in bad.iter().enumerate() {
        let mut options = options();
        spoil(&mut options);
        let pushed = fleet
            .push(
                Arc::new(nodes.clone()),
                signer.clone(),
                &desired(&["nas"]),
                &options,
                |_| {},
            )
            .await;
        assert!(pushed.is_err(), "options {i} are refused");
        let planned = fleet
            .plan(
                Arc::new(nodes.clone()),
                signer.clone(),
                "nas",
                &Map::new(),
                &options,
            )
            .await;
        assert!(planned.is_err(), "options {i} are refused by plan too");
    }
    assert!(nodes.calls().is_empty());
}

#[tokio::test]
async fn an_applied_that_is_not_a_hash_and_a_wrong_generation_are_errors() {
    let not_a_hash = Script {
        config_get: Some(json!({"seq": 3, "applied": "sha256:zz", "generations": [3]})),
        ..Script::default()
    };
    let off = Script {
        generation_off: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("strict", &[("gw-a", not_a_hash), ("nas", off)]);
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
        matches!(&report.results[0].outcome, Outcome::Error { text } if text.contains("applied")),
        "{:?}",
        report.results[0].outcome
    );
    assert!(
        matches!(&report.results[1].outcome, Outcome::Error { text } if text.contains("generation")),
        "{:?}",
        report.results[1].outcome
    );
}

#[tokio::test]
async fn a_refusal_reaches_the_report_without_control_characters() {
    let hostile = Script {
        refuse_apply: refusal(Code::Invalid, "no\u{1b}[31m red\u{202e}"),
        ..Script::default()
    };
    let (fleet, nodes, signer) = setup("escaped", &[("nas", hostile)]);
    let report = fleet
        .push(
            Arc::new(nodes),
            signer,
            &desired(&["nas"]),
            &options(),
            |_| {},
        )
        .await
        .unwrap();
    match &report.results[0].outcome {
        Outcome::Refused(r) => assert_eq!(r.text, "no?[31m red?"),
        other => panic!("{other:?}"),
    }
}

// Drift (decision 0015 §11, crs-rdqf.6.3): the bundle hash last pushed to each node, kept in a
// file beside the fleet file, against what each node says it has.

/// How long a drift test waits for one node's answer.
const ASK: Duration = Duration::from_secs(5);

/// [`setup`] with drift tracking on, from no drift file.
fn tracked(test: &str, scripts: &[(&str, Script)]) -> (Fleet, Nodes, Arc<KeySigner>) {
    let (fleet, nodes, signer) = setup(test, scripts);
    let _ = std::fs::remove_file(DriftFile::beside(fleet.path()));
    (fleet.track_drift(), nodes, signer)
}

/// Each node's drift by name.
async fn view(fleet: &Fleet, nodes: &Nodes) -> BTreeMap<String, NodeDrift> {
    fleet
        .drift(Arc::new(nodes.clone()), ASK)
        .await
        .expect("drift is tracked")
        .into_iter()
        .map(|node| (node.name.clone(), node))
        .collect()
}

async fn adopt(fleet: &Fleet, nodes: &Nodes, name: &str) {
    fleet
        .adopt(Arc::new(nodes.clone()), name, &Ceiling::default(), ASK)
        .await
        .expect("adopts");
}

/// Pushes `name`'s desired config with `options`, and gives its outcome.
async fn push_one(
    fleet: &Fleet,
    nodes: &Nodes,
    signer: &Arc<KeySigner>,
    name: &str,
    options: &PushOptions,
) -> (Outcome, chisel_core::fleet::push::PushReport) {
    let report = fleet
        .push(
            Arc::new(nodes.clone()),
            signer.clone(),
            &desired(&[name]),
            options,
            |_| {},
        )
        .await
        .expect("pushes");
    (report.results[0].outcome.clone(), report)
}

fn is_drift_conflict(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Refused(r) if r.code == Code::Conflict && r.text.contains("drift"))
}

fn drift_file(fleet: &Fleet) -> std::path::PathBuf {
    DriftFile::beside(fleet.path())
}

#[tokio::test]
async fn drift_tracking_is_off_by_default() {
    let (fleet, nodes, signer) = setup("drift-off", &[]);
    let _ = std::fs::remove_file(drift_file(&fleet));
    assert!(fleet.drift(Arc::new(nodes.clone()), ASK).await.is_err());
    assert!(
        fleet
            .adopt(Arc::new(nodes.clone()), "nas", &Ceiling::default(), ASK)
            .await
            .is_err()
    );
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "nas", &options()).await;
    assert!(
        matches!(outcome, Outcome::Applied { .. }),
        "the push engine is unchanged without it: {outcome:?}"
    );
    assert!(!drift_file(&fleet).exists(), "nothing is written");
}

#[tokio::test]
async fn a_node_never_pushed_is_unknown_and_its_bundle_is_not_pushed_over() {
    let (fleet, nodes, signer) = tracked("drift-unknown", &[]);
    let view = view(&fleet, &nodes).await;
    assert_eq!(view.len(), 5, "every pinned node");
    for node in view.values() {
        assert!(
            matches!(node.drift, Drift::Unknown { .. }),
            "{}: {:?}",
            node.name,
            node.drift
        );
        assert_eq!(node.applied.as_deref(), Some(base(&node.name).as_str()));
    }
    assert_eq!(view["gw-a"].id, fp(0));
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "nas", &options()).await;
    assert!(is_drift_conflict(&outcome), "{outcome:?}");
    assert_eq!(
        nodes.calls_to("nas"),
        ["config.get", "config.get"],
        "the view's read and the push's: no apply"
    );
}

#[tokio::test]
async fn a_fresh_node_is_pushed_and_then_in_sync() {
    let fresh = Script {
        fresh: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = tracked("drift-fresh", &[("nas", fresh)]);
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "nas", &options()).await;
    assert!(
        matches!(outcome, Outcome::Applied { generation: 1, .. }),
        "nothing pushed to overwrite: {outcome:?}"
    );
    let view = view(&fleet, &nodes).await;
    assert_eq!(view["nas"].drift, Drift::InSync);
    let pushed = view["nas"].pushed.clone().expect("recorded");
    assert_eq!(
        pushed.bundle.map(|d| d.to_string()),
        nodes.nodes.lock().unwrap()["nas"].applied
    );
    assert_eq!(pushed.local.to_string(), files("nas", 1));
}

#[tokio::test]
async fn claim_reads_what_adopt_would_record_and_records_nothing() {
    let (fleet, nodes, _) = tracked("drift-claim", &[]);
    let claimed = fleet
        .claim(Arc::new(nodes.clone()), "gw-a", &Ceiling::default(), ASK)
        .await
        .expect("claims");
    assert_eq!(
        claimed.pushed.bundle.map(|d| d.to_string()),
        Some(base("gw-a"))
    );
    assert_eq!(*claimed.config.unverified(), nodes.config("gw-a"));
    let view = view(&fleet, &nodes).await;
    assert!(
        matches!(view["gw-a"].drift, Drift::Unknown { .. }),
        "nothing recorded: {:?}",
        view["gw-a"].drift
    );
}

#[tokio::test]
async fn adopt_makes_the_nodes_config_the_next_base_and_the_node_in_sync() {
    let (fleet, nodes, signer) = tracked("drift-adopt", &[]);
    let adopted = fleet
        .adopt(Arc::new(nodes.clone()), "gw-a", &Ceiling::default(), ASK)
        .await
        .expect("adopts");
    assert_eq!(
        adopted.pushed.bundle.map(|d| d.to_string()),
        Some(base("gw-a"))
    );
    assert_eq!(adopted.pushed.local.to_string(), files("gw-a", 1));
    assert_eq!(adopted.pushed.id, fp(0));
    assert_eq!(
        *adopted.config.unverified(),
        nodes.config("gw-a"),
        "the pushed config in force"
    );
    let before = view(&fleet, &nodes).await;
    assert_eq!(before["gw-a"].drift, Drift::InSync);
    assert!(
        matches!(before["nas"].drift, Drift::Unknown { .. }),
        "only gw-a"
    );
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "gw-a", &options()).await;
    assert!(
        matches!(outcome, Outcome::Applied { generation: 4, .. }),
        "{outcome:?}"
    );
    let after = view(&fleet, &nodes).await;
    assert_eq!(after["gw-a"].drift, Drift::InSync, "the push is recorded");
    assert_ne!(
        after["gw-a"].pushed.as_ref().unwrap().bundle,
        before["gw-a"].pushed.as_ref().unwrap().bundle
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(drift_file(&fleet))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "private to the admin");
    }
}

#[tokio::test]
async fn adopt_of_a_node_not_in_the_fleet_file_or_a_malformed_answer_records_nothing() {
    let malformed = Script {
        config_get: Some(json!({"seq": 3, "applied": "SHA256:nothex", "hash": files("nas", 1)})),
        ..Script::default()
    };
    let (fleet, nodes, _) = tracked("drift-adopt-bad", &[("nas", malformed)]);
    let ghost = fleet
        .adopt(Arc::new(nodes.clone()), "ghost", &Ceiling::default(), ASK)
        .await;
    assert!(matches!(ghost, Err(Failure::Refused(ref r)) if r.code == Code::Invalid));
    assert!(nodes.calls().is_empty(), "refused before any call");
    let bad = fleet
        .adopt(Arc::new(nodes.clone()), "nas", &Ceiling::default(), ASK)
        .await;
    assert!(matches!(bad, Err(Failure::Error(_))), "{bad:?}");
    let pinned = Script {
        config_get: Some(json!({"seq": 3, "applied": base("pi"), "hash": "md5:abc"})),
        ..Script::default()
    };
    let (fleet2, nodes2, _) = tracked("drift-adopt-bad-local", &[("pi", pinned)]);
    let bad = fleet2
        .adopt(Arc::new(nodes2.clone()), "pi", &Ceiling::default(), ASK)
        .await;
    assert!(
        matches!(bad, Err(Failure::Error(_))),
        "a hash of another algorithm: {bad:?}"
    );
    assert!(!drift_file(&fleet).exists() && !drift_file(&fleet2).exists());
}

#[tokio::test]
async fn a_local_change_shows_drifted_and_is_re_pushed_only_when_asked() {
    let (fleet, nodes, signer) = tracked("drift-local", &[]);
    adopt(&fleet, &nodes, "lab-b").await;
    nodes.nodes.lock().unwrap().get_mut("lab-b").unwrap().local = files("lab-b", 2);
    let view1 = view(&fleet, &nodes).await;
    assert_eq!(
        view1["lab-b"].drift,
        Drift::Drifted {
            bundle: false,
            local: true
        }
    );
    assert_eq!(
        view1["lab-b"].local.as_deref(),
        Some(files("lab-b", 2).as_str())
    );
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "lab-b", &options()).await;
    assert!(is_drift_conflict(&outcome), "never silently: {outcome:?}");
    assert!(!nodes.calls_to("lab-b").contains(&"apply"));
    let mut repush = options();
    repush.repush.insert("lab-b".into());
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "lab-b", &repush).await;
    assert!(matches!(outcome, Outcome::Applied { .. }), "{outcome:?}");
    assert_eq!(view(&fleet, &nodes).await["lab-b"].drift, Drift::InSync);
}

#[tokio::test]
async fn a_bundle_changed_behind_the_admin_shows_drifted_and_adopt_takes_it() {
    let (fleet, nodes, signer) = tracked("drift-bundle", &[]);
    adopt(&fleet, &nodes, "nas").await;
    nodes.nodes.lock().unwrap().get_mut("nas").unwrap().applied =
        Some(canonical::digest(b"another admin's bundle"));
    assert_eq!(
        view(&fleet, &nodes).await["nas"].drift,
        Drift::Drifted {
            bundle: true,
            local: false
        }
    );
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "nas", &options()).await;
    assert!(is_drift_conflict(&outcome), "{outcome:?}");
    adopt(&fleet, &nodes, "nas").await;
    assert_eq!(view(&fleet, &nodes).await["nas"].drift, Drift::InSync);
}

#[tokio::test]
async fn a_corrupt_drift_file_is_unknown_never_in_sync_and_is_not_overwritten() {
    let (fleet, nodes, signer) = tracked("drift-corrupt", &[]);
    adopt(&fleet, &nodes, "gw-a").await;
    let good = std::fs::read_to_string(drift_file(&fleet)).unwrap();
    let bundle = base("gw-a");
    let local = files("gw-a", 1);
    let entry = |id: &str, bundle: &str, local: &str| {
        format!(
            r#"{{"format":1,"nodes":{{"gw-a":{{"id":"{id}","bundle":"{bundle}","local":"{local}"}}}}}}"#
        )
    };
    assert_eq!(
        serde_json::from_str::<Value>(&good).unwrap(),
        serde_json::from_str::<Value>(&entry(&fp(0), &bundle, &local)).unwrap(),
        "the file's form"
    );
    let corrupt = [
        "not json".to_owned(),
        format!(
            "{} ",
            entry(&fp(0), &bundle, &local).replace("\"format\":1", "\"format\":2")
        ),
        entry(&fp(0), &bundle, &local).replace("\"local\"", "\"extra\":1,\"local\""),
        entry(&fp(0), &bundle.to_uppercase(), &local),
        entry(&fp(0), &bundle.replace("sha256:", "sha512:"), &local),
        entry(&fp(0), &bundle, &local[..20]),
        entry(&fp(0), &bundle, &local).replace(
            "\"nodes\":{",
            &format!(
                r#""nodes":{{"gw-a":{{"id":"{}","bundle":null,"local":"{local}"}},"#,
                fp(0)
            ),
        ),
        // Well-formed, but past the size bound.
        format!(
            "{}{}",
            entry(&fp(0), &bundle, &local),
            " ".repeat(DriftFile::MAX_BYTES as usize)
        ),
    ];
    for (i, text) in corrupt.iter().enumerate() {
        std::fs::write(drift_file(&fleet), text).unwrap();
        let reload = fleet.reload_drift();
        assert!(reload.is_err(), "case {i} is refused");
        let node = &view(&fleet, &nodes).await["gw-a"];
        assert!(
            matches!(&node.drift, Drift::Unknown { reason } if reason.contains("drift file")),
            "case {i}: {:?}",
            node.drift
        );
        assert!(node.pushed.is_none(), "case {i}");
    }
    let (outcome, _) = push_one(&fleet, &nodes, &signer, "gw-a", &options()).await;
    assert!(is_drift_conflict(&outcome), "{outcome:?}");
    let mut repush = options();
    repush.repush.insert("gw-a".into());
    let (outcome, report) = push_one(&fleet, &nodes, &signer, "gw-a", &repush).await;
    assert!(matches!(outcome, Outcome::Applied { .. }), "{outcome:?}");
    assert!(
        report
            .unrecorded
            .get("gw-a")
            .is_some_and(|e| e.contains("drift file")),
        "{:?}",
        report.unrecorded
    );
    assert_eq!(
        std::fs::read_to_string(drift_file(&fleet)).unwrap(),
        *corrupt.last().unwrap(),
        "an unreadable file is left for the admin, never replaced"
    );
}

#[tokio::test]
async fn a_record_for_another_key_is_unknown() {
    let (fleet, nodes, _) = tracked("drift-key", &[]);
    let text = format!(
        r#"{{"format":1,"nodes":{{"gw-a":{{"id":"{}","bundle":"{}","local":"{}"}}}}}}"#,
        fp(9),
        base("gw-a"),
        files("gw-a", 1)
    );
    std::fs::write(drift_file(&fleet), text).unwrap();
    fleet.reload_drift().expect("a well-formed file");
    let node = &view(&fleet, &nodes).await["gw-a"];
    assert!(
        matches!(&node.drift, Drift::Unknown { reason } if reason.contains("another key")),
        "{:?}",
        node.drift
    );
}

#[tokio::test]
async fn the_drift_file_reloads_live() {
    let (fleet, nodes, _) = tracked("drift-live", &[]);
    let watch = tokio::spawn(fleet.watch(|_| {}));
    // Another admin tool, on the same files, adopts the node.
    let other = Fleet::load(fleet.path(), Arc::new(NoDescribe))
        .unwrap()
        .track_drift();
    adopt(&other, &nodes, "pi").await;
    let mut in_sync = false;
    for _ in 0..50 {
        if view(&fleet, &nodes).await["pi"].drift == Drift::InSync {
            in_sync = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    watch.abort();
    assert!(in_sync, "the change on disk reached the view");
}

#[tokio::test]
async fn an_unreachable_or_hostile_node_is_unknown_with_safe_text() {
    let hostile = Script {
        config_get: Some(json!({
            "seq": 3,
            "applied": "no\u{1b}[31m".repeat(100),
            "hash": files("nas", 1)
        })),
        ..Script::default()
    };
    let gone = Script {
        unreachable: usize::MAX,
        ..Script::default()
    };
    let (fleet, nodes, _) = tracked("drift-hostile", &[("nas", hostile), ("pi", gone)]);
    let view = view(&fleet, &nodes).await;
    for name in ["nas", "pi"] {
        match &view[name].drift {
            Drift::Unknown { reason } => {
                assert!(reason.chars().count() <= 256, "{name}: {reason}");
                assert!(!reason.contains('\u{1b}'), "{name}: {reason}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(
            view[name].applied, None,
            "{name}: a claim that is not a hash is not shown"
        );
    }
}

#[tokio::test]
async fn a_local_edit_while_a_retry_waits_is_refused_never_overwritten() {
    for repush in [false, true] {
        let test = format!("drift-retry-{repush}");
        let (fleet, nodes, signer) = tracked(&test, &[]);
        adopt(&fleet, &nodes, "gw-a").await;
        // The first apply never arrives; meanwhile the node's operator edits its files.
        let edit: fn(&mut Node) = |node| node.local = canonical::digest(b"edited meanwhile");
        let lossy = Lossy::new(&nodes, 1, 0, Some(edit));
        let mut options = options();
        if repush {
            options.repush.insert("gw-a".into());
        }
        let report = fleet
            .push(lossy, signer, &desired(&["gw-a"]), &options, |_| {})
            .await
            .unwrap();
        let outcome = &report.results[0].outcome;
        assert!(
            is_drift_conflict(outcome),
            "repush {repush}: an edit made after the push read the node is never overwritten: {outcome:?}"
        );
        assert!(
            nodes.config("gw-a").is_empty(),
            "repush {repush}: nothing applied"
        );
        assert_eq!(
            view(&fleet, &nodes).await["gw-a"].drift,
            Drift::Drifted {
                bundle: false,
                local: true
            },
            "repush {repush}: the record still holds what the admin saw"
        );
    }
}

#[tokio::test]
async fn adopt_refuses_a_config_no_bundle_could_carry_or_past_the_ceiling() {
    let with_fleet = |fleet: Value| Script {
        config_get: Some(json!({
            "seq": 3,
            "applied": base("nas"),
            "hash": files("nas", 1),
            "config": {"identities": {"ops": {}}, "policy": null},
            "fleet": fleet,
        })),
        ..Script::default()
    };
    let ceiling = Limits::parse(r#"{"ceiling": {"mappings_max": 5}}"#)
        .unwrap()
        .ceiling;
    let cases = [
        (
            json!({"identities": {"ops": {"admin": {"role": "owner"}}}}),
            "local only",
        ),
        (json!({"limits": {}}), "not pushable"),
        (
            json!({"identities": {"ops": {"mappings": {"max": 6}}}}),
            "ceiling",
        ),
        (
            json!({"identities": {"ops": {"mappings": {"max": 0}}}}),
            "out of range",
        ),
    ];
    for (i, (claimed, why)) in cases.into_iter().enumerate() {
        let test = format!("drift-adopt-claim-{i}");
        let (fleet, nodes, _) = tracked(&test, &[("nas", with_fleet(claimed.clone()))]);
        let refused = fleet
            .adopt(Arc::new(nodes.clone()), "nas", &ceiling, ASK)
            .await;
        assert!(
            matches!(&refused, Err(Failure::Error(e)) if e.contains(why)),
            "case {i} ({claimed}): {refused:?}"
        );
        assert!(!drift_file(&fleet).exists(), "case {i}: nothing recorded");
    }
    let within = json!({"identities": {"ops": {"mappings": {"max": 4}}}});
    let (fleet, nodes, _) = tracked("drift-adopt-claim-ok", &[("nas", with_fleet(within))]);
    let adopted = fleet
        .adopt(Arc::new(nodes.clone()), "nas", &ceiling, ASK)
        .await
        .expect("within the ceiling");
    let desired =
        json!({"identities": {"ops": {"mappings": {"max": 5}}}, "policy": {"allow": ["x"]}});
    assert_eq!(
        adopted.config.diff(desired.as_object().unwrap()),
        [
            Change {
                path: "identities.ops.mappings.max".into(),
                from: json!(4),
                to: json!(5),
            },
            Change {
                path: "policy".into(),
                from: Value::Null,
                to: json!({"allow": ["x"]}),
            },
        ],
        "the claimed config is shown as a diff against what the admin wants"
    );
}

#[tokio::test]
async fn drift_tracked_after_watch_starts_is_still_reloaded() {
    let (fleet, nodes, _) = setup("drift-watch-order", &[]);
    let _ = std::fs::remove_file(drift_file(&fleet));
    let watch = tokio::spawn(fleet.watch(|_| {}));
    let fleet = fleet.track_drift();
    let other = Fleet::load(fleet.path(), Arc::new(NoDescribe))
        .unwrap()
        .track_drift();
    adopt(&other, &nodes, "pi").await;
    let mut in_sync = false;
    for _ in 0..50 {
        if view(&fleet, &nodes).await["pi"].drift == Drift::InSync {
            in_sync = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    watch.abort();
    assert!(
        in_sync,
        "a watch made before track_drift reloads the drift file too"
    );
}

#[tokio::test]
async fn a_held_push_records_nothing_and_leaves_the_record_as_it_was() {
    let held = Script {
        local_approval: true,
        ..Script::default()
    };
    let (fleet, nodes, signer) = tracked("drift-held", &[("nas", held)]);
    adopt(&fleet, &nodes, "nas").await;
    let before = std::fs::read_to_string(drift_file(&fleet)).unwrap();
    let (outcome, report) = push_one(&fleet, &nodes, &signer, "nas", &options()).await;
    assert_eq!(outcome, Outcome::Pending);
    assert!(report.unrecorded.is_empty(), "{:?}", report.unrecorded);
    assert_eq!(std::fs::read_to_string(drift_file(&fleet)).unwrap(), before);
    assert_eq!(view(&fleet, &nodes).await["nas"].drift, Drift::InSync);
}

#[cfg(unix)]
#[tokio::test]
async fn a_link_at_the_drift_path_is_replaced_never_written_through() {
    use std::os::unix::fs::PermissionsExt;
    let (fleet, nodes, _) = setup("drift-link", &[]);
    let path = drift_file(&fleet);
    let _ = std::fs::remove_file(&path);
    let target = path.with_extension("elsewhere");
    let planted = r#"{"format":1,"nodes":{}}"#;
    std::fs::write(&target, planted).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let fleet = fleet.track_drift();
    adopt(&fleet, &nodes, "gw-a").await;
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        planted,
        "the link's target is untouched"
    );
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_file(), "the link is replaced by a file");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(view(&fleet, &nodes).await["gw-a"].drift, Drift::InSync);
}

#[tokio::test]
async fn a_plan_shows_the_nodes_drift_while_drift_is_tracked() {
    let (fleet, nodes, signer) = tracked("drift-plan", &[]);
    let want = desired(&["nas"]).remove("nas").unwrap();
    let plan = fleet
        .plan(
            Arc::new(nodes.clone()),
            signer.clone(),
            "nas",
            &want,
            &options(),
        )
        .await
        .unwrap();
    assert!(
        matches!(plan.drift, Some(Drift::Unknown { .. })),
        "{:?}",
        plan.drift
    );
    adopt(&fleet, &nodes, "nas").await;
    let plan = fleet
        .plan(
            Arc::new(nodes.clone()),
            signer.clone(),
            "nas",
            &want,
            &options(),
        )
        .await
        .unwrap();
    assert_eq!(plan.drift, Some(Drift::InSync));
    let (untracked, nodes, signer) = setup("drift-plan-off", &[]);
    let plan = untracked
        .plan(Arc::new(nodes), signer, "nas", &want, &options())
        .await
        .unwrap();
    assert_eq!(
        plan.drift, None,
        "nothing to show while drift is not tracked"
    );
}

#[tokio::test]
async fn rollback_asks_the_named_node_alone_and_a_stranger_is_refused_unasked() {
    let (fleet, nodes, _) = setup("rollback", &[]);
    let admin: Arc<dyn Admin> = Arc::new(nodes.clone());
    let answer = fleet
        .rollback(admin.clone(), "nas", Duration::from_secs(5))
        .await
        .expect("the node rolls back");
    assert_eq!(answer["to"], 3, "{answer}");
    assert_eq!(answer["generation"], 4, "{answer}");
    assert_eq!(nodes.calls(), vec![("nas".to_owned(), "rollback")]);

    match fleet
        .rollback(admin.clone(), "stranger", Duration::from_secs(5))
        .await
    {
        Err(Failure::Refused(r)) => assert_eq!(r.code, Code::Invalid, "{r:?}"),
        other => panic!("a name the fleet file does not pin: {other:?}"),
    }
    assert_eq!(nodes.calls().len(), 1, "no node is asked for a stranger");

    let (fleet, nodes, _) = setup(
        "rollback-refused",
        &[(
            "nas",
            Script {
                unreachable: 1,
                ..Script::default()
            },
        )],
    );
    match fleet
        .rollback(Arc::new(nodes), "nas", Duration::from_secs(5))
        .await
    {
        Err(Failure::Unreachable(_)) => {}
        other => panic!("a rollback is asked once, never retried: {other:?}"),
    }
}
