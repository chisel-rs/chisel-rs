//! The admin's fleet file and the topology model (decision 0015 §3, crs-rdqf.5): which nodes the
//! admin pins, what each reports, and the map, hints and overlap conflicts built from them. The
//! fleet file is the smallest form of the fleet model of decision 0021 §3.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::fleet::topology::{
    Describe, DescribeFuture, Fleet, FleetFile, NodeState, Report, Route, Topology,
};
use serde_json::{Value, json};

/// A SHA256 fingerprint of 43 base64 characters: `n` picks one.
fn fp(n: u8) -> String {
    let c = (b'A' + n) as char;
    format!("SHA256:{}", c.to_string().repeat(43))
}

fn home() -> String {
    format!(
        r#"{{
          "fleet": "home",
          "nodes": {{
            "gw-a": {{ "url": "https://gw-a.example:443", "fingerprint": "{}" }},
            "lab-b": {{ "url": "http://10.9.0.2:8080", "fingerprint": "{}", "via": "gw-a" }},
            "laptop": {{ "fingerprint": "{}", "via": "gw-a" }}
          }}
        }}"#,
        fp(0),
        fp(1),
        fp(2)
    )
}

fn file() -> FleetFile {
    FleetFile::parse(home().as_bytes()).expect("the fleet file reads")
}

fn described(id: &str, extra: Value) -> Report {
    let mut info = json!({
        "node": id,
        "name": "label",
        "version": "0.4.1",
        "extensions": ["identity", "vpn"],
        "listen": ["0.0.0.0:443"],
        "networks": [],
        "links": [],
    });
    for (k, v) in extra.as_object().expect("an object") {
        info[k] = v.clone();
    }
    Report::Described(info)
}

#[test]
fn the_fleet_file_reads_nodes_with_their_pins_and_routes() {
    let file = file();
    assert_eq!(file.fleet, "home");
    assert_eq!(
        file.nodes.keys().map(String::as_str).collect::<Vec<_>>(),
        ["gw-a", "lab-b", "laptop"]
    );
    let gw = &file.nodes["gw-a"];
    assert_eq!(gw.url.as_deref(), Some("https://gw-a.example:443"));
    assert_eq!(gw.fingerprint, fp(0));
    assert_eq!(gw.via, None);
    assert_eq!(file.nodes["lab-b"].via.as_deref(), Some("gw-a"));
}

/// Role symmetry (0017 §3.8): a node that is only a client has no address to dial; it is
/// reached through the server whose session it holds (0020), so `via` alone is enough.
#[test]
fn a_node_reached_only_through_another_needs_no_url() {
    let file = file();
    let laptop = &file.nodes["laptop"];
    assert_eq!(laptop.url, None);
    assert_eq!(laptop.via.as_deref(), Some("gw-a"));
}

#[test]
fn a_bad_fleet_file_is_refused_with_the_reason() {
    let a = fp(0);
    let b = fp(1);
    let cases: Vec<(String, &str)> = vec![
        ("not json".into(), "fleet file"),
        (
            r#"{"fleet":"home","nodes":{},"extra":1}"#.to_owned(),
            "unknown field",
        ),
        (
            format!(
                r#"{{"fleet":"home","nodes":{{"a":{{"url":"https://a","fingerprint":"{a}","pin":1}}}}}}"#
            ),
            "unknown field",
        ),
        (r#"{"fleet":"","nodes":{}}"#.to_owned(), "fleet name"),
        (
            format!(
                r#"{{"fleet":"home","nodes":{{"a b":{{"url":"https://a","fingerprint":"{a}"}}}}}}"#
            ),
            "node name",
        ),
        (
            r#"{"fleet":"home","nodes":{"a":{"url":"https://a","fingerprint":"SHA256:short"}}}"#
                .into(),
            "fingerprint",
        ),
        (
            r#"{"fleet":"home","nodes":{"a":{"url":"https://a","fingerprint":"MD5:aa"}}}"#.into(),
            "fingerprint",
        ),
        (
            format!(r#"{{"fleet":"home","nodes":{{"a":{{"fingerprint":"{a}"}}}}}}"#),
            "neither url nor via",
        ),
        (
            format!(
                r#"{{"fleet":"home","nodes":{{"a":{{"url":"ftp://a","fingerprint":"{a}"}}}}}}"#
            ),
            "url",
        ),
        (
            format!(r#"{{"fleet":"home","nodes":{{"a":{{"fingerprint":"{a}","via":"z"}}}}}}"#),
            "via",
        ),
        (
            format!(r#"{{"fleet":"home","nodes":{{"a":{{"fingerprint":"{a}","via":"a"}}}}}}"#),
            "via",
        ),
        (
            format!(
                r#"{{"fleet":"home","nodes":{{"a":{{"fingerprint":"{a}","via":"b"}},"b":{{"fingerprint":"{b}","via":"a"}}}}}}"#
            ),
            "cycle",
        ),
        (
            format!(
                r#"{{"fleet":"home","nodes":{{"a":{{"url":"https://a","fingerprint":"{a}"}},"b":{{"url":"https://b","fingerprint":"{a}"}}}}}}"#
            ),
            "same fingerprint",
        ),
    ];
    for (text, why) in cases {
        let err = FleetFile::parse(text.as_bytes()).expect_err(&text);
        assert!(err.contains(why), "{text}: {err:?} should say {why:?}");
    }
}

#[test]
fn the_topology_has_each_pinned_node_its_networks_and_links() {
    let file = file();
    let reports = BTreeMap::from([
        (
            "gw-a".to_owned(),
            described(
                &fp(0),
                json!({
                    "name": "gw-a",
                    "networks": [{"kind": "vpn-pool", "cidr": "10.99.0.0/24", "clients": 3}],
                    "links": [{"to": fp(1), "kind": "chain", "state": "up"}],
                    "clients": ["ops-laptop", "lab-b-client"],
                }),
            ),
        ),
        (
            "lab-b".to_owned(),
            described(
                &fp(1),
                json!({
                    "networks": [{"kind": "offer", "cidr": "192.168.1.0/24", "by": "lab-b-client"}],
                }),
            ),
        ),
    ]);
    let topo = Topology::build(&file, &reports);
    assert_eq!(topo.fleet, "home");
    let ids: Vec<_> = topo
        .nodes
        .iter()
        .map(|n| (n.name.as_str(), n.id.as_str()))
        .collect();
    assert_eq!(
        ids,
        [
            ("gw-a", fp(0).as_str()),
            ("lab-b", fp(1).as_str()),
            ("laptop", fp(2).as_str())
        ]
    );
    let gw = &topo.nodes[0];
    assert_eq!(gw.state, NodeState::Up);
    assert_eq!(gw.version.as_deref(), Some("0.4.1"));
    assert_eq!(gw.label.as_deref(), Some("gw-a"));
    assert_eq!(gw.clients, ["ops-laptop", "lab-b-client"]);
    assert_eq!(topo.nodes[2].state, NodeState::Unknown);

    let nets: Vec<_> = topo
        .networks
        .iter()
        .map(|n| (n.owner.as_str(), n.kind.as_str(), n.cidr.to_string()))
        .collect();
    assert_eq!(
        nets,
        [
            (fp(0).as_str(), "vpn-pool", "10.99.0.0/24".to_owned()),
            (fp(1).as_str(), "offer", "192.168.1.0/24".to_owned()),
        ]
    );
    assert_eq!(topo.networks[0].clients, Some(3));
    assert_eq!(topo.networks[1].by.as_deref(), Some("lab-b-client"));

    // The fleet file's routes are links, then what the nodes report.
    let links: Vec<_> = topo
        .links
        .iter()
        .map(|l| {
            (
                l.from.as_str(),
                l.to.as_str(),
                l.kind.as_str(),
                l.state.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        links,
        [
            (fp(0).as_str(), fp(1).as_str(), "via", None),
            (fp(0).as_str(), fp(2).as_str(), "via", None),
            (fp(0).as_str(), fp(1).as_str(), "chain", Some("up")),
        ]
    );
    assert!(topo.hints.is_empty(), "{:?}", topo.hints);
    assert!(topo.conflicts.is_empty(), "{:?}", topo.conflicts);
}

#[test]
fn a_link_to_a_node_outside_the_fleet_file_is_a_hint_never_a_node() {
    let file = file();
    let stranger = fp(9);
    let reports = BTreeMap::from([(
        "lab-b".to_owned(),
        described(
            &fp(1),
            json!({"links": [
                {"to": stranger, "kind": "chain", "state": "up"},
                {"to": stranger, "kind": "chain", "state": "up"},
            ]}),
        ),
    )]);
    let topo = Topology::build(&file, &reports);
    assert!(topo.nodes.iter().all(|n| n.id != stranger));
    assert!(topo.links.iter().all(|l| l.to != stranger));
    assert_eq!(
        topo.hints.len(),
        1,
        "one hint per unknown neighbour: {:?}",
        topo.hints
    );
    let hint = &topo.hints[0];
    assert_eq!(hint.kind, "unknown-node");
    assert_eq!(hint.node, fp(1));
    assert_eq!(hint.about.as_deref(), Some(stranger.as_str()));
    assert!(hint.text.contains("lab-b"), "{}", hint.text);
    assert!(hint.text.contains(&stranger), "{}", hint.text);
}

#[test]
fn the_same_or_overlapping_cidr_on_two_nodes_is_a_conflict() {
    let file = file();
    let reports = BTreeMap::from([
        (
            "gw-a".to_owned(),
            described(
                &fp(0),
                json!({"networks": [
                    {"kind": "vpn-pool", "cidr": "10.99.0.0/24"},
                    {"kind": "offer", "cidr": "10.99.0.0/25", "by": "x"},
                    {"kind": "offer", "cidr": "172.16.0.0/16", "by": "x"},
                ]}),
            ),
        ),
        (
            "lab-b".to_owned(),
            described(
                &fp(1),
                json!({"networks": [
                    {"kind": "vpn-pool", "cidr": "10.99.0.0/24"},
                    {"kind": "offer", "cidr": "172.16.4.0/24", "by": "y"},
                    {"kind": "offer", "cidr": "192.168.0.0/24", "by": "y"},
                ]}),
            ),
        ),
    ]);
    let topo = Topology::build(&file, &reports);
    let conflicts: Vec<_> = topo
        .conflicts
        .iter()
        .map(|c| {
            (
                c.kind.as_str(),
                c.a.owner.as_str(),
                c.a.cidr.to_string(),
                c.b.owner.as_str(),
                c.b.cidr.to_string(),
            )
        })
        .collect();
    // Within one node an overlap is the node's own business (0013 §7); across nodes it is shown.
    assert_eq!(
        conflicts,
        [
            (
                "same",
                fp(0).as_str(),
                "10.99.0.0/24".into(),
                fp(1).as_str(),
                "10.99.0.0/24".into()
            ),
            (
                "overlap",
                fp(0).as_str(),
                "10.99.0.0/25".into(),
                fp(1).as_str(),
                "10.99.0.0/24".into()
            ),
            (
                "overlap",
                fp(0).as_str(),
                "172.16.0.0/16".into(),
                fp(1).as_str(),
                "172.16.4.0/24".into()
            ),
        ]
    );
}

#[test]
fn an_unreachable_node_stays_on_the_map_with_its_error() {
    let file = file();
    let reports = BTreeMap::from([(
        "lab-b".to_owned(),
        Report::Unreachable("connection refused".into()),
    )]);
    let topo = Topology::build(&file, &reports);
    let lab = topo
        .nodes
        .iter()
        .find(|n| n.name == "lab-b")
        .expect("on the map");
    assert_eq!(
        lab.state,
        NodeState::Unreachable {
            error: "connection refused".into()
        }
    );
    assert_eq!(lab.version, None);
    // Its route from the fleet file is still drawn.
    assert!(topo.links.iter().any(|l| l.to == fp(1) && l.kind == "via"));
}

/// The admin's client pins the host key, so this only happens if a node lies in `describe`:
/// nothing it says is used, and the map shows why.
#[test]
fn a_report_from_another_node_id_is_discarded() {
    let file = file();
    let reports = BTreeMap::from([(
        "gw-a".to_owned(),
        described(
            &fp(1),
            json!({
                "networks": [{"kind": "vpn-pool", "cidr": "10.0.0.0/8"}],
                "links": [{"to": fp(9), "kind": "chain"}],
            }),
        ),
    )]);
    let topo = Topology::build(&file, &reports);
    let gw = &topo.nodes[0];
    assert_eq!(gw.state, NodeState::Mismatch { reported: fp(1) });
    assert_eq!(gw.version, None);
    assert!(topo.networks.is_empty());
    assert!(topo.links.iter().all(|l| l.kind == "via"));
    assert_eq!(topo.hints.len(), 1);
    assert_eq!(topo.hints[0].kind, "mismatch");
    assert_eq!(topo.hints[0].node, fp(0));
}

#[test]
fn a_report_is_bounded_and_its_bad_entries_dropped() {
    let file = file();
    let many: Vec<Value> = (0..5000)
        .map(|i| json!({"kind": "offer", "cidr": format!("10.{}.{}.0/24", i / 256, i % 256), "by": "x"}))
        .collect();
    let mut networks = vec![
        json!({"kind": "offer", "cidr": "not a cidr"}),
        json!({"cidr": "10.0.0.0/8"}),
        json!("a string"),
    ];
    networks.extend(many);
    let reports = BTreeMap::from([(
        "gw-a".to_owned(),
        described(
            &fp(0),
            json!({
                "networks": networks,
                "links": [{"to": "not a fingerprint", "kind": "chain"}, {"kind": "chain"}],
                "clients": ["ok", 7, "x".repeat(10_000)],
            }),
        ),
    )]);
    let topo = Topology::build(&file, &reports);
    assert_eq!(topo.networks.len(), Topology::MAX_PER_NODE);
    assert!(topo.networks.iter().all(|n| n.kind == "offer"));
    assert!(topo.links.iter().all(|l| l.kind == "via"));
    assert_eq!(topo.nodes[0].clients, ["ok"]);
    let hint = topo
        .hints
        .iter()
        .find(|h| h.kind == "bad-report")
        .expect("a bad-report hint");
    assert_eq!(hint.node, fp(0));
    assert_eq!(
        topo.hints.iter().filter(|h| h.kind == "bad-report").count(),
        1
    );
}

#[test]
fn the_topology_serialises_as_the_gui_reads_it() {
    let file = file();
    let reports = BTreeMap::from([
        (
            "gw-a".to_owned(),
            described(
                &fp(0),
                json!({"networks": [{"kind": "vpn-pool", "cidr": "10.99.0.0/24", "clients": 1}]}),
            ),
        ),
        ("lab-b".to_owned(), Report::Unreachable("timed out".into())),
    ]);
    let value = serde_json::to_value(Topology::build(&file, &reports)).expect("serialises");
    assert_eq!(value["fleet"], "home");
    assert_eq!(value["nodes"][0]["id"], fp(0));
    assert_eq!(value["nodes"][0]["name"], "gw-a");
    assert_eq!(value["nodes"][0]["url"], "https://gw-a.example:443");
    assert_eq!(value["nodes"][0]["state"], json!({"state": "up"}));
    assert_eq!(value["nodes"][1]["via"], "gw-a");
    assert_eq!(
        value["nodes"][1]["state"],
        json!({"state": "unreachable", "error": "timed out"})
    );
    assert_eq!(value["nodes"][2]["state"], json!({"state": "unknown"}));
    assert_eq!(
        value["networks"][0],
        json!({"owner": fp(0), "kind": "vpn-pool", "cidr": "10.99.0.0/24", "clients": 1})
    );
    assert_eq!(
        value["links"][0],
        json!({"from": fp(0), "to": fp(1), "kind": "via"})
    );
    assert_eq!(value["hints"], json!([]));
    assert_eq!(value["conflicts"], json!([]));
}

/// A describer that answers from a table and records who it was asked about.
struct Fake {
    answers: BTreeMap<String, Result<Value, String>>,
    asked: Mutex<Vec<String>>,
    /// Each route it was given, as `first -> ... -> node`.
    routes: Mutex<Vec<String>>,
}

impl Describe for Fake {
    fn describe(&self, route: &Route) -> DescribeFuture {
        let (name, entry) = (route.name(), route.entry());
        self.asked
            .lock()
            .unwrap()
            .push(format!("{name} {}", entry.fingerprint));
        let hops: Vec<&str> = route.hops().iter().map(|(n, _)| n.as_str()).collect();
        self.routes.lock().unwrap().push(hops.join(" -> "));
        let answer = self
            .answers
            .get(name)
            .cloned()
            .unwrap_or_else(|| Err("no answer".into()));
        Box::pin(async move { answer })
    }
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("chisel-fleet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn fleet_topology_describes_every_pinned_node_through_the_describer() {
    let scratch = Scratch::new("describe");
    let path = scratch.0.join("fleet.json");
    std::fs::write(&path, home()).unwrap();
    let fake = Arc::new(Fake {
        answers: BTreeMap::from([
            (
                "gw-a".to_owned(),
                Ok(json!({"node": fp(0), "version": "0.4.1",
                          "links": [{"to": fp(9), "kind": "chain"}]})),
            ),
            ("lab-b".to_owned(), Err("timed out".to_owned())),
        ]),
        asked: Mutex::new(Vec::new()),
        routes: Mutex::default(),
    });
    let fleet = Fleet::load(&path, fake.clone()).expect("loads");
    let topo = fleet.topology().await;
    let mut asked = fake.asked.lock().unwrap().clone();
    asked.sort();
    // Each pinned node is asked once, with its pin; the stranger a node reports never is.
    assert_eq!(
        asked,
        [
            format!("gw-a {}", fp(0)),
            format!("lab-b {}", fp(1)),
            format!("laptop {}", fp(2))
        ]
    );
    assert_eq!(topo.nodes[0].state, NodeState::Up);
    assert_eq!(
        topo.nodes[1].state,
        NodeState::Unreachable {
            error: "timed out".into()
        }
    );
    assert_eq!(
        topo.nodes[2].state,
        NodeState::Unreachable {
            error: "no answer".into()
        }
    );
    assert_eq!(topo.hints.len(), 1);
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_fleet_file_that_changes_is_read_again_and_a_bad_one_keeps_the_last() {
    let scratch = Scratch::new("reload");
    let path = scratch.0.join("fleet.json");
    std::fs::write(&path, home()).unwrap();
    let fake = Arc::new(Fake {
        answers: BTreeMap::new(),
        asked: Mutex::new(Vec::new()),
        routes: Mutex::default(),
    });
    let fleet = Fleet::load(&path, fake).expect("loads");
    let outcomes = Arc::new(Mutex::new(Vec::<Result<(), String>>::new()));
    let seen = outcomes.clone();
    let watcher = tokio::spawn(fleet.watch(move |r| seen.lock().unwrap().push(r)));

    let one = format!(
        r#"{{"fleet":"home","nodes":{{"gw-a":{{"url":"https://gw-a.example:443","fingerprint":"{}"}}}}}}"#,
        fp(0)
    );
    std::fs::write(&path, one).unwrap();
    eventually("the new file", || fleet.file().nodes.len() == 1).await;
    eventually("an Ok reload", || {
        outcomes.lock().unwrap().iter().any(Result::is_ok)
    })
    .await;

    std::fs::write(&path, "{ broken").unwrap();
    eventually("a refused reload", || {
        outcomes.lock().unwrap().iter().any(Result::is_err)
    })
    .await;
    assert_eq!(
        fleet.file().nodes.len(),
        1,
        "a bad file keeps the last good one"
    );
    assert!(
        fleet
            .topology()
            .await
            .nodes
            .iter()
            .any(|n| n.name == "gw-a")
    );
    watcher.abort();
}

/// Review of PR 447: conflicts are bounded whatever the nodes report. Repeated prefixes are
/// one network to the conflict check, and past `MAX_CONFLICTS` the list stops and says so.
#[test]
fn conflicts_are_bounded_across_nodes() {
    let file = file();
    let everything: Vec<Value> = (0..Topology::MAX_PER_NODE)
        .map(|i| json!({"kind": "offer", "cidr": "0.0.0.0/0", "by": format!("x{i}")}))
        .collect();
    let reports = BTreeMap::from([
        (
            "gw-a".to_owned(),
            described(&fp(0), json!({"networks": everything.clone()})),
        ),
        (
            "lab-b".to_owned(),
            described(&fp(1), json!({"networks": everything})),
        ),
    ]);
    let topo = Topology::build(&file, &reports);
    assert_eq!(
        topo.conflicts.len(),
        1,
        "one prefix of each node is one conflict"
    );
    assert!(!topo.conflicts_truncated);

    let distinct: Vec<Value> = (0..Topology::MAX_PER_NODE)
        .map(|i| json!({"kind": "offer", "cidr": format!("10.{}.{}.0/24", i / 256, i % 256)}))
        .collect();
    let reports: BTreeMap<String, Report> = [("gw-a", 0), ("lab-b", 1), ("laptop", 2)]
        .into_iter()
        .map(|(name, n)| {
            (
                name.to_owned(),
                described(&fp(n), json!({"networks": distinct.clone()})),
            )
        })
        .collect();
    let topo = Topology::build(&file, &reports);
    assert_eq!(topo.conflicts.len(), Topology::MAX_CONFLICTS);
    assert!(topo.conflicts_truncated);
    let value = serde_json::to_value(&topo).unwrap();
    assert_eq!(value["conflicts_truncated"], true);
}

/// Review of PR 447: the id a mismatched node gives is untrusted text like the rest of its
/// report; a malformed one is never copied into the map.
#[test]
fn a_malformed_id_in_a_mismatch_is_not_copied() {
    let file = file();
    let evil = format!("SHA256:`evil`\n{}", "x".repeat(1 << 20));
    let reports = BTreeMap::from([("gw-a".to_owned(), described(&evil, json!({})))]);
    let topo = Topology::build(&file, &reports);
    assert_eq!(
        topo.nodes[0].state,
        NodeState::Mismatch {
            reported: String::new()
        }
    );
    let hint = &topo.hints[0];
    assert_eq!(hint.kind, "mismatch");
    assert_eq!(hint.about, None);
    assert!(hint.text.len() < 512, "{}", hint.text.len());
    assert!(!hint.text.contains("evil"), "{}", hint.text);
}

/// Review of PR 447: a node name given twice is refused, not last-wins.
#[test]
fn a_node_named_twice_is_refused() {
    let text = format!(
        r#"{{"fleet":"home","nodes":{{"a":{{"url":"https://a","fingerprint":"{}"}},"a":{{"url":"https://b","fingerprint":"{}"}}}}}}"#,
        fp(0),
        fp(1)
    );
    let err = FleetFile::parse(text.as_bytes()).expect_err("a duplicate key");
    assert!(err.contains("duplicate node name"), "{err}");
}

/// Review of PR 447: the watcher's baseline is the file `load` read, so an edit between `load`
/// and `watch` is still reloaded (the same class as crs-ocy4).
#[tokio::test]
async fn an_edit_between_load_and_watch_is_reloaded() {
    let scratch = Scratch::new("baseline");
    let path = scratch.0.join("fleet.json");
    std::fs::write(&path, home()).unwrap();
    let fake = Arc::new(Fake {
        answers: BTreeMap::new(),
        asked: Mutex::new(Vec::new()),
        routes: Mutex::default(),
    });
    let fleet = Fleet::load(&path, fake).expect("loads");
    let one = format!(
        r#"{{"fleet":"home","nodes":{{"gw-a":{{"url":"https://gw-a.example:443","fingerprint":"{}"}}}}}}"#,
        fp(0)
    );
    std::fs::write(&path, one).unwrap();
    let watcher = tokio::spawn(fleet.watch(|_| {}));
    eventually("the edit made before watch", || {
        fleet.file().nodes.len() == 1
    })
    .await;
    watcher.abort();
}

#[test]
fn a_route_runs_from_the_node_dialled_first_to_the_node_through_pinned_nodes_only() {
    let file = file();
    let route = file.route("lab-b").expect("lab-b is pinned");
    let names: Vec<&str> = route.hops().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["gw-a", "lab-b"],
        "the first hop is dialled at its url"
    );
    assert_eq!(route.name(), "lab-b");
    assert_eq!(route.entry().fingerprint, fp(1));
    assert_eq!(
        route.hops()[0].1.fingerprint,
        fp(0),
        "every hop carries its own pin"
    );
    assert_eq!(file.route("gw-a").unwrap().hops().len(), 1);
    assert!(
        file.route("stranger").is_none(),
        "a node the file does not pin has no route"
    );
}

#[tokio::test]
async fn the_describer_is_given_each_nodes_route_from_the_fleet_file() {
    let scratch = Scratch::new("routes");
    let path = scratch.0.join("fleet.json");
    std::fs::write(&path, home()).unwrap();
    let fake = Arc::new(Fake {
        answers: BTreeMap::new(),
        asked: Mutex::default(),
        routes: Mutex::default(),
    });
    let fleet = Fleet::load(&path, fake.clone()).unwrap();
    fleet.topology().await;
    let mut routes = fake.routes.lock().unwrap().clone();
    routes.sort();
    assert_eq!(routes, ["gw-a", "gw-a -> lab-b", "gw-a -> laptop"]);
}

#[test]
fn node_written_text_reaches_the_map_without_control_characters() {
    let file = file();
    let mut reports = BTreeMap::new();
    reports.insert(
        "gw-a".to_owned(),
        described(
            &fp(0),
            json!({
                "name": "evil\u{1b}[2J\u{202e}name",
                "version": "1\r\n2",
                "extensions": ["a\u{7}b"],
            }),
        ),
    );
    reports.insert(
        "lab-b".to_owned(),
        Report::Unreachable("refused\u{1b}]0;title\u{7}".to_owned()),
    );
    let map = Topology::build(&file, &reports);
    let node = &map.nodes[0];
    assert_eq!(node.label.as_deref(), Some("evil?[2J?name"));
    assert_eq!(node.version.as_deref(), Some("1??2"));
    assert_eq!(node.extensions, ["a?b"]);
    assert_eq!(
        map.nodes[1].state,
        NodeState::Unreachable {
            error: "refused?]0;title?".to_owned()
        }
    );
}
