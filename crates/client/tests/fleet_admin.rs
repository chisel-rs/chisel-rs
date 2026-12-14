//! The fleet admin's transport (decision 0015 §4, crs-rdqf.6.2): `Describe` and `Admin` over a
//! real session's `admin@D` channel to embedded nodes, pinned by the fleet file, dialled at
//! their url or through a hop of the file, every call bounded in time and in what it reads.

use std::time::{Duration, Instant};

use chisel_client::fleet::{FleetAdmin, load_key, read_answer};
use chisel_core::admin::Code;
use chisel_core::fleet::push::{Admin, Call, Failure};
use chisel_core::fleet::topology::{Describe, FleetFile, Route};
use chisel_test_keys::{PrivateKey, TempFile, ed25519};
use serde_json::{Value, json};

const DOMAIN: &str = "jlcodesource.github.io";

/// An embedded node and the identities file it reads (its audit and store sit beside it).
struct Node {
    server: chisel_server::Server,
    ids: TempFile,
}

impl Node {
    fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}",
            self.server.local_addr().unwrap().port()
        )
    }

    /// The node's host key as the fleet file pins it: `SHA256:` and unpadded base64.
    fn pin(&self) -> String {
        format!("SHA256:{}", self.server.fingerprint().trim_end_matches('='))
    }

    /// The node's admin audit, one entry per line.
    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(format!("{}.admin-audit.jsonl", self.ids.path()))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

fn public(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// An extended node whose identities file gives `key` the identity `ops` with `fields`.
async fn node(tag: &str, key: &PrivateKey, fields: Value, admin: bool) -> Node {
    let mut ops = json!({"keys": [public(key)]});
    for (k, v) in fields.as_object().unwrap() {
        ops[k] = v.clone();
    }
    let ids = TempFile::new("identities.json", &json!({ "ops": ops }).to_string());
    let mut config = chisel_server::Config::default();
    config.key_seed = format!("fleet-admin-{tag}");
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identities = ids.path().to_owned();
    config.admin = admin;
    if admin {
        config.admin_name = tag.into();
    }
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    Node { server, ids }
}

/// A node serving the admin API, where `key` is a reader.
async fn admin_node(tag: &str, key: &PrivateKey) -> Node {
    let reader = json!({"admin": {"role": "reader", "scopes": ["policy"]}});
    node(tag, key, reader, true).await
}

fn fleet(nodes: Value) -> FleetFile {
    let file = json!({"fleet": "lab", "nodes": nodes}).to_string();
    FleetFile::parse(file.as_bytes()).expect("the fleet file reads")
}

fn route(file: &FleetFile, name: &str) -> Route {
    file.route(name).expect("the node is pinned")
}

fn transport(key: &PrivateKey) -> FleetAdmin {
    FleetAdmin::new(key.clone(), DOMAIN).expect("a valid domain")
}

/// A well-formed pin that is no node's host key.
fn stranger_pin() -> String {
    format!("SHA256:{}", "A".repeat(43))
}

#[tokio::test]
async fn describe_answers_the_pinned_nodes_self_description() {
    let key = ed25519();
    let gw = admin_node("describe", &key).await;
    let file = fleet(json!({"gw": {"url": gw.url(), "fingerprint": gw.pin()}}));
    let info = transport(&key)
        .describe(&route(&file, "gw"))
        .await
        .expect("the node answers");
    assert_eq!(info["node"], gw.pin(), "{info}");
    assert_eq!(info["name"], "describe");
}

#[tokio::test]
async fn a_node_whose_host_key_is_not_the_pin_is_refused_before_anything_is_sent() {
    let key = ed25519();
    let gw = admin_node("impostor", &key).await;
    let file = fleet(json!({"gw": {"url": gw.url(), "fingerprint": stranger_pin()}}));
    let route = route(&file, "gw");
    let error = transport(&key).describe(&route).await.unwrap_err();
    assert!(error.contains("fingerprint"), "{error}");
    match transport(&key).call(&route, Call::ConfigGet).await {
        Err(Failure::Error(text)) => assert!(text.contains("fingerprint"), "{text}"),
        other => panic!("a wrong host key is final, never retried: {other:?}"),
    }
    assert!(
        gw.audit().is_empty(),
        "the node never saw an admin session: {:?}",
        gw.audit()
    );
}

#[tokio::test]
async fn config_get_and_a_refused_plan_come_back_through_the_admin_seam() {
    let key = ed25519();
    let gw = admin_node("calls", &key).await;
    let file = fleet(json!({"gw": {"url": gw.url(), "fingerprint": gw.pin()}}));
    let route = route(&file, "gw");
    let admin = transport(&key);
    let config = admin
        .call(&route, Call::ConfigGet)
        .await
        .expect("config.get");
    assert!(config["seq"].is_u64(), "{config}");
    let plan = Call::Plan {
        bundle: "{}".into(),
    };
    match admin.call(&route, plan).await {
        Err(Failure::Refused(refusal)) => assert_eq!(refusal.code, Code::Denied, "{refusal:?}"),
        other => panic!("a reader may not plan: {other:?}"),
    }
}

#[tokio::test]
async fn rollback_reaches_the_node_as_its_own_op() {
    let key = ed25519();
    let gw = admin_node("rollback", &key).await;
    let file = fleet(json!({"gw": {"url": gw.url(), "fingerprint": gw.pin()}}));
    match transport(&key)
        .call(&route(&file, "gw"), Call::Rollback)
        .await
    {
        // An op the node did not know would be `invalid` ("unknown operation").
        Err(Failure::Refused(refusal)) => assert_eq!(refusal.code, Code::Denied, "{refusal:?}"),
        other => panic!("a reader may not roll back: {other:?}"),
    }
    let ops: Vec<Value> = gw.audit().iter().map(|e| e["op"].clone()).collect();
    assert!(ops.contains(&json!("rollback")), "{ops:?}");
}

#[tokio::test]
async fn a_node_that_does_not_agree_admin_for_this_key_is_an_error_not_a_retry() {
    let key = ed25519();
    let expired = json!({"admin": {"role": "operator", "not_after": "2020-01-01T00:00:00Z"}});
    let gw = node("expired", &key, expired, true).await;
    let file = fleet(json!({"gw": {"url": gw.url(), "fingerprint": gw.pin()}}));
    let route = route(&file, "gw");
    let error = transport(&key).describe(&route).await.unwrap_err();
    assert!(error.contains("admin"), "{error}");
    match transport(&key).call(&route, Call::ConfigGet).await {
        Err(Failure::Error(text)) => assert!(text.contains("admin"), "{text}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_node_behind_a_hop_is_reached_through_it_and_each_is_pinned() {
    let key = ed25519();
    let behind = admin_node("behind", &key).await;
    let hop = node("hop", &key, json!({"remotes": ["*"]}), false).await;
    let nodes = |hop_pin: String| {
        json!({
            "hop": {"url": hop.url(), "fingerprint": hop_pin},
            "behind": {"url": behind.url(), "fingerprint": behind.pin(), "via": "hop"},
        })
    };
    let file = fleet(nodes(hop.pin()));
    let info = transport(&key)
        .describe(&route(&file, "behind"))
        .await
        .expect("the node answers through the hop");
    assert_eq!(info["node"], behind.pin(), "{info}");

    let file = fleet(nodes(stranger_pin()));
    let error = transport(&key)
        .describe(&route(&file, "behind"))
        .await
        .unwrap_err();
    assert!(
        error.contains("fingerprint"),
        "the hop is pinned on its own: {error}"
    );
}

#[tokio::test]
async fn a_node_reached_through_the_session_it_holds_is_not_dialled_yet() {
    let key = ed25519();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let file = fleet(json!({
        "hub": {"url": format!("http://127.0.0.1:{port}"), "fingerprint": stranger_pin()},
        "laptop": {"fingerprint": format!("SHA256:{}", "B".repeat(43)), "via": "hub"},
    }));
    match transport(&key)
        .call(&route(&file, "laptop"), Call::ConfigGet)
        .await
    {
        Err(Failure::Error(text)) => assert!(text.contains("0020"), "{text}"),
        other => panic!("refused before any dial: {other:?}"),
    }
}

#[tokio::test]
async fn an_unreachable_node_is_unreachable_and_a_silent_one_times_out() {
    let key = ed25519();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let file = fleet(
        json!({"gw": {"url": format!("http://127.0.0.1:{port}"), "fingerprint": stranger_pin()}}),
    );
    match transport(&key)
        .call(&route(&file, "gw"), Call::ConfigGet)
        .await
    {
        Err(Failure::Unreachable(_)) => {}
        other => panic!("{other:?}"),
    }

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = silent.accept().await {
            held.push(conn);
        }
    });
    let file = fleet(
        json!({"gw": {"url": format!("http://127.0.0.1:{port}"), "fingerprint": stranger_pin()}}),
    );
    let started = Instant::now();
    let answer = transport(&key)
        .timeout(Duration::from_millis(300))
        .call(&route(&file, "gw"), Call::ConfigGet)
        .await;
    assert!(started.elapsed() < Duration::from_secs(5));
    match answer {
        Err(Failure::Unreachable(text)) => assert!(text.contains("within"), "{text}"),
        other => panic!("{other:?}"),
    }
    held.abort();
}

#[test]
fn an_answer_is_bounded_in_bytes_and_depth_before_it_is_parsed() {
    let ok = br#"{"id":7,"ok":{"seq":1}}"#;
    assert_eq!(read_answer(7, ok, 1024).unwrap(), json!({"seq": 1}));

    match read_answer(7, ok, 8) {
        Err(Failure::Error(text)) => assert!(text.contains("bytes"), "{text}"),
        other => panic!("{other:?}"),
    }
    let deep = |levels: usize| {
        format!(
            r#"{{"id":7,"ok":{}1{}}}"#,
            "[".repeat(levels),
            "]".repeat(levels)
        )
    };
    assert!(read_answer(7, deep(30).as_bytes(), 1 << 20).is_ok());
    match read_answer(7, deep(5000).as_bytes(), 1 << 20) {
        Err(Failure::Error(text)) => assert!(text.contains("deep"), "{text}"),
        other => panic!("{other:?}"),
    }
    // Brackets inside a string are text, not depth.
    let quoted = format!(r#"{{"id":7,"ok":"{}"}}"#, "[".repeat(5000));
    assert!(read_answer(7, quoted.as_bytes(), 1 << 20).is_ok());
}

#[test]
fn an_answer_must_echo_the_id_and_say_ok_or_error() {
    match read_answer(7, br#"{"id":8,"ok":{}}"#, 1024) {
        Err(Failure::Error(text)) => assert!(text.contains("id"), "{text}"),
        other => panic!("{other:?}"),
    }
    for bad in [&br#"{"id":7}"#[..], b"not json", b"[1,2]"] {
        assert!(
            matches!(read_answer(7, bad, 1024), Err(Failure::Error(_))),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let refused = br#"{"id":7,"error":{"Code":"denied","Text":"no\u001b[2J\u202e"}}"#;
    match read_answer(7, refused, 1024) {
        Err(Failure::Refused(r)) => {
            assert_eq!(r.code, Code::Denied);
            assert_eq!(
                r.text, "no?[2J?",
                "node-written text reaches no terminal raw"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// The admin key signs every node's config: given inline it would sit in the process list and
/// the shell's history, so only a file (private to its owner) is taken.
#[test]
fn the_admin_key_is_read_from_a_file_and_never_taken_inline() {
    let inline = chisel_test_keys::openssh(&ed25519());
    let refused = load_key(&inline).expect_err("an inline key");
    assert!(refused.contains("file"), "{refused}");
    assert!(
        !refused.contains("PRIVATE KEY"),
        "the key is not echoed: {refused}"
    );
}
