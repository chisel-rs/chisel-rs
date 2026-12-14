//! The node's own admin listener (decision 0015 §2, 0017 §3.7 route 3, crs-rdqf.9.5):
//! `admin_listen` serves the admin API on a listener of its own, for a node no server or
//! direct path reaches, with exactly the auth, grant check, host-key pin, limits and audit of
//! the admin API served on the node's main listener, and nothing else: no tunnels, no password
//! logins, no plain HTTP.

use std::io::{Read, Write};
use std::time::Duration;

use chisel_client::fleet::FleetAdmin;
use chisel_core::fleet::push::{Admin, Call, Failure};
use chisel_core::fleet::topology::{Describe, FleetFile, Route};
use chisel_test_keys::{self as test_keys, PrivateKey, ed25519};
use serde_json::{Value, json};
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, echo, free_port};

#[path = "common/admin_node.rs"]
mod admin_node;
use admin_node::{DOMAIN, Node, transport};

/// An extended admin node with an admin listener on loopback, whose identities file gives
/// `key` the identity `ops` with `fields`; `tune` adjusts its config.
async fn node(
    tag: &str,
    key: &PrivateKey,
    fields: Value,
    tune: impl FnOnce(&mut chisel_server::Config),
) -> Node {
    admin_node::node(tag, key, fields, |config| {
        config.admin = true;
        config.admin_name = tag.into();
        config.admin_listen = "127.0.0.1:0".into();
        tune(config);
    })
    .await
}

/// The two routes to `node`, `served` at its main listener and `own` at its admin listener,
/// both pinned to `pin`.
fn routes(node: &Node, pin: &str) -> Routes {
    let file = |url: String| {
        let file = json!({"fleet": "lab", "nodes": {"gw": {"url": url, "fingerprint": pin}}});
        FleetFile::parse(file.to_string().as_bytes()).expect("the fleet file reads")
    };
    Routes {
        served: file(node.url()),
        own: file(node.admin_url()),
    }
}

/// The two routes to one node, each in a fleet file of its own: a fleet file names a host key
/// once.
struct Routes {
    served: FleetFile,
    own: FleetFile,
}

fn reader() -> Value {
    json!({"admin": {"role": "reader", "scopes": ["policy"]}})
}

/// The route `served` or `own`.
fn route(routes: &Routes, name: &str) -> Route {
    let file = match name {
        "served" => &routes.served,
        _ => &routes.own,
    };
    file.route("gw").expect("the node is pinned")
}

/// What one admin call came to, with the url it dialled taken out, so the two routes to a
/// node compare equal when the node answered them alike.
async fn outcome(node: &Node, admin: &FleetAdmin, file: &Routes, name: &str) -> String {
    let route = route(file, name);
    let described = match admin.describe(&route).await {
        Ok(info) => format!("described {}", info["node"]),
        Err(text) => format!("describe failed: {text}"),
    };
    let called = match admin.call(&route, Call::ConfigGet).await {
        Ok(_) => "config.get answered".to_owned(),
        Err(failure) => format!("config.get failed: {failure:?}"),
    };
    let planned = match admin
        .call(
            &route,
            Call::Plan {
                bundle: "{}".into(),
            },
        )
        .await
    {
        Ok(_) => "plan answered".to_owned(),
        Err(Failure::Refused(refusal)) => format!("plan refused: {:?}", refusal.code),
        Err(failure) => format!("plan failed: {failure:?}"),
    };
    format!("{described}; {called}; {planned}")
        .replace(&node.url(), "<node>")
        .replace(&node.admin_url(), "<node>")
}

#[tokio::test]
async fn the_admin_api_answers_on_the_nodes_own_listener_and_is_audited() {
    let key = ed25519();
    let gw = node("answers", &key, reader(), |_| {}).await;
    let file = routes(&gw, &gw.pin());
    let admin = transport(&key);
    let info = admin
        .describe(&route(&file, "own"))
        .await
        .expect("the node answers on its own listener");
    assert_eq!(info["node"], gw.pin(), "{info}");
    assert_eq!(info["name"], "answers");
    let listen = info.to_string();
    assert!(
        listen.contains(&gw.server.admin_local_addr().unwrap().to_string()),
        "describe lists the admin listener: {info}"
    );
    let config = admin
        .call(&route(&file, "own"), Call::ConfigGet)
        .await
        .expect("config.get");
    assert!(config["seq"].is_u64(), "{config}");
    admin
        .call(&route(&file, "served"), Call::ConfigGet)
        .await
        .expect("config.get on the main listener");
    let gets: Vec<Value> = gw
        .audit()
        .into_iter()
        .filter(|e| e["op"] == "config.get")
        .map(|e| e["listener"].clone())
        .collect();
    assert_eq!(
        gets,
        [json!("admin"), json!("main")],
        "each names its listener"
    );
}

/// Parity: for an admin, the two routes to one node meet the same pin, grant check and role,
/// so each refusal reads the same on both.
#[tokio::test]
async fn the_own_listener_refuses_an_admin_exactly_what_the_served_path_refuses() {
    let key = ed25519();
    let wrong_pin = format!("SHA256:{}", "A".repeat(43));
    for (case, pin) in [("reader", None), ("wrong-pin", Some(wrong_pin))] {
        let gw = node(case, &key, reader(), |_| {}).await;
        let file = routes(&gw, pin.as_deref().unwrap_or(&gw.pin()));
        let admin = transport(&key);
        let served = outcome(&gw, &admin, &file, "served").await;
        let own = outcome(&gw, &admin, &file, "own").await;
        assert_eq!(own, served, "{case}");
        match case {
            "reader" => assert!(served.contains("plan refused: Denied"), "{served}"),
            _ => {
                assert!(served.contains("fingerprint"), "{served}");
                assert!(gw.audit().is_empty(), "never reached: {:?}", gw.audit());
            }
        }
    }
}

/// A key with no live admin grant may sign in on the main listener (and is told there that
/// the node does not agree `admin`), but the admin listener refuses it at sign-in and audits
/// the refusal, so it can never hold a session there.
#[tokio::test]
async fn the_own_listener_refuses_a_key_with_no_live_grant_at_sign_in() {
    let key = ed25519();
    let expired = json!({"admin": {"role": "operator", "not_after": "2020-01-01T00:00:00Z"}});
    for (case, fields, why) in [
        (
            "no-grant",
            json!({"remotes": ["*"]}),
            "the identity has no admin grant",
        ),
        ("expired", expired, "the grant has expired"),
    ] {
        let gw = node(case, &key, fields, |_| {}).await;
        let file = routes(&gw, &gw.pin());
        let admin = transport(&key);
        let served = outcome(&gw, &admin, &file, "served").await;
        assert!(served.contains("did not agree admin"), "{case}: {served}");
        assert!(
            gw.audit().is_empty(),
            "{case}: no admin session: {:?}",
            gw.audit()
        );
        let own = outcome(&gw, &admin, &file, "own").await;
        assert!(!own.contains("did not agree admin"), "{case}: {own}");
        assert_eq!(gw.server.sessions().len(), 0, "{case}");
        let logins: Vec<Value> = gw
            .audit()
            .into_iter()
            .filter(|e| e["op"] == "login")
            .collect();
        assert!(!logins.is_empty(), "{case}: the refusal is audited");
        for login in &logins {
            assert_eq!(login["identity"], "ops", "{login}");
            assert_eq!(login["listener"], "admin", "{login}");
            assert_eq!(login["result"], "denied", "{login}");
            assert_eq!(login["reason"], why, "{login}");
        }
    }
}

/// Whether `check` comes true within five seconds, asked every 100 ms.
async fn within<F: std::future::Future<Output = bool>>(mut check: impl FnMut() -> F) -> bool {
    for _ in 0..50 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A connection to `addr` that sends nothing, once the node has taken it: it is still open a
/// moment after it connected, where a refused one is closed at once.
async fn hold(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    use tokio::io::AsyncReadExt;
    let mut held = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut byte = [0; 1];
    let read = timeout(Duration::from_millis(300), held.read(&mut byte)).await;
    assert!(read.is_err(), "the node holds the connection: {read:?}");
    held
}

/// The listener limits are the node's, not the listener's: a source holding its one
/// unauthenticated connection on either listener is refused another on the other, so a second
/// listener never doubles what one address may hold.
#[tokio::test]
async fn the_per_source_cap_on_unauthenticated_connections_spans_both_listeners() {
    let key = ed25519();
    let gw = node("cap", &key, reader(), |c| c.max_unauthenticated = 1).await;
    let file = routes(&gw, &gw.pin());
    let admin = transport(&key).timeout(Duration::from_secs(3));
    // Hold the one slot on one listener, then call through the other.
    let main = gw.server.local_addr().unwrap();
    let own = gw.server.admin_local_addr().unwrap();
    for (hold_at, held, call_through) in [(main, "main", "own"), (own, "admin", "served")] {
        let holding = hold(hold_at).await;
        assert!(
            admin.describe(&route(&file, call_through)).await.is_err(),
            "over the cap through {call_through} while the {held} listener holds the one slot"
        );
        drop(holding);
        let answered =
            within(|| async { admin.describe(&route(&file, call_through)).await.is_ok() }).await;
        assert!(
            answered,
            "the slot is free again once the {held} listener's closes"
        );
    }
}

/// The admin listener carries the admin API only: a key that may tunnel anywhere through the
/// main listener gets no tunnel through it.
#[tokio::test]
async fn the_own_listener_carries_no_tunnels() {
    let key = ed25519();
    let fields = json!({"remotes": ["*"], "admin": {"role": "reader"}});
    let gw = node("tunnels", &key, fields, |_| {}).await;
    let target = echo().await;
    let client = |at: String| {
        let mut config = chisel_client::Config::default();
        config.server = at;
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identity = test_keys::openssh(&key);
        config.max_retry_count = Some(0);
        config.remotes = vec![format!("127.0.0.1:{}:127.0.0.1:{target}", free_port())];
        chisel_client::Client::new(config).unwrap()
    };
    let served = client(gw.url());
    served.start().await.unwrap();
    assert!(timeout(LONG, served.ready()).await.expect("decides"));
    let own = client(gw.admin_url());
    own.start().await.unwrap();
    assert!(
        !timeout(LONG, own.ready()).await.expect("decides"),
        "the admin listener refused the tunnel"
    );
}

/// No password login and no plain HTTP on the admin listener: passwords are never admins
/// (0015 §2), and a listener that answers nothing but the admin API tells a scanner nothing.
#[tokio::test]
async fn the_own_listener_refuses_passwords_and_plain_requests() {
    let key = ed25519();
    let gw = node("plain", &key, reader(), |c| c.auth = "alice:secret".into()).await;
    let client = |at: String| {
        let mut config = chisel_client::Config::default();
        config.server = at;
        config.auth = "alice:secret".into();
        config.max_retry_count = Some(0);
        chisel_client::Client::new(config).unwrap()
    };
    let served = client(gw.url());
    served.start().await.unwrap();
    assert!(timeout(LONG, served.ready()).await.expect("decides"));
    let own = client(gw.admin_url());
    own.start().await.unwrap();
    assert!(
        !timeout(LONG, own.ready()).await.expect("decides"),
        "a password never logs in on the admin listener"
    );

    let get = |addr: std::net::SocketAddr| {
        let mut conn = std::net::TcpStream::connect(addr).unwrap();
        conn.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        let _ = conn.read_to_string(&mut answer);
        answer.lines().next().unwrap_or_default().to_owned()
    };
    let main = gw.server.local_addr().unwrap();
    let own = gw.server.admin_local_addr().unwrap();
    let (main, own) = tokio::task::spawn_blocking(move || (get(main), get(own)))
        .await
        .unwrap();
    assert_eq!(main, "HTTP/1.1 200 OK");
    assert_eq!(own, "HTTP/1.1 404 Not Found");
}
