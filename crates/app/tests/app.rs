//! The app endpoint (decision 0010 §4, §5.4, §12, crs-jnep.30): the control API's profile,
//! secret and link commands over the profile store, the secret store and the engine, driven as
//! the frontend drives it, by JSON. The frontend can write a secret and never read one back.

use std::sync::Arc;
use std::time::Duration;

use chisel_app::api::decode_request;
use chisel_app::app::App;
use chisel_app::engine::{Engine, EngineOptions};
use chisel_app::secrets::{MemoryStore, Secrets};
use chisel_rs::server;
use serde_json::{Value, json};
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::TempDir;

const LONG: Duration = Duration::from_secs(20);

fn engine() -> Engine {
    Engine::new(EngineOptions {
        sample_every: Duration::from_millis(50),
        ..EngineOptions::default()
    })
}

fn app(dir: &TempDir, keychain: Option<Arc<MemoryStore>>) -> App {
    let secrets = match keychain {
        Some(k) => Secrets::with_keychain(k),
        None => Secrets::without_keychain(),
    };
    App::open(dir.file(), secrets, engine()).unwrap()
}

/// The response to `request` (an object without `v` and `id`, which are added), as JSON.
async fn call(app: &App, mut request: Value) -> Value {
    request["v"] = json!(1);
    request["id"] = json!(9);
    let response = app.handle_json(request.to_string().as_bytes()).await;
    let response = serde_json::to_value(&response).unwrap();
    assert_eq!(response["id"], 9, "{response}");
    response
}

fn ok(response: &Value) -> &Value {
    response
        .get("ok")
        .unwrap_or_else(|| panic!("refused: {response}"))
}

fn refused(response: &Value) -> &str {
    response["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("not refused: {response}"))
}

fn mapping(local: u16, target: u16) -> Value {
    json!({
        "local_host": "127.0.0.1", "local_port": local.to_string(), "local_proto": "tcp",
        "remote_host": "127.0.0.1", "remote_port": target.to_string(), "remote_proto": "tcp",
        "socks": false, "udpsocks": false, "reverse": false, "stdio": false
    })
}

/// The profile `office` of `server` (pinned to `fingerprint`), signing in as alice, with a
/// secret header, mapping `local` to `target`.
fn profile(server: &str, fingerprint: &str, local: u16, target: u16) -> Value {
    json!({
        "id": "office", "name": "Office", "server": server, "fingerprint": fingerprint,
        "user": "alice", "proxy": "", "proxy_user": null,
        "headers": [{ "name": "X-Token", "value": null, "secret": true }],
        "tls": { "skip_verify": false, "ca": "", "cert": "", "key": "", "server_name": "" },
        "remotes": [mapping(local, target)], "keepalive": null, "extended": false,
        "require_pq": false, "identity": false, "auto_connect": false, "engine_host": "in-process"
    })
}

fn office() -> Value {
    profile("https://chisel.example.com", "", 3000, 3000)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn hello_names_the_endpoints_commands_and_no_fleet_ones() {
    let dir = TempDir::new("hello");
    let app = app(&dir, Some(Arc::default()));
    let hello = call(&app, json!({"cmd": "hello"})).await;
    let commands: Vec<&str> = ok(&hello)["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    for cmd in [
        "status.get",
        "profiles.list",
        "profile.save",
        "secret.set",
        "link.connect",
    ] {
        assert!(commands.contains(&cmd), "{cmd} in {commands:?}");
    }
    assert!(!commands.contains(&"fleets.list"));
    let fleets = call(&app, json!({"cmd": "fleets.list"})).await;
    assert_eq!(refused(&fleets), "not-available");
}

#[tokio::test]
async fn a_profile_is_saved_listed_and_reloaded_without_its_secrets_in_the_file() {
    let dir = TempDir::new("save");
    let keychain = Arc::new(MemoryStore::default());
    let app = app(&dir, Some(keychain.clone()));
    let saved = call(&app, json!({"cmd": "profile.save", "profile": office()})).await;
    assert_eq!(ok(&saved)["profile"]["id"], "office");
    let set = call(
        &app,
        json!({"cmd": "secret.set", "profile": "office",
        "secret": {"kind": "auth"}, "value": "pa55word", "keep": "keychain"}),
    )
    .await;
    assert_eq!(ok(&set)["saved"], true);
    let set = call(
        &app,
        json!({"cmd": "secret.set", "profile": "office",
        "secret": {"kind": "header", "name": "X-Token"}, "value": "t0ken", "keep": "session"}),
    )
    .await;
    assert_eq!(
        (ok(&set)["saved"].clone(), ok(&set)["session"].clone()),
        (json!(false), json!(true))
    );
    let list = call(&app, json!({"cmd": "profiles.list"})).await;
    assert_eq!(
        ok(&list)["profiles"][0]["secrets"],
        json!([
            {"secret": {"kind": "auth"}, "saved": true, "session": false},
            {"secret": {"kind": "header", "name": "X-Token"}, "saved": false, "session": true}
        ])
    );
    let on_disk = dir.all_text();
    assert!(on_disk.contains("office"), "{on_disk}");
    assert!(
        !on_disk.contains("pa55word") && !on_disk.contains("t0ken"),
        "{on_disk}"
    );
    drop(app);
    let again = self::app(&dir, Some(keychain));
    let list = call(&again, json!({"cmd": "profiles.list"})).await;
    assert_eq!(ok(&list)["profiles"][0]["profile"], office());
}

#[tokio::test]
async fn no_answer_ever_carries_a_secret_back() {
    let dir = TempDir::new("never");
    let app = app(&dir, Some(Arc::default()));
    let mut answers = String::new();
    for request in [
        json!({"cmd": "profile.save", "profile": office()}),
        json!({"cmd": "secret.set", "profile": "office", "secret": {"kind": "auth"},
            "value": "pa55word", "keep": "keychain"}),
        json!({"cmd": "secret.set", "profile": "office",
            "secret": {"kind": "header", "name": "X-Token"}, "value": "t0ken", "keep": "session"}),
        json!({"cmd": "profiles.list"}),
        json!({"cmd": "profile.export", "profile": "office"}),
        json!({"cmd": "status.get"}),
    ] {
        answers.push_str(&call(&app, request).await.to_string());
    }
    assert!(
        !answers.contains("pa55word") && !answers.contains("t0ken"),
        "{answers}"
    );
}

#[tokio::test]
async fn without_a_keychain_a_secret_is_refused_unless_kept_for_the_session() {
    let dir = TempDir::new("nokeychain");
    let app = app(&dir, None);
    call(&app, json!({"cmd": "profile.save", "profile": office()})).await;
    let keep = call(
        &app,
        json!({"cmd": "secret.set", "profile": "office",
        "secret": {"kind": "auth"}, "value": "pa55word", "keep": "keychain"}),
    )
    .await;
    assert_eq!(refused(&keep), "not-available");
    let session = call(
        &app,
        json!({"cmd": "secret.set", "profile": "office",
        "secret": {"kind": "auth"}, "value": "pa55word", "keep": "session"}),
    )
    .await;
    assert_eq!(ok(&session)["session"], true);
    assert!(!dir.all_text().contains("pa55word"));
}

#[tokio::test]
async fn connecting_without_the_secrets_names_those_to_ask_for() {
    let dir = TempDir::new("missing");
    let app = app(&dir, Some(Arc::default()));
    call(&app, json!({"cmd": "profile.save", "profile": office()})).await;
    let connect = call(&app, json!({"cmd": "link.connect", "profile": "office"})).await;
    assert_eq!(refused(&connect), "secret-required");
    assert_eq!(
        connect["error"]["missing"],
        json!([{"kind": "auth"}, {"kind": "header", "name": "X-Token"}])
    );
}

/// Asks status.get until the link is connected.
async fn until_connected(app: &App) {
    timeout(LONG, async {
        loop {
            let status = call(app, json!({"cmd": "status.get"})).await;
            if ok(&status)["client"]["state"] == "connected" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("connected");
}

#[tokio::test]
async fn a_saved_profile_connects_and_a_changed_one_reconnects() {
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-endpoint-test".into();
    config.auth = "alice:pa55word".into();
    let server = server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let dir = TempDir::new("connect");
    let app = app(&dir, Some(Arc::default()));
    let (local, target) = (free_port(), free_port());
    call(
        &app,
        json!({"cmd": "profile.save",
        "profile": profile(&url, server.fingerprint(), local, target)}),
    )
    .await;
    for (secret, value) in [
        (json!({"kind": "auth"}), "pa55word"),
        (json!({"kind": "header", "name": "X-Token"}), "t0ken"),
    ] {
        call(
            &app,
            json!({"cmd": "secret.set", "profile": "office", "secret": secret,
            "value": value, "keep": "keychain"}),
        )
        .await;
    }
    let connect = call(&app, json!({"cmd": "link.connect", "profile": "office"})).await;
    assert_eq!(ok(&connect)["cmd"], "link.connect");
    until_connected(&app).await;
    // Saving the profile with another mapping reconnects its link with it.
    let moved = free_port();
    call(
        &app,
        json!({"cmd": "profile.save",
        "profile": profile(&url, server.fingerprint(), moved, target)}),
    )
    .await;
    timeout(LONG, async {
        loop {
            let list = call(&app, json!({"cmd": "mappings.list"})).await;
            if list.to_string().contains(&format!("127.0.0.1:{moved}")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the link carries the new mapping");
    until_connected(&app).await;
    let off = call(&app, json!({"cmd": "link.disconnect"})).await;
    assert_eq!(ok(&off)["client"]["state"], "stopped");
}

#[tokio::test]
async fn a_session_secret_lasts_only_as_long_as_its_connection() {
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-endpoint-test".into();
    config.auth = "alice:pa55word".into();
    let server = server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let dir = TempDir::new("session");
    let app = app(&dir, None);
    let (local, target) = (free_port(), free_port());
    call(
        &app,
        json!({"cmd": "profile.save",
        "profile": profile(&url, server.fingerprint(), local, target)}),
    )
    .await;
    for (secret, value) in [
        (json!({"kind": "auth"}), "pa55word"),
        (json!({"kind": "header", "name": "X-Token"}), "t0ken"),
    ] {
        call(
            &app,
            json!({"cmd": "secret.set", "profile": "office", "secret": secret,
            "value": value, "keep": "session"}),
        )
        .await;
    }
    let connect = call(&app, json!({"cmd": "link.connect", "profile": "office"})).await;
    assert_eq!(ok(&connect)["cmd"], "link.connect");
    until_connected(&app).await;
    // The connection took the typed secrets: none is kept beside it.
    let list = call(&app, json!({"cmd": "profiles.list"})).await;
    for state in ok(&list)["profiles"][0]["secrets"].as_array().unwrap() {
        assert_eq!(state["session"], false, "{state}");
    }
    // A reconnect for a changed mapping is the same connection: it keeps its secrets.
    let moved = free_port();
    call(
        &app,
        json!({"cmd": "profile.save",
        "profile": profile(&url, server.fingerprint(), moved, target)}),
    )
    .await;
    timeout(LONG, async {
        loop {
            let list = call(&app, json!({"cmd": "mappings.list"})).await;
            if list.to_string().contains(&format!("127.0.0.1:{moved}")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the link carries the new mapping");
    until_connected(&app).await;
    // Once the connection ends, so do its secrets: the next connect asks again.
    call(&app, json!({"cmd": "link.disconnect"})).await;
    let again = call(&app, json!({"cmd": "link.connect", "profile": "office"})).await;
    assert_eq!(refused(&again), "secret-required");
    assert_eq!(
        again["error"]["missing"],
        json!([{"kind": "auth"}, {"kind": "header", "name": "X-Token"}])
    );
}

#[tokio::test]
async fn a_deleted_profile_takes_its_secrets_with_it() {
    let dir = TempDir::new("delete");
    let keychain = Arc::new(MemoryStore::default());
    let app = app(&dir, Some(keychain.clone()));
    call(&app, json!({"cmd": "profile.save", "profile": office()})).await;
    call(
        &app,
        json!({"cmd": "secret.set", "profile": "office", "secret": {"kind": "auth"},
        "value": "pa55word", "keep": "keychain"}),
    )
    .await;
    assert!(!keychain.is_empty());
    let deleted = call(&app, json!({"cmd": "profile.delete", "profile": "office"})).await;
    assert_eq!(ok(&deleted)["profile"], "office");
    assert!(keychain.is_empty());
    let list = call(&app, json!({"cmd": "profiles.list"})).await;
    assert_eq!(ok(&list)["profiles"], json!([]));
    let again = call(&app, json!({"cmd": "profile.delete", "profile": "office"})).await;
    assert_eq!(refused(&again), "not-found");
}

#[tokio::test]
async fn a_node_config_is_imported_and_exported_without_secrets() {
    let dir = TempDir::new("import");
    let app = app(&dir, Some(Arc::default()));
    let config = json!({"client": {"server": "https://chisel.example.com", "remotes": ["3000"],
        "auth": "alice:pa55word"}});
    let imported = call(
        &app,
        json!({"cmd": "profile.import", "profile": "office",
        "name": "Office", "config": config.to_string()}),
    )
    .await;
    assert_eq!(ok(&imported)["skipped_secrets"], json!(["auth"]));
    let exported = call(&app, json!({"cmd": "profile.export", "profile": "office"})).await;
    let text = ok(&exported)["config"].as_str().unwrap().to_owned();
    assert!(
        !text.contains("pa55word") && !text.contains("auth"),
        "{text}"
    );
    let bad = call(
        &app,
        json!({"cmd": "profile.import", "profile": "other", "name": "O",
        "config": "{\"client\": {\"server\": \"http://h:1\", \"frobnicate\": 1}}"}),
    )
    .await;
    assert_eq!(refused(&bad), "bad-request");
}

#[tokio::test]
async fn a_fingerprint_is_pinned_on_request_and_checked() {
    let dir = TempDir::new("pin");
    let app = app(&dir, Some(Arc::default()));
    call(&app, json!({"cmd": "profile.save", "profile": office()})).await;
    let fp = "6Cs6lU7uGNeSAnIcBMsVJrL5IkoL3FzE5fWFUSqT6vE=";
    let pinned = call(
        &app,
        json!({"cmd": "profile.pin", "profile": "office", "fingerprint": fp}),
    )
    .await;
    assert_eq!(ok(&pinned)["profile"]["fingerprint"], fp);
    let bad = call(
        &app,
        json!({"cmd": "profile.pin", "profile": "office",
        "fingerprint": "x\u{202e}y"}),
    )
    .await;
    assert_eq!(refused(&bad), "bad-request");
    let none = call(
        &app,
        json!({"cmd": "profile.pin", "profile": "nope", "fingerprint": fp}),
    )
    .await;
    assert_eq!(refused(&none), "not-found");
}

#[tokio::test]
async fn an_invalid_profile_is_refused_and_not_written() {
    let dir = TempDir::new("invalid");
    let app = app(&dir, Some(Arc::default()));
    let mut bad = office();
    bad["proxy"] = json!("http://me:hunter2@proxy:3128");
    let saved = call(&app, json!({"cmd": "profile.save", "profile": bad})).await;
    assert_eq!(refused(&saved), "bad-request");
    assert!(!saved.to_string().contains("hunter2"), "{saved}");
    assert!(!dir.file().exists());
}

#[test]
fn a_request_carrying_a_secret_shows_none_in_debug() {
    let request = decode_request(
        br#"{"v":1,"id":1,"cmd":"secret.set","profile":"office","secret":{"kind":"auth"},"value":"pa55word","keep":"keychain"}"#,
    )
    .unwrap();
    let text = format!("{request:?}");
    assert!(!text.contains("pa55word"), "{text}");
}
