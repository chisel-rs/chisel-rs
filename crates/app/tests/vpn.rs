//! The VPN through the app endpoint (decision 0010 §6.3, §7, crs-jnep.7), against a real
//! in-process chisel-rs server with VPN mode: off by default, turned on and off and its mode
//! chosen with `vpn.set`, seen with `vpn.get` and the `vpn` event; packets that fall back to
//! streams say so; a network the user left out, or this node's own, is never routed and the
//! reply says which; a translated offer shows both its ranges; a read-only session only looks.

use std::net::IpAddr;
use std::time::Duration;

use chisel_app::api::EventKind;
use chisel_app::app::{Access, App};
use chisel_app::secrets::Secrets;
use chisel_rs::server;
use chisel_test_keys as test_keys;
use chisel_test_keys::{PrivateKey, TempFile};
use serde_json::{Value, json};
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{TempDir, engine};

const LONG: Duration = Duration::from_secs(20);

/// An extended server with VPN mode (and offers, when `offers`) that knows `key` as alice,
/// whose `vpn` entry is `vpn`; and its identities file.
async fn vpn_server(key: &PrivateKey, vpn: Value, offers: bool) -> (server::Server, TempFile) {
    let line = key.public_key().to_openssh().unwrap();
    let identities = json!({"alice": {"keys": [line], "remotes": ["*"], "vpn": vpn}});
    let file = TempFile::new("identities.json", &identities.to_string());
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-vpn-test".into();
    config.extended = true;
    // The VPN's wire names need a domain; a profile pins none, so takes the server's.
    config.extension_domain = "vpn.example.test".into();
    config.identities = file.path().to_owned();
    config.vpn = true;
    config.vpn_offer = offers;
    let server = server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    (server, file)
}

fn app(dir: &TempDir) -> App {
    App::open(dir.file(), Secrets::without_keychain(), engine()).unwrap()
}

async fn call_as(app: &App, mut request: Value, access: Access) -> Value {
    request["v"] = json!(1);
    request["id"] = json!(7);
    let response = app
        .handle_json_as(request.to_string().as_bytes(), access)
        .await;
    serde_json::to_value(&response).unwrap()
}

async fn call(app: &App, request: Value) -> Value {
    call_as(app, request, Access::Full).await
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

/// VPN settings as the control API writes them.
fn settings(on: bool, mode: &str, exclude: &[&str], offers: &[&str]) -> Value {
    json!({"on": on, "mode": mode, "include": [], "exclude": exclude, "offers": offers,
        "socks": null})
}

/// The profile `office` of `server`, pinned, extended, signing in with an identity key, with
/// `vpn` settings (`null`: none).
fn office(server: &server::Server, vpn: Value) -> Value {
    let addr = server.local_addr().unwrap();
    let mut profile = json!({
        "id": "office", "name": "Office", "server": format!("http://{addr}"),
        "fingerprint": server.fingerprint(), "user": null, "proxy": "", "proxy_user": null,
        "headers": [], "tls": {"skip_verify": false, "ca": "", "cert": "", "key": "",
        "server_name": ""}, "remotes": [], "keepalive": null, "extended": true,
        "require_pq": false, "identity": true, "auto_connect": false, "engine_host": "in-process"
    });
    if !vpn.is_null() {
        profile["vpn"] = vpn;
    }
    profile
}

/// Saves `profile`, gives it `key` for the session and connects its link.
async fn connect(app: &App, profile: Value, key: &PrivateKey) {
    ok(&call(app, json!({"cmd": "profile.save", "profile": profile})).await);
    ok(&call(
        app,
        json!({"cmd": "secret.set", "profile": "office", "secret": {"kind": "identity"},
            "value": test_keys::openssh(key), "keep": "session"}),
    )
    .await);
    ok(&call(app, json!({"cmd": "link.connect", "profile": "office"})).await);
}

/// The VPN's state once `done` holds for it; fails after [`LONG`].
async fn vpn_until(app: &App, done: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    let found = timeout(LONG, async {
        loop {
            last = ok(&call(app, json!({"cmd": "vpn.get"})).await).clone();
            if done(&last) {
                return last.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    found.unwrap_or_else(|_| panic!("the VPN never got there: {last}"))
}

fn state(want: &'static str) -> impl Fn(&Value) -> bool {
    move |vpn| vpn["state"] == want
}

/// Whether one of the granted `routes` holds `ip`.
fn routes_hold(vpn: &Value, ip: &str) -> bool {
    let ip: IpAddr = ip.parse().unwrap();
    vpn["routes"].as_array().unwrap().iter().any(|r| {
        let route: chisel_rs::client::vpn::Route = r.as_str().unwrap().parse().unwrap();
        route.contains(ip)
    })
}

#[tokio::test]
async fn hello_names_the_vpn_commands() {
    let dir = TempDir::new("vpn-hello");
    let hello = call(&app(&dir), json!({"cmd": "hello"})).await;
    let commands = ok(&hello)["commands"].as_array().unwrap();
    assert!(commands.contains(&json!("vpn.get")) && commands.contains(&json!("vpn.set")));
}

#[tokio::test]
async fn with_no_link_the_vpn_is_off() {
    let dir = TempDir::new("vpn-nolink");
    let vpn = ok(&call(&app(&dir), json!({"cmd": "vpn.get"})).await).clone();
    assert_eq!(vpn["state"], "off", "{vpn}");
    assert_eq!(vpn["profile"], Value::Null);
    assert_eq!(vpn["routes"], json!([]));
}

#[tokio::test]
async fn the_vpn_is_off_until_turned_on_then_on_then_off_again() {
    let key = test_keys::ed25519();
    let (server, _file) = vpn_server(&key, json!({"allow": ["10.0.0.0/8"]}), false).await;
    let dir = TempDir::new("vpn-onoff");
    let app = app(&dir);
    connect(&app, office(&server, Value::Null), &key).await;
    let off = vpn_until(&app, |v| v["profile"] == "office").await;
    assert_eq!(
        off["state"], "off",
        "nothing is turned on by default: {off}"
    );

    let set = call(
        &app,
        json!({"cmd": "vpn.set", "profile": "office", "vpn": settings(true, "streams", &[], &[])}),
    )
    .await;
    assert_eq!(ok(&set)["cmd"], "vpn.set");
    let on = vpn_until(&app, state("on")).await;
    assert_eq!(on["asked"], "streams");
    assert_eq!(on["mode"], "streams");
    assert_eq!(on["fallback"], Value::Null);
    assert_eq!(on["routes"], json!(["10.0.0.0/8"]));
    assert!(on["address4"].is_string(), "{on}");
    let text = on.to_string();
    assert!(
        !text.contains("PRIVATE KEY"),
        "the VPN's state holds the identity key: {text}"
    );
    let saved = ok(&call(&app, json!({"cmd": "profiles.list"})).await).clone();
    assert_eq!(saved["profiles"][0]["profile"]["vpn"]["on"], true);

    ok(&call(
        &app,
        json!({"cmd": "vpn.set", "profile": "office", "vpn": settings(false, "streams", &[], &[])}),
    )
    .await);
    let off = vpn_until(&app, |v| v["state"] == "off" && v["profile"] == "office").await;
    assert_eq!(off["routes"], json!([]), "{off}");
}

#[tokio::test]
async fn packets_fall_back_to_streams_and_say_so() {
    let key = test_keys::ed25519();
    let (server, _file) = vpn_server(&key, json!({"allow": ["10.0.0.0/8"]}), false).await;
    let dir = TempDir::new("vpn-packets");
    let app = app(&dir);
    connect(
        &app,
        office(&server, settings(true, "packets", &[], &[])),
        &key,
    )
    .await;
    let on = vpn_until(&app, state("on")).await;
    assert_eq!(on["asked"], "packets");
    assert_eq!(on["mode"], "streams");
    let why = on["fallback"]
        .as_str()
        .unwrap_or_else(|| panic!("no fallback stated: {on}"));
    assert!(why.contains("streams"), "{why}");
}

#[tokio::test]
async fn an_excluded_network_is_not_routed_and_the_reply_says_which() {
    let key = test_keys::ed25519();
    let (server, _file) = vpn_server(&key, json!({"allow": ["10.0.0.0/8"]}), false).await;
    let dir = TempDir::new("vpn-exclude");
    let app = app(&dir);
    connect(
        &app,
        office(&server, settings(true, "streams", &["10.20.9.0/24"], &[])),
        &key,
    )
    .await;
    let on = vpn_until(&app, state("on")).await;
    assert!(
        routes_hold(&on, "10.20.8.1") && routes_hold(&on, "10.99.0.1"),
        "{on}"
    );
    assert!(
        !routes_hold(&on, "10.20.9.5"),
        "an excluded network is routed: {on}"
    );
    assert_eq!(
        on["skipped"],
        json!([{"network": "10.20.9.0/24", "overlaps": "0.0.0.0/0",
            "reason": {"kind": "excluded"}}])
    );
}

#[tokio::test]
async fn a_translated_offer_shows_both_ranges_and_is_never_routed_back() {
    let key = test_keys::ed25519();
    let vpn = json!({"allow": ["10.0.0.0/8"], "offer": [{"to": "10.201.1.0/24"}]});
    let (server, _file) = vpn_server(&key, vpn, true).await;
    let dir = TempDir::new("vpn-offer");
    let app = app(&dir);
    let offer = "192.168.77.0/24=10.201.1.0/24";
    connect(
        &app,
        office(&server, settings(true, "streams", &[], &[offer])),
        &key,
    )
    .await;
    let on = vpn_until(&app, |v| {
        v["state"] == "on" && v["offers"][0]["state"] == "accepted"
    })
    .await;
    assert_eq!(
        on["offers"],
        json!([{"offer": offer, "network": "10.201.1.0/24", "real": "192.168.77.0/24",
            "state": "accepted"}])
    );
    assert!(
        !routes_hold(&on, "10.201.1.5"),
        "this node's own network is routed back into the VPN: {on}"
    );
    let skipped = on["skipped"].as_array().unwrap();
    assert!(
        skipped.contains(&json!({"network": "10.201.1.0/24", "overlaps": "0.0.0.0/0",
            "reason": {"kind": "own-network", "offer": offer}})),
        "{on}"
    );
}

#[tokio::test]
async fn a_vpn_event_is_sent_when_it_turns_on() {
    let key = test_keys::ed25519();
    let (server, _file) = vpn_server(&key, json!({"allow": ["10.0.0.0/8"]}), false).await;
    let dir = TempDir::new("vpn-event");
    let app = app(&dir);
    let mut events = app.engine().events();
    connect(
        &app,
        office(&server, settings(true, "streams", &[], &[])),
        &key,
    )
    .await;
    let on = timeout(LONG, async {
        loop {
            if let Some(event) = events.next().await
                && let EventKind::Vpn(vpn) = event.event
                && serde_json::to_value(&vpn).unwrap()["state"] == "on"
            {
                return vpn;
            }
        }
    })
    .await
    .expect("no vpn event said the VPN is on");
    assert_eq!(on.profile.as_deref(), Some("office"));
}

#[tokio::test]
async fn bad_settings_and_unknown_profiles_are_refused() {
    let dir = TempDir::new("vpn-bad");
    let app = app(&dir);
    let unknown = call(
        &app,
        json!({"cmd": "vpn.set", "profile": "nope", "vpn": settings(true, "streams", &[], &[])}),
    )
    .await;
    assert_eq!(refused(&unknown), "not-found");
    let key = test_keys::ed25519();
    let (server, _file) = vpn_server(&key, json!({"allow": ["10.0.0.0/8"]}), false).await;
    ok(&call(
        &app,
        json!({"cmd": "profile.save", "profile": office(&server, Value::Null)}),
    )
    .await);
    let mut open = settings(true, "streams", &[], &[]);
    open["socks"] = json!("0.0.0.0:1080");
    let bad = call(
        &app,
        json!({"cmd": "vpn.set", "profile": "office", "vpn": open}),
    )
    .await;
    assert_eq!(refused(&bad), "bad-request");
    assert!(bad["error"]["text"].as_str().unwrap().contains("loopback"));
}

#[tokio::test]
async fn a_read_only_session_sees_the_vpn_and_cannot_change_it() {
    let dir = TempDir::new("vpn-readonly");
    let app = app(&dir);
    let seen = call_as(&app, json!({"cmd": "vpn.get"}), Access::ReadOnly).await;
    assert_eq!(ok(&seen)["state"], "off");
    let set = call_as(
        &app,
        json!({"cmd": "vpn.set", "profile": "office", "vpn": settings(true, "streams", &[], &[])}),
        Access::ReadOnly,
    )
    .await;
    assert_eq!(refused(&set), "forbidden");
}
