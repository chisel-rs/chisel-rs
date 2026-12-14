//! Decision 0015 step 1, in process: an extended server with `--admin`, driven by a raw SSH
//! client that speaks the `admin@D` frames itself.

use std::sync::Arc;
use std::time::Duration;

use chisel_core::extensions::Negotiation;
use russh::client;
use russh::keys::PrivateKeyWithHashAlg;
use russh::server::GlobalRequestReply;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::identities::test_keys::*;
use crate::identities::tests::File;
use crate::session::Options;
use crate::session::tests::{Client, connect_ssh};

const DOMAIN: &str = "jlcodesource.github.io";
const CHANNEL: &str = "admin@jlcodesource.github.io";

/// `alice` is a reader, `ci` has no grant, `phone`'s grant has expired.
fn people() -> Value {
    json!({
        "alice": {"keys": [alice().line], "remotes": ["^0.0.0.0:1$"],
                  "admin": {"role": "reader", "scopes": ["policy"]}},
        "ci": {"keys": [ci().line], "remotes": ["*"]},
        "phone": {"keys": [phone().line], "admin": {
            "role": "operator", "not_after": "2020-01-01T00:00:00Z"}},
    })
}

/// A throwaway node: its identities file, its limits file, its audit file and its hub.
struct Node {
    file: File,
    limits: Option<File>,
    ids: Arc<Identities>,
    hub: Arc<Hub>,
    audit: String,
    /// `--admin-store` and `--admin-freeze-file`.
    store: String,
    freeze: Option<String>,
    /// How it fetches under `pull`, kept for a restart.
    fetch: Option<Arc<dyn chisel_core::fleet::pull::Fetch>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.audit);
        let _ = std::fs::remove_dir_all(&self.store);
        if let Some(freeze) = &self.freeze {
            let _ = std::fs::remove_file(freeze);
        }
    }
}

fn node_id() -> String {
    let key = chisel_core::keys::PrivateKey::from_seed(b"config-first").host_key();
    chisel_core::identities::fingerprint(key.ssh_key().public_key())
}

fn node(tag: &str, identities: &Value) -> Node {
    limited(tag, identities, None)
}

/// A node with `--admin-limits` holding `limits`, if given.
fn limited(tag: &str, identities: &Value, limits: Option<&Value>) -> Node {
    built(tag, identities, limits, None)
}

/// A node with `--admin-limits` holding `limits`, if given, that fetches through `fetch`.
fn built(
    tag: &str,
    identities: &Value,
    limits: Option<&Value>,
    fetch: Option<Arc<dyn chisel_core::fleet::pull::Fetch>>,
) -> Node {
    let file = File::new(&format!("admin-{tag}"), identities);
    let limits = limits.map(|l| File::new(&format!("admin-{tag}-limits"), l));
    let ids = Arc::new(
        Identities::load_admin(file.path(), Arc::default(), crate::log::stderr(), 30).unwrap(),
    );
    let audit = format!("{}.admin-audit.jsonl", file.path());
    let _ = std::fs::remove_file(&audit);
    let mut settings = settings(&audit, limits.as_ref());
    let _ = std::fs::remove_dir_all(&settings.store);
    let freeze = format!("{}.freeze", file.path());
    let _ = std::fs::remove_file(&freeze);
    settings.freeze = Some(freeze);
    settings.fetch = fetch.clone();
    let (store, freeze) = (settings.store.clone(), settings.freeze.clone());
    let hub = Hub::new(settings, ids.clone()).unwrap();
    Node {
        file,
        limits,
        ids,
        hub: Arc::new(hub),
        audit,
        store,
        freeze,
        fetch,
    }
}

fn settings(audit: &str, limits: Option<&File>) -> Settings {
    Settings {
        node: node_id(),
        name: "gw-a".into(),
        audit: audit.to_owned(),
        domain: DOMAIN.into(),
        limits: limits.map(|l| l.path().to_owned()),
        store: audit.replace(".admin-audit.jsonl", ".fleet.d"),
        freeze: None,
        fetch: None,
        log: crate::log::stderr(),
    }
}

fn options(node: &Node, admin: bool) -> Options {
    let mut capabilities = vec![chisel_core::identities::CAPABILITY];
    if admin {
        capabilities.push(chisel_core::admin::CAPABILITY);
    }
    Options {
        identities: Some(node.ids.clone()),
        extensions: Some(Negotiation {
            capabilities,
            domain: Some(DOMAIN.into()),
        }),
        admin: admin.then(|| node.hub.clone()),
        ..Options::default()
    }
}

type Handle = client::Handle<Client>;
type Stop = tokio::sync::oneshot::Sender<()>;

/// Authenticate `key` and send a `config` offering `identity` and `admin`.
async fn login(options: Options, key: &TestKey) -> (Handle, Value, Stop) {
    let (mut handle, stop) = connect_ssh(options).await;
    let auth = handle
        .authenticate_publickey("", PrivateKeyWithHashAlg::new(key.private.clone(), None))
        .await
        .unwrap();
    assert!(auth.success());
    let offer = br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"admin":[1]}}}"#;
    let reply = match handle.global_request("config", offer).await.unwrap() {
        GlobalRequestReply::Success(payload) => {
            let mut v: Value = serde_json::from_slice(&payload).unwrap();
            v["ChiselRsExtensions"].take()
        }
        other => panic!("config refused: {other:?}"),
    };
    (handle, reply, stop)
}

/// One `admin@D` channel.
struct Admin(russh::ChannelStream<client::Msg>);

impl Admin {
    async fn open(handle: &Handle) -> Result<Admin, russh::Error> {
        let channel = handle.channel_open_custom(CHANNEL, &[]).await?;
        Ok(Admin(channel.into_stream()))
    }

    async fn send(&mut self, request: &Value) {
        let body = serde_json::to_vec(request).unwrap();
        self.0.write_u32(body.len() as u32).await.unwrap();
        self.0.write_all(&body).await.unwrap();
        self.0.flush().await.unwrap();
    }

    /// The next frame; `None` once the node closes the channel.
    async fn next(&mut self) -> Option<Value> {
        let read = async {
            let len = self.0.read_u32().await.ok()?;
            let mut body = vec![0; len as usize];
            self.0.read_exact(&mut body).await.ok()?;
            Some(serde_json::from_slice(&body).unwrap())
        };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("a frame or EOF in time")
    }

    async fn call(&mut self, request: Value) -> Value {
        self.send(&request).await;
        self.next().await.expect("a reply")
    }
}

#[tokio::test]
async fn a_reader_agrees_admin_and_is_told_its_grant() {
    let node = node("agree", &people());
    let (_handle, answer, _stop) = login(options(&node, true), alice()).await;
    assert_eq!(answer["Accept"], json!({"identity": 1, "admin": 1}));
    assert_eq!(
        answer["Data"]["admin"],
        json!({"role": "reader", "scopes": ["policy"]})
    );
}

/// 0015 §4: no grant, or an expired one, agrees nothing, and the channel type is unknown.
#[tokio::test]
async fn without_a_live_grant_admin_is_not_agreed_and_the_channel_is_unknown() {
    let node = node("nogrant", &people());
    for key in [ci(), phone()] {
        let (handle, answer, _stop) = login(options(&node, true), key).await;
        assert_eq!(answer["Accept"], json!({"identity": 1}), "{answer}");
        assert!(Admin::open(&handle).await.is_err());
    }
}

/// Without `--admin` nothing is offered, whatever the identities say.
#[tokio::test]
async fn a_node_without_admin_never_agrees_it() {
    let node = node("never", &people());
    let (handle, answer, _stop) = login(options(&node, false), alice()).await;
    assert_eq!(answer["Accept"], json!({"identity": 1}));
    assert!(Admin::open(&handle).await.is_err());
}

#[tokio::test]
async fn describe_reports_the_node() {
    let node = node("describe", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin.call(json!({"id": 7, "op": "describe"})).await;
    assert_eq!(reply["id"], 7);
    let info = &reply["ok"];
    assert_eq!(info["node"], node_id(), "{reply}");
    assert_eq!(info["name"], "gw-a");
    assert_eq!(info["version"], chisel_core::BUILD_VERSION);
    assert_eq!(info["extensions"], json!(["identity", "admin"]));
    assert_eq!(info["links"], json!([]));
    assert_eq!(info["config"]["seq"], 0);
    assert!(
        info["config"]["hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"),
        "{reply}"
    );
    assert_eq!(info["limits"]["approvals"], 1);
}

/// 0015 §6: the config body holds policy fields, never keys or admin grants.
#[tokio::test]
async fn config_get_holds_no_keys_and_no_admin_set() {
    let node = node("config", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin.call(json!({"id": 1, "op": "config.get"})).await;
    let body = &reply["ok"];
    assert_eq!(body["seq"], 0);
    assert_eq!(body["generations"], json!([]));
    assert_eq!(
        body["config"]["identities"]["alice"],
        json!({"remotes": ["^0.0.0.0:1$"]}),
        "{reply}"
    );
    let text = reply.to_string();
    for withheld in ["ssh-ed25519", "\"keys\"", "\"admin\"", "not_after"] {
        // The reply is not printed: a failure here means it holds what must not be logged.
        assert!(!text.contains(withheld), "config.get holds {withheld}");
    }
    let described = admin.call(json!({"id": 2, "op": "describe"})).await;
    assert_eq!(described["ok"]["config"]["hash"], body["hash"]);
}

/// 0015 §9: every session and op is audited with identity and fingerprint, in a file only its
/// owner reads, and `audit.get` pages through it by cursor.
#[tokio::test]
async fn audit_get_returns_entries_after_a_cursor() {
    let node = node("audit", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    admin.call(json!({"id": 1, "op": "describe"})).await;
    admin.call(json!({"id": 2, "op": "plan"})).await;
    let reply = admin.call(json!({"id": 3, "op": "audit.get"})).await;
    let entries = reply["ok"]["entries"].as_array().unwrap().clone();
    let ops: Vec<_> = entries
        .iter()
        .map(|e| (e["op"].as_str().unwrap(), e["result"].as_str().unwrap()))
        .collect();
    assert_eq!(
        ops[..3],
        [("open", "ok"), ("describe", "ok"), ("plan", "denied")],
        "{reply}"
    );
    for entry in &entries {
        assert_eq!(entry["identity"], "alice");
        assert_eq!(entry["fingerprint"], alice().fingerprint);
        assert_eq!(entry["role"], "reader");
        assert!(
            entry["time"].is_string() && entry["pq"].is_boolean(),
            "{entry}"
        );
    }
    let after = entries[1]["seq"].clone();
    let rest = admin
        .call(json!({"id": 4, "op": "audit.get", "after": after, "limit": 1}))
        .await;
    assert_eq!(rest["ok"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(rest["ok"]["entries"][0]["op"], "plan", "{rest}");
    assert_eq!(rest["ok"]["more"], true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&node.audit).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn watch_streams_sessions_and_reloads_and_is_capped_at_one() {
    let node = node("watch", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut watch = Admin::open(&handle).await.unwrap();
    let reply = watch.call(json!({"id": 1, "op": "watch"})).await;
    assert_eq!(reply, json!({"id": 1, "ok": {}}));
    let mut second = Admin::open(&handle).await.unwrap();
    let refused = second.call(json!({"id": 2, "op": "watch"})).await;
    assert_eq!(refused["error"]["Code"], "limit", "{refused}");

    let (other, _, _stop) = login(options(&node, true), ci()).await;
    // The refused watch is itself a limit hit.
    assert_eq!(watch.next().await.unwrap()["event"]["kind"], "limit");
    let up = watch.next().await.unwrap();
    assert_eq!(up["id"], 1);
    assert_eq!(up["event"]["kind"], "session-up", "{up}");
    assert_eq!(up["event"]["identity"], "ci");
    drop(other);
    let down = watch.next().await.unwrap();
    assert_eq!(down["event"]["kind"], "session-down", "{down}");

    let mut changed = people();
    changed["ci"]["remotes"] = json!(["^a:1$"]);
    node.file.rewrite(&changed.to_string());
    node.ids.reload().unwrap();
    let config = watch.next().await.unwrap();
    assert_eq!(config["event"]["kind"], "config", "{config}");
    assert!(
        config["event"]["hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
}

/// 0015 §2: the grant is read live: once a reload removes it, the admin channel closes.
#[tokio::test]
async fn a_grant_removed_by_a_reload_closes_the_channel() {
    let node = node("revoke", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    admin.call(json!({"id": 1, "op": "describe"})).await;
    let mut changed = people();
    changed["alice"].as_object_mut().unwrap().remove("admin");
    node.file.rewrite(&changed.to_string());
    node.ids.reload().unwrap();
    assert_eq!(admin.next().await, None);
    assert!(Admin::open(&handle).await.is_err());
}

/// 0015 §4: a request that is not one is `invalid`; a frame over 1 MiB closes the channel.
#[tokio::test]
async fn bad_requests_are_invalid_and_an_oversized_frame_closes() {
    let node = node("bad", &people());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    for request in [json!({"id": 1, "op": "reboot"}), json!({"id": 1})] {
        let reply = admin.call(request).await;
        assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
        assert_eq!(reply["id"], 1);
    }
    admin.0.write_u32(MAX_FRAME as u32 + 1).await.unwrap();
    admin.0.flush().await.unwrap();
    assert_eq!(admin.next().await, None);
}

/// 0015 §3: a started server adds its listen addresses, VPN pool and offered networks, never
/// a key.
#[tokio::test]
async fn describe_reports_listeners_and_networks() {
    let node = node("networks", &people());
    let (offers, _opener, _attached) = crate::offer_flows::tests::offering(&[], 4);
    node.hub.serving(
        vec!["127.0.0.1:443".into()],
        Some(["100.99.0.0/16".into(), "fd00:99::/48".into()]),
        Some(Arc::new(offers)),
    );
    let _client = node.hub.presence(9, Some("laptop"), true);
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let info = admin.call(json!({"id": 1, "op": "describe"})).await["ok"].take();
    assert_eq!(info["listen"], json!(["127.0.0.1:443"]), "{info}");
    assert_eq!(
        info["networks"],
        json!([
            {"kind": "vpn-pool", "cidr": "100.99.0.0/16", "clients": 1},
            {"kind": "vpn-pool", "cidr": "fd00:99::/48", "clients": 1},
            {"kind": "offer", "cidr": "10.8.0.0/16", "by": "lab"},
        ]),
        "{info}"
    );
}

/// 0015 §2: a grant that is expired, or never expires, is warned about; others are not.
#[test]
fn grants_without_a_live_end_are_warned_about() {
    let node = node("warnings", &people());
    let warnings = node.hub.grant_warnings(jiff::Timestamp::now());
    assert_eq!(
        warnings,
        [
            "admin identity alice: the grant has no not_after",
            "admin identity phone: the grant expired at 2020-01-01T00:00:00Z",
        ]
    );
}

/// 0015 §10, layer 8: the first admin session from an address is called out.
#[tokio::test]
async fn an_admin_session_from_a_new_address_is_logged_once() {
    let node = node("address", &people());
    let (log, lines) = crate::session::tests::captured();
    let mut stops = Vec::new();
    for _ in 0..2 {
        let options = Options {
            log: log.clone(),
            ..options(&node, true)
        };
        let (handle, _, stop) = login(options, alice()).await;
        stops.push((handle, stop));
    }
    let lines = lines.lock().unwrap().clone();
    let new: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("admin session from an address not seen before"))
        .collect();
    assert_eq!(new.len(), 1, "{lines:#?}");
    assert!(
        new[0].contains("alice") && new[0].contains("127.0.0.1"),
        "{new:?}"
    );
}

/// An RFC 3339 time `days` from now, whole seconds.
fn in_days(days: i64) -> String {
    let now = jiff::Timestamp::now().as_second();
    jiff::Timestamp::from_second(now + days * 86_400)
        .unwrap()
        .to_string()
}

/// `alice` is an operator whose bundles she or `ci` signs; `bob` (`ci`'s key) has remotes and
/// no mappings; `phone` is a reader.
fn fleet() -> Value {
    json!({
        "alice": {"keys": [alice().line], "admin": {
            "role": "operator", "scopes": ["identities", "policy", "listen"],
            "not_after": in_days(1), "signers": [alice().fingerprint, ci().fingerprint]}},
        "bob": {"keys": [ci().line], "remotes": ["^b:1$"]},
        "phone": {"keys": [phone().line], "admin": {"role": "reader"}},
    })
}

/// A bundle document of `config` for `target`, signed by `signers`.
fn bundle(config: Value, target: &str, signers: &[&TestKey]) -> String {
    use chisel_core::fleet::bundle::{Body, Bundle};
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).unwrap();
    let mut bundle = Bundle::new(Body {
        fleet: "home".into(),
        target: target.into(),
        seq: 1,
        prev: None,
        issued: now - jiff::SignedDuration::from_mins(1),
        not_after: now + jiff::SignedDuration::from_mins(15),
        config: config.as_object().unwrap().clone(),
        overrides: None,
    });
    for key in signers {
        bundle.sign(&key.private, DOMAIN).unwrap();
    }
    String::from_utf8(bundle.to_json().unwrap()).unwrap()
}

fn hash_of(document: &str) -> String {
    chisel_core::fleet::bundle::Bundle::parse(document.as_bytes())
        .unwrap()
        .hash()
        .unwrap()
}

/// The change most tests plan: `bob` gets a mappings allowlist, which his file leaves unset.
fn mappings(max: u64) -> Value {
    json!({"identities": {"bob": {"mappings": {"max": max}}}})
}

impl Admin {
    async fn plan(&mut self, document: &str) -> Value {
        self.call(json!({"id": 9, "op": "plan", "bundle": document}))
            .await
    }
}

/// 0015 §4: `plan` needs the operator role.
#[tokio::test]
async fn a_reader_may_not_plan() {
    let node = node("plan-reader", &fleet());
    let (handle, _, _stop) = login(options(&node, true), phone()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin
        .plan(&bundle(mappings(2), &node_id(), &[alice()]))
        .await;
    assert_eq!(reply["error"]["Code"], "denied", "{reply}");
    assert_eq!(reply["error"]["Text"], "plan needs the operator role");
}

/// 0015 §5: `plan` answers the node's own diff, and changes nothing: the file, the config and
/// its hash are as they were. The audit records the bundle and the verdict.
#[tokio::test]
async fn plan_answers_the_nodes_diff_and_changes_nothing() {
    let node = node("plan", &fleet());
    let before = std::fs::read(node.file.path()).unwrap();
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let config = admin.call(json!({"id": 1, "op": "config.get"})).await;
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let reply = admin.plan(&document).await;
    let hash = hash_of(&document);
    assert_eq!(
        reply["ok"],
        json!({
            "ok": true,
            "seq": 1,
            "hash": hash,
            "diff": [{"path": "identities.bob.mappings", "from": null, "to": {"max": 2}}],
            "refused": [],
            "needs": {"approvals": 1, "have": 1},
            "effects": ["re-checks the live sessions of identity bob against its new policy"],
            "confirm_secs": 0,
        }),
        "{reply}"
    );
    assert_eq!(std::fs::read(node.file.path()).unwrap(), before);
    let after = admin.call(json!({"id": 2, "op": "config.get"})).await;
    assert_eq!(after["ok"], config["ok"]);

    let audit = admin.call(json!({"id": 3, "op": "audit.get"})).await;
    let entries = audit["ok"]["entries"].as_array().unwrap();
    let entry = entries.iter().find(|e| e["op"] == "plan").unwrap();
    assert_eq!(entry["result"], "ok", "{entry}");
    assert_eq!(
        entry["bundle"],
        json!({
            "seq": 1,
            "hash": hash,
            "signers": [alice().fingerprint],
            "paths": ["identities.bob.mappings"],
            "verdict": "ok",
        }),
        "{entry}"
    );
}

/// 0015 §4, §5: a bundle the node cannot take is refused whole, with its stable code; the
/// merged result goes through the same strict loader as the node's own files.
#[tokio::test]
async fn a_bundle_the_node_cannot_take_is_refused_with_its_code() {
    let limits = json!({"scopes": ["identities", "policy"]});
    let node = limited("plan-bad", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let keys = json!({"identities": {"bob": {"keys": ["ssh-ed25519 AAAA"]}}});
    for (document, code) in [
        (bundle(mappings(2), &node_id(), &[]), "need-approvals"),
        (bundle(mappings(2), "SHA256:other", &[alice()]), "invalid"),
        (bundle(mappings(2), &node_id(), &[phone()]), "denied"),
        (bundle(keys, &node_id(), &[alice()]), "invalid"),
        ("{".to_owned(), "invalid"),
    ] {
        let reply = admin.plan(&document).await;
        assert_eq!(reply["error"]["Code"], code, "{reply}");
    }
    let missing = admin.call(json!({"id": 1, "op": "plan"})).await;
    assert_eq!(missing["error"]["Code"], "invalid");
    assert_eq!(missing["error"]["Text"], "plan needs a bundle");

    let broken = json!({"identities": {"phone": {"remotes": ["("]}}});
    let reply = admin.plan(&bundle(broken, &node_id(), &[alice()])).await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
    let text = reply["error"]["Text"].as_str().unwrap();
    assert!(text.starts_with("the result does not load: "), "{reply}");
}

/// 0015 §7, §10: the node's `approvals` floor raises the grant's; a plan short of signers
/// still shows the diff, and says how many it has.
#[tokio::test]
async fn a_missing_approval_is_reported_with_the_diff() {
    let node = limited("plan-two", &fleet(), Some(&json!({"approvals": 2})));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let one = admin
        .plan(&bundle(mappings(2), &node_id(), &[alice()]))
        .await;
    assert_eq!(one["ok"]["ok"], false, "{one}");
    assert_eq!(one["ok"]["needs"], json!({"approvals": 2, "have": 1}));
    assert_eq!(one["ok"]["diff"].as_array().unwrap().len(), 1, "{one}");
    let two = admin
        .plan(&bundle(mappings(2), &node_id(), &[alice(), ci()]))
        .await;
    assert_eq!(two["ok"]["ok"], true, "{two}");
    assert_eq!(two["ok"]["needs"], json!({"approvals": 2, "have": 2}));
}

/// A bundle document for the whole fleet (0015 §5, question 10): the shared `config` and the
/// per-node `overrides`, signed by `signers`.
fn for_the_fleet(config: Value, overrides: Value, signers: &[&TestKey]) -> String {
    use chisel_core::fleet::bundle::Bundle;
    let document = bundle(config, "fleet", &[]);
    let mut bundle = Bundle::parse(document.as_bytes()).unwrap();
    bundle.body.overrides = overrides.as_object().cloned();
    for key in signers {
        bundle.sign(&key.private, DOMAIN).unwrap();
    }
    String::from_utf8(bundle.to_json().unwrap()).unwrap()
}

/// Another node of the fleet: its id, in the shape OpenSSH prints.
fn other_node() -> String {
    format!("SHA256:{}", "B".repeat(43))
}

/// `document` with another node's override changed after it was signed.
fn tampered(document: &str, entry: Value) -> String {
    let mut bundle = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
    let overrides = bundle.body.overrides.as_mut().unwrap();
    overrides.insert(other_node(), entry);
    String::from_utf8(bundle.to_json().unwrap()).unwrap()
}

/// 0015 §5 (question 10): a node plans the shared `config` merged with its own entry of
/// `overrides`, and answers the merged diff; another node's entry plays no part.
#[tokio::test]
async fn plan_of_a_fleet_bundle_answers_the_merged_diff() {
    let node = node("plan-overrides", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let overrides = json!({node_id(): mappings(3), other_node(): mappings(9)});
    let document = for_the_fleet(mappings(2), overrides, &[alice()]);
    let reply = admin.plan(&document).await;
    assert_eq!(reply["ok"]["ok"], true, "{reply}");
    assert_eq!(reply["ok"]["hash"], hash_of(&document), "{reply}");
    assert_eq!(
        reply["ok"]["diff"],
        json!([{"path": "identities.bob.mappings", "from": null, "to": {"max": 3}}]),
        "{reply}"
    );
    assert_eq!(bob_max(&node.ids), None);
    let applied = admin.apply(&document, None).await;
    assert_eq!(applied["ok"]["generation"], 1, "{applied}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// 0015 §5: a node the overrides do not name plans and applies the shared `config` as it is.
#[tokio::test]
async fn a_node_without_an_override_applies_the_shared_config() {
    let node = node("plan-no-override", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = for_the_fleet(mappings(2), json!({other_node(): mappings(9)}), &[alice()]);
    let reply = admin.plan(&document).await;
    assert_eq!(
        reply["ok"]["diff"],
        json!([{"path": "identities.bob.mappings", "from": null, "to": {"max": 2}}]),
        "{reply}"
    );
    let applied = admin.apply(&document, None).await;
    assert_eq!(applied["ok"]["generation"], 1, "{applied}");
    assert_eq!(bob_max(&node.ids), Some(2));
}

/// 0015 §5: the signatures cover every override, so a bundle whose other node's entry was
/// changed, added or removed after signing is refused whole, by `plan` and by `apply`, though
/// this node's own entry is untouched; and no node takes the `*` template.
#[tokio::test]
async fn a_tampered_override_of_another_node_fails_the_signature() {
    let node = node("plan-tampered", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let overrides = json!({node_id(): mappings(3), other_node(): mappings(1)});
    let document = for_the_fleet(mappings(2), overrides, &[alice()]);
    let removed = {
        let mut bundle = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
        bundle
            .body
            .overrides
            .as_mut()
            .unwrap()
            .remove(&other_node());
        String::from_utf8(bundle.to_json().unwrap()).unwrap()
    };
    let template = {
        let mut bundle = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
        bundle.body.target = "*".into();
        bundle.signatures.clear();
        bundle.sign(&alice().private, DOMAIN).unwrap();
        String::from_utf8(bundle.to_json().unwrap()).unwrap()
    };
    let broken = "does not verify";
    for (bad, why) in [
        (tampered(&document, mappings(9)), broken),
        (tampered(&document, json!({})), broken),
        (removed, broken),
        (template, "for another node"),
    ] {
        for reply in [admin.plan(&bad).await, admin.apply(&bad, None).await] {
            assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
            let text = reply["error"]["Text"].as_str().unwrap();
            assert!(text.contains(why), "{why}: {reply}");
        }
    }
    assert_eq!(bob_max(&node.ids), None);
    let applied = admin.apply(&document, None).await;
    assert_eq!(applied["ok"]["generation"], 1, "{applied}");
}

/// 0015 §5, §6, §7: it is the merged result that meets the node's scopes, ceilings and the
/// strict loader: an override cannot go past a ceiling, out of scope or outside what is
/// pushable, whatever the shared config holds.
#[tokio::test]
async fn an_override_meets_the_ceilings_scopes_and_pushable_keys() {
    let limits = json!({"scopes": ["identities.mappings"], "ceiling": {"mappings_max": 5}});
    let node = limited("plan-override-limits", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let over = for_the_fleet(mappings(2), json!({node_id(): mappings(9)}), &[alice()]);
    let reply = admin.plan(&over).await;
    assert_eq!(reply["ok"]["ok"], false, "{reply}");
    assert_eq!(reply["ok"]["refused"][0]["code"], "limit", "{reply}");
    let reply = admin.apply(&over, None).await;
    assert_eq!(reply["error"]["Code"], "limit", "{reply}");

    let policy = json!({node_id(): {"identities": {"bob": {"remotes": ["^c:1$"]}}}});
    let reply = admin
        .plan(&for_the_fleet(mappings(2), policy, &[alice()]))
        .await;
    assert_eq!(reply["ok"]["refused"][0]["code"], "not-in-scope", "{reply}");

    let keys = json!({node_id(): {"identities": {"bob": {"keys": ["ssh-ed25519 AAAA"]}}}});
    let reply = admin
        .plan(&for_the_fleet(mappings(2), keys, &[alice()]))
        .await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
    assert_eq!(bob_max(&node.ids), None);
}

/// 0015 §5: the checks run on the merged result, not on the shared config: a shared config over
/// the node's ceiling is planned and applied when the node's own entry brings it under.
#[tokio::test]
async fn an_override_can_bring_the_shared_config_under_a_ceiling() {
    let limits = json!({"scopes": ["identities.mappings"], "ceiling": {"mappings_max": 5}});
    let node = limited("plan-override-rescue", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let alone = admin
        .plan(&for_the_fleet(mappings(9), json!({}), &[alice()]))
        .await;
    assert_eq!(alone["ok"]["refused"][0]["code"], "limit", "{alone}");
    let document = for_the_fleet(mappings(9), json!({node_id(): mappings(3)}), &[alice()]);
    let reply = admin.plan(&document).await;
    assert_eq!(reply["ok"]["ok"], true, "{reply}");
    let applied = admin.apply(&document, None).await;
    assert_eq!(applied["ok"]["generation"], 1, "{applied}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// A fleet bundle at `seq` on `prev`, signed by `alice`.
fn fleet_chained(config: Value, overrides: Value, seq: u64, prev: Option<&str>) -> String {
    let document = for_the_fleet(config, overrides, &[]);
    let mut bundle = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
    bundle.body.seq = seq;
    bundle.body.prev = prev.map(str::to_owned);
    bundle.sign(&alice().private, DOMAIN).unwrap();
    String::from_utf8(bundle.to_json().unwrap()).unwrap()
}

/// 0015 §5, §7: an override's `null` removes a key from the merged result, and that removal is a
/// change like any other: out of the node's scopes, it is refused, though the shared config
/// alone changes nothing there.
#[tokio::test]
async fn an_overrides_null_removal_out_of_scope_is_refused() {
    let node = limited(
        "plan-override-null",
        &fleet(),
        Some(&json!({"scopes": ["identities", "policy"]})),
    );
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let pushed = json!({"identities": {"phone": {"remotes": ["^c:1$"]}}});
    let first = chained(pushed.clone(), 1, None, &[alice()]);
    let applied = admin.apply(&first, None).await;
    assert_eq!(applied["ok"]["generation"], 1, "{applied}");
    node.limits
        .as_ref()
        .unwrap()
        .rewrite(&json!({"scopes": ["identities.mappings"]}).to_string());
    node.hub.reload_limits().unwrap();

    let prev = hash_of(&first);
    let unchanged = fleet_chained(pushed.clone(), json!({}), 2, Some(&prev));
    let reply = admin.plan(&unchanged).await;
    assert_eq!(reply["ok"]["ok"], true, "{reply}");
    assert_eq!(reply["ok"]["diff"], json!([]), "{reply}");

    let removal = json!({node_id(): {"identities": {"phone": {"remotes": null}}}});
    let reply = admin
        .plan(&fleet_chained(pushed, removal, 2, Some(&prev)))
        .await;
    assert_eq!(reply["ok"]["ok"], false, "{reply}");
    assert_eq!(reply["ok"]["refused"][0]["code"], "not-in-scope", "{reply}");
}

/// 0015 §7: a held fleet bundle is merged and checked again at accept, against the limits then
/// in force: one whose merged result a reload put over the ceiling is refused there, audited,
/// and nothing goes in force.
#[tokio::test]
async fn a_held_fleet_bundle_is_refused_at_accept_when_the_merge_no_longer_fits() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("approval-overrides-refused", &fleet(), Some(&limits));
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = for_the_fleet(mappings(2), json!({node_id(): mappings(4)}), &[alice()]);
    let reply = admin.apply(&document, None).await;
    assert_eq!(reply["ok"]["pending"], true, "{reply}");
    node.limits.as_ref().unwrap().rewrite(
        &json!({"scopes": ["identities", "policy"], "apply": "local-approval",
                "ceiling": {"mappings_max": 3}})
        .to_string(),
    );
    node.hub.reload_limits().unwrap();
    let accept = format!("{}/accept", node.store);
    std::fs::write(&accept, format!("{}\n", hash_of(&document))).unwrap();
    eventually("the accept is refused", || {
        audit_entries(&node)
            .iter()
            .any(|e| e["op"] == "accept" && e["result"] == "limit")
    })
    .await;
    assert_eq!(bob_max(&node.ids), None);
    watching.abort();
}

/// 0015 §5: an entry of `overrides` that is not a patch object is refused, not skipped: the
/// node never plans the shared config in place of the entry its signers meant.
#[tokio::test]
async fn an_override_that_is_not_an_object_is_refused() {
    let node = node("plan-override-shape", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    // Nothing signs such a bundle, so the document is written by hand: it is refused for its
    // shape, before its signature is looked at.
    let signed = for_the_fleet(mappings(2), json!({node_id(): {}}), &[alice()]);
    let signed: Value = serde_json::from_str(&signed).unwrap();
    for entry in [json!([]), json!("max 9"), Value::Null] {
        let mut document = signed.clone();
        document["overrides"][node_id()] = entry.clone();
        let document = document.to_string();
        for reply in [
            admin.plan(&document).await,
            admin.apply(&document, None).await,
        ] {
            assert_eq!(reply["error"]["Code"], "invalid", "{entry}: {reply}");
            let text = reply["error"]["Text"].as_str().unwrap();
            assert!(text.contains("entry is not an object"), "{entry}: {reply}");
        }
    }
    assert_eq!(bob_max(&node.ids), None);
}

/// 0015 §7: a fleet bundle held for the local operator is merged and checked again when it is
/// accepted, and the node's own entry is what goes in force.
#[tokio::test]
async fn a_held_fleet_bundle_applies_the_nodes_override_when_accepted() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("approval-overrides", &fleet(), Some(&limits));
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let overrides = json!({node_id(): mappings(3), other_node(): mappings(9)});
    let document = for_the_fleet(mappings(2), overrides, &[alice()]);
    let reply = admin.apply(&document, None).await;
    assert_eq!(reply["ok"]["pending"], true, "{reply}");
    assert_eq!(bob_max(&node.ids), None);
    let accept = format!("{}/accept", node.store);
    std::fs::write(&accept, format!("{}\n", hash_of(&document))).unwrap();
    eventually("the bundle is accepted", || bob_max(&node.ids) == Some(3)).await;
    watching.abort();
}

/// 0015 §7: the limits file bounds the scopes and the ceilings, `describe` reports it, and it
/// reloads while the node runs; a file that does not load leaves the previous limits.
#[tokio::test]
async fn the_limits_file_bounds_plans_and_reloads() {
    let node = limited(
        "plan-limits",
        &fleet(),
        Some(&json!({"scopes": ["policy"]})),
    );
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let described = admin.call(json!({"id": 1, "op": "describe"})).await;
    assert_eq!(
        described["ok"]["limits"],
        json!({"scopes": ["policy"], "approvals": 1})
    );
    let narrow = admin
        .plan(&bundle(mappings(2), &node_id(), &[alice()]))
        .await;
    assert_eq!(narrow["ok"]["ok"], false, "{narrow}");
    assert_eq!(
        narrow["ok"]["refused"][0]["code"], "not-in-scope",
        "{narrow}"
    );
    assert_eq!(
        narrow["ok"]["refused"][0]["path"],
        "identities.bob.mappings"
    );

    let limits = node.limits.as_ref().unwrap();
    limits.rewrite(
        &json!({"scopes": ["identities.mappings"], "ceiling": {"mappings_max": 1}}).to_string(),
    );
    node.hub.reload_limits().unwrap();
    let described = admin.call(json!({"id": 2, "op": "describe"})).await;
    assert_eq!(
        described["ok"]["limits"]["scopes"],
        json!(["identities.mappings"])
    );
    let capped = admin
        .plan(&bundle(mappings(2), &node_id(), &[alice()]))
        .await;
    assert_eq!(capped["ok"]["refused"][0]["code"], "limit", "{capped}");

    limits.rewrite("{");
    assert!(node.hub.reload_limits().is_err());
    let kept = admin.call(json!({"id": 3, "op": "describe"})).await;
    assert_eq!(
        kept["ok"]["limits"]["scopes"],
        json!(["identities.mappings"])
    );
}

/// A limits file that does not load stops the start, as the identities file does.
#[test]
fn a_bad_limits_file_stops_the_start() {
    let file = File::new("admin-badlimits", &people());
    let ids = Arc::new(
        Identities::load_admin(file.path(), Arc::default(), crate::log::stderr(), 30).unwrap(),
    );
    let limits = File::new("admin-badlimits-limits", &json!({"scopes": ["keys"]}));
    let audit = format!("{}.admin-audit.jsonl", file.path());
    let err = Hub::new(settings(&audit, Some(&limits)), ids)
        .err()
        .expect("refused");
    let _ = std::fs::remove_file(&audit);
    assert!(err.starts_with("Invalid admin limits file"), "{err}");
    assert!(err.contains("unknown scope \"keys\""), "{err}");
}

/// 0015 §7: a grant longer than the node's `max_grant_days` is not agreed.
#[tokio::test]
async fn a_grant_longer_than_the_limits_allow_is_not_agreed() {
    let mut people = fleet();
    people["alice"]["admin"]["not_after"] = in_days(3).into();
    let node = limited(
        "plan-maxgrant",
        &people,
        Some(&json!({"max_grant_days": 2})),
    );
    let (_handle, answer, _stop) = login(options(&node, true), alice()).await;
    assert_eq!(answer["Accept"], json!({"identity": 1}), "{answer}");
}

/// 0015 §7: `max_grant_days` bounds every grant, so a reader grant that never ends is not
/// agreed where the limits set it, and is agreed where they do not.
#[tokio::test]
async fn a_grant_without_an_end_is_not_agreed_under_max_grant_days() {
    let bounded = limited(
        "plan-endless",
        &fleet(),
        Some(&json!({"max_grant_days": 7})),
    );
    let (_handle, answer, _stop) = login(options(&bounded, true), phone()).await;
    assert_eq!(answer["Accept"], json!({"identity": 1}), "{answer}");
    assert_eq!(
        bounded.hub.grant(Some(&Principal {
            name: "phone".into(),
            fingerprint: phone().fingerprint.clone(),
        })),
        Err("the grant is longer than the node's max_grant_days")
    );
    let unbounded = node("plan-endless-free", &fleet());
    let (_handle, answer, _stop) = login(options(&unbounded, true), phone()).await;
    assert_eq!(
        answer["Accept"],
        json!({"identity": 1, "admin": 1}),
        "{answer}"
    );
}

/// 0015 §6, §8: a plan that moves the node's listener says the apply needs a confirm window.
#[tokio::test]
async fn a_plan_that_moves_the_listener_asks_for_a_confirm_window() {
    let limits = json!({"scopes": ["listen"], "ceiling": {"listen_within": ["10.0.0.0/8"]}});
    let node = limited("plan-listen", &fleet(), Some(&limits));
    node.hub.serving(vec!["10.1.0.1:8080".into()], None, None);
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let moved = json!({"listen": {"host": "10.1.0.2", "port": 8443}});
    let reply = admin.plan(&bundle(moved, &node_id(), &[alice()])).await;
    assert_eq!(reply["ok"]["ok"], true, "{reply}");
    assert_eq!(reply["ok"]["confirm_secs"], 60);
    assert_eq!(
        reply["ok"]["diff"][0]["from"],
        json!({"host": "10.1.0.1", "port": 8080})
    );
}

/// 0015 §4: `plan` and `apply` share a token bucket of 10 a minute per session.
#[tokio::test]
async fn plans_are_rate_limited() {
    let node = node("plan-rate", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    for _ in 0..10 {
        let reply = admin.plan(&document).await;
        assert_eq!(reply["ok"]["ok"], true, "{reply}");
    }
    let limited = admin.plan(&document).await;
    assert_eq!(limited["error"]["Code"], "rate-limited", "{limited}");
}

/// A bundle document of `config` for this node, at `seq` on `prev`, signed by `signers`.
fn chained(config: Value, seq: u64, prev: Option<&str>, signers: &[&TestKey]) -> String {
    let document = bundle(config, &node_id(), &[]);
    let mut bundle = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
    bundle.body.seq = seq;
    bundle.body.prev = prev.map(str::to_owned);
    for key in signers {
        bundle.sign(&key.private, DOMAIN).unwrap();
    }
    String::from_utf8(bundle.to_json().unwrap()).unwrap()
}

impl Admin {
    async fn apply(&mut self, document: &str, confirm_secs: Option<u64>) -> Value {
        let mut request = json!({"id": 11, "op": "apply", "bundle": document});
        if let Some(secs) = confirm_secs {
            request["confirm_secs"] = secs.into();
        }
        self.call(request).await
    }
}

/// `bob`'s pushed `mappings.max` in force, if any.
fn bob_max(ids: &Identities) -> Option<u16> {
    ids.get("bob").unwrap().mappings.map(|m| m.max)
}

/// The audit file's entries.
fn audit_entries(node: &Node) -> Vec<Value> {
    std::fs::read_to_string(&node.audit)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Wait up to five seconds for `done`.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..50 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not in time: {what}");
}

/// The node as a restart finds it: its files and its store read again.
fn restart(node: &Node) -> (Arc<Identities>, Arc<Hub>) {
    let ids = Arc::new(
        Identities::load_admin(node.file.path(), Arc::default(), crate::log::stderr(), 30).unwrap(),
    );
    let mut settings = settings(&node.audit, node.limits.as_ref());
    settings.store.clone_from(&node.store);
    settings.freeze.clone_from(&node.freeze);
    settings.fetch.clone_from(&node.fetch);
    let hub = Hub::new(settings, ids.clone()).unwrap();
    (ids, Arc::new(hub))
}

/// 0015 §8: `apply` puts a verified bundle in force at once, as a new generation the node's
/// own file never sees, and a restart loads exactly what the apply put in force.
#[tokio::test]
async fn apply_puts_a_bundle_in_force_and_a_restart_loads_the_same() {
    let node = node("apply", &fleet());
    let before = std::fs::read(node.file.path()).unwrap();
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let hash = hash_of(&document);
    let reply = admin.apply(&document, None).await;
    assert_eq!(
        reply["ok"],
        json!({
            "seq": 1,
            "hash": hash,
            "generation": 1,
            "diff": [{"path": "identities.bob.mappings", "from": null, "to": {"max": 2}}],
            "effects": ["re-checks the live sessions of identity bob against its new policy"],
            "confirm_secs": 0,
        }),
        "{reply}"
    );
    assert_eq!(bob_max(&node.ids), Some(2));
    assert_eq!(std::fs::read(node.file.path()).unwrap(), before);

    let config = admin.call(json!({"id": 2, "op": "config.get"})).await;
    assert_eq!(config["ok"]["seq"], 1, "{config}");
    assert_eq!(config["ok"]["applied"], hash);
    assert_eq!(config["ok"]["generations"], json!([1]));
    assert_eq!(config["ok"]["fleet"], mappings(2));
    let describe = admin.call(json!({"id": 3, "op": "describe"})).await;
    assert_eq!(describe["ok"]["config"]["seq"], 1, "{describe}");
    assert!(describe["ok"]["config"]["applied"].is_string());

    let entry = audit_entries(&node)
        .into_iter()
        .find(|e| e["op"] == "apply")
        .unwrap();
    assert_eq!(entry["result"], "ok", "{entry}");
    assert_eq!(
        entry["bundle"],
        json!({
            "form": "bundle",
            "seq": 1,
            "hash": hash,
            "signers": [alice().fingerprint],
            "paths": ["identities.bob.mappings"],
            "verdict": "applied",
            "generation": 1,
        })
    );
    let trail = std::fs::read_to_string(&node.audit).unwrap();
    assert!(
        !trail.contains("SSH SIGNATURE"),
        "no bundle text in the audit"
    );

    let (ids, _hub) = restart(&node);
    assert_eq!(bob_max(&ids), Some(2));
}

/// 0015 §5: each apply must be newer than the last and built on it.
#[tokio::test]
async fn applies_follow_the_chain_of_seq_and_prev() {
    let node = node("apply-chain", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let first = chained(mappings(2), 1, None, &[alice()]);
    assert_eq!(admin.apply(&first, None).await["ok"]["generation"], 1);
    let replayed = admin.apply(&first, None).await;
    assert_eq!(replayed["error"]["Code"], "stale", "{replayed}");
    let unchained = admin
        .apply(&chained(mappings(3), 2, None, &[alice()]), None)
        .await;
    assert_eq!(unchained["error"]["Code"], "conflict", "{unchained}");
    let hash = hash_of(&first);
    let next = admin
        .apply(&chained(mappings(3), 2, Some(&hash), &[alice()]), None)
        .await;
    assert_eq!(next["ok"]["generation"], 2, "{next}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// 0015 §4, §8 step 1: an apply needs every approval, the operator role and a bundle the plan
/// accepts whole.
#[tokio::test]
async fn an_apply_is_refused_what_a_plan_would_refuse() {
    let limits = json!({"scopes": ["identities", "policy"], "approvals": 2,
                        "ceiling": {"mappings_max": 5}});
    let node = limited("apply-refused", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let short = admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), None)
        .await;
    assert_eq!(short["error"]["Code"], "need-approvals", "{short}");
    let over = bundle(mappings(9), &node_id(), &[alice(), ci()]);
    let reply = admin.apply(&over, None).await;
    assert_eq!(reply["error"]["Code"], "limit", "{reply}");
    assert_eq!(bob_max(&node.ids), None);

    let (handle, _, _stop) = login(options(&node, true), phone()).await;
    let mut reader = Admin::open(&handle).await.unwrap();
    let reply = reader.apply(&over, None).await;
    assert_eq!(
        reply["error"]["Text"], "apply needs the operator role",
        "{reply}"
    );
}

/// 0015 §8 step 5, §13: a bundle that changes the admin's own access waits for a confirm, at
/// least 60 seconds; when the window closes unconfirmed it undoes itself, and a late confirm is
/// `stale`.
#[tokio::test]
async fn a_bundle_that_may_cut_the_admin_off_rolls_back_without_a_confirm() {
    let node = node("apply-cut", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let own = json!({"identities": {"alice": {"mappings": {"max": 1}}}});
    let reply = admin
        .apply(&bundle(own, &node_id(), &[alice()]), Some(5))
        .await;
    assert_eq!(reply["ok"]["confirm_secs"], 60, "{reply}");
    assert!(node.ids.get("alice").unwrap().mappings.is_some());

    let other = admin
        .apply(&chained(mappings(2), 2, None, &[alice()]), None)
        .await;
    assert_eq!(other["error"]["Code"], "conflict", "{other}");
    assert_eq!(
        other["error"]["Text"],
        "an apply is waiting for its confirm"
    );

    node.hub.expire(1);
    assert!(node.ids.get("alice").unwrap().mappings.is_none());
    let late = admin.call(json!({"id": 4, "op": "confirm"})).await;
    assert_eq!(late["error"]["Code"], "stale", "{late}");
    let config = admin.call(json!({"id": 5, "op": "config.get"})).await;
    assert_eq!(config["ok"]["seq"], 0, "{config}");
    let rolled = audit_entries(&node)
        .into_iter()
        .find(|e| e["op"] == "auto-rollback")
        .expect("audited");
    assert_eq!(rolled["bundle"], json!({"from": 1, "to": 0}), "{rolled}");
}

/// The window's timer: an apply asked to wait for a confirm rolls back when it closes, and a
/// confirm inside it keeps the generation.
#[tokio::test]
async fn the_confirm_window_closes_by_itself_and_a_confirm_keeps_the_generation() {
    let node = node("apply-window", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let first = bundle(mappings(2), &node_id(), &[alice()]);
    assert_eq!(admin.apply(&first, Some(1)).await["ok"]["confirm_secs"], 1);
    assert_eq!(bob_max(&node.ids), Some(2));
    eventually("the window closes", || bob_max(&node.ids).is_none()).await;

    let again = chained(mappings(3), 2, None, &[alice()]);
    assert_eq!(admin.apply(&again, Some(1)).await["ok"]["generation"], 2);
    let confirmed = admin.call(json!({"id": 6, "op": "confirm"})).await;
    assert_eq!(confirmed["ok"], json!({"generation": 2}), "{confirmed}");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// 0015 §8: `rollback` re-applies the previous generation as a new one, so the trail never
/// loses a step, and the next bundle builds on it.
#[tokio::test]
async fn rollback_reapplies_the_previous_generation_as_a_new_one() {
    let node = node("rollback", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let nothing = admin.call(json!({"id": 1, "op": "rollback"})).await;
    assert_eq!(nothing["error"]["Code"], "invalid", "{nothing}");
    let first = chained(mappings(2), 1, None, &[alice()]);
    admin.apply(&first, None).await;
    let second = chained(mappings(3), 2, Some(&hash_of(&first)), &[alice()]);
    admin.apply(&second, None).await;

    let reply = admin.call(json!({"id": 2, "op": "rollback"})).await;
    assert_eq!(reply["ok"]["generation"], 3, "{reply}");
    assert_eq!(reply["ok"]["to"], 1);
    assert_eq!(bob_max(&node.ids), Some(2));
    let config = admin.call(json!({"id": 3, "op": "config.get"})).await;
    assert_eq!(config["ok"]["generations"], json!([1, 2, 3]), "{config}");
    let applied = config["ok"]["applied"].as_str().unwrap().to_owned();
    let next = chained(mappings(4), 4, Some(&applied), &[alice()]);
    assert_eq!(admin.apply(&next, None).await["ok"]["generation"], 4);
    assert!(audit_entries(&node).iter().any(|e| e["op"] == "rollback"));
}

/// 0015 §8, §13: a node that restarts with a generation still waiting for its confirm comes
/// back on the one before, and says so in the audit.
#[tokio::test]
async fn a_restart_rolls_back_an_unconfirmed_generation() {
    let node = node("apply-restart", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    admin.apply(&document, Some(30)).await;
    assert_eq!(bob_max(&node.ids), Some(2));

    let (ids, _hub) = restart(&node);
    assert_eq!(bob_max(&ids), None);
    let rolled = audit_entries(&node)
        .into_iter()
        .find(|e| e["op"] == "auto-rollback")
        .expect("audited");
    assert_eq!(rolled["bundle"], json!({"from": 1, "to": 0}), "{rolled}");
}

/// 0015 §6: where a node listens is planned, but a move is not applied yet.
#[tokio::test]
async fn a_listen_change_is_not_applied_yet() {
    let limits = json!({"scopes": ["listen"], "ceiling": {"listen_within": ["10.0.0.0/8"]}});
    let node = limited("apply-listen", &fleet(), Some(&limits));
    node.hub.serving(vec!["10.1.0.1:8080".into()], None, None);
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let moved = json!({"listen": {"host": "10.1.0.2", "port": 8443}});
    let reply = admin
        .apply(&bundle(moved, &node_id(), &[alice()]), None)
        .await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
    assert_eq!(
        reply["error"]["Text"],
        "a listen change is planned but not applied yet"
    );
}

/// 0015 §7: the freeze file refuses every apply and leaves reads on; its coming and going is
/// audited as the local acts they are.
#[tokio::test]
async fn a_frozen_node_refuses_applies_and_keeps_reads() {
    let node = node("freeze", &fleet());
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let freeze = node.freeze.clone().unwrap();
    std::fs::write(&freeze, b"").unwrap();
    eventually("the freeze is audited", || {
        audit_entries(&node).iter().any(|e| e["op"] == "freeze")
    })
    .await;
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let reply = admin.apply(&document, None).await;
    assert_eq!(reply["error"]["Code"], "denied", "{reply}");
    assert_eq!(reply["error"]["Text"], "the node is frozen");
    let rollback = admin.call(json!({"id": 1, "op": "rollback"})).await;
    assert_eq!(rollback["error"]["Text"], "the node is frozen");
    assert_eq!(admin.plan(&document).await["ok"]["ok"], true);

    std::fs::remove_file(&freeze).unwrap();
    eventually("the thaw is audited", || {
        audit_entries(&node).iter().any(|e| e["op"] == "thaw")
    })
    .await;
    assert_eq!(admin.apply(&document, None).await["ok"]["generation"], 1);
    watching.abort();
}

/// 0015 §7: under `apply: "local-approval"` a verified bundle is held until the node's own
/// operator accepts that exact bundle, by writing its hash to the store's `accept` file.
#[tokio::test]
async fn local_approval_holds_a_bundle_until_the_operator_accepts_it() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("approval", &fleet(), Some(&limits));
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let hash = hash_of(&document);
    let reply = admin.apply(&document, None).await;
    assert_eq!(reply["ok"]["pending"], true, "{reply}");
    assert_eq!(reply["ok"]["hash"], hash);
    assert_eq!(bob_max(&node.ids), None);
    let config = admin.call(json!({"id": 1, "op": "config.get"})).await;
    assert_eq!(
        config["ok"]["pending"],
        json!({"seq": 1, "hash": hash}),
        "{config}"
    );

    let accept = format!("{}/accept", node.store);
    std::fs::write(&accept, b"sha256:not-this-one\n").unwrap();
    eventually("a wrong hash is refused", || {
        audit_entries(&node)
            .iter()
            .any(|e| e["op"] == "accept" && e["result"] == "conflict")
    })
    .await;
    assert_eq!(bob_max(&node.ids), None);
    std::fs::write(&accept, format!("{hash}\n")).unwrap();
    eventually("the bundle is accepted", || bob_max(&node.ids) == Some(2)).await;
    let entry = audit_entries(&node)
        .into_iter()
        .find(|e| e["op"] == "accept" && e["result"] == "ok")
        .unwrap();
    assert_eq!(entry["identity"], "alice", "{entry}");
    let config = admin.call(json!({"id": 2, "op": "config.get"})).await;
    assert_eq!(config["ok"]["pending"], Value::Null, "{config}");
    watching.abort();
}

/// 0015 §7, §9: a grant taken away by editing the identities file is audited as a revoke.
#[tokio::test]
async fn a_revoked_grant_is_audited() {
    let node = node("revoke-audit", &fleet());
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut people = fleet();
    people["phone"].as_object_mut().unwrap().remove("admin");
    node.file.rewrite(&people.to_string());
    node.ids.reload().unwrap();
    eventually("the revoke is audited", || {
        audit_entries(&node)
            .iter()
            .any(|e| e["op"] == "revoke" && e["identity"] == "phone")
    })
    .await;
    watching.abort();
}

/// What a forged generation in the store may push: never a key or an admin grant, and only
/// the policy's `allow` and `deny`, whatever wrote it (the overlay takes only pushable fields,
/// not just the plan).
#[tokio::test]
async fn a_forged_generation_cannot_grant_admin_or_add_a_key() {
    use chisel_core::fleet::store::{Generation, Kind, Store};
    let node = node("forged", &fleet());
    let config = json!({
        "identities": {"bob": {
            "admin": {"role": "owner", "not_after": in_days(1)},
            "keys": [phone().line],
            "mappings": {"max": 2},
        }},
        "policy": {"deny": ["10.66.0.0/16"], "smuggled": {"allow": ["0.0.0.0/0"]}},
    });
    let (mut store, _) = Store::open(&node.store).unwrap();
    store
        .build(&Generation {
            seq: 1,
            hash: "sha256:forged".into(),
            kind: Kind::Apply,
            by: "nobody".into(),
            signers: vec![],
            applied: jiff::Timestamp::now(),
            config: config.as_object().unwrap().clone(),
            bundle: None,
        })
        .unwrap();
    store.swap(1, jiff::Timestamp::now(), "nobody").unwrap();
    store.confirm().unwrap();

    let (ids, _hub) = restart(&node);
    let bob = ids.get("bob").unwrap();
    assert_eq!(bob.admin, None);
    assert_eq!(bob.keys.len(), 1);
    assert_eq!(bob_max(&ids), Some(2), "the pushable field is taken");
    assert_eq!(
        ids.global().deny.len(),
        1,
        "the pushable policy field is taken"
    );
}

/// A generation the store names but cannot read stops the start: the node never starts on
/// its own files alone in its place.
#[tokio::test]
async fn a_missing_generation_in_force_stops_the_start() {
    let node = node("missing-gen", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), None)
        .await;
    std::fs::remove_file(format!("{}/gen-1/generation.json", node.store)).unwrap();
    let mut settings = settings(&node.audit, None);
    settings.store.clone_from(&node.store);
    let error = Hub::new(settings, node.ids.clone()).err().expect("refused");
    assert!(error.contains("generation 1"), "{error}");
}

/// A rollback to a generation the store cannot read is refused, not a push of nothing.
#[tokio::test]
async fn a_rollback_to_a_missing_generation_is_refused() {
    let node = node("rollback-missing", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let first = chained(mappings(2), 1, None, &[alice()]);
    admin.apply(&first, None).await;
    let second = chained(mappings(3), 2, Some(&hash_of(&first)), &[alice()]);
    admin.apply(&second, None).await;
    std::fs::remove_file(format!("{}/gen-1/generation.json", node.store)).unwrap();
    let reply = admin.call(json!({"id": 1, "op": "rollback"})).await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// The freeze fails closed: a freeze file that is a dangling link still freezes.
#[cfg(unix)]
#[tokio::test]
async fn a_dangling_freeze_link_still_freezes() {
    let node = node("freeze-link", &fleet());
    let freeze = node.freeze.clone().unwrap();
    std::os::unix::fs::symlink(format!("{freeze}.nowhere"), &freeze).unwrap();
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), None)
        .await;
    assert_eq!(reply["error"]["Text"], "the node is frozen", "{reply}");
}

/// An apply whose confirm fails is undone, and the node takes the next apply: it is never
/// left waiting for a confirm that nothing will send or time out.
#[tokio::test]
async fn an_apply_whose_confirm_fails_is_undone() {
    let node = node("confirm-fails", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    node.hub.fail_confirm.store(true, Ordering::Release);
    let reply = admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), None)
        .await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
    assert_eq!(bob_max(&node.ids), None);
    node.hub.fail_confirm.store(false, Ordering::Release);
    let again = chained(mappings(3), 2, None, &[alice()]);
    let reply = admin.apply(&again, None).await;
    assert_eq!(reply["ok"]["generation"], 2, "{reply}");
}

/// A held bundle's confirm window is bounded when it is held, not only when it is accepted.
#[tokio::test]
async fn a_held_bundle_asks_for_a_bounded_confirm_window() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("approval-window", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), Some(4000))
        .await;
    assert_eq!(reply["error"]["Code"], "invalid", "{reply}");
}

/// This node's view of `config` in fleet `home`.
fn view(config: &Value) -> chisel_core::fleet::release::View {
    chisel_core::fleet::release::View {
        fleet: "home".into(),
        target: node_id(),
        config: config.as_object().unwrap().clone(),
    }
}

/// Release `number` of `config` for this node beside a neighbour, live for a day and signed by
/// `signers`: this node's part with its view, and the bare part an unchanged node gets.
fn release_parts(number: u64, config: &Value, signers: &[&TestKey]) -> (String, String) {
    use chisel_core::fleet::release::{self, Header, Own, Part, Rollout, View};
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).unwrap();
    // Fixed, as the leaf covers it: an unchanged node's leaf must not move with the clock.
    let rollout = Rollout {
        wave: 0,
        not_before: "2026-01-01T00:00:00Z".parse().unwrap(),
    };
    let neighbour = View {
        target: "SHA256:neighbour".into(),
        ..view(&json!({}))
    };
    let owns = [
        Own {
            view: view(config),
            salt: salt_of("this node"),
            rollout: rollout.clone(),
        },
        Own {
            view: neighbour,
            salt: salt_of("its neighbour"),
            rollout,
        },
    ];
    let leaves: Vec<_> = owns
        .iter()
        .map(|o| release::leaf(&o.salt, &o.view, &o.rollout).unwrap())
        .collect();
    let (root, proofs) = release::tree(&leaves).unwrap();
    let mut header = Header {
        fleet: "home".into(),
        release: number,
        model: "sha256:model".into(),
        root,
        issued: now - jiff::SignedDuration::from_mins(1),
        not_after: now + jiff::SignedDuration::from_hours(24),
        signatures: Vec::new(),
    };
    for key in signers {
        header.sign(&key.private, DOMAIN).unwrap();
    }
    let part = Part {
        header,
        own: Some(owns[0].clone()),
        proof: proofs[0].clone(),
    };
    let bare = Part {
        own: None,
        ..part.clone()
    };
    let text = |p: &Part| String::from_utf8(p.to_json().unwrap()).unwrap();
    (text(&part), text(&bare))
}

/// 0021 §4: `apply` takes a release part, checks it, and runs the same apply as for a
/// bundle; the generation is named by its view's hash, the audit says which form it was with
/// the release, root, leaf and signers, and a restart loads the same.
#[tokio::test]
async fn apply_puts_a_release_part_in_force_and_audits_it() {
    let node = node("release", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    let hash = view(&mappings(2)).hash().unwrap();
    let reply = admin.apply(&part, None).await;
    assert_eq!(
        reply["ok"],
        json!({
            "release": 128,
            "hash": hash,
            "generation": 1,
            "diff": [{"path": "identities.bob.mappings", "from": null, "to": {"max": 2}}],
            "effects": ["re-checks the live sessions of identity bob against its new policy"],
            "confirm_secs": 0,
        }),
        "{reply}"
    );
    assert_eq!(bob_max(&node.ids), Some(2));
    let config = admin.call(json!({"id": 2, "op": "config.get"})).await;
    assert_eq!(config["ok"]["applied"], hash, "{config}");

    let parsed = chisel_core::fleet::release::Part::parse(part.as_bytes(), 1 << 20).unwrap();
    let own = parsed.own.as_ref().unwrap();
    let leaf = chisel_core::fleet::release::leaf(&own.salt, &own.view, &own.rollout).unwrap();
    let entry = audit_entries(&node)
        .into_iter()
        .find(|e| e["op"] == "apply")
        .unwrap();
    assert_eq!(entry["result"], "ok", "{entry}");
    assert_eq!(
        entry["bundle"],
        json!({
            "form": "release",
            "release": 128,
            "root": parsed.header.root.to_string(),
            "leaf": leaf.to_string(),
            "hash": hash,
            "signers": [alice().fingerprint],
            "paths": ["identities.bob.mappings"],
            "verdict": "applied",
            "generation": 1,
        })
    );
    assert!(
        !std::fs::read_to_string(&node.audit)
            .unwrap()
            .contains("SSH SIGNATURE")
    );
    let (ids, _hub) = restart(&node);
    assert_eq!(bob_max(&ids), Some(2));
}

/// 0021 §4: an equal release is a no-op, a lower one is `stale`; an unchanged node handed a
/// newer header and its proof alone records it and applies nothing; a changed view applies.
#[tokio::test]
async fn release_numbers_only_go_up_and_an_unchanged_node_applies_nothing() {
    let node = node("release-order", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    assert_eq!(admin.apply(&part, None).await["ok"]["generation"], 1);

    let again = admin.apply(&part, None).await;
    assert_eq!(
        again["ok"],
        json!({"release": 128, "current": true}),
        "{again}"
    );
    let (older, _) = release_parts(127, &mappings(2), &[alice()]);
    let stale = admin.apply(&older, None).await;
    assert_eq!(stale["error"]["Code"], "stale", "{stale}");

    let (_, bare) = release_parts(129, &mappings(2), &[alice()]);
    let unchanged = admin.apply(&bare, None).await;
    assert_eq!(
        unchanged["ok"],
        json!({"release": 129, "current": true}),
        "{unchanged}"
    );
    let config = admin.call(json!({"id": 3, "op": "config.get"})).await;
    assert_eq!(config["ok"]["generations"], json!([1]), "{config}");
    let verdicts: Vec<Value> = audit_entries(&node)
        .into_iter()
        .filter(|e| e["op"] == "apply" && e["result"] == "ok")
        .map(|e| e["bundle"]["verdict"].clone())
        .collect();
    assert_eq!(verdicts, ["applied", "current", "unchanged"]);
    let stale = admin
        .apply(&release_parts(128, &mappings(2), &[alice()]).1, None)
        .await;
    assert_eq!(stale["error"]["Code"], "stale", "{stale}");

    let (changed, _) = release_parts(130, &mappings(3), &[alice()]);
    let reply = admin.apply(&changed, None).await;
    assert_eq!(reply["ok"]["generation"], 2, "{reply}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// An unchanged node's bare part names the view of its last release: one that no longer runs
/// that view (it rolled back) must be sent its whole part.
#[tokio::test]
async fn a_bare_part_is_refused_by_a_node_that_moved_off_its_release() {
    let node = node("release-moved", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    assert_eq!(admin.apply(&part, None).await["ok"]["generation"], 1);
    let rollback = admin.call(json!({"id": 4, "op": "rollback"})).await;
    assert_eq!(rollback["ok"]["generation"], 2, "{rollback}");
    let (_, bare) = release_parts(129, &mappings(2), &[alice()]);
    let reply = admin.apply(&bare, None).await;
    assert_eq!(reply["error"]["Code"], "conflict", "{reply}");
    assert_eq!(bob_max(&node.ids), None);
}

/// 0021 §4: refusals keep their codes: an unknown signer is `denied`, too few signers
/// `need-approvals`, another node's part `invalid`.
#[tokio::test]
async fn a_release_part_the_node_cannot_take_is_refused_with_its_code() {
    let limits = json!({"scopes": ["identities", "policy"], "approvals": 2});
    let node = limited("release-refused", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    for (signers, code) in [(vec![phone()], "denied"), (vec![alice()], "need-approvals")] {
        let (part, _) = release_parts(128, &mappings(2), &signers);
        let reply = admin.apply(&part, None).await;
        assert_eq!(reply["error"]["Code"], code, "{reply}");
    }
    let (part, _) = release_parts(128, &mappings(2), &[alice(), ci()]);
    assert_eq!(admin.apply(&part, None).await["ok"]["generation"], 1);
    assert_eq!(bob_max(&node.ids), Some(2));
}

/// 0021 §4: under `accept: ["release"]` a single bundle is `denied`, and under
/// `accept: ["bundle"]` a release part is; both refusals are audited.
#[tokio::test]
async fn accept_chooses_the_forms_a_node_takes() {
    let only = |form: &str| json!({"scopes": ["identities", "policy"], "accept": [form]});
    let releases = limited("accept-release", &fleet(), Some(&only("release")));
    let (handle, _, _stop) = login(options(&releases, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin
        .apply(&bundle(mappings(2), &node_id(), &[alice()]), None)
        .await;
    assert_eq!(reply["error"]["Code"], "denied", "{reply}");
    assert_eq!(
        reply["error"]["Text"],
        "the node does not accept single bundles"
    );
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    assert_eq!(admin.apply(&part, None).await["ok"]["generation"], 1);

    let bundles = limited("accept-bundle", &fleet(), Some(&only("bundle")));
    let (handle, _, _stop) = login(options(&bundles, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let reply = admin.apply(&part, None).await;
    assert_eq!(reply["error"]["Code"], "denied", "{reply}");
    assert_eq!(reply["error"]["Text"], "the node does not accept releases");
    let refused: Vec<Value> = audit_entries(&bundles)
        .into_iter()
        .filter(|e| e["op"] == "apply")
        .map(|e| e["result"].clone())
        .collect();
    assert_eq!(refused, ["denied"]);
}

/// 0021 §3: a release part is bounded by the node's `max_bundle_bytes` before it is read.
#[tokio::test]
async fn a_release_part_over_max_bundle_bytes_is_refused() {
    let limits = json!({"scopes": ["identities", "policy"], "max_bundle_bytes": 4096});
    let node = limited("release-size", &fleet(), Some(&limits));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    let padded = format!("{part}{}", " ".repeat(4096));
    let reply = admin.apply(&padded, None).await;
    assert_eq!(reply["error"]["Code"], "limit", "{reply}");
    assert_eq!(admin.apply(&part, None).await["ok"]["generation"], 1);
}

/// 0021 §9: under `local-approval` a release part is held like a bundle, and the operator's
/// accept applies it, re-verified.
#[tokio::test]
async fn local_approval_holds_a_release_part_until_the_operator_accepts_it() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("release-approval", &fleet(), Some(&limits));
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    let hash = view(&mappings(2)).hash().unwrap();
    let reply = admin.apply(&part, None).await;
    assert_eq!(
        reply["ok"],
        json!({"pending": true, "release": 128, "hash": hash}),
        "{reply}"
    );
    assert_eq!(bob_max(&node.ids), None);
    std::fs::write(format!("{}/accept", node.store), format!("{hash}\n")).unwrap();
    eventually("the part is accepted", || bob_max(&node.ids) == Some(2)).await;
    let again = admin.apply(&part, None).await;
    assert_eq!(
        again["ok"],
        json!({"release": 128, "current": true}),
        "{again}"
    );
    // The operator's accept is audited with what the apply that held it named.
    let entries = audit_entries(&node);
    let held = entries.iter().find(|e| e["op"] == "apply").unwrap();
    let accepted = entries
        .iter()
        .find(|e| e["op"] == "accept" && e["result"] == "ok")
        .unwrap();
    for field in ["form", "release", "root", "leaf", "hash", "signers"] {
        assert_eq!(
            accepted["bundle"][field], held["bundle"][field],
            "{field}: {accepted}"
        );
    }
    assert_eq!(accepted["bundle"]["verdict"], "applied", "{accepted}");
    watching.abort();
}

/// A node whose generations reached the last number refuses a release part with `limit`; it
/// never overflows the number or panics.
#[tokio::test]
async fn a_node_out_of_generation_numbers_refuses_a_release_part() {
    let node = node("release-last", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let last = chained(mappings(2), u64::MAX, None, &[alice()]);
    assert_eq!(admin.apply(&last, None).await["ok"]["generation"], u64::MAX);
    let (part, _) = release_parts(128, &mappings(3), &[alice()]);
    let reply = admin.apply(&part, None).await;
    assert_eq!(reply["error"]["Code"], "limit", "{reply}");
    assert_eq!(bob_max(&node.ids), Some(2));
}

/// A rollback makes a generation of its own, so it too is refused with `limit` once the
/// numbers run out.
#[tokio::test]
async fn a_node_out_of_generation_numbers_refuses_a_rollback() {
    let node = node("rollback-last", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let last = chained(mappings(2), u64::MAX, None, &[alice()]);
    assert_eq!(admin.apply(&last, None).await["ok"]["generation"], u64::MAX);
    let reply = admin.call(json!({"id": 5, "op": "rollback"})).await;
    assert_eq!(reply["error"]["Code"], "limit", "{reply}");
    assert_eq!(bob_max(&node.ids), Some(2));
}

/// A salt of its own for each `label`, derived rather than written out.
fn salt_of(label: &str) -> [u8; 32] {
    use chisel_core::fleet::{canonical, release::Digest};
    Digest::parse(&canonical::digest(label.as_bytes()))
        .unwrap()
        .0
}

/// The release this node accepted last, as its store keeps it.
fn accepted_release(node: &Node) -> Value {
    let text = std::fs::read_to_string(format!("{}/release.json", node.store)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Review of PR 444: a release whose confirm window closed is rolled back, and pushing the same
/// release again applies it again; the record never makes a view it does not run current.
#[tokio::test]
async fn an_equal_release_whose_view_rolled_back_applies_again() {
    let node = node("release-expired", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    assert_eq!(admin.apply(&part, Some(60)).await["ok"]["generation"], 1);
    node.hub.expire(1);
    assert_eq!(bob_max(&node.ids), None);
    let again = admin.apply(&part, None).await;
    assert_eq!(again["ok"]["generation"], 2, "{again}");
    assert_eq!(bob_max(&node.ids), Some(2));
    assert_eq!(accepted_release(&node)["generation"], 2);
}

/// Review of PR 444: a node that recorded a release and died before the swap runs the older
/// config; the same release pushed again is applied, not taken as current.
#[tokio::test]
async fn a_record_written_before_a_crash_does_not_make_its_release_current() {
    use chisel_core::fleet::release::Part;
    let node = node("release-crash", &fleet());
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    let parsed = Part::parse(part.as_bytes(), 1 << 20).unwrap();
    let own = parsed.own.as_ref().unwrap();
    let leaf = chisel_core::fleet::release::leaf(&own.salt, &own.view, &own.rollout).unwrap();
    let record = chisel_core::fleet::store::Release {
        fleet: "home".into(),
        release: 128,
        root: parsed.header.root.to_string(),
        leaf: leaf.to_string(),
        view: own.view.hash().unwrap(),
        generation: 1,
    };
    node.hub.store().set_release(&record).unwrap();
    let reply = admin.apply(&part, None).await;
    assert_eq!(reply["ok"]["generation"], 1, "{reply}");
    assert_eq!(bob_max(&node.ids), Some(2));
}

/// Review of PR 444: under `local-approval` an unchanged release, which moves the node's
/// release floor, is held for the operator like any other part.
#[tokio::test]
async fn local_approval_holds_an_unchanged_release_too() {
    let limits = json!({"scopes": ["identities", "policy"], "apply": "local-approval"});
    let node = limited("release-held-bare", &fleet(), Some(&limits));
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    let (handle, _, _stop) = login(options(&node, true), alice()).await;
    let mut admin = Admin::open(&handle).await.unwrap();
    let hash = view(&mappings(2)).hash().unwrap();
    let accept = format!("{}/accept", node.store);
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    assert_eq!(admin.apply(&part, None).await["ok"]["pending"], true);
    std::fs::write(&accept, format!("{hash}\n")).unwrap();
    eventually("128 is accepted", || bob_max(&node.ids) == Some(2)).await;

    let (_, bare) = release_parts(129, &mappings(2), &[alice()]);
    let reply = admin.apply(&bare, None).await;
    assert_eq!(
        reply["ok"],
        json!({"pending": true, "release": 129, "hash": hash}),
        "{reply}"
    );
    assert_eq!(accepted_release(&node)["release"], 128);
    std::fs::write(&accept, format!("{hash}\n")).unwrap();
    eventually("129 is accepted", || {
        accepted_release(&node)["release"] == 129
    })
    .await;
    let entry = audit_entries(&node)
        .into_iter()
        .rfind(|e| e["op"] == "accept" && e["result"] == "ok")
        .unwrap();
    assert_eq!(entry["bundle"]["verdict"], "unchanged", "{entry}");
    assert_eq!(entry["bundle"]["release"], 129, "{entry}");
    watching.abort();
}

mod pull;
