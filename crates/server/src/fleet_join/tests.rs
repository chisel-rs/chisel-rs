//! Decision 0015 §14: auto-join by enrolment token, both sides, in process. The accepting
//! side over a real SSH session; the node side with a dial that hands its request to the
//! accepting side directly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chisel_core::extensions::Negotiation;
use chisel_core::fleet::enrol::{Claims, JOINED_FILE, JoinRole, Token, Tokens};
use chisel_core::join::{JOIN_USER, now};
use russh::server::GlobalRequestReply;
use serde_json::{Value, json};

use super::*;
use crate::admin::{Hub, Settings};
use crate::identities::test_keys::*;
use crate::identities::tests::File;
use crate::identities::{Identities, JoinedSource, Principal};
use crate::session::Options;
use crate::session::tests::connect_ssh;

const DOMAIN: &str = "jlcodesource.github.io";
const PEER: &str = "192.0.2.7:40000";
const MINUTE: Duration = Duration::from_secs(60);

/// A scratch directory, removed when dropped.
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("chisel-fleet-join-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn audit(path: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn settings(dir: &Dir, accept: bool) -> AcceptSettings {
    AcceptSettings {
        accept,
        tokens: dir.path("tokens.json"),
        audit: dir.path("fleet-join-audit.jsonl"),
        max_nodes: None,
        join_from: Vec::new(),
        credentials: Credentials::default(),
        confirm: false,
        domain: DOMAIN.into(),
        ca: String::new(),
        host_cert: String::new(),
        krl: String::new(),
        host_key: String::new(),
        log: crate::log::stderr(),
    }
}

/// A token for node `node` of fleet `home`, in the store, signed by `signer`.
fn mint(dir: &Dir, signer: &TestKey, node: &str, role: JoinRole, ttl: Duration) -> Token {
    let made = Tokens::new(dir.path("tokens.json"))
        .create("home", node, role, ttl, now())
        .unwrap();
    Token::mint(
        &signer.private,
        Claims {
            url: "https://admin.example.com".into(),
            fingerprint: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
            domain: DOMAIN.into(),
            fleet: "home".into(),
            node: node.into(),
            role,
            expires: made.expires,
        },
        made.secret,
    )
    .unwrap()
}

/// A token for node `node` of fleet `home`, signed by the anchor `alice`, that expired a
/// second ago and is in no store.
fn expired(node: &str) -> Token {
    Token::mint(
        &alice().private,
        Claims {
            url: "https://admin.example.com".into(),
            fingerprint: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
            domain: DOMAIN.into(),
            fleet: "home".into(),
            node: node.into(),
            role: JoinRole::Reader,
            expires: now() - 1,
        },
        "an-expired-secret".into(),
    )
    .unwrap()
}

fn request(node: &str) -> Vec<u8> {
    json!({"fleet": "home", "node": node, "key": &phone().line})
        .to_string()
        .into_bytes()
}

/// §14.2: without `--fleet-accept-auto-join` a join is refused and audited; the setting
/// itself is audited at start.
#[test]
fn auto_join_is_off_by_default_and_refused_with_an_audit() {
    let dir = Dir::new("off");
    let accept = Accept::new(settings(&dir, false)).unwrap();
    let token = mint(&dir, alice(), "gw-b", JoinRole::Reader, MINUTE);
    assert!(!accept.check(token.secret(), PEER));
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    assert_eq!(entries[0]["op"], "accept-auto-join");
    assert_eq!(entries[0]["on"], false);
    let refused = entries.last().unwrap();
    assert_eq!(refused["op"], "join");
    assert_eq!(refused["result"], "refused");
    assert!(refused["reason"].as_str().unwrap().contains("auto-join"));
    assert_eq!(refused["address"], "192.0.2.7");
}

fn fleet_options(accept: &Arc<Accept>) -> Options {
    Options {
        extensions: Some(Negotiation {
            capabilities: vec![chisel_core::identities::CAPABILITY],
            domain: Some(DOMAIN.into()),
        }),
        fleet_joins: Some(accept.clone()),
        ..Options::default()
    }
}

/// §14.3 over a session: the node signs in as the reserved user with the secret and sends one
/// `fleet-join@D`; the token is consumed, the node's key is pinned, and a second session with
/// the same secret is refused at sign-in and audited. The secret is never in the audit.
#[tokio::test]
async fn a_token_joins_once_over_a_session() {
    let dir = Dir::new("session");
    let accept = Arc::new(Accept::new(settings(&dir, true)).unwrap());
    let token = mint(&dir, alice(), "gw-b", JoinRole::Operator, MINUTE);

    let (mut handle, _stop) = connect_ssh(fleet_options(&accept)).await;
    let auth = handle
        .authenticate_password(JOIN_USER, token.secret())
        .await
        .unwrap();
    assert!(auth.success());
    let name = format!("fleet-join@{DOMAIN}");
    let answer = match handle
        .global_request(&name, &request("gw-b"))
        .await
        .unwrap()
    {
        GlobalRequestReply::Success(payload) => serde_json::from_slice::<Value>(&payload).unwrap(),
        other => panic!("join refused: {other:?}"),
    };
    assert_eq!(
        answer,
        json!({"fleet": "home", "node": "gw-b", "state": "joined"})
    );
    let nodes = Tokens::new(dir.path("tokens.json")).nodes().unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].key, phone().fingerprint);

    let (mut again, _stop) = connect_ssh(fleet_options(&accept)).await;
    let auth = again
        .authenticate_password(JOIN_USER, token.secret())
        .await
        .unwrap();
    assert!(!auth.success());

    let text = std::fs::read_to_string(dir.path("fleet-join-audit.jsonl")).unwrap();
    assert!(!text.contains(token.secret()), "{text}");
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    let joined = entries.iter().find(|e| e["result"] == "ok").unwrap();
    assert_eq!(joined["op"], "join");
    assert_eq!(joined["credential"], "token");
    assert_eq!(joined["token"], token.id());
    assert_eq!(joined["node"], "gw-b");
    assert_eq!(joined["key"], phone().fingerprint);
    let reused = entries.last().unwrap();
    assert_eq!(reused["result"], "refused");
    assert_eq!(reused["code"], "used");
    assert_eq!(reused["token"], token.id());
}

/// §14.2: `--fleet-join-from`, `--fleet-join-credentials` and the per-source rate limit
/// bound who may even try.
#[test]
fn source_credentials_and_rate_bound_the_attempts() {
    let dir = Dir::new("bounds");
    let mut narrow = settings(&dir, true);
    narrow.join_from = vec!["10.0.0.0/8".parse().unwrap()];
    let accept = Accept::new(narrow).unwrap();
    let token = mint(&dir, alice(), "gw-b", JoinRole::Reader, MINUTE);
    assert!(!accept.check(token.secret(), PEER));
    assert!(accept.check(token.secret(), "10.1.2.3:4000"));
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    assert!(entries.iter().any(|e| e["code"] == "join-from"));

    let mut certs = settings(&dir, true);
    certs.credentials = Credentials::parse(&["cert".to_owned()]).unwrap();
    let accept = Accept::new(certs).unwrap();
    assert!(!accept.check(token.secret(), PEER));
    assert!(Credentials::parse(&["password".to_owned()]).is_err());

    let accept = Accept::new(settings(&dir, true)).unwrap();
    for _ in 0..ATTEMPTS_PER_MINUTE {
        assert!(!accept.check("a wrong guess", PEER));
    }
    assert!(!accept.check(token.secret(), PEER), "over the rate");
    assert!(
        accept.check(token.secret(), "198.51.100.1:1"),
        "another source"
    );
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    assert!(entries.iter().any(|e| e["code"] == "rate-limited"));
}

/// §14.2: `--fleet-max-nodes` caps the joins, `--fleet-join-confirm` holds a node as pending,
/// and a request for another node than the token's is refused without spending it.
#[test]
fn max_nodes_confirm_and_the_bound_name() {
    let dir = Dir::new("max");
    let mut rules = settings(&dir, true);
    rules.max_nodes = Some(1);
    rules.confirm = true;
    let accept = Accept::new(rules).unwrap();
    let a = mint(&dir, alice(), "gw-a", JoinRole::Reader, MINUTE);
    let b = mint(&dir, alice(), "gw-b", JoinRole::Reader, MINUTE);
    assert!(accept.redeem(a.secret(), &request("gw-x"), PEER).is_err());
    let answer: Value =
        serde_json::from_slice(&accept.redeem(a.secret(), &request("gw-a"), PEER).unwrap())
            .unwrap();
    assert_eq!(answer["state"], "pending");
    let full = accept
        .redeem(b.secret(), &request("gw-b"), PEER)
        .unwrap_err();
    assert!(full.contains("most nodes"), "{full}");
    let bad = accept
        .redeem(b.secret(), b"{\"fleet\":\"home\"}", PEER)
        .unwrap_err();
    assert!(bad.contains("invalid"), "{bad}");
    let hidden = json!({"fleet": "home", "node": "gw-b", "key": "ssh-ed25519 \u{202e}AAAA"});
    assert!(
        accept
            .redeem(b.secret(), hidden.to_string().as_bytes(), PEER)
            .is_err()
    );
}

/// The node: its identities, limits, audit and hub, with `--fleet-join home` and the anchor
/// `anchor` in `--fleet-trust`.
struct Node {
    dir: Dir,
    identities: File,
    limits: File,
    ids: Arc<Identities>,
    hub: Arc<Hub>,
}

fn node(tag: &str, anchor: &TestKey, limits: &Value) -> Node {
    node_with(tag, anchor, limits, None)
}

/// [`node`], with the node's own `--fleet-krl` at `krl` in its directory, if given.
fn node_with(tag: &str, anchor: &TestKey, limits: &Value, krl: Option<&str>) -> Node {
    let dir = Dir::new(&format!("node-{tag}"));
    let identities = File::new(
        &format!("fleet-join-{tag}"),
        &json!({"ci": {"keys": [&ci().line]}}),
    );
    let limits = File::new(&format!("fleet-join-{tag}-limits"), limits);
    std::fs::write(dir.path("anchor.pub"), &anchor.line).unwrap();
    let store = dir.path("fleet.d");
    let source = JoinedSource {
        file: format!("{store}/{JOINED_FILE}"),
        fleet: Some("home".into()),
        trust: Some(dir.path("anchor.pub")),
        krl: krl.map(|name| dir.path(name)),
    };
    let ids = Arc::new(
        Identities::load_joined(
            identities.path(),
            Arc::default(),
            crate::log::stderr(),
            30,
            source,
        )
        .unwrap(),
    );
    let settings = Settings {
        node: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
        name: "gw-b".into(),
        audit: dir.path("admin-audit.jsonl"),
        domain: DOMAIN.into(),
        limits: Some(limits.path().to_owned()),
        store,
        freeze: None,
        fetch: None,
        log: crate::log::stderr(),
    };
    let hub = Arc::new(Hub::new(settings, ids.clone()).unwrap());
    Node {
        dir,
        identities,
        limits,
        ids,
        hub,
    }
}

impl Node {
    fn join(&self) -> NodeJoin {
        NodeJoin {
            fleet: "home".into(),
            trust: self.dir.path("anchor.pub"),
            store: self.dir.path("fleet.d"),
            limits: Some(self.limits.path().to_owned()),
            max_grant_days: 30,
            audit: self.dir.path("admin-audit.jsonl"),
            identities: self.identities.path().to_owned(),
            host_key: phone().line.clone(),
            cert: String::new(),
            url: String::new(),
            domain: String::new(),
        }
    }

    fn joined_file(&self) -> String {
        format!("{}/{JOINED_FILE}", self.dir.path("fleet.d"))
    }

    fn audit(&self) -> Vec<Value> {
        audit(&self.dir.path("admin-audit.jsonl"))
    }

    /// What the admin signing in with the anchor key may do now.
    fn grant(&self, key: &TestKey) -> Result<chisel_core::admin::AdminGrant, &'static str> {
        let name = self.ids.find(key.public()).map(|p| p.name);
        self.hub.grant(Some(&Principal {
            name: name.unwrap_or_default(),
            fingerprint: key.fingerprint.clone(),
        }))
    }
}

/// Enrol `node` with `token`, the dial handing the request to `accept` from [`PEER`]; whether
/// the dial was made.
async fn enrol(node: &Node, accept: &Accept, token: &Token) -> (Result<Joined, String>, bool) {
    let dialled = AtomicBool::new(false);
    let result = node
        .join()
        .enrol(&token.encode(), |dial: Dial| {
            dialled.store(true, Ordering::Release);
            let out = if accept.check(dial.secret(), PEER) {
                accept.redeem(dial.secret(), &dial.payload, PEER)
            } else {
                Err("refused at sign-in".into())
            };
            assert_eq!(dial.url, token.url);
            // The client pins Go's padded base64; the token names the fleet file's form.
            let pin = token.fingerprint.trim_start_matches("SHA256:");
            assert_eq!(
                dial.fingerprint,
                format!("{pin}{}", "=".repeat((4 - pin.len() % 4) % 4))
            );
            async move { out }
        })
        .await;
    (result, dialled.load(Ordering::Acquire))
}

/// §14.6, an unused token: the node joins, and gets no more than its own settings allow: a
/// grant for the anchor's key alone, `join_role` (reader by default) whatever the token asks,
/// the default scopes, at most `join_max_days`. The grant file is private, the join audited
/// with the token's id and never its secret, and the identity logs in by the anchor key.
#[tokio::test]
async fn an_unused_token_enrols_the_node_within_its_limits() {
    let admin = Dir::new("admin-unused");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node("unused", alice(), &json!({}));
    let token = mint(&admin, alice(), "gw-b", JoinRole::Operator, MINUTE);
    let (joined, dialled) = enrol(&node, &accept, &token).await;
    let joined = joined.unwrap();
    assert!(dialled);
    assert_eq!(joined.role, JoinRole::Reader);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(node.joined_file())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    node.ids.reload().unwrap();
    let grant = node.grant(alice()).unwrap();
    assert_eq!(grant.role.as_deref(), Some("reader"));
    assert_eq!(
        grant.scopes,
        ["identities.mappings", "identities.vpn", "policy"]
    );
    assert_eq!(grant.signers, [alice().fingerprint.clone()]);
    let longest = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(7 * 24 + 1);
    assert!(grant.not_after.unwrap() < longest);
    assert!(node.grant(ci()).is_err(), "a join adds no second admin");

    let entry = node
        .audit()
        .into_iter()
        .find(|e| e["op"] == "join")
        .unwrap();
    assert_eq!(entry["result"], "ok");
    assert_eq!(entry["fleet"], "home");
    assert_eq!(entry["anchor"], alice().fingerprint);
    assert_eq!(entry["credential"], "token");
    assert_eq!(entry["token"], token.id());
    assert_eq!(entry["role"], "reader");
    assert_eq!(entry["source"], "join");
    let text = std::fs::read_to_string(node.dir.path("admin-audit.jsonl")).unwrap();
    assert!(!text.contains(token.secret()));
    let file = std::fs::read_to_string(node.joined_file()).unwrap();
    assert!(!file.contains(token.secret()));

    // A restart with the same token file does not dial again.
    let (again, dialled) = enrol(&node, &accept, &token).await;
    assert_eq!(again.unwrap(), joined);
    assert!(!dialled);
}

/// §14.6, a used or expired token: nothing. A second node with a used token is refused and
/// both sides audit it; an expired one is refused before anything is sent.
#[tokio::test]
async fn a_used_or_expired_token_gives_nothing() {
    let admin = Dir::new("admin-used");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let first = node("used-a", alice(), &json!({}));
    let second = node("used-b", alice(), &json!({}));
    let token = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    enrol(&first, &accept, &token).await.0.unwrap();
    let (refused, _) = enrol(&second, &accept, &token).await;
    assert!(refused.is_err());
    assert!(!std::path::Path::new(&second.joined_file()).exists());
    second.ids.reload().unwrap();
    assert!(second.grant(alice()).is_err());
    let entry = second
        .audit()
        .into_iter()
        .find(|e| e["op"] == "join")
        .unwrap();
    assert_eq!(entry["result"], "refused");
    let admin_side = audit(&admin.path("fleet-join-audit.jsonl"));
    assert_eq!(admin_side.last().unwrap()["code"], "used");

    let expired = expired("gw-c");
    let late = node("expired", alice(), &json!({}));
    let (refused, dialled) = enrol(&late, &accept, &expired).await;
    assert!(refused.unwrap_err().contains("expired"));
    assert!(!dialled);
    let entry = late
        .audit()
        .into_iter()
        .find(|e| e["op"] == "join")
        .unwrap();
    assert_eq!(entry["result"], "refused");
}

/// §14.6, the admin's anchor key: a token it signs is worth only what the node's own
/// settings give a join (here `join_role` and `join_max_days`), never owner; a token signed
/// by any other key is refused before anything is sent; and the grant follows the limits file
/// when the node's operator narrows it later.
#[tokio::test]
async fn a_stolen_anchor_key_is_bounded_by_the_node() {
    let admin = Dir::new("admin-stolen");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node(
        "stolen",
        alice(),
        &json!({"join_role": "operator", "join_max_days": 2, "scopes": ["policy"]}),
    );
    let stranger = mint(&admin, ci(), "gw-b", JoinRole::Operator, MINUTE);
    let (refused, dialled) = enrol(&node, &accept, &stranger).await;
    assert!(refused.unwrap_err().contains("anchor"));
    assert!(!dialled);

    let stolen = mint(&admin, alice(), "gw-b", JoinRole::Operator, MINUTE);
    enrol(&node, &accept, &stolen).await.0.unwrap();
    node.ids.reload().unwrap();
    let grant = node.grant(alice()).unwrap();
    assert_eq!(grant.role.as_deref(), Some("operator"));
    assert_eq!(grant.scopes, ["policy"]);
    let two_days = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2 * 24 + 1);
    assert!(grant.not_after.unwrap() < two_days);

    // The node's operator lowers what a join may be: the grant made before follows.
    node.limits
        .rewrite(r#"{"join_role": "reader", "scopes": ["policy"], "approvals": 2}"#);
    node.hub.reload_limits().unwrap();
    let grant = node.grant(alice()).unwrap();
    assert_eq!(grant.role.as_deref(), Some("reader"));
    assert_eq!(grant.approvals, 2);
}

/// §14.5: the joined grant is dropped when `--fleet-join` is removed; it is not loaded when
/// the anchor changes or a local identity has its name; it never stops the node's own file
/// loading.
#[tokio::test]
async fn the_joined_grant_goes_with_the_nodes_consent() {
    let admin = Dir::new("admin-drop");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node("drop", alice(), &json!({}));
    let token = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    enrol(&node, &accept, &token).await.0.unwrap();
    node.ids.reload().unwrap();
    assert!(node.grant(alice()).is_ok());

    // A new anchor: the old grant is not loaded.
    std::fs::write(node.dir.path("anchor.pub"), &ci().line).unwrap();
    node.ids.reload().unwrap();
    assert!(node.grant(alice()).is_err());
    std::fs::write(node.dir.path("anchor.pub"), &alice().line).unwrap();
    node.ids.reload().unwrap();
    assert!(node.grant(alice()).is_ok());

    // A local identity named like the joined one wins, and the file still loads.
    node.identities.rewrite(
        &json!({"ci": {"keys": [&ci().line]}, "fleet-home": {"keys": [&phone().line]}}).to_string(),
    );
    node.ids.reload().unwrap();
    assert!(node.grant(alice()).is_err());
    node.identities
        .rewrite(&json!({"ci": {"keys": [&ci().line]}}).to_string());

    // Without --fleet-join the file is dropped.
    let gone = JoinedSource {
        file: node.joined_file(),
        fleet: None,
        trust: None,
        krl: None,
    };
    let ids = Identities::load_joined(
        node.identities.path(),
        Arc::default(),
        crate::log::stderr(),
        30,
        gone,
    )
    .unwrap();
    assert!(ids.find(alice().public()).is_none());
    assert!(!std::path::Path::new(&node.joined_file()).exists());
}

/// A joined node restarts with its grant whatever became of the token still in its unit: an
/// expired one or a used one is not checked at all while a valid joined file for the fleet is
/// there, and nothing is dialled.
#[tokio::test]
async fn a_joined_node_restarts_whatever_its_token() {
    let admin = Dir::new("admin-restart");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node("restart", alice(), &json!({}));
    let token = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    let joined = enrol(&node, &accept, &token).await.0.unwrap();
    let expired = expired("gw-b");
    for stale in [&expired, &token] {
        let (again, dialled) = enrol(&node, &accept, stale).await;
        assert_eq!(again.unwrap(), joined);
        assert!(!dialled, "a joined node sends no token");
    }
    // A joined file for another anchor is no grant: the token is checked again.
    std::fs::write(node.dir.path("anchor.pub"), &phone().line).unwrap();
    let (refused, dialled) = enrol(&node, &accept, &expired).await;
    assert!(refused.is_err());
    assert!(!dialled);
}

/// A local identity already named `fleet-<fleet>` would shadow the joined grant for good, so
/// the join fails loudly, before anything is sent.
#[tokio::test]
async fn a_local_identity_of_the_joined_name_fails_the_join_loudly() {
    let admin = Dir::new("admin-shadow");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node("shadow", alice(), &json!({}));
    node.identities.rewrite(
        &json!({"ci": {"keys": [&ci().line]}, "fleet-home": {"keys": [&phone().line]}}).to_string(),
    );
    let token = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    let (refused, dialled) = enrol(&node, &accept, &token).await;
    let error = refused.unwrap_err();
    assert!(error.contains("fleet-home"), "{error}");
    assert!(!dialled);
    assert!(
        accept.tokens.check(token.secret(), now()).is_ok(),
        "the token is not spent"
    );
}

/// The rate limit comes before the token store is read: once a source is over it, a sign-in
/// is refused as this side's even when an invite might have matched.
#[test]
fn sign_ins_are_rate_limited_before_the_store_is_read() {
    let dir = Dir::new("sign-in");
    let accept = Accept::new(settings(&dir, true)).unwrap();
    for _ in 0..ATTEMPTS_PER_MINUTE {
        assert_eq!(accept.sign_in("an invite's secret", PEER, true), None);
    }
    std::fs::write(dir.path("tokens.json"), "not json").unwrap();
    assert_eq!(
        accept.sign_in("an invite's secret", PEER, true),
        Some(false)
    );
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    assert_eq!(entries.last().unwrap()["code"], "rate-limited");
    let token = {
        std::fs::remove_file(dir.path("tokens.json")).unwrap();
        mint(&dir, alice(), "gw-b", JoinRole::Reader, MINUTE)
    };
    assert_eq!(
        accept.sign_in(token.secret(), "198.51.100.1:1", true),
        Some(true)
    );
    assert_eq!(
        accept.sign_in(token.secret(), "198.51.100.2:1", false),
        Some(true),
        "without invites every sign-in is this side's"
    );
}

/// IPv6 sources are counted by /64, and a full table evicts its oldest source rather than
/// locking every new one out.
#[test]
fn the_rate_limit_counts_ipv6_by_64_and_evicts_the_oldest() {
    let dir = Dir::new("v6");
    let accept = Accept::new(settings(&dir, true)).unwrap();
    for i in 0..ATTEMPTS_PER_MINUTE {
        assert!(accept.within_rate(&format!("[2001:db8::{:x}]:1", i + 1)));
    }
    assert!(!accept.within_rate("[2001:db8::ffff]:1"), "the same /64");
    assert!(accept.within_rate("[2001:db8:0:1::1]:1"), "another /64");

    let accept = Accept::new(settings(&dir, true)).unwrap();
    for i in 0..MAX_SOURCES {
        let peer = format!("10.{}.{}.{}:1", i >> 16, (i >> 8) & 255, i & 255);
        assert!(accept.within_rate(&peer));
    }
    assert!(
        accept.within_rate("198.51.100.9:1"),
        "a new source still gets in"
    );
}

/// An IPv4 client reaching a server listening on `[::]` arrives IPv4-mapped
/// (`::ffff:a.b.c.d`): it is counted by its own IPv4 address, never in one /64 with every other
/// IPv4 client.
#[test]
fn ipv4_mapped_peers_are_counted_by_their_ipv4_address() {
    let dir = Dir::new("mapped");
    let accept = Accept::new(settings(&dir, true)).unwrap();
    for _ in 0..ATTEMPTS_PER_MINUTE {
        assert!(accept.within_rate("[::ffff:192.0.2.1]:1"));
    }
    assert!(
        !accept.within_rate("[::ffff:192.0.2.1]:2"),
        "the same client"
    );
    assert!(
        !accept.within_rate("192.0.2.1:3"),
        "the same client, unmapped"
    );
    assert!(
        accept.within_rate("[::ffff:192.0.2.2]:1"),
        "another IPv4 client"
    );
}

/// A joined grant the node's limits have since cut short (`join_max_days` lowered below its
/// age) is no longer a reason to skip the token: a fresh token is read and sent.
#[tokio::test]
async fn a_grant_the_limits_have_ended_reads_a_fresh_token() {
    let admin = Dir::new("admin-clamped");
    let accept = Accept::new(settings(&admin, true)).unwrap();
    let node = node("clamped", alice(), &json!({}));
    let first = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    enrol(&node, &accept, &first).await.0.unwrap();
    // Two days old, with the default seven-day grant still running...
    let mut joined: Value =
        serde_json::from_str(&std::fs::read_to_string(node.joined_file()).unwrap()).unwrap();
    let two_days_ago = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(48);
    joined["joined"] = two_days_ago.to_string().into();
    std::fs::write(node.joined_file(), joined.to_string()).unwrap();
    let (kept, dialled) = enrol(&node, &accept, &first).await;
    assert!(
        kept.is_ok() && !dialled,
        "still alive under the default limits"
    );
    // ...until the operator allows joins only one day.
    node.limits
        .rewrite(&json!({"join_max_days": 1}).to_string());
    let fresh = mint(&admin, alice(), "gw-b", JoinRole::Reader, MINUTE);
    let (renewed, dialled) = enrol(&node, &accept, &fresh).await;
    assert!(dialled, "the ended grant does not hold the token back");
    assert_eq!(renewed.unwrap().token, fresh.id());
}

mod cert;
