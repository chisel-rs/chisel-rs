//! Auto-join by enrolment token (decision 0015 §14, crs-rdqf.9.1), end to end: an accepting
//! server holding only token hashes, a node that checks the admin-signed token against its
//! `--fleet-trust` anchor and enrols over a real client session as `chisel-join`, and the
//! admin then reaching the joined node with the grant the node's own limits allow.

use std::time::Duration;

use chisel_client::fleet::FleetAdmin;
use chisel_core::fleet::enrol::{Claims, JoinRole, Token, Tokens};
use chisel_core::fleet::topology::{Describe, FleetFile};
use chisel_server::{Dial, NodeJoin};
use chisel_test_keys::{PrivateKey, TempFile, ed25519};
use serde_json::{Value, json};

const DOMAIN: &str = "jlcodesource.github.io";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn url(server: &chisel_server::Server) -> String {
    format!("http://127.0.0.1:{}", server.local_addr().unwrap().port())
}

fn pin(server: &chisel_server::Server) -> String {
    format!("SHA256:{}", server.fingerprint().trim_end_matches('='))
}

fn audit(path: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

struct World {
    dir: std::path::PathBuf,
    admin: PrivateKey,
    hub: chisel_server::Server,
    _hub_ids: TempFile,
}

impl World {
    async fn new(tag: &str) -> World {
        let dir =
            std::env::temp_dir().join(format!("chisel-fleet-join-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hub_ids = TempFile::new(&format!("join-{tag}-hub.json"), "{}");
        let mut config = chisel_server::Config::default();
        config.key_seed = format!("fleet-join-hub-{tag}");
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = hub_ids.path().to_owned();
        config.fleet_tokens = dir.join("tokens.json").to_str().unwrap().into();
        config.fleet_accept_auto_join = true;
        let hub = chisel_server::Server::new(config).unwrap();
        hub.start("127.0.0.1", "0").await.unwrap();
        World {
            dir,
            admin: ed25519(),
            hub,
            _hub_ids: hub_ids,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    /// What `chisel admin token create` does: a store entry, then the signed token.
    fn token(&self, node: &str) -> String {
        let made = Tokens::new(self.path("tokens.json"))
            .create(
                "home",
                node,
                JoinRole::Reader,
                Duration::from_secs(900),
                now(),
            )
            .unwrap();
        let claims = Claims {
            url: url(&self.hub),
            fingerprint: pin(&self.hub),
            domain: DOMAIN.into(),
            fleet: "home".into(),
            node: node.into(),
            role: JoinRole::Reader,
            expires: made.expires,
        };
        Token::mint(&self.admin, claims, made.secret.clone())
            .unwrap()
            .encode()
    }

    /// A node's config: extended, its admin API on, consenting to join fleet `home` with the
    /// admin's key as its anchor.
    fn node_config(&self, node: &str) -> chisel_server::Config {
        let anchor = self.path("anchor.pub");
        std::fs::write(&anchor, self.admin.public_key().to_openssh().unwrap()).unwrap();
        let ids = self.path(&format!("{node}-identities.json"));
        std::fs::write(&ids, "{}").unwrap();
        let mut config = chisel_server::Config::default();
        config.key_seed = format!("fleet-join-node-{node}");
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = ids;
        config.admin = true;
        config.admin_name = node.into();
        config.admin_store = self.path(&format!("{node}.d"));
        config.fleet_join = "home".into();
        config.fleet_trust = anchor;
        config
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.hub.close();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What the CLI does with a `Dial`: a client that pins the accepting node and signs in as
/// `chisel-join` with the token's secret.
async fn dial(dial: Dial) -> Result<Vec<u8>, String> {
    let mut config = chisel_client::Config::default();
    config.server = dial.url.clone();
    config.fingerprint = dial.fingerprint.clone();
    config.auth = format!("{}:{}", chisel_core::join::JOIN_USER, dial.secret());
    config.extended = true;
    config.extension_domain = dial.domain.clone();
    chisel_client::Client::new(config)
        .map_err(|e| e.to_string())?
        .join_fleet(&dial.payload)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn a_node_joins_by_token_and_the_admin_then_reaches_it() {
    let world = World::new("joins").await;
    let config = world.node_config("edge-1");
    let join = NodeJoin::from_config(&config)
        .unwrap()
        .expect("--fleet-join is set");
    let joined = join.enrol(&world.token("edge-1"), dial).await.unwrap();
    assert_eq!(
        (joined.fleet.as_str(), joined.node.as_str()),
        ("home", "edge-1")
    );
    assert_eq!(joined.role.as_str(), "reader");

    let node = chisel_server::Server::new(config).unwrap();
    node.start("127.0.0.1", "0").await.unwrap();
    let file = FleetFile::parse(
        json!({"fleet": "home", "nodes": {"edge-1": {"url": url(&node), "fingerprint": pin(&node)}}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let admin = FleetAdmin::new(world.admin.clone(), DOMAIN).unwrap();
    let info = admin
        .describe(&file.route("edge-1").unwrap())
        .await
        .expect("the joined grant lets the admin in");
    assert_eq!(info["name"], "edge-1", "{info}");
    node.close();

    let hub_audit = audit(&format!("{}.admin-audit.jsonl", world.path("tokens.json")));
    let joins: Vec<_> = hub_audit.iter().filter(|e| e["op"] == "join").collect();
    assert_eq!(joins.len(), 1, "{hub_audit:?}");
    assert_eq!(joins[0]["result"], "ok");
    assert!(joins[0]["token"].as_str().unwrap().starts_with("sha256:"));
}

#[tokio::test]
async fn a_used_token_is_refused_to_a_second_node_and_audited() {
    let world = World::new("used").await;
    let token = world.token("edge-1");
    let first = NodeJoin::from_config(&world.node_config("edge-1"))
        .unwrap()
        .unwrap();
    first.enrol(&token, dial).await.unwrap();
    let second = NodeJoin::from_config(&world.node_config("edge-1b"))
        .unwrap()
        .unwrap();
    let error = second.enrol(&token, dial).await.unwrap_err();
    assert!(
        !error.contains(&Token::parse(&token).unwrap().secret().to_owned()),
        "{error}"
    );
    assert!(
        !std::path::Path::new(&second.joined_file()).exists(),
        "a refused join writes no grant"
    );
    let hub_audit = audit(&format!("{}.admin-audit.jsonl", world.path("tokens.json")));
    let refused: Vec<_> = hub_audit
        .iter()
        .filter(|e| e["op"] == "join" && e["result"] == "refused")
        .collect();
    assert_eq!(refused.len(), 1, "{hub_audit:?}");
    assert_eq!(refused[0]["code"], "used");
    let text = std::fs::read_to_string(format!("{}.admin-audit.jsonl", world.path("tokens.json")))
        .unwrap();
    assert!(
        !text.contains(Token::parse(&token).unwrap().secret()),
        "no secret is audited"
    );
}

/// A certificate for `subject`, by `ca`, a host certificate naming `principal`, valid from a
/// minute ago for a day.
fn host_certificate(ca: &PrivateKey, subject: &russh::keys::PublicKey, principal: &str) -> String {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    let start = now() - 60;
    let mut builder =
        Builder::new([3u8; 16], subject.key_data().clone(), start, start + 86_400).unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .serial(3)
        .unwrap();
    builder.key_id("e2e").unwrap();
    builder.valid_principal(principal).unwrap();
    builder.sign(ca).unwrap().to_openssh().unwrap()
}

/// The host public key of a server started from `seed`.
fn host_key(seed: &str) -> russh::keys::PublicKey {
    chisel_core::keys::PrivateKey::from_seed(seed.as_bytes())
        .host_key()
        .ssh_key()
        .public_key()
        .clone()
}

/// An accepting server that takes certificates from `ca`, presenting its own host certificate
/// from `presented_by`; and a node of fleet `home` anchoring `ca`, with its certificate.
struct CertWorld {
    dir: std::path::PathBuf,
    ca: PrivateKey,
    hub: chisel_server::Server,
    _hub_ids: TempFile,
}

impl CertWorld {
    async fn new(tag: &str, presented_by: Option<&PrivateKey>) -> CertWorld {
        let dir =
            std::env::temp_dir().join(format!("chisel-fleet-cert-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = ed25519();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let seed = format!("fleet-cert-hub-{tag}");
        std::fs::write(path("ca.pub"), ca.public_key().to_openssh().unwrap()).unwrap();
        std::fs::write(
            path("host-cert.pub"),
            host_certificate(presented_by.unwrap_or(&ca), &host_key(&seed), "home"),
        )
        .unwrap();
        let hub_ids = TempFile::new(&format!("cert-{tag}-hub.json"), "{}");
        let mut config = chisel_server::Config::default();
        config.key_seed = seed;
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = hub_ids.path().to_owned();
        config.fleet_tokens = path("tokens.json");
        config.fleet_accept_auto_join = true;
        config.fleet_join_credentials = vec!["cert".into()];
        config.fleet_join_ca = path("ca.pub");
        config.fleet_join_host_cert = path("host-cert.pub");
        let hub = chisel_server::Server::new(config).unwrap();
        hub.start("127.0.0.1", "0").await.unwrap();
        CertWorld {
            dir,
            ca,
            hub,
            _hub_ids: hub_ids,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    fn node_config(&self, node: &str) -> chisel_server::Config {
        let seed = format!("fleet-cert-node-{node}");
        let anchor = self.path("anchor.pub");
        let ca = self.ca.public_key().to_openssh().unwrap();
        std::fs::write(&anchor, format!("cert-authority {ca}\n")).unwrap();
        let cert = self.path(&format!("{node}-cert.pub"));
        let principal = format!("home/{node}");
        std::fs::write(
            &cert,
            host_certificate(&self.ca, &host_key(&seed), &principal),
        )
        .unwrap();
        let ids = self.path(&format!("{node}-identities.json"));
        std::fs::write(&ids, "{}").unwrap();
        let mut config = chisel_server::Config::default();
        config.key_seed = seed;
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = ids;
        config.admin = true;
        config.admin_name = node.into();
        config.admin_store = self.path(&format!("{node}.d"));
        config.fleet_join = "home".into();
        config.fleet_trust = anchor;
        config.fleet_join_cert = cert;
        config.fleet_join_url = url(&self.hub);
        config
    }
}

impl Drop for CertWorld {
    fn drop(&mut self) {
        self.hub.close();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A certificate dial's answer: the reply and the host key reached.
type Answered = std::pin::Pin<Box<dyn Future<Output = Result<(Vec<u8>, String), String>>>>;

/// What the CLI does with a certificate `Dial`: a client that signs in as `chisel-join` by the
/// node's host key and its certificate, and reports the host key it reached.
fn cert_dial(config: &chisel_server::Config) -> impl FnOnce(Dial) -> Answered {
    let key = chisel_core::keys::PrivateKey::from_seed(config.key_seed.as_bytes())
        .host_key()
        .ssh_key()
        .clone();
    move |dial: Dial| {
        Box::pin(async move {
            let mut client = chisel_client::Config::default();
            client.server = dial.url.clone();
            client.extended = true;
            client.extension_domain = dial.domain.clone();
            chisel_client::Client::new(client)
                .map_err(|e| e.to_string())?
                .join_fleet_certified(&dial.payload, key, dial.certificate.as_deref().unwrap())
                .await
                .map_err(|e| e.to_string())
        })
    }
}

use std::future::Future;

/// §14.3 credential 2 end to end, with real (ECDSA) host keys: the node signs in by its host
/// certificate, the accepting server checks it and answers with its own, and the node checks
/// that against the CA and the key it reached before it writes the CA grant.
#[tokio::test]
async fn a_node_joins_by_certificate_end_to_end() {
    let world = CertWorld::new("joins", None).await;
    let config = world.node_config("edge-1");
    let join = NodeJoin::from_config(&config).unwrap().unwrap();
    let joined = join.enrol_by_certificate(cert_dial(&config)).await.unwrap();
    assert!(joined.ca);
    assert_eq!(joined.node, "edge-1");
    let hub_audit = audit(&format!("{}.admin-audit.jsonl", world.path("tokens.json")));
    let ok: Vec<_> = hub_audit
        .iter()
        .filter(|e| e["op"] == "join" && e["result"] == "ok")
        .collect();
    assert_eq!(ok.len(), 1, "{hub_audit:?}");
    assert_eq!(ok[0]["credential"], "cert");
    // The node starts with the grant.
    let node = chisel_server::Server::new(config).unwrap();
    node.close();
}

/// An accepting server whose host certificate is from another CA is not the fleet's: the node
/// joins nothing. (A chisel server so configured refuses the join itself, at sign-in, so the
/// node never reads its answer; the node's own check of an answer is the in-process test's.)
#[tokio::test]
async fn a_node_refuses_an_accepting_server_from_another_ca() {
    let impostor = ed25519();
    let world = CertWorld::new("impostor", Some(&impostor)).await;
    let config = world.node_config("edge-2");
    let join = NodeJoin::from_config(&config).unwrap().unwrap();
    let error = join
        .enrol_by_certificate(cert_dial(&config))
        .await
        .unwrap_err();
    assert!(error.contains("refused"), "{error}");
    assert!(!std::path::Path::new(&join.joined_file()).exists());
    let hub_audit = audit(&format!("{}.admin-audit.jsonl", world.path("tokens.json")));
    let refused = hub_audit.iter().find(|e| e["op"] == "join").unwrap();
    assert_eq!(refused["code"], "host-cert", "{refused}");
}
