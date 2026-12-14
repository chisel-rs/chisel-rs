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
