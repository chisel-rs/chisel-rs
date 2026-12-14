//! An embedded extended node for the fleet admin's tests (decision 0015): its identities file
//! gives one key the identity `ops`, its audit and store sit beside that file, and the fleet
//! admin's transport signs in with the key. Included with `#[path]` by the tests that use it.

// Each test binary compiles its own copy and uses part of it.
#![allow(dead_code)]

use chisel_client::fleet::FleetAdmin;
use chisel_test_keys::{PrivateKey, TempFile};
use serde_json::{Value, json};

/// The extension domain every node and the admin agree on.
pub const DOMAIN: &str = "jlcodesource.github.io";

/// An embedded node and the identities file it reads.
pub struct Node {
    pub server: chisel_server::Server,
    pub ids: TempFile,
}

impl Node {
    /// The main listener's url.
    pub fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}",
            self.server.local_addr().unwrap().port()
        )
    }

    /// The node's own admin listener's url (`admin_listen`).
    pub fn admin_url(&self) -> String {
        let own = self.server.admin_local_addr().expect("an admin listener");
        format!("http://{own}")
    }

    /// The node's host key as the fleet file pins it: `SHA256:` and unpadded base64.
    pub fn pin(&self) -> String {
        format!("SHA256:{}", self.server.fingerprint().trim_end_matches('='))
    }

    /// The node's admin audit, one entry per line.
    pub fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(format!("{}.admin-audit.jsonl", self.ids.path()))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

/// `key`'s public half, as an identities file lists it.
pub fn public(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// A started extended node whose identities file gives `key` the identity `ops` with
/// `fields`; `tune` sets the rest of its config (`admin` and the like) before it starts.
pub async fn node(
    tag: &str,
    key: &PrivateKey,
    fields: Value,
    tune: impl FnOnce(&mut chisel_server::Config),
) -> Node {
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
    tune(&mut config);
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    Node { server, ids }
}

/// The fleet admin's transport, signing in with `key`.
pub fn transport(key: &PrivateKey) -> FleetAdmin {
    FleetAdmin::new(key.clone(), DOMAIN).expect("a valid domain")
}
