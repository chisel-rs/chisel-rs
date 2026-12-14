//! The extension audit end to end (decision 0016 §7, open question 3; crs-h5u7): the example
//! audits each echo, and the server writes it to the one audit file with the identity the
//! server knows, not one the extension names.
#![cfg(feature = "ext")]

mod common;

use std::sync::Arc;

use chisel_server::{Config, Server};
use common::{Client, DOMAIN, dial, start};
use russh::client;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh::server::GlobalRequestReply;
use serde_json::{Value, json};

/// An identities file naming `key` as alice, and a path for the audit file.
struct Files {
    identities: chisel_test_keys::TempFile,
    audit: chisel_test_keys::TempFile,
}

impl Files {
    fn new(tag: &str, key: &PrivateKey) -> Files {
        let line = key.public_key().to_openssh().unwrap();
        let identities = json!({"alice": {"keys": [line]}}).to_string();
        Files {
            identities: chisel_test_keys::TempFile::new(&format!("{tag}-ids.json"), &identities),
            audit: chisel_test_keys::TempFile::new(&format!("{tag}-audit.jsonl"), ""),
        }
    }

    fn lines(&self) -> Vec<Value> {
        common::audit_lines(self.audit.path())
    }
}

fn config(files: &Files) -> Config {
    let mut config = Config::default();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identities = files.identities.path().into();
    chisel_ext_example::register(&mut config);
    config.enabled_extensions = vec!["example".into()];
    config
}

/// A configured session of alice's, with the example agreed.
async fn session(server: &Server, key: &PrivateKey) -> client::Handle<Client> {
    let mut handle = dial(server).await;
    let key = PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None);
    assert!(
        handle
            .authenticate_publickey("alice", key)
            .await
            .unwrap()
            .success()
    );
    let config = json!({"Version": "v", "Remotes": null,
        "ChiselRsExtensions": {"V": 1, "Offer": {"identity": [1], "example": [2]}}});
    let reply = handle
        .global_request("config", config.to_string().as_bytes())
        .await
        .unwrap();
    assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
    handle
}

async fn echo(handle: &client::Handle<Client>, payload: &[u8]) {
    let reply = handle
        .global_request(&format!("example-echo@{DOMAIN}"), payload)
        .await
        .unwrap();
    assert!(matches!(reply, GlobalRequestReply::Success(_)), "{reply:?}");
}

#[tokio::test]
async fn an_audit_line_names_the_identity_and_key_the_server_knows() {
    let key = chisel_test_keys::ed25519();
    let files = Files::new("audit-who", &key);
    let mut config = config(&files);
    config.audit = files.audit.path().into();
    let server = start(config).await;
    echo(&session(&server, &key).await, b"hello").await;
    let lines = files.lines();
    let line = &lines[0];
    assert_eq!(line["identity"], "alice");
    assert_eq!(
        line["fingerprint"],
        key.public_key().fingerprint(HashAlg::Sha256).to_string()
    );
    assert_eq!(
        (&line["ext"], &line["op"], &line["result"], &line["reason"]),
        (
            &json!("example"),
            &json!("echo"),
            &json!("ok"),
            &json!("5 bytes")
        )
    );
    assert!(line["session"].is_u64() && line["time"].is_string());
    server.close();
}

/// 0013 §10's rule: the same event again within a minute is counted, not written; the file
/// stays open across a reload.
#[tokio::test]
async fn a_repeat_is_not_written_and_the_file_survives_a_reload() {
    let key = chisel_test_keys::ed25519();
    let files = Files::new("audit-repeat", &key);
    let mut config = config(&files);
    config.audit = files.audit.path().into();
    let (loads, mut loaded) = tokio::sync::mpsc::unbounded_channel();
    config.log = Some(chisel_core::log::LogSink::new(move |r| {
        if r.line().contains(" identities, ") {
            let _ = loads.send(());
        }
    }));
    let server = start(config).await;
    loaded.recv().await.expect("the first load");
    let handle = session(&server, &key).await;
    echo(&handle, b"one").await;
    echo(&handle, b"two").await;
    assert_eq!(files.lines().len(), 1);
    // A second identity: the watched file reloads.
    let both = json!({
        "alice": {"keys": [key.public_key().to_openssh().unwrap()]},
        "bob": {"keys": [chisel_test_keys::ed25519().public_key().to_openssh().unwrap()]},
    });
    std::fs::write(files.identities.path(), both.to_string()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), loaded.recv())
        .await
        .expect("reloads");
    echo(&handle, b"longer").await;
    assert_eq!(files.lines().len(), 2);
    server.close();
}

/// The `--mappings-audit` setting is an alias of `audit` (Q3): extensions write there too.
#[tokio::test]
async fn the_mappings_audit_setting_is_the_same_file() {
    let key = chisel_test_keys::ed25519();
    let files = Files::new("audit-alias", &key);
    let mut config = config(&files);
    config.mappings_audit = files.audit.path().into();
    let server = start(config).await;
    echo(&session(&server, &key).await, b"x").await;
    assert_eq!(files.lines().len(), 1);
    server.close();
}

#[tokio::test]
async fn two_different_audit_files_refuse_the_start() {
    let key = chisel_test_keys::ed25519();
    let files = Files::new("audit-two", &key);
    let mut config = config(&files);
    config.audit = files.audit.path().into();
    config.mappings_audit = files.identities.path().into();
    let Err(err) = Server::new(config) else {
        panic!("refused");
    };
    let err = err.to_string();
    assert!(err.contains("audit and mappings_audit"), "{err}");
}

/// Q4: what the example counts shows with the process stats. Five echoes: no other test of
/// this file does as many, and the counts are each server's own.
#[tokio::test]
async fn the_echoes_are_counted_for_the_stats() {
    let key = chisel_test_keys::ed25519();
    let files = Files::new("audit-count", &key);
    let server = start(config(&files)).await;
    let (first, second) = (session(&server, &key).await, session(&server, &key).await);
    for handle in [&first, &first, &second, &second, &second] {
        echo(handle, b"x").await;
    }
    let lines = chisel_core::signal::extension_stats();
    assert!(
        lines.contains(&"extension example: echoes=5".to_owned()),
        "{lines:?}"
    );
    server.close();
}
