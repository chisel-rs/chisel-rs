//! `ctx.close_session(reason)` (decision 0016 §6.7, crs-cbd2): an extension closes a session it
//! agreed, for a grant that changed or vanished; the core audits it and refuses it once the
//! extension's part in the session is over.
#![cfg(feature = "ext")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chisel_core::ext::{RefusalCode, SessionCtx, SessionFacts};
use chisel_ext_example::Example;
use chisel_server::{Config, Server};
use common::{Client, DOMAIN, configure, connect, start};
use russh::client;
use serde_json::{Value, json};

/// A started server running `Example` with `settings`, auditing to `audit`.
async fn serve(settings: Value, audit: &str) -> (Server, Arc<Example>) {
    let example = Arc::new(Example::new());
    let mut config = Config::default();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.extensions.push(example.clone());
    config.enabled_extensions = vec!["example".into()];
    config.extension_settings.insert("example".into(), settings);
    config.audit = audit.into();
    (start(config).await, example)
}

/// A session that agreed the example; the example keeps the last one's context.
async fn agreed(server: &Server) -> client::Handle<Client> {
    let handle = connect(server).await;
    let answer = configure(&handle, json!({"example": [1]})).await;
    assert_eq!(answer["Accept"], json!({"example": 1}));
    handle
}

/// Wait up to five seconds for `done`.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn audit_lines(audit: &chisel_test_keys::TempFile) -> Vec<Value> {
    std::fs::read_to_string(audit.path())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn close_session_closes_that_session_only_and_is_audited() {
    let audit = chisel_test_keys::TempFile::new("close-session-audit.jsonl", "");
    let (server, example) = serve(json!({}), audit.path()).await;
    let other = agreed(&server).await;
    let handle = agreed(&server).await;
    let ctx = example.session().expect("the last session's context");
    ctx.close_session("grant revoked\nforged line")
        .expect("its own agreed session");
    eventually("the session closes", || handle.is_closed()).await;
    eventually("session_closed", || example.closed() == 1).await;
    assert!(!other.is_closed(), "another session carries on");
    let lines = audit_lines(&audit);
    let line = lines
        .iter()
        .find(|l| l["op"] == "close-session")
        .unwrap_or_else(|| panic!("no close-session line: {lines:?}"));
    assert_eq!(
        (&line["ext"], &line["result"], &line["session"]),
        (&json!("example"), &json!("ok"), &json!(ctx.id()))
    );
    let reason = line["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("grant revoked") && !reason.contains('\n'),
        "{reason:?}"
    );
    server.close();
}

/// Once the extension is disabled its part in the session is over: a context it kept no longer
/// has the authority to close the session.
#[tokio::test]
async fn close_session_is_refused_once_the_extensions_part_is_over() {
    let audit = chisel_test_keys::TempFile::new("close-session-over-audit.jsonl", "");
    let (server, example) = serve(json!({"keep_session": true}), audit.path()).await;
    let handle = agreed(&server).await;
    let ctx = example.session().unwrap();
    server.disable_extension("example").unwrap();
    eventually("session_closed", || example.closed() == 1).await;
    let refusal = ctx.close_session("too late").expect_err("refused");
    assert_eq!(refusal.code(), RefusalCode::Unavailable);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!handle.is_closed(), "the session it kept stays open");
    assert!(
        !audit_lines(&audit)
            .iter()
            .any(|l| l["op"] == "close-session"),
        "a refused close is not audited as one"
    );
    server.close();
}

/// A context with no session behind it (a test's, or one made before agreement) closes nothing.
#[test]
fn close_session_without_a_session_is_refused() {
    let ctx = SessionCtx::new(1, None, SessionFacts::new(None, 1));
    let refusal = ctx.close_session("no session").expect_err("refused");
    assert_eq!(refusal.code(), RefusalCode::Unavailable);
}
