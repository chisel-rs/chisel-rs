//! `ctx.close_session(reason)` (decision 0016 §6.7, crs-cbd2): an extension closes a session it
//! agreed, for a grant that changed or vanished; the core audits it and refuses it once the
//! extension's part in the session is over.
#![cfg(feature = "ext")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use chisel_core::ext::{RefusalCode, SessionCtx, SessionFacts};
use chisel_ext_example::Example;
use chisel_server::Server;
use common::{agreed, audit_lines, eventually, serve_watched};
use serde_json::{Value, json};

/// A started server running `Example` with `settings`, auditing to `audit`.
async fn serve(settings: Value, audit: &str) -> (Server, Arc<Example>) {
    serve_watched(settings, |c| c.audit = audit.into()).await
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
    let lines = audit_lines(audit.path());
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
        !audit_lines(audit.path())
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

/// While the session has not yet agreed the extension (inside `accept`), the context cannot
/// close it: the authority comes with the agreement.
#[tokio::test]
async fn close_session_is_refused_before_the_session_agreed_the_extension() {
    let audit = chisel_test_keys::TempFile::new("close-session-pending-audit.jsonl", "");
    let (server, example) = serve(json!({"close_in_accept": true}), audit.path()).await;
    let handle = agreed(&server).await;
    assert_eq!(
        example.closed_in_accept(),
        Some(Err(RefusalCode::Unavailable))
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!handle.is_closed(), "the session goes on");
    assert!(
        !audit_lines(audit.path())
            .iter()
            .any(|l| l["op"] == "close-session")
    );
    server.close();
}

/// After the session ended on its own, a kept context closes nothing and audits nothing.
#[tokio::test]
async fn close_session_is_refused_after_the_session_ended() {
    let audit = chisel_test_keys::TempFile::new("close-session-ended-audit.jsonl", "");
    let (server, example) = serve(json!({}), audit.path()).await;
    let handle = agreed(&server).await;
    let ctx = example.session().unwrap();
    drop(handle);
    eventually("session_closed", || example.closed() == 1).await;
    let refusal = ctx.close_session("too late").expect_err("refused");
    assert_eq!(refusal.code(), RefusalCode::Unavailable);
    assert!(
        !audit_lines(audit.path())
            .iter()
            .any(|l| l["op"] == "close-session")
    );
    server.close();
}

/// A second call before the session is gone succeeds and closes nothing more: the session
/// closes once, with the first reason.
#[tokio::test]
async fn close_session_twice_closes_the_session_once() {
    let audit = chisel_test_keys::TempFile::new("close-session-twice-audit.jsonl", "");
    let (server, example) = serve(json!({}), audit.path()).await;
    let handle = agreed(&server).await;
    let ctx = example.session().unwrap();
    ctx.close_session("first").expect("closes");
    ctx.close_session("second").expect("already closing");
    eventually("the session closes", || handle.is_closed()).await;
    eventually("session_closed", || example.closed() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(example.closed(), 1);
    let reasons: Vec<Value> = audit_lines(audit.path())
        .into_iter()
        .filter(|l| l["op"] == "close-session")
        .map(|l| l["reason"].clone())
        .collect();
    assert_eq!(reasons.first(), Some(&json!("first")), "{reasons:?}");
    server.close();
}
