//! Disable, the circuit breaker, panic containment and the grace-period abort of the extension
//! API (decision 0016 §5, §8; crs-vbmh), end to end.
#![cfg(feature = "ext")]

mod common;

use std::time::{Duration, Instant};

use chisel_server::Server;
use common::{agreed, configure, connect, echo, eventually, failed, serve_watched};
use russh::server::GlobalRequestReply;
use russh::{ChannelMsg, ChannelOpenFailure};
use serde_json::json;

const ECHO: &str = "example-echo@example.org";
const STREAM: &str = "example-stream@example.org";

async fn assert_agrees_nothing(server: &Server) {
    let handle = connect(server).await;
    let answer = configure(&handle, json!({"example": [1]})).await;
    assert_eq!(answer["Accept"], json!({}));
}

fn info(server: &Server) -> chisel_core::ext::ExtensionInfo {
    server.extensions().remove(0)
}

// --- disable (§8) ---------------------------------------------------------------------------

#[tokio::test]
async fn a_disabled_extension_is_not_agreed_by_new_sessions() {
    let (server, _) = serve_watched(json!({}), |_| {}).await;
    server.disable_extension("example").expect("disables");
    assert_agrees_nothing(&server).await;
    server.disable_extension("example").expect("twice is fine");
}

#[tokio::test]
async fn disabling_what_is_not_running_is_an_error() {
    let (server, _) = serve_watched(json!({}), |c| c.enabled_extensions.clear()).await;
    for name in ["example", "nope"] {
        let e = server.disable_extension(name).expect_err(name);
        assert!(e.to_string().contains(name), "{e}");
    }
}

#[tokio::test]
async fn disabling_closes_the_sessions_that_agreed_it_by_default() {
    let (server, example) = serve_watched(json!({}), |_| {}).await;
    let handle = agreed(&server).await;
    let other = connect(&server).await;
    configure(&other, json!({})).await;
    server.disable_extension("example").unwrap();
    eventually("the session closes", || handle.is_closed()).await;
    eventually("session_closed", || example.closed() == 1).await;
    eventually("cancelled", || example.cancelled() == 1).await;
    assert!(!other.is_closed(), "a session without it carries on");
}

#[tokio::test]
async fn an_extension_may_keep_its_sessions_when_disabled() {
    let (server, example) = serve_watched(json!({"keep_session": true}), |_| {}).await;
    let handle = agreed(&server).await;
    server.disable_extension("example").unwrap();
    eventually("session_closed", || example.closed() == 1).await;
    eventually("cancelled", || example.cancelled() == 1).await;
    assert!(failed(&echo(&handle, ECHO, b"x").await));
    match handle.channel_open_custom(STREAM, b"").await {
        // RFC 4254 §5.1: 3 is unknown channel type.
        Err(russh::Error::ChannelOpenFailure(ChannelOpenFailure::Other { code: 3, .. })) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    match echo(&handle, "ping", b"").await {
        GlobalRequestReply::Success(p) => assert_eq!(p, b"pong"),
        other => panic!("{other:?}"),
    }
    drop(handle);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(example.closed(), 1, "once per session");
}

// --- the grace period (§5) ------------------------------------------------------------------

#[tokio::test]
async fn a_channel_that_ignores_cancelled_is_dropped_after_the_grace_period() {
    let grace = Duration::from_millis(400);
    let (server, example) = serve_watched(json!({"keep_session": true}), |c| {
        c.extension_grace_period = grace;
    })
    .await;
    let handle = agreed(&server).await;
    let mut channel = handle.channel_open_custom(STREAM, b"").await.unwrap();
    let disabled = Instant::now();
    server.disable_extension("example").unwrap();
    tokio::time::sleep(grace / 4).await;
    assert_eq!(example.closed(), 0, "session_closed waits for the handler");
    while let Some(msg) = channel.wait().await {
        if matches!(msg, ChannelMsg::Close) {
            break;
        }
    }
    assert!(disabled.elapsed() >= grace, "{:?}", disabled.elapsed());
    eventually("session_closed", || example.closed() == 1).await;
}

#[tokio::test]
async fn a_session_that_ends_tells_the_extension_once() {
    let (server, example) = serve_watched(json!({}), |_| {}).await;
    let handle = agreed(&server).await;
    assert_eq!(example.closed(), 0);
    assert_eq!(info(&server).sessions(), 1);
    handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await
        .unwrap();
    eventually("session_closed", || example.closed() == 1).await;
    eventually("cancelled", || example.cancelled() == 1).await;
    assert_eq!(info(&server).sessions(), 0);
}

// --- panics and the breaker (§5) ------------------------------------------------------------

/// Make a handler panic in a fresh session, and wait for that session to be closed.
async fn panic_in_a_request(server: &Server) {
    let handle = agreed(server).await;
    let _ = handle.global_request(ECHO, b"panic").await;
    eventually("the session closes", || handle.is_closed()).await;
}

#[tokio::test]
async fn a_panicking_request_closes_its_session_and_no_other() {
    let (server, example) = serve_watched(json!({"panic": true}), |_| {}).await;
    let bystander = agreed(&server).await;
    panic_in_a_request(&server).await;
    eventually("session_closed", || example.closed() == 1).await;
    assert!(!bystander.is_closed());
    agreed(&server).await;
}

#[tokio::test]
async fn a_panicking_channel_handler_closes_its_session() {
    let (server, _) = serve_watched(json!({"panic": true}), |_| {}).await;
    let handle = agreed(&server).await;
    let _channel = handle.channel_open_custom(STREAM, b"panic").await;
    eventually("the session closes", || handle.is_closed()).await;
}

#[tokio::test]
async fn a_panicking_accept_closes_its_session() {
    let (server, _) = serve_watched(json!({"panic_accept": true}), |_| {}).await;
    let handle = connect(&server).await;
    let _ = handle
        .global_request(
            "config",
            br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"example":[1]}}}"#,
        )
        .await;
    eventually("the session closes", || handle.is_closed()).await;
}

#[tokio::test]
async fn the_third_panic_disables_the_extension() {
    let (server, _) = serve_watched(json!({"panic": true}), |_| {}).await;
    for _ in 0..2 {
        panic_in_a_request(&server).await;
    }
    assert_eq!(info(&server).disabled(), None);
    panic_in_a_request(&server).await;
    let why = info(&server).disabled().expect("disabled").to_owned();
    assert!(why.contains("panic"), "{why}");
    assert_agrees_nothing(&server).await;
}

// --- Server::extensions (§8) ----------------------------------------------------------------

#[tokio::test]
async fn extensions_lists_what_is_registered() {
    let (server, _) = serve_watched(json!({}), |_| {}).await;
    let listed = info(&server);
    assert_eq!(listed.name(), "example");
    assert_eq!(listed.versions(), [1, 2]);
    assert!(listed.enabled());
    assert_eq!((listed.disabled(), listed.sessions()), (None, 0));
    server.disable_extension("example").unwrap();
    assert!(!info(&server).enabled());
    assert!(info(&server).disabled().is_some());

    let (server, _) = serve_watched(json!({}), |c| c.enabled_extensions.clear()).await;
    let listed = info(&server);
    assert!(!listed.enabled());
    assert_eq!(listed.disabled(), None);
}
