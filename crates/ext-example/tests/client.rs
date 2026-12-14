//! The client half of the extension API (decision 0016 §3, §4, §8 as amended by 0017; crs-wqz5):
//! a real chisel client and a real server, each with the example registered, so that offer,
//! `on_negotiated`, and requests and channels from either end are seen from outside.
#![cfg(feature = "ext")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_client::{Client, Config as ClientConfig};
use chisel_core::ext::{RefusalCode, Role, SessionCtx};
use chisel_core::log::LogSink;
use chisel_ext_example::Example;
use chisel_server::{Config as ServerConfig, Server};
use common::{DOMAIN, start};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Wait for `get` to give something.
async fn wait_for<T>(what: &str, mut get: impl FnMut() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(value) = get() {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn server_with(example: Arc<Example>, enabled: bool, settings: Value) -> Server {
    let mut config = ServerConfig::default();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.extensions.push(example);
    if enabled {
        config.enabled_extensions = vec!["example".into()];
    }
    config.extension_settings.insert("example".into(), settings);
    start(config).await
}

fn client_config(server: &Server, example: Arc<Example>, settings: Value) -> ClientConfig {
    let mut config = ClientConfig::default();
    config.server = format!("http://{}", server.local_addr().expect("listening"));
    config.extended = true;
    config.min_retry_interval = Duration::from_millis(20);
    config.max_retry_interval = Duration::from_millis(50);
    config.extensions.push(example);
    config.enabled_extensions = vec!["example".into()];
    config.extension_settings.insert("example".into(), settings);
    config
}

/// A connected pair with the example enabled on both: its two instances, and the context of
/// the session at each end.
struct Pair {
    server: Server,
    client: Client,
    acceptor: Arc<Example>,
    dialer: Arc<Example>,
}

impl Pair {
    async fn new(server_settings: Value, client_settings: Value) -> Pair {
        let (acceptor, dialer) = (Arc::new(Example::new()), Arc::new(Example::new()));
        let server = server_with(acceptor.clone(), true, server_settings).await;
        let client =
            Client::new(client_config(&server, dialer.clone(), client_settings)).expect("a client");
        client.start().await.expect("starts");
        assert!(client.ready().await, "connects");
        Pair {
            server,
            client,
            acceptor,
            dialer,
        }
    }

    async fn dialer_ctx(&self) -> SessionCtx {
        wait_for("on_negotiated", || self.dialer.session()).await
    }

    async fn acceptor_ctx(&self) -> SessionCtx {
        wait_for("accept", || self.acceptor.session()).await
    }
}

async fn echo_over(ctx: &SessionCtx) {
    let mut channel = ctx
        .open_channel("example-stream", b"")
        .await
        .expect("opens");
    channel.write_all(b"round trip").await.unwrap();
    let mut back = [0u8; 10];
    channel.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"round trip");
}

#[tokio::test]
async fn the_client_offers_with_data_and_on_negotiated_gets_the_answer_data() {
    let pair = Pair::new(json!({}), json!({})).await;
    let ctx = pair.dialer_ctx().await;
    assert_eq!(ctx.role(), Role::Dialer);
    assert_eq!(ctx.facts().version(), 2);
    assert!(ctx.principal().is_none(), "no peers file yet: no principal");
    assert_eq!(
        pair.client.extensions().unwrap().version("example"),
        Some(2)
    );
    assert_eq!(
        pair.dialer.negotiated(),
        [json!({"Greeting": "hello anonymous"})]
    );
    let acceptor = pair.acceptor_ctx().await;
    assert_eq!(acceptor.role(), Role::Acceptor);
    assert_eq!(acceptor.offer_data(), Some(&json!({"From": "dialer"})));
}

#[tokio::test]
async fn the_client_sends_requests_and_opens_channels_to_the_server() {
    let pair = Pair::new(json!({}), json!({})).await;
    let ctx = pair.dialer_ctx().await;
    let reply = ctx.request("example-echo", b"up").await.expect("answered");
    assert_eq!(reply.payload(), b"up");
    echo_over(&ctx).await;
}

#[tokio::test]
async fn the_server_sends_requests_and_opens_channels_to_the_client() {
    let pair = Pair::new(json!({}), json!({})).await;
    pair.dialer_ctx().await;
    let ctx = pair.acceptor_ctx().await;
    let reply = ctx
        .request("example-echo", b"down")
        .await
        .expect("answered");
    assert_eq!(reply.payload(), b"down");
    echo_over(&ctx).await;
}

#[tokio::test]
async fn only_declared_names_and_payloads_within_the_cap_are_sent() {
    let pair = Pair::new(json!({}), json!({})).await;
    let ctx = pair.dialer_ctx().await;
    let unknown = ctx.request("other", b"").await.expect_err("undeclared");
    assert_eq!(unknown.code(), RefusalCode::Invalid);
    let big = vec![0; chisel_core::ext::MAX_PAYLOAD + 1];
    let over = ctx.request("example-echo", &big).await.expect_err("over");
    assert_eq!(over.code(), RefusalCode::Limit);
    let over = ctx
        .open_channel("example-stream", &big)
        .await
        .expect_err("over");
    assert_eq!(over.code(), RefusalCode::Limit);
}

#[tokio::test]
async fn no_more_than_four_requests_are_outstanding() {
    let pair = Pair::new(json!({"hang": true}), json!({})).await;
    let ctx = pair.dialer_ctx().await;
    let waiting: Vec<_> = (0..4)
        .map(|_| {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.request("example-echo", b"").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let fifth = ctx.request("example-echo", b"").await.expect_err("a fifth");
    assert_eq!(fifth.code(), RefusalCode::Limit);
    waiting.iter().for_each(|task| task.abort());
}

#[tokio::test]
async fn a_server_that_does_not_run_it_leaves_on_negotiated_uncalled() {
    let (acceptor, dialer) = (Arc::new(Example::new()), Arc::new(Example::new()));
    let server = server_with(acceptor, false, json!({})).await;
    let client = Client::new(client_config(&server, dialer.clone(), json!({}))).unwrap();
    client.start().await.unwrap();
    assert!(client.ready().await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(dialer.negotiated().is_empty());
    assert!(dialer.session().is_none());
}

#[tokio::test]
async fn disabling_on_the_client_cancels_closes_and_stops_offering_it() {
    let pair = Pair::new(json!({}), json!({})).await;
    let ctx = pair.dialer_ctx().await;
    pair.client.disable_extension("example").expect("runs it");
    ctx.cancelled().await;
    wait_for("session_closed", || {
        (pair.dialer.closed() == 1).then_some(())
    })
    .await;
    let refused = ctx.request("example-echo", b"").await.expect_err("over");
    assert_eq!(refused.code(), RefusalCode::Unavailable);
    let info = pair.client.registered_extensions();
    assert!(!info[0].enabled() && info[0].disabled().is_some());
    wait_for("a session without it", || {
        pair.client
            .extensions()
            .filter(|e| e.version("example").is_none())
            .map(drop)
    })
    .await;
    assert!(pair.client.disable_extension("nothing").is_err());
}

#[tokio::test]
async fn the_session_ending_closes_the_clients_part_once() {
    let pair = Pair::new(json!({}), json!({})).await;
    pair.dialer_ctx().await;
    // The server closes the session; the client reconnects without the extension.
    pair.server.disable_extension("example").unwrap();
    wait_for("session_closed", || {
        (pair.dialer.closed() == 1).then_some(())
    })
    .await;
    wait_for("a new session", || {
        pair.client
            .extensions()
            .filter(|e| e.version("example").is_none())
            .map(drop)
    })
    .await;
    pair.client.close();
    pair.client.wait().await.unwrap();
    assert_eq!(pair.dialer.closed(), 1);
}

#[tokio::test]
async fn a_panic_in_the_clients_handler_fails_the_request_and_closes_the_session() {
    let pair = Pair::new(json!({}), json!({"panic": true})).await;
    pair.dialer_ctx().await;
    let ctx = pair.acceptor_ctx().await;
    let failed = ctx.request("example-echo", b"panic").await;
    assert!(failed.is_err(), "{failed:?}");
    wait_for("session_closed", || {
        (pair.dialer.closed() >= 1).then_some(())
    })
    .await;
}

#[test]
fn a_client_checks_its_registration_like_a_server() {
    let refused = |change: fn(&mut ClientConfig)| {
        let mut config = ClientConfig::default();
        config.server = "http://127.0.0.1:1".into();
        config.extended = true;
        config.extensions.push(Arc::new(Example::new()));
        config.enabled_extensions = vec!["example".into()];
        change(&mut config);
        match Client::new(config) {
            Ok(_) => panic!("the client was built"),
            Err(e) => e.to_string(),
        }
    };
    assert!(refused(|c| c.extended = false).contains("requires extended"));
    let unknown = refused(|c| c.enabled_extensions = vec!["missing".into()]);
    assert!(unknown.contains("no such extension"), "{unknown}");
}

#[tokio::test]
async fn the_clients_audit_events_go_to_its_log() {
    let (acceptor, dialer) = (Arc::new(Example::new()), Arc::new(Example::new()));
    let server = server_with(acceptor.clone(), true, json!({})).await;
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    let mut config = client_config(&server, dialer, json!({}));
    config.log = Some(LogSink::new(move |record| {
        seen.lock().unwrap().push(record.line());
    }));
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    let ctx = wait_for("accept", || acceptor.session()).await;
    ctx.request("example-echo", b"down")
        .await
        .expect("answered");
    wait_for("the audit line", || {
        let lines = lines.lock().unwrap();
        lines
            .iter()
            .find(|l| l.contains("extension example: echo by the server: ok: 4 bytes"))
            .map(drop)
    })
    .await;
}

/// `close_session` on the dialer closes its session like any other close, so the client
/// reconnects after its backoff (0016 §6.7). To stay down, the extension declines the next
/// offer, or the embedder disables it or closes the client.
#[tokio::test]
async fn close_session_on_the_dialer_reconnects_after_the_backoff() {
    let (acceptor, dialer) = (Arc::new(Example::new()), Arc::new(Example::new()));
    let server = server_with(acceptor, true, json!({})).await;
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    let mut config = client_config(&server, dialer.clone(), json!({}));
    config.log = Some(LogSink::new(move |record| {
        seen.lock().unwrap().push(record.line());
    }));
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    let first = wait_for("on_negotiated", || dialer.session()).await;
    first.close_session("grant gone").expect("its own session");
    wait_for("session_closed", || (dialer.closed() == 1).then_some(())).await;
    wait_for("a new session", || {
        (dialer.negotiated().len() == 2).then_some(())
    })
    .await;
    let lines = lines.lock().unwrap().clone();
    let closed = lines
        .iter()
        .position(|l| l.contains("extension example: closed the session: grant gone"))
        .unwrap_or_else(|| panic!("no close line: {lines:#?}"));
    assert!(
        lines[closed..].iter().any(|l| l.contains("Retrying in")),
        "the reconnect waits out the backoff: {lines:#?}"
    );
    client.close();
}
