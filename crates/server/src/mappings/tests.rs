//! Decision 0011 step 2, in process: an extended server with key identities, driven by a raw
//! SSH client that speaks the mapping requests and channels directly.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::extensions::Negotiation;
use chisel_core::mappings::wire;
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::GlobalRequestReply;
use russh::{Channel, ChannelOpenFailure};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::identities::Identities;
use crate::identities::test_keys::*;
use crate::identities::tests::File;
use crate::session::Options;
use crate::session::tests::{
    PAST_NOT_AFTER, captured, connect_in_memory_cert, connect_ssh, connect_ssh_with,
    hour_long_cert, stepped,
};

pub(super) const DOMAIN: &str = "jlcodesource.github.io";

/// `alice` may hold 8 mappings: reverse binds on 127.0.0.1 and forwards to 127.0.0.0/8,
/// ports 1024-65535. `ci` has no `mappings` permission.
pub(super) fn policy() -> serde_json::Value {
    serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}],
        "reverse": [{"bind": "127.0.0.1", "ports": "1024-65535"}]
    })
}

pub(super) fn identities(tag: &str, alice_mappings: serde_json::Value) -> (File, Arc<Identities>) {
    let file = File::new(
        &format!("mappings-{tag}"),
        &serde_json::json!({
            "alice": {"keys": [alice().line], "mappings": alice_mappings},
            "ci": {"keys": [ci().line], "remotes": ["*"]},
        }),
    );
    let ids = Identities::load(file.path(), Arc::default(), crate::log::stderr(), None).unwrap();
    (file, Arc::new(ids))
}

pub(super) fn settings() -> Settings {
    Settings {
        max: 1024,
        allow_privileged: false,
        audit: None,
        resolve: Resolve::system(),
    }
}

/// An extended server with `ids`, the runtime domain and the mappings hub.
pub(super) fn options(ids: &Arc<Identities>, hub: Option<Arc<Hub>>) -> Options {
    Options {
        identities: Some(ids.clone()),
        extensions: Some(Negotiation {
            capabilities: vec![chisel_core::identities::CAPABILITY, wire::CAPABILITY],
            domain: Some(DOMAIN.into()),
        }),
        mappings: hub,
        ..Options::default()
    }
}

/// The test client: it records every channel the server opens, and serves each by
/// connecting to `target` (the client's local dial), or refuses it without one.
#[derive(Clone, Default)]
pub(super) struct Mapper {
    pub target: Arc<Mutex<Option<String>>>,
    pub opened: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
}

impl client::Handler for Mapper {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn server_channel_open_custom(
        &mut self,
        channel: Channel<client::Msg>,
        typ: &str,
        data: &[u8],
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let data = serde_json::from_slice(data).unwrap_or(serde_json::Value::Null);
        self.opened.lock().unwrap().push((typ.to_owned(), data));
        let Some(target) = self.target.lock().unwrap().clone() else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            if let Ok(mut dst) = TcpStream::connect(target).await {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut dst).await;
            }
        });
        Ok(())
    }
}

pub(super) type Handle = client::Handle<Mapper>;

pub(super) async fn login(
    options: Options,
    key: &TestKey,
) -> (Handle, Mapper, tokio::sync::oneshot::Sender<()>) {
    let mapper = Mapper::default();
    let (mut handle, stop) = connect_ssh_with(options, mapper.clone()).await;
    let auth = handle
        .authenticate_publickey("", PrivateKeyWithHashAlg::new(key.private.clone(), None))
        .await
        .unwrap();
    assert!(auth.success());
    (handle, mapper, stop)
}

/// A `config` with no remotes offering `identity` and `mappings`.
pub(super) fn offer() -> Vec<u8> {
    br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"mappings":[1]}}}"#.to_vec()
}

/// The `ChiselRsExtensions` object of the config reply.
pub(super) async fn configure<H: client::Handler>(handle: &client::Handle<H>) -> serde_json::Value {
    match handle.global_request("config", &offer()).await.unwrap() {
        GlobalRequestReply::Success(payload) => {
            let mut v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            v["ChiselRsExtensions"].take()
        }
        other => panic!("config refused: {other:?}"),
    }
}

// --- negotiation (§2) -----------------------------------------------------------------------

#[tokio::test]
async fn a_key_identity_with_the_permission_agrees_mappings_and_gets_its_limits() {
    let (_file, ids) = identities("agree", policy());
    let hub = Arc::new(Hub::new(settings()));
    let (handle, _mapper, _stop) = login(options(&ids, Some(hub)), alice()).await;
    let answer = configure(&handle).await;
    assert_eq!(
        answer["Accept"],
        serde_json::json!({"identity": 1, "mappings": 1})
    );
    assert_eq!(
        answer["Data"]["mappings"],
        serde_json::json!({"Max": 8, "Rate": "10/s"})
    );
    assert_eq!(answer["Domain"], DOMAIN);
}

#[tokio::test]
async fn an_identity_without_the_permission_does_not_agree_mappings() {
    let (_file, ids) = identities("no-permission", policy());
    let hub = Arc::new(Hub::new(settings()));
    let (handle, _mapper, _stop) = login(options(&ids, Some(hub)), ci()).await;
    let answer = configure(&handle).await;
    assert_eq!(answer["Accept"], serde_json::json!({"identity": 1}));
    assert!(answer["Data"].get("mappings").is_none(), "{answer}");
}

/// `--no-mappings`: the server has no hub, and agrees nothing.
#[tokio::test]
async fn a_server_without_mappings_does_not_agree_them() {
    let (_file, ids) = identities("off", policy());
    let (handle, _mapper, _stop) = login(options(&ids, None), alice()).await;
    let answer = configure(&handle).await;
    assert_eq!(answer["Accept"], serde_json::json!({"identity": 1}));
}

/// §6: password users do not get dynamic mappings.
#[tokio::test]
async fn a_password_session_does_not_agree_mappings() {
    let (_file, ids) = identities("password", policy());
    let users = Arc::new(crate::users::Users::default());
    let pass = password();
    users.upsert(chisel_core::users::User::allow_all("bob", &pass));
    let options = Options {
        users,
        ..options(&ids, Some(Arc::new(Hub::new(settings()))))
    };
    let (mut handle, _stop) = connect_ssh(options).await;
    assert!(
        handle
            .authenticate_password("bob", pass)
            .await
            .unwrap()
            .success()
    );
    let answer = configure(&handle).await;
    assert_eq!(answer["Accept"], serde_json::json!({}));
}

// --- fixtures for the requests -------------------------------------------------------------

/// A configured key session of `key` on an extended server with mappings on, with the
/// server's captured log lines.
pub(super) struct Fixture {
    /// Removed on drop.
    _file: File,
    pub handle: Handle,
    pub mapper: Mapper,
    pub lines: Arc<Mutex<Vec<String>>>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

pub(super) async fn fixture_with(tag: &str, key: &TestKey, settings: Settings) -> Fixture {
    let (file, ids) = identities(tag, policy());
    let hub = Arc::new(Hub::new(settings));
    let (log, lines) = captured();
    let options = Options {
        log,
        ..options(&ids, Some(hub.clone()))
    };
    let (handle, mapper, stop) = login(options, key).await;
    let answer = configure(&handle).await;
    assert_eq!(answer["Accept"]["mappings"], 1, "{answer}");
    Fixture {
        _file: file,
        handle,
        mapper,
        lines,
        _stop: stop,
    }
}

pub(super) async fn fixture(tag: &str) -> Fixture {
    fixture_with(tag, alice(), settings()).await
}

impl Fixture {
    /// Send `op@D` with `body`: `Ok` with the success payload, `Err` with the failure's.
    pub async fn request(
        &self,
        op: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, serde_json::Value> {
        request(&self.handle, op, body).await
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    /// The log line that ends with `suffix`, panicking with every line if there is none.
    pub fn line_ending(&self, suffix: &str) -> String {
        let lines = self.lines();
        lines
            .iter()
            .find(|l| l.ends_with(suffix))
            .cloned()
            .unwrap_or_else(|| panic!("no line ending {suffix:?} in {lines:#?}"))
    }
}

pub(super) async fn request<H: client::Handler>(
    handle: &client::Handle<H>,
    op: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, serde_json::Value> {
    let json = |p: Vec<u8>| {
        if p.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&p).unwrap()
        }
    };
    match handle
        .global_request(&wire::wire_name(op, DOMAIN), body.to_string().as_bytes())
        .await
        .unwrap()
    {
        GlobalRequestReply::Success(p) => Ok(json(p)),
        GlobalRequestReply::Failure(p) => Err(json(p)),
    }
}

/// A port nothing listens on, from the kernel's ephemeral range.
pub(super) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An echo server on 127.0.0.1; its address.
pub(super) async fn echo() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// A blocking client connection that has made one round trip through the mapping.
pub(super) fn round_trip(addr: &str) -> std::net::TcpStream {
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    conn.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    conn
}

/// `conn` was closed: EOF or a reset, not a timeout.
pub(super) fn assert_closed(conn: &mut std::net::TcpStream) {
    let mut buf = [0u8; 1];
    match conn.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("read {n} bytes from a closed mapping"),
        Err(e) => assert!(
            !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "the connection is still open: {e}"
        ),
    }
}

// --- reverse mappings (§4, §5) -------------------------------------------------------------

#[tokio::test]
async fn a_reverse_mapping_is_bound_and_reaches_the_clients_target() {
    let f = fixture("reverse-add").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    let reply = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": remote}),
        )
        .await
        .unwrap();
    assert_eq!(
        reply,
        serde_json::json!({"Id": "web", "Bound": format!("127.0.0.1:{port}")})
    );
    let addr = format!("127.0.0.1:{port}");
    let _conn = tokio::task::spawn_blocking(move || round_trip(&addr))
        .await
        .unwrap();
    let opened = f.mapper.opened.lock().unwrap().clone();
    assert_eq!(
        opened,
        [(
            wire::wire_name(wire::CONN, DOMAIN),
            serde_json::json!({"Id": "web"})
        )]
    );
    f.line_ending(&format!(
        "mapping add web {remote} by alice ({}): ok, bound 127.0.0.1:{port}",
        alice().fingerprint
    ));
}

#[tokio::test]
async fn list_shows_each_mapping_with_its_live_connections() {
    let f = fixture("reverse-list").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let empty = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(empty, serde_json::json!({"Mappings": []}));
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let _conn = tokio::task::spawn_blocking(move || round_trip(&addr))
        .await
        .unwrap();
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    let mappings = list["Mappings"].as_array().unwrap();
    assert_eq!(mappings.len(), 1, "{list}");
    assert_eq!(mappings[0]["Id"], "web");
    assert_eq!(mappings[0]["Remote"], remote.as_str());
    assert_eq!(mappings[0]["Conns"], 1);
    let since = mappings[0]["Since"].as_str().unwrap();
    // Second precision, UTC, `Z`: the shape clients parse (crs-96ql keeps it byte for byte).
    let bytes = since.as_bytes();
    assert_eq!(bytes.len(), "2026-12-05T10:00:00Z".len(), "{since}");
    for (i, b) in bytes.iter().enumerate() {
        match i {
            4 | 7 => assert_eq!(*b, b'-', "{since}"),
            10 => assert_eq!(*b, b'T', "{since}"),
            13 | 16 => assert_eq!(*b, b':', "{since}"),
            19 => assert_eq!(*b, b'Z', "{since}"),
            _ => assert!(b.is_ascii_digit(), "{since}"),
        }
    }
}

/// §5, the crs-lxw lesson: once the reply arrives nothing listens on the old bind, and
/// every live connection is closed. Checked with blocking sockets, without yielding.
#[tokio::test]
async fn remove_tears_the_mapping_down_before_it_replies() {
    let f = fixture("reverse-remove").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let mut conns = {
        let addr = addr.clone();
        tokio::task::spawn_blocking(move || [round_trip(&addr), round_trip(&addr)])
            .await
            .unwrap()
    };
    let reply = f
        .request(
            wire::REMOVE,
            serde_json::json!({"Id": "web", "Drain": "0s"}),
        )
        .await
        .unwrap();
    assert_eq!(reply, serde_json::json!({"Id": "web", "Closed": 2}));
    assert!(
        std::net::TcpStream::connect(&addr).is_err(),
        "something still listens on the removed bind"
    );
    for conn in &mut conns {
        assert_closed(conn);
    }
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list, serde_json::json!({"Mappings": []}));
    f.line_ending(&format!(
        "mapping remove web by alice ({}): ok, 2 connections closed",
        alice().fingerprint
    ));
}

#[tokio::test]
async fn a_reverse_bind_outside_the_policy_is_denied() {
    let f = fixture("reverse-denied").await;
    let port = free_port();
    let remote = format!("R:0.0.0.0:{port}:localhost:3000");
    let refusal = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": remote}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        refusal,
        serde_json::json!({
            "Code": "denied",
            "Text": format!("reverse bind 0.0.0.0:{port} not allowed for alice")
        })
    );
    f.line_ending(&format!(
        "mapping add web {remote} by alice ({}): denied: reverse bind 0.0.0.0:{port} not allowed",
        alice().fingerprint
    ));
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list, serde_json::json!({"Mappings": []}));
}

#[tokio::test]
async fn a_bind_that_is_taken_fails_and_registers_nothing() {
    let f = fixture("reverse-taken").await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let refusal = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")}),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "bind-failed", "{refusal}");
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list, serde_json::json!({"Mappings": []}));
}

#[tokio::test]
async fn ids_are_unique_and_removing_an_unknown_one_is_not_found() {
    let f = fixture("reverse-ids").await;
    let add = |port: u16| serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")});
    f.request(wire::ADD, add(free_port())).await.unwrap();
    let refusal = f.request(wire::ADD, add(free_port())).await.unwrap_err();
    assert_eq!(refusal["Code"], "duplicate", "{refusal}");
    let refusal = f
        .request(wire::REMOVE, serde_json::json!({"Id": "nope"}))
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "not-found", "{refusal}");
}

#[tokio::test]
async fn bad_requests_are_invalid_and_unmappable_remotes_unsupported() {
    let f = fixture("reverse-invalid").await;
    let port = free_port();
    for (body, code) in [
        (
            serde_json::json!({"Id": "a b", "Remote": format!("R:127.0.0.1:{port}:x:1")}),
            "invalid",
        ),
        (
            serde_json::json!({"Id": "web", "Remote": "R:not a remote"}),
            "invalid",
        ),
        (serde_json::json!({"Id": "web"}), "invalid"),
        (
            serde_json::json!({"Id": "web", "Remote": "socks"}),
            "unsupported",
        ),
        (
            serde_json::json!({"Id": "web", "Remote": "R:socks"}),
            "unsupported",
        ),
        (
            serde_json::json!({"Id": "web", "Remote": "stdio:localhost:22"}),
            "unsupported",
        ),
    ] {
        let refusal = f.request(wire::ADD, body.clone()).await.unwrap_err();
        assert_eq!(refusal["Code"], code, "{body}: {refusal}");
    }
    let refusal = f
        .request(wire::LIST, serde_json::json!({"Extra": 1}))
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "invalid", "{refusal}");
}

/// `conn` after one more round trip, off the runtime (the test's runtime also runs the
/// server).
async fn ping_again(conn: std::net::TcpStream) -> std::net::TcpStream {
    use std::io::{Read, Write};
    tokio::task::spawn_blocking(move || {
        let mut conn = conn;
        conn.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        conn
    })
    .await
    .unwrap()
}

/// 0011 §5 with a Drain (crs-5xdo): the reply comes at once, with the listener closed and
/// the id gone, and the live connections keep working until the deadline, then close.
/// A reply that waited for the drain would block the session loop that carries them.
#[tokio::test]
async fn a_drain_lets_connections_finish_and_closes_the_rest_at_the_deadline() {
    let f = fixture("reverse-drain").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let [first, second] = {
        let addr = addr.clone();
        tokio::task::spawn_blocking(move || [round_trip(&addr), round_trip(&addr)])
            .await
            .unwrap()
    };
    let started = std::time::Instant::now();
    let reply = f
        .request(
            wire::REMOVE,
            serde_json::json!({"Id": "web", "Drain": "1500ms"}),
        )
        .await
        .unwrap();
    assert_eq!(
        reply,
        serde_json::json!({"Id": "web", "Closed": 0, "Draining": 2})
    );
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "the reply waited"
    );
    // Windows retries a connect to a closed port for about two seconds, longer than this
    // drain, so the probe gives up early: a live listener would accept at once.
    let probe = addr.parse().unwrap();
    assert!(
        std::net::TcpStream::connect_timeout(&probe, Duration::from_millis(200)).is_err(),
        "something still listens on the removed bind"
    );
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list, serde_json::json!({"Mappings": []}));
    // Within the drain both connections still carry data, and one finishes by itself.
    let first = ping_again(first).await;
    let mut second = ping_again(second).await;
    drop(first);
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert_closed(&mut second);
}

/// A drain ends the moment its last connection does, and the id and bind are free again
/// as soon as the reply arrives, while old connections still drain.
#[tokio::test]
async fn a_draining_mapping_does_not_hold_its_id_or_bind() {
    let f = fixture("reverse-drain-reuse").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    let add =
        serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")});
    f.request(wire::ADD, add.clone()).await.unwrap();
    let addr = format!("127.0.0.1:{port}");
    let old = {
        let addr = addr.clone();
        tokio::task::spawn_blocking(move || round_trip(&addr))
            .await
            .unwrap()
    };
    f.request(
        wire::REMOVE,
        serde_json::json!({"Id": "web", "Drain": "10s"}),
    )
    .await
    .unwrap();
    f.request(wire::ADD, add).await.unwrap();
    let new = tokio::task::spawn_blocking(move || round_trip(&addr))
        .await
        .unwrap();
    let old = ping_again(old).await;
    let new = ping_again(new).await;
    drop((old, new));
}

/// 0011 §4: a drain is at most 60 seconds.
#[tokio::test]
async fn a_drain_over_sixty_seconds_is_invalid() {
    let f = fixture("reverse-drain-max").await;
    let port = free_port();
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")}),
    )
    .await
    .unwrap();
    let refusal = f
        .request(
            wire::REMOVE,
            serde_json::json!({"Id": "web", "Drain": "61s"}),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "invalid", "{refusal}");
    f.request(
        wire::REMOVE,
        serde_json::json!({"Id": "web", "Drain": "60s"}),
    )
    .await
    .unwrap();
}

/// Without `mappings` agreed, or under another domain, mapping requests are unknown
/// requests: a bare failure, as for any request the server does not serve.
#[tokio::test]
async fn mapping_requests_need_mappings_agreed() {
    let (_file, ids) = identities("not-agreed", policy());
    let hub = Arc::new(Hub::new(settings()));
    let (handle, _mapper, _stop) = login(options(&ids, Some(hub)), ci()).await;
    configure(&handle).await;
    let refusal = request(&handle, wire::LIST, serde_json::json!({}))
        .await
        .unwrap_err();
    assert_eq!(refusal, serde_json::Value::Null);
    let f = fixture("other-domain").await;
    let reply = f
        .handle
        .global_request("mapping-list@example.org", b"{}")
        .await
        .unwrap();
    assert_eq!(reply, GlobalRequestReply::Failure(Vec::new()));
}

/// §4: `--mappings-audit` gets one JSON object per event.
#[tokio::test]
async fn every_request_is_appended_to_the_audit_file() {
    let path = std::env::temp_dir().join(format!(
        "chisel-mappings-audit-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let audit =
        crate::audit::AuditFile::open(path.to_str().unwrap(), "mappings audit file").unwrap();
    let f = fixture_with(
        "audit",
        alice(),
        Settings {
            audit: Some(Arc::new(audit)),
            ..settings()
        },
    )
    .await;
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap_err();
    f.request(wire::REMOVE, serde_json::json!({"Id": "web"}))
        .await
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let summary: Vec<(&str, &str)> = events
        .iter()
        .map(|e| (e["op"].as_str().unwrap(), e["result"].as_str().unwrap()))
        .collect();
    assert_eq!(
        summary,
        [("add", "ok"), ("add", "duplicate"), ("remove", "ok")]
    );
    assert_eq!(events[0]["identity"], "alice");
    assert_eq!(events[0]["fingerprint"], alice().fingerprint.as_str());
    assert_eq!(events[0]["remote"], remote.as_str());
    let _ = std::fs::remove_file(&path);
}

/// Session end tears every mapping down.
#[tokio::test]
async fn the_session_ending_closes_its_listeners() {
    let f = fixture("session-end").await;
    let port = free_port();
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")}),
    )
    .await
    .unwrap();
    let _ = f
        .handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    let addr = format!("127.0.0.1:{port}");
    tokio::time::timeout(Duration::from_secs(5), async {
        while std::net::TcpStream::connect(&addr).is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the listener outlived its session");
}

// --- forward mappings (§4, §5) -------------------------------------------------------------

impl Fixture {
    /// Open a `mapping-conn@D` channel for `id`, as the client does per local connection.
    pub async fn open_conn(
        &self,
        id: &str,
    ) -> Result<russh::ChannelStream<client::Msg>, russh::Error> {
        let data = serde_json::json!({"Id": id}).to_string();
        self.handle
            .channel_open_custom(wire::wire_name(wire::CONN, DOMAIN), data.as_bytes())
            .await
            .map(|c| c.into_stream())
    }
}

/// A target that accepts one connection; the accepted socket, read with a timeout.
pub(super) fn target() -> (String, std::thread::JoinHandle<std::net::TcpStream>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepted = std::thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn
    });
    (addr, accepted)
}

#[tokio::test]
async fn a_forward_mapping_dials_its_registered_destination() {
    let f = fixture("forward-add").await;
    let dest = echo().await;
    let remote = format!("{}:{dest}", free_port());
    let reply = f
        .request(wire::ADD, serde_json::json!({"Id": "db", "Remote": remote}))
        .await
        .unwrap();
    assert_eq!(reply, serde_json::json!({"Id": "db"}));
    f.line_ending(&format!(
        "mapping add db {remote} by alice ({}): ok",
        alice().fingerprint
    ));
    let mut stream = f.open_conn("db").await.unwrap();
    echoes(&mut stream).await;
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list["Mappings"][0]["Conns"], 1, "{list}");
}

/// `stream` is tunnelled to an echo server.
async fn echoes(stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

/// A host name under a CIDR rule is resolved once, through the hub's resolver, and only
/// its allowed addresses are dialled, in the resolver's order. The resolver is a fake, so
/// the test does not depend on how the machine resolves names: `::1` and `192.0.2.1` come
/// first and are outside the policy's 127.0.0.0/8, as `localhost` resolving to `::1`
/// first does on CI.
#[tokio::test]
async fn a_forward_name_dials_only_its_allowed_addresses() {
    let resolve = Resolve::new(|host: &str, _port: u16| match host {
        "db.test" => Ok(["::1", "192.0.2.1", "127.0.0.1"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect()),
        _ => Err(std::io::Error::other("no such host")),
    });
    let f = fixture_with(
        "forward-name",
        alice(),
        Settings {
            resolve,
            ..settings()
        },
    )
    .await;
    let port = echo().await.rsplit_once(':').unwrap().1.to_owned();
    let remote = format!("{}:db.test:{port}", free_port());
    f.request(wire::ADD, serde_json::json!({"Id": "db", "Remote": remote}))
        .await
        .unwrap();
    let mut stream = f.open_conn("db").await.unwrap();
    echoes(&mut stream).await;
    let remote = format!("{}:nowhere.test:{port}", free_port());
    let refusal = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "gone", "Remote": remote}),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "denied", "{refusal}");
}

#[tokio::test]
async fn a_forward_destination_outside_the_policy_is_denied() {
    let f = fixture("forward-denied").await;
    let remote = format!("{}:10.9.9.9:5432", free_port());
    let refusal = f
        .request(wire::ADD, serde_json::json!({"Id": "db", "Remote": remote}))
        .await
        .unwrap_err();
    assert_eq!(
        refusal,
        serde_json::json!({
            "Code": "denied",
            "Text": "forward 10.9.9.9:5432 not allowed for alice"
        })
    );
    f.line_ending(&format!(
        "mapping add db {remote} by alice ({}): denied: forward 10.9.9.9:5432 not allowed",
        alice().fingerprint
    ));
}

/// The channel names a mapping, not a destination: an unknown id, a reverse mapping's id
/// or bad extra data is refused, so the client cannot reach anything unregistered.
#[tokio::test]
async fn a_conn_for_anything_but_a_forward_mapping_is_refused() {
    let f = fixture("forward-refused").await;
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{}:localhost:3000", free_port())}),
    )
    .await
    .unwrap();
    assert!(f.open_conn("nope").await.is_err(), "unknown id");
    assert!(f.open_conn("web").await.is_err(), "a reverse mapping");
    let bad = f
        .handle
        .channel_open_custom(wire::wire_name(wire::CONN, DOMAIN), b"127.0.0.1:22")
        .await;
    assert!(bad.is_err(), "a destination instead of an id");
}

#[tokio::test]
async fn a_session_without_mappings_cannot_open_mapping_conns() {
    let (_file, ids) = identities("conn-not-agreed", policy());
    let hub = Arc::new(Hub::new(settings()));
    let (handle, _mapper, _stop) = login(options(&ids, Some(hub)), ci()).await;
    configure(&handle).await;
    let opened = handle
        .channel_open_custom(wire::wire_name(wire::CONN, DOMAIN), br#"{"Id":"db"}"#)
        .await;
    assert!(opened.is_err());
}

/// §5: removing a forward mapping closes the server's side of its live connections
/// before the reply.
#[tokio::test]
async fn removing_a_forward_mapping_closes_its_connections() {
    let f = fixture("forward-remove").await;
    let (dest, accepted) = target();
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "db", "Remote": format!("{}:{dest}", free_port())}),
    )
    .await
    .unwrap();
    let _stream = f.open_conn("db").await.unwrap();
    let mut dialed = tokio::task::spawn_blocking(move || accepted.join().unwrap())
        .await
        .unwrap();
    let reply = f
        .request(wire::REMOVE, serde_json::json!({"Id": "db"}))
        .await
        .unwrap();
    assert_eq!(reply, serde_json::json!({"Id": "db", "Closed": 1}));
    assert_closed(&mut dialed);
    assert!(f.open_conn("db").await.is_err(), "a removed mapping");
}

// --- limits (§7) ----------------------------------------------------------------------------

/// A policy of `alice`'s with `extra` fields merged in.
pub(super) fn policy_with(extra: serde_json::Value) -> serde_json::Value {
    let mut p = policy();
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

pub(super) async fn session_of(
    ids: &Arc<Identities>,
    hub: &Arc<Hub>,
) -> (
    Handle,
    Mapper,
    tokio::sync::oneshot::Sender<()>,
    Arc<Mutex<Vec<String>>>,
) {
    let (log, lines) = captured();
    let options = Options {
        log,
        ..options(ids, Some(hub.clone()))
    };
    let (handle, mapper, stop) = login(options, alice()).await;
    configure(&handle).await;
    (handle, mapper, stop, lines)
}

fn reverse(id: &str) -> serde_json::Value {
    serde_json::json!({"Id": id, "Remote": format!("R:127.0.0.1:{}:localhost:3000", free_port())})
}

/// `max` counts the identity's mappings across all its sessions; removing one, or a
/// session ending, frees its places.
#[tokio::test]
async fn an_identitys_max_spans_its_sessions() {
    let (_file, ids) = identities("max", policy_with(serde_json::json!({"max": 2})));
    let hub = Arc::new(Hub::new(settings()));
    let (a, _ma, _sa, _) = session_of(&ids, &hub).await;
    let (b, _mb, _sb, _) = session_of(&ids, &hub).await;
    request(&a, wire::ADD, reverse("one")).await.unwrap();
    request(&b, wire::ADD, reverse("two")).await.unwrap();
    let refusal = request(&a, wire::ADD, reverse("three")).await.unwrap_err();
    assert_eq!(
        refusal,
        serde_json::json!({"Code": "limit", "Text": "alice holds 2 of its 2 mappings"})
    );
    request(&b, wire::REMOVE, serde_json::json!({"Id": "two"}))
        .await
        .unwrap();
    request(&a, wire::ADD, reverse("three")).await.unwrap();
    let _ = a
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while request(&b, wire::ADD, reverse("four")).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the ended session's mappings still count");
}

/// `--mappings-max` caps every identity's mappings together.
#[tokio::test]
async fn the_server_max_caps_all_mappings() {
    let f = fixture_with(
        "server-max",
        alice(),
        Settings {
            max: 1,
            ..settings()
        },
    )
    .await;
    f.request(wire::ADD, reverse("one")).await.unwrap();
    let refusal = f.request(wire::ADD, reverse("two")).await.unwrap_err();
    assert_eq!(
        refusal,
        serde_json::json!({"Code": "limit", "Text": "the server holds 1 of its 1 mappings"})
    );
}

/// The identity's `rate` (burst twice the count) limits adds and removes; an excess
/// request is refused before any work, even an invalid one.
#[tokio::test]
async fn adds_and_removes_are_rate_limited() {
    let (_file, ids) = identities("rate", policy_with(serde_json::json!({"rate": "1/m"})));
    let hub = Arc::new(Hub::new(settings()));
    let (h, _m, _s, _) = session_of(&ids, &hub).await;
    request(&h, wire::ADD, reverse("one")).await.unwrap();
    request(&h, wire::REMOVE, serde_json::json!({"Id": "one"}))
        .await
        .unwrap();
    let refusal = request(&h, wire::ADD, serde_json::json!({"Id": "x"}))
        .await
        .unwrap_err();
    assert_eq!(
        refusal,
        serde_json::json!({"Code": "rate", "Text": "alice is over its rate of 1/m"})
    );
    assert!(
        request(&h, wire::LIST, serde_json::json!({})).await.is_ok(),
        "list has a bucket of its own"
    );
}

#[tokio::test]
async fn list_has_its_own_looser_bucket() {
    let f = fixture("list-rate").await;
    let mut refused = None;
    for i in 0..10 {
        if let Err(refusal) = f.request(wire::LIST, serde_json::json!({})).await {
            refused = Some((i, refusal));
            break;
        }
    }
    let (i, refusal) = refused.expect("ten lists at once were all served");
    assert!(i >= 4, "the list bucket holds 4, refused at {i}");
    assert_eq!(refusal["Code"], "rate");
}

/// A rule's `conns` caps the live connections of each mapping it allows.
#[tokio::test]
async fn a_rules_conns_caps_a_mappings_live_connections() {
    let (_file, ids) = identities(
        "conns",
        policy_with(serde_json::json!({
            "reverse": [{"bind": "127.0.0.1", "ports": "1024-65535", "conns": 1}],
            "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535", "conns": 1}]
        })),
    );
    let hub = Arc::new(Hub::new(settings()));
    let (h, mapper, _s, _) = session_of(&ids, &hub).await;
    *mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{port}:localhost:3000")}),
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    // Blocking reads run off the runtime, which serves the mapping meanwhile.
    let _first = tokio::task::spawn_blocking(move || {
        let first = round_trip(&addr);
        let mut second = std::net::TcpStream::connect(&addr).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_closed(&mut second);
        first
    })
    .await
    .unwrap();
    let dest = echo().await;
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "db", "Remote": format!("{}:{dest}", free_port())}),
    )
    .await
    .unwrap();
    let data = br#"{"Id":"db"}"#;
    let conn = wire::wire_name(wire::CONN, DOMAIN);
    let _first = h.channel_open_custom(conn.clone(), data).await.unwrap();
    assert!(h.channel_open_custom(conn, data).await.is_err());
}

/// §7: failures are logged at most once a second per session, then summarised; the
/// audit file still gets every one.
#[tokio::test]
async fn failure_lines_are_rate_limited_per_session() {
    let f = fixture("failure-log").await;
    for _ in 0..5 {
        f.request(wire::REMOVE, serde_json::json!({"Id": "nope"}))
            .await
            .unwrap_err();
    }
    let failures = f
        .lines()
        .iter()
        .filter(|l| l.contains("mapping remove nope"))
        .count();
    assert_eq!(failures, 1, "{:#?}", f.lines());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    f.request(wire::REMOVE, serde_json::json!({"Id": "nope"}))
        .await
        .unwrap_err();
    f.line_ending("4 more mapping failures not logged");
    let failures = f
        .lines()
        .iter()
        .filter(|l| l.contains("mapping remove nope"))
        .count();
    assert_eq!(failures, 2);
}

// --- replace (§4) ---------------------------------------------------------------------------

fn listening(addr: &str) -> bool {
    std::net::TcpStream::connect(addr).is_ok()
}

/// `Replace` binds the new listener first, then tears the old one down; the mapping keeps
/// its place, so it works at the identity's `max`.
#[tokio::test]
async fn replace_moves_a_reverse_mapping_to_a_new_bind() {
    let (_file, ids) = identities("replace", policy_with(serde_json::json!({"max": 1})));
    let hub = Arc::new(Hub::new(settings()));
    let (h, _m, _s, _) = session_of(&ids, &hub).await;
    let (old, new) = (free_port(), free_port());
    let remote = |port: u16| format!("R:127.0.0.1:{port}:localhost:3000");
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote(old)}),
    )
    .await
    .unwrap();
    let reply = request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote(new), "Replace": true}),
    )
    .await
    .unwrap();
    assert_eq!(
        reply,
        serde_json::json!({"Id": "web", "Bound": format!("127.0.0.1:{new}")})
    );
    assert!(!listening(&format!("127.0.0.1:{old}")), "the old bind");
    assert!(listening(&format!("127.0.0.1:{new}")), "the new bind");
    let list = request(&h, wire::LIST, serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(list["Mappings"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["Mappings"][0]["Remote"], remote(new).as_str());
}

/// Replacing with the same bind keeps the listener (it could not be bound twice) and closes
/// the old connections.
#[tokio::test]
async fn replace_on_the_same_bind_keeps_the_listener_and_closes_old_connections() {
    let f = fixture("replace-same").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:{addr}:localhost:3000")}),
    )
    .await
    .unwrap();
    let mut conn = {
        let addr = addr.clone();
        tokio::task::spawn_blocking(move || round_trip(&addr))
            .await
            .unwrap()
    };
    let reply = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": format!("R:{addr}:localhost:4000"), "Replace": true}),
        )
        .await
        .unwrap();
    assert_eq!(reply, serde_json::json!({"Id": "web", "Bound": addr}));
    assert_closed(&mut conn);
    let _again = tokio::task::spawn_blocking(move || round_trip(&addr))
        .await
        .unwrap();
}

/// A replacement that fails leaves the old mapping as it was.
#[tokio::test]
async fn a_failed_replace_keeps_the_old_mapping() {
    let f = fixture("replace-rollback").await;
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    f.request(
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    let refusal = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": format!("R:0.0.0.0:{}:x:1", free_port()), "Replace": true}),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "denied", "{refusal}");
    assert!(listening(&format!("127.0.0.1:{port}")));
    let list = f.request(wire::LIST, serde_json::json!({})).await.unwrap();
    assert_eq!(list["Mappings"][0]["Remote"], remote.as_str());
}

#[tokio::test]
async fn replacing_an_unknown_mapping_is_not_found() {
    let f = fixture("replace-unknown").await;
    let refusal = f
        .request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": format!("R:127.0.0.1:{}:x:1", free_port()), "Replace": true}),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal["Code"], "not-found", "{refusal}");
}

// --- policy reload (§5) ---------------------------------------------------------------------

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// After a reload every live mapping is re-checked; one no longer allowed is torn down and
/// logged, and its place freed.
#[tokio::test]
async fn a_reload_tears_down_mappings_the_new_policy_refuses() {
    let (file, ids) = identities("reload", policy_with(serde_json::json!({"max": 1})));
    let hub = Arc::new(Hub::new(settings()));
    let (h, _m, _s, lines) = session_of(&ids, &hub).await;
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:{addr}:localhost:3000")}),
    )
    .await
    .unwrap();
    let narrowed = policy_with(serde_json::json!({
        "max": 1,
        "reverse": [{"bind": "127.0.0.1", "ports": "1-1023"}]
    }));
    file.rewrite(
        &serde_json::json!({
            "alice": {"keys": [alice().line], "mappings": narrowed},
            "ci": {"keys": [ci().line], "remotes": ["*"]},
        })
        .to_string(),
    );
    ids.reload().unwrap();
    eventually("the refused mapping kept listening", || !listening(&addr)).await;
    let want = format!(
        "mapping web of alice removed by policy reload: reverse bind {addr} no longer allowed"
    );
    eventually("no teardown line", || {
        lines.lock().unwrap().iter().any(|l| l.ends_with(&want))
    })
    .await;
    let list = request(&h, wire::LIST, serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(list, serde_json::json!({"Mappings": []}));
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "low", "Remote": "R:127.0.0.1:1000:localhost:3000"}),
    )
    .await
    .map(|_| ())
    .or_else(|e| {
        // Binding below 1024 needs privileges the test may lack; the place was freed either way.
        assert_eq!(e["Code"], "bind-failed", "{e}");
        Ok::<(), ()>(())
    })
    .unwrap();
}

/// A reload that takes the permission away tears every mapping down.
#[tokio::test]
async fn a_reload_without_the_permission_tears_everything_down() {
    let (file, ids) = identities("reload-revoke", policy());
    let hub = Arc::new(Hub::new(settings()));
    let (h, _m, _s, lines) = session_of(&ids, &hub).await;
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    request(
        &h,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": format!("R:{addr}:localhost:3000")}),
    )
    .await
    .unwrap();
    file.rewrite(
        &serde_json::json!({
            "alice": {"keys": [alice().line]},
            "ci": {"keys": [ci().line], "remotes": ["*"]},
        })
        .to_string(),
    );
    ids.reload().unwrap();
    eventually("the mapping outlived its permission", || !listening(&addr)).await;
    let want = "mapping web of alice removed by policy reload: identity has no mappings permission";
    eventually("no teardown line", || {
        lines.lock().unwrap().iter().any(|l| l.ends_with(want))
    })
    .await;
}

// --- races (§5) ------------------------------------------------------------------------------

/// How many of its latest connections a racer keeps: they are the ones nearest the remove, and
/// keeping them all held thousands of descriptors, so that with macOS's 256 the other tests
/// of the process failed to open theirs.
const KEPT: usize = 8;

/// Connects to `addr` in a loop until `stop` is set and returns the latest [`KEPT`]
/// connections. A connection reset before its read timeout is set (macOS answers EINVAL) is closed, a
/// valid outcome of racing a remove, so it is dropped.
fn connect_until_stopped(
    addr: &str,
    stop: &std::sync::atomic::AtomicBool,
) -> Vec<std::net::TcpStream> {
    let mut conns = Vec::new();
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        // Unthrottled, the racers outpace the server's closing of what they drop, and the
        // descriptors in flight reach the thousands.
        std::thread::sleep(Duration::from_millis(1));
        if let Ok(conn) = std::net::TcpStream::connect(addr)
            && conn.set_read_timeout(Some(Duration::from_secs(5))).is_ok()
        {
            if conns.len() == KEPT {
                conns.remove(0);
            }
            conns.push(conn);
        }
    }
    conns
}

/// A connection racing a remove is either closed by it or refused, never left open:
/// clients connect in a loop while the mapping is removed, on a multi-threaded runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_racing_a_remove_are_closed_or_refused() {
    let f = fixture("race").await;
    *f.mapper.target.lock().unwrap() = Some(echo().await);
    for round in 0..10 {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        f.request(
            wire::ADD,
            serde_json::json!({"Id": "web", "Remote": format!("R:{addr}:localhost:3000")}),
        )
        .await
        .unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let racers: Vec<_> = (0..3)
            .map(|_| {
                let (addr, stop) = (addr.clone(), stop.clone());
                std::thread::spawn(move || connect_until_stopped(&addr, &stop))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(20)).await;
        f.request(wire::REMOVE, serde_json::json!({"Id": "web"}))
            .await
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let conns: Vec<std::net::TcpStream> = tokio::task::spawn_blocking(move || {
            racers.into_iter().flat_map(|r| r.join().unwrap()).collect()
        })
        .await
        .unwrap();
        tokio::task::spawn_blocking(move || {
            for mut conn in conns {
                // A live mapping echoes; a closed or refused one reads EOF or a reset.
                let _ = conn.write_all(b"x");
                let mut buf = [0u8; 1];
                match conn.read(&mut buf) {
                    Ok(0) | Err(_) if !matches!(conn.read(&mut buf), Ok(1)) => {}
                    other => panic!("round {round}: a connection outlived the remove: {other:?}"),
                }
            }
        })
        .await
        .unwrap();
    }
}

// --- a certificate session's notAfter (decision 0006 §11.3.2, B-544) -----------------------

/// alice signs in by a client certificate with this DNS SAN, and holds mappings.
const CERT_DNS: &str = "alice.example.org";

/// §11.3.2: past `notAfter` a reverse mapping drops each connection it accepts and opens no
/// `mapping-conn@D` channel to the client, though the session's expiry timer (asleep, as
/// after a forward clock step) has not closed it.
#[tokio::test]
async fn a_reverse_mapping_opens_nothing_after_not_after() {
    let file = File::new(
        "mappings-cert-expiry",
        &serde_json::json!({"alice": {"certs": [{"dns": CERT_DNS}], "mappings": policy()}}),
    );
    let ids = file.load();
    let (clock, step) = stepped();
    let (log, lines) = captured();
    let options = Options {
        log,
        clock,
        ..options(&ids, Some(Arc::new(Hub::new(settings()))))
    };
    let mapper = Mapper::default();
    *mapper.target.lock().unwrap() = Some(echo().await);
    let (mut handle, _stop) =
        connect_in_memory_cert(options, hour_long_cert(CERT_DNS), mapper.clone()).await;
    assert!(handle.authenticate_none("").await.unwrap().success());
    let config = br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[2],"mappings":[1]}}}"#;
    match handle.global_request("config", config).await.unwrap() {
        GlobalRequestReply::Success(p) => {
            let v: serde_json::Value = serde_json::from_slice(&p).unwrap();
            assert_eq!(v["ChiselRsExtensions"]["Accept"]["mappings"], 1, "{v}");
        }
        other => panic!("config refused: {other:?}"),
    }
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:localhost:3000");
    request(
        &handle,
        wire::ADD,
        serde_json::json!({"Id": "web", "Remote": remote}),
    )
    .await
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let before = addr.clone();
    let _conn = tokio::task::spawn_blocking(move || round_trip(&before))
        .await
        .unwrap();
    step.store(PAST_NOT_AFTER, std::sync::atomic::Ordering::Relaxed);
    tokio::task::spawn_blocking(move || {
        let mut conn = std::net::TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_closed(&mut conn);
    })
    .await
    .unwrap();
    assert_eq!(
        mapper.opened.lock().unwrap().len(),
        1,
        "a channel opened past notAfter"
    );
    assert!(!handle.is_closed());
    assert!(
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("the client certificate has expired")),
        "{:?}",
        lines.lock().unwrap()
    );
}
