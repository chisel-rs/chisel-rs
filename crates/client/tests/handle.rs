//! The embedding API's client handle (decision 0004): `Client::new`, `start`, `ready`,
//! `wait`, `close`, typed errors. Mirrors Go's `client.NewClient`/`Start`/`Ready`/`Wait`/
//! `Close` (`client/client.go:74-330`), against an embedded server.

use std::time::Duration;

use chisel_client::{Client, Config, Error};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, echo, free_port, round_trips};

/// Nothing accepts on the local `port`. A blocking connect never yields to the runtime, so a
/// listener that a not-yet-polled task still owns is caught on every platform.
fn not_listening(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err()
}

async fn server() -> chisel_server::Server {
    server_with_auth("").await
}

/// An embedded server with `--auth` set to `auth` (empty: none).
async fn server_with_auth(auth: &str) -> chisel_server::Server {
    started_server(|config| config.auth = auth.into()).await
}

/// An embedded server on a free loopback port, with the tests' host key and whatever
/// `configure` sets.
async fn started_server(
    configure: impl FnOnce(&mut chisel_server::Config),
) -> chisel_server::Server {
    let mut config = chisel_server::Config::default();
    config.key_seed = "client-handle-test".into();
    configure(&mut config);
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

/// A client of `server` forwarding a free local port to `127.0.0.1:1`.
fn config(server: &chisel_server::Server, local: u16) -> Config {
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{}", server.local_addr().unwrap().port());
    config.remotes = vec![format!("127.0.0.1:{local}:127.0.0.1:1")];
    config.fingerprint = server.fingerprint().to_owned();
    config
}

#[test]
fn default_config_matches_the_cli_defaults() {
    let config = Config::default();
    assert_eq!(config.keepalive, Duration::from_secs(25));
    assert_eq!(config.max_retry_count, None);
    assert_eq!(config.min_retry_interval, Duration::from_secs(1));
    assert_eq!(config.max_retry_interval, Duration::from_secs(300));
    assert!(config.headers.is_empty() && !config.tls.skip_verify && !config.verbose);
}

/// Decision 0005 §7: extension mode is opt-in; the default config is plain Go chisel.
#[test]
fn extension_mode_is_off_by_default() {
    assert!(!Config::default().extended);
}

#[test]
fn a_bad_remote_is_a_remote_error_with_gos_text() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.remotes = vec!["a:b:c:d:e".into()];
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Remote(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("Failed to decode remote 'a:b:c:d:e'"),
        "{err}"
    );
}

#[test]
fn an_invalid_auth_string_is_an_auth_error_with_gos_text() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.auth = "no-colon".into();
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Auth(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "invalid auth string, expected <user>:<pass>"
    );
}

use chisel_test_keys::{self as test_keys, TempFile};

/// A fresh ed25519 key, given inline as `CHISEL_IDENTITY` may give it.
fn inline_key() -> String {
    test_keys::openssh(&test_keys::ed25519())
}

/// A started extended client of `server`, pinned to its fingerprint, with the OpenSSH key
/// `key` and `auth` (empty: none), which gives up after one failed attempt.
async fn keyed_client(server: &chisel_server::Server, key: String, auth: String) -> Client {
    keyed_client_pinned(server, key, auth, true).await
}

/// [`keyed_client`], pinned to the server's fingerprint or not (`pin`).
async fn keyed_client_pinned(
    server: &chisel_server::Server,
    key: String,
    auth: String,
    pin: bool,
) -> Client {
    let mut config = config(server, free_port());
    config.extended = true;
    config.identity = key;
    config.auth = auth;
    if !pin {
        config.fingerprint.clear();
    }
    config.max_retry_count = Some(0);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    client
}

/// Decision 0006 §7: `identity` is an extension field, so it needs `extended`.
#[test]
fn an_identity_without_extended_is_an_extension_error() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.identity = inline_key();
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
    assert_eq!(err.to_string(), "identity requires extended");
}

/// Decision 0006 §1: an encrypted key fails at start-up, before any connection.
#[test]
fn an_encrypted_identity_is_refused_by_new() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.extended = true;
    config.identity = test_keys::openssh(&test_keys::encrypted_ed25519());
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Identity(_)), "{err:?}");
    assert_eq!(err.to_string(), "client key is encrypted: not supported");
}

#[test]
fn an_ed25519_identity_with_extended_is_accepted() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.extended = true;
    config.identity = inline_key();
    Client::new(config).unwrap();
}

/// A plain chisel-rs server does not accept client keys: the client falls back to its
/// password and connects (decision 0006 §4).
#[tokio::test]
async fn an_identity_falls_back_to_the_password_on_a_plain_server() {
    let auth = format!("alice:{}", test_keys::password());
    let server = server_with_auth(&auth).await;
    let client = keyed_client(&server, inline_key(), auth).await;
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    client.close();
}

/// crs-wwxa.16: without a pinned `fingerprint` the server is unproven, so a refused key is a
/// login failure and the password is never sent (an impostor would collect it).
#[tokio::test]
async fn an_unpinned_client_does_not_send_its_password_after_a_refused_key() {
    let auth = format!("alice:{}", test_keys::password());
    let server = server_with_auth(&auth).await;
    let client = keyed_client_pinned(&server, inline_key(), auth, false).await;
    let err = timeout(LONG, client.wait()).await.unwrap().unwrap_err();
    assert!(matches!(err, Error::Connection(_)), "{err:?}");
    assert!(!client.ready().await);
}

#[test]
fn an_unreadable_ca_is_a_tls_error() {
    let mut config = Config::default();
    config.server = "https://127.0.0.1:1".into();
    config.tls.ca = "/nonexistent/ca.pem".into();
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err:?}");
}

#[test]
fn a_bad_proxy_url_is_a_proxy_error() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.proxy = "no-scheme:1".into();
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Proxy(_)), "{err:?}");
}

#[tokio::test]
async fn ready_once_connected_and_close_ends_wait() {
    let server = server().await;
    let local = free_port();
    let client = Client::new(config(&server, local)).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    drop(TcpStream::connect(("127.0.0.1", local)).await.unwrap());
    client.close();
    timeout(LONG, client.wait()).await.unwrap().unwrap();
    assert!(not_listening(local), "still listening after wait returned");
    assert!(!client.ready().await, "a stopped client is not ready");
}

#[tokio::test]
async fn a_wrong_fingerprint_gives_up_with_a_connection_error() {
    let server = server().await;
    let mut config = config(&server, free_port());
    config.fingerprint = "a".repeat(43) + "=";
    config.max_retry_count = Some(0);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    let err = timeout(LONG, client.wait()).await.unwrap().unwrap_err();
    assert!(matches!(err, Error::Connection(_)), "{err:?}");
    assert_eq!(err.to_string(), "connection attempts exhausted");
    assert!(!client.ready().await);
}

/// On a multi-threaded runtime (the CLI's) the waiter can resume on another worker while the
/// listener tasks are still being cancelled, so repeat to catch the race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn giving_up_releases_the_local_listeners_before_wait_returns() {
    let server = server().await;
    for _ in 0..30 {
        let local = free_port();
        let mut config = config(&server, local);
        config.fingerprint = "a".repeat(43) + "=";
        config.max_retry_count = Some(0);
        let client = Client::new(config).unwrap();
        client.start().await.unwrap();
        timeout(LONG, client.wait()).await.unwrap().unwrap_err();
        assert!(not_listening(local), "still listening after wait returned");
    }
}

#[tokio::test]
async fn a_local_port_taken_after_new_is_a_listen_error() {
    let server = server().await;
    let local = free_port();
    let client = Client::new(config(&server, local)).unwrap();
    let _taken = std::net::TcpListener::bind(("127.0.0.1", local)).unwrap();
    client.start().await.unwrap();
    let err = timeout(LONG, client.wait()).await.unwrap().unwrap_err();
    assert!(matches!(err, Error::Listen(_)), "{err:?}");
    assert!(err.to_string().contains("address already in use"), "{err}");
}

#[tokio::test]
async fn wait_before_start_is_not_started_and_start_twice_is_an_error() {
    let server = server().await;
    let client = Client::new(config(&server, free_port())).unwrap();
    let err = client.wait().await.unwrap_err();
    assert!(matches!(err, Error::NotStarted), "{err:?}");
    client.start().await.unwrap();
    let err = client.start().await.unwrap_err();
    assert!(matches!(err, Error::AlreadyStarted), "{err:?}");
}

#[tokio::test]
async fn dropping_a_running_client_closes_its_listeners() {
    let server = server().await;
    let local = free_port();
    let client = Client::new(config(&server, local)).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.unwrap());
    drop(client);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(("127.0.0.1", local)).await.is_err());
}

/// An extended server whose identities file binds `key` to `alice`, allowed every remote,
/// with `auth` as its password user (empty: none), and the file, removed when dropped.
async fn identities_server(
    key: &test_keys::PrivateKey,
    auth: &str,
) -> (chisel_server::Server, TempFile) {
    let file = identities_file(key);
    let server = started_server(|config| {
        config.extended = true;
        config.identities = file.path().to_owned();
        config.auth = auth.into();
    })
    .await;
    (server, file)
}

/// An identities file (decision 0006 §2) binding `key` to `alice`, allowed every remote.
fn identities_file(key: &test_keys::PrivateKey) -> TempFile {
    let line = key.public_key().to_openssh().unwrap();
    let json = format!(r#"{{"alice": {{"keys": ["{line}"], "remotes": ["*"]}}}}"#);
    TempFile::new("identities.json", &json)
}

/// Decision 0006 §4, both sides: an extended chisel-rs server with the client's key in its
/// identities file accepts the key. The client has no password, and the server's password
/// door is closed (identities only), so only the key can have let it in.
#[tokio::test]
async fn a_server_with_the_key_accepts_it_without_a_password() {
    let key = test_keys::ed25519();
    let (server, _file) = identities_server(&key, "").await;
    let client = keyed_client(&server, test_keys::openssh(&key), String::new()).await;
    assert!(
        timeout(LONG, client.ready())
            .await
            .expect("connects by key")
    );
    // Decision 0006 §6-§7: the server's answer names the bound identity and key.
    let identity = client
        .extensions()
        .and_then(|e| e.identity())
        .expect("a bound identity");
    assert_eq!(identity.name, "alice");
    assert_eq!(
        identity.key,
        chisel_core::identities::fingerprint(key.public_key())
    );
    client.close();
}

/// A key the server does not know falls back to the password, against the same server.
#[tokio::test]
async fn an_unknown_key_falls_back_to_the_password_on_an_identities_server() {
    let auth = format!("alice:{}", test_keys::password());
    let (server, _file) = identities_server(&test_keys::ed25519(), &auth).await;
    let client = keyed_client(&server, inline_key(), auth).await;
    assert!(
        timeout(LONG, client.ready())
            .await
            .expect("connects by password")
    );
    client.close();
}

/// The same server refuses a client whose key it does not know and that has no password.
#[tokio::test]
async fn an_unknown_key_without_a_password_is_refused() {
    let (server, _file) = identities_server(&test_keys::ed25519(), "").await;
    let client = keyed_client(&server, inline_key(), String::new()).await;
    let err = timeout(LONG, client.wait()).await.unwrap().unwrap_err();
    assert!(matches!(err, Error::Connection(_)), "{err:?}");
    assert!(!client.ready().await);
}

/// Go's `Server.Close` is `http.Server.Close`, and cancelling `StartContext`'s context ends in
/// `Shutdown` then `Close` (`share/cnet/http_server.go:46-83`). Neither touches hijacked
/// connections, which every WebSocket tunnel is, and chisel tracks no sessions of its own
/// (`server/server_handler.go:175-196`): `Wait` returns and the port closes, but a connected
/// client keeps its session and its tunnels. `stop` is `close` or `shutdown`.
async fn a_stopped_server_keeps_the_live_session(stop: fn(&chisel_server::Server)) {
    let server = server().await;
    let port = server.local_addr().unwrap().port();
    let local = free_port();
    let mut config = config(&server, local);
    config.remotes = vec![format!("127.0.0.1:{local}:127.0.0.1:{}", echo().await)];
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    assert!(
        round_trips(local).await,
        "no tunnel before the server stopped"
    );

    stop(&server);
    timeout(Duration::from_secs(1), server.wait())
        .await
        .expect("wait returns at once")
        .unwrap();
    assert!(not_listening(port), "the server still listens after wait");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        round_trips(local).await,
        "the live session ended with the server, unlike Go"
    );
    assert!(client.ready().await, "the client lost its session");
    client.close();
}

#[tokio::test]
async fn close_keeps_live_sessions_as_go_does() {
    a_stopped_server_keeps_the_live_session(chisel_server::Server::close).await;
}

#[tokio::test]
async fn shutdown_keeps_live_sessions_as_go_does() {
    a_stopped_server_keeps_the_live_session(chisel_server::Server::shutdown).await;
}

/// An embedded server whose log lines are collected, and a connected client of it.
async fn logged_session() -> (
    chisel_server::Server,
    Client,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let server = started_server(|config| {
        config.log = Some(chisel_core::log::LogSink::new(move |r| {
            sink.lock().unwrap().push(r.line())
        }));
    })
    .await;
    let client = Client::new(config(&server, free_port())).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    (server, client, lines)
}

/// The server logs `Close (user=...)` within `within`.
async fn server_logs_close(lines: &std::sync::Mutex<Vec<String>>, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("Close (user="))
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Go's `Client.Close` cancels the connection's context, and `connectionOnce`'s
/// `defer sshConn.Close()` ends the SSH session: the server sees it end and logs `Close`
/// (`client/client_connect.go:121`, `server/server_handler.go:197`).
#[tokio::test]
async fn closing_the_client_ends_its_session_on_the_server() {
    let (_server, client, lines) = logged_session().await;
    client.close();
    timeout(LONG, client.wait()).await.unwrap().unwrap();
    assert!(
        server_logs_close(&lines, Duration::from_secs(3)).await,
        "the server's session outlived Client::close: {:?}",
        lines.lock()
    );
}

/// Dropping a client stops it, which must end its session on the server the same way.
#[tokio::test]
async fn dropping_the_client_ends_its_session_on_the_server() {
    let (_server, client, lines) = logged_session().await;
    drop(client);
    assert!(
        server_logs_close(&lines, Duration::from_secs(3)).await,
        "the server's session outlived the dropped Client: {:?}",
        lines.lock()
    );
}

/// crs-javd: the addresses the client's transports use (every hop's server, the proxy, and
/// the QUIC path once attached), so a TUN of its VPN never routes them; known without
/// connecting.
#[tokio::test]
async fn the_transport_addresses_are_every_hop_and_the_proxy() {
    let mut hop = chisel_client::Hop::default();
    hop.server = "http://127.0.0.2:2".into();
    let mut config = Config::default();
    config.server = "http://127.0.0.1:1".into();
    config.proxy = "socks://[::1]:1080".into();
    config.extended = true;
    config.chain = vec![hop];
    let client = Client::new(config).unwrap();
    let addrs = timeout(Duration::from_secs(10), client.transport_addrs())
        .await
        .expect("resolved in time");
    for want in ["127.0.0.1", "::1", "127.0.0.2"] {
        assert!(
            addrs.contains(&want.parse().unwrap()),
            "{want} missing from {addrs:?}"
        );
    }
    assert_eq!(addrs.len(), 3, "{addrs:?}");
}
