//! Decision 0011 §8, §9: the client side of dynamic port mappings, against an embedded
//! extended server whose identities file gives the client's key a `mappings` policy.

use std::io::{Read, Write};
use std::time::Duration;

use chisel_client::{Client, Config, Error, Mapping, MappingError, MappingLimits, MappingState};
use chisel_test_keys::{self as test_keys, TempFile};
use tokio::time::timeout;

#[path = "common/relay.rs"]
mod relay;
use relay::Relay;

#[allow(dead_code)]
mod common;

const LONG: Duration = Duration::from_secs(10);
const DOMAIN: &str = "jlcodesource.github.io";

/// Forward to and reverse binds on loopback, ports 1024 and up, at most 8 mappings.
fn policy() -> serde_json::Value {
    serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}],
        "reverse": [{"bind": "127.0.0.1", "ports": "1024-65535"}]
    })
}

/// An identities file binding `key` to `alice`, with `mappings` (none: no permission).
fn identities(key: &test_keys::PrivateKey, mappings: Option<serde_json::Value>) -> TempFile {
    let mut alice = serde_json::json!({
        "keys": [key.public_key().to_openssh().unwrap()],
        "remotes": ["*"],
    });
    if let Some(m) = mappings {
        alice["mappings"] = m;
    }
    TempFile::new(
        "identities.json",
        &serde_json::json!({ "alice": alice }).to_string(),
    )
}

async fn server(file: &TempFile, port: &str) -> chisel_server::Server {
    let mut config = chisel_server::Config::default();
    config.key_seed = "client-mappings-test".into();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identities = file.path().to_owned();
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", port).await.unwrap();
    server
}

fn client(server: &chisel_server::Server, key: &test_keys::PrivateKey) -> Client {
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{}", server.local_addr().unwrap().port());
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identity = test_keys::openssh(key);
    config.min_retry_interval = Duration::from_millis(50);
    config.max_retry_interval = Duration::from_millis(200);
    Client::new(config).unwrap()
}

/// A connected client and its server, with `mappings` as alice's permission.
struct Setup {
    client: Client,
    server: chisel_server::Server,
    _file: TempFile,
}

async fn setup(mappings: Option<serde_json::Value>) -> Setup {
    let key = test_keys::ed25519();
    let file = identities(&key, mappings);
    let server = server(&file, "0").await;
    let client = client(&server, &key);
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    Setup {
        client,
        server,
        _file: file,
    }
}

/// A port that is free on TCP and UDP, that no other call of this test process has been
/// given, and that lies below the OS's ephemeral range. Windows hands a just-closed
/// ephemeral port out again at once, so two parallel tests asking for one got the same
/// number; and a test that frees its port and rebinds it later (a reconnect) lost it to
/// another test's `bind(0)`. Nothing draws from below that range but this function.
fn free_port() -> u16 {
    const LOWEST: u16 = 10_000;
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let span = ephemeral_start() - LOWEST;
    loop {
        // The OS's own random port, folded into the range, spreads the tests of other
        // processes apart too.
        let seed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port = LOWEST + seed % span;
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port)
            && free(&format!("127.0.0.1:{port}"))
            && udp_free(&format!("127.0.0.1:{port}"))
        {
            given.push(port);
            return port;
        }
    }
}

/// Nothing listens on `addr`: it can be bound. Unlike a refused connect, which takes about
/// 2 s on Windows, this answers at once on every platform.
fn free(addr: &str) -> bool {
    std::net::TcpListener::bind(addr).is_ok()
}

fn udp_free(addr: &str) -> bool {
    std::net::UdpSocket::bind(addr).is_ok()
}

/// The first port the OS may hand to a `bind(0)`: Linux reads its configured range, the
/// others use the IANA one.
fn ephemeral_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .unwrap_or(49152)
}

/// crs-k0bj: a port a test frees and then expects to rebind must not be one an unrelated
/// `bind(0)` (an echo server, a relay) can draw in between, so `free_port` stays out of the
/// OS's ephemeral range.
#[test]
fn a_test_port_is_never_one_the_os_hands_out() {
    let start = ephemeral_start();
    for _ in 0..50 {
        let port = free_port();
        assert!(
            port < start,
            "{port} is inside the ephemeral range {start}.."
        );
    }
}

/// A TCP echo server on loopback; its address.
fn echo() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 || conn.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Connect to `addr` and check it echoes; the open connection.
fn round_trip(addr: &str) -> std::net::TcpStream {
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(LONG)).unwrap();
    conn.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    conn.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    conn
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn mapping_error(result: Result<impl std::fmt::Debug, Error>) -> MappingError {
    match result {
        Err(Error::Mapping(e)) => e,
        other => panic!("expected a mapping error, got {other:?}"),
    }
}

/// §8: with an identity whose policy allows mappings, `mappings` is agreed and its limits
/// are the server's answer.
#[tokio::test]
async fn mappings_are_negotiated_with_their_limits() {
    let s = setup(Some(policy())).await;
    let limits: MappingLimits = s.client.mappings_negotiated().expect("agreed");
    assert_eq!((limits.max, limits.rate.as_str()), (8, "10/s"));
    assert!(s.client.mappings().is_empty());
}

/// §8: without the permission nothing is agreed, and every operation says so.
#[tokio::test]
async fn without_the_permission_operations_are_not_negotiated() {
    let s = setup(None).await;
    assert_eq!(s.client.mappings_negotiated(), None);
    let add = s
        .client
        .add_mapping(Mapping::new(
            "web",
            format!("R:127.0.0.1:{}:x:1", free_port()),
        ))
        .await;
    assert!(
        matches!(mapping_error(add), MappingError::NotNegotiated(_)),
        "add"
    );
    let remove = s.client.remove_mapping("web", Duration::ZERO).await;
    assert!(
        matches!(mapping_error(remove), MappingError::NotNegotiated(_)),
        "remove"
    );
}

/// §8, §5: a reverse mapping is bound by the server and reaches the client's local target;
/// once `remove_mapping` returns, nothing listens on the bind and the live connection is
/// closed.
#[tokio::test]
async fn a_reverse_mapping_is_added_reached_listed_and_removed() {
    let s = setup(Some(policy())).await;
    let target = echo();
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:{target}");
    let stats = s
        .client
        .add_mapping(Mapping::new("web", remote.clone()))
        .await
        .unwrap();
    let bound = format!("127.0.0.1:{port}");
    assert_eq!(stats.id.as_deref(), Some("web"));
    assert_eq!(stats.remote, remote);
    assert_eq!(stats.state, MappingState::Active);
    assert_eq!(stats.bound.as_deref(), Some(bound.as_str()));
    let conn = {
        let bound = bound.clone();
        blocking(move || round_trip(&bound)).await
    };
    let listed = s.client.mappings();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_deref(), Some("web"));
    let closed = s
        .client
        .remove_mapping("web", Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(closed, 1);
    assert!(free(&bound), "the bind is closed");
    blocking(move || {
        let mut conn = conn;
        let mut buf = [0u8; 1];
        assert!(
            matches!(conn.read(&mut buf), Ok(0) | Err(_)),
            "the live connection is closed"
        );
    })
    .await;
    assert!(s.client.mappings().is_empty());
    drop(s.server);
}

/// A UDP echo server on loopback; its address.
fn udp_echo() -> String {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], peer);
        }
    });
    addr
}

/// Send `payload` to `addr` from a new socket and return what comes back, if anything.
fn udp_round_trip(addr: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(LONG)).unwrap();
    socket.send_to(payload, addr).unwrap();
    let mut buf = [0u8; 2048];
    let n = socket.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

/// §4, §8: a reverse `/udp` mapping is bound by the server as a UDP socket, each peer's
/// datagrams reach the client's local target and the replies come back to that peer; once
/// `remove_mapping` returns, the bind is free.
#[tokio::test]
async fn a_reverse_udp_mapping_is_added_reached_and_removed() {
    let s = setup(Some(policy())).await;
    let target = udp_echo();
    let port = free_port();
    let stats = s
        .client
        .add_mapping(Mapping::new(
            "dns",
            format!("R:127.0.0.1:{port}:{target}/udp"),
        ))
        .await
        .unwrap();
    let bound = format!("127.0.0.1:{port}");
    assert_eq!(stats.state, MappingState::Active);
    assert_eq!(stats.bound.as_deref(), Some(bound.as_str()));
    for peer in [&b"one"[..], b"two"] {
        let (bound, peer) = (bound.clone(), peer.to_vec());
        let got = {
            let peer = peer.clone();
            blocking(move || udp_round_trip(&bound, &peer)).await
        };
        assert_eq!(got, Some(peer), "one echo each");
    }
    s.client
        .remove_mapping("dns", Duration::ZERO)
        .await
        .unwrap();
    assert!(udp_free(&bound), "the bind is closed");
    drop(s.server);
}

/// §4, §8: a forward `/udp` mapping listens on a local UDP port, and its datagrams reach the
/// destination the server dials, and the replies come back.
#[tokio::test]
async fn a_forward_udp_mapping_listens_locally_and_is_removed() {
    let s = setup(Some(policy())).await;
    let target = udp_echo();
    let local = format!("127.0.0.1:{}", free_port());
    s.client
        .add_mapping(Mapping::new("dns", format!("{local}:{target}/udp")))
        .await
        .unwrap();
    let got = {
        let local = local.clone();
        blocking(move || udp_round_trip(&local, b"ping")).await
    };
    assert_eq!(got.as_deref(), Some(&b"ping"[..]));
    s.client
        .remove_mapping("dns", Duration::ZERO)
        .await
        .unwrap();
    assert!(udp_free(&local), "the local socket is closed");
}

/// §3: a rule for `tcp` does not allow a `udp` mapping, forward or reverse.
#[tokio::test]
async fn a_tcp_rule_does_not_allow_a_udp_mapping() {
    let s = setup(Some(serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535", "proto": "tcp"}],
        "reverse": [{"bind": "127.0.0.1", "ports": "1024-65535", "proto": "tcp"}]
    })))
    .await;
    let target = udp_echo();
    let port = free_port();
    for remote in [
        format!("R:127.0.0.1:{port}:{target}/udp"),
        format!("127.0.0.1:{port}:{target}/udp"),
    ] {
        let error = mapping_error(s.client.add_mapping(Mapping::new("dns", remote)).await);
        assert!(matches!(error, MappingError::Denied(_)), "{error:?}");
    }
    assert!(udp_free(&format!("127.0.0.1:{port}")));
}

/// 0013 §10: a `deny` beside the rules wins over a rule that allows the mapping, for a
/// reverse bind and a forward alike; a mapping it does not cover is added.
#[tokio::test]
async fn a_deny_beats_the_rule_that_allows_the_mapping() {
    let denied = free_port();
    let s = setup(Some(serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}],
        "reverse": [{"bind": "127.0.0.1", "ports": "1024-65535"}],
        "deny": [format!("127.0.0.1:{denied}")]
    })))
    .await;
    for remote in [
        format!("R:127.0.0.1:{denied}:x:1"),
        format!("127.0.0.1:{}:127.0.0.1:{denied}", free_port()),
    ] {
        match mapping_error(s.client.add_mapping(Mapping::new("web", remote)).await) {
            MappingError::Denied(text) => {
                assert!(text.contains("not allowed: deny[0]"), "{text}")
            }
            other => panic!("{other:?}"),
        }
    }
    let ok = format!("R:127.0.0.1:{}:x:1", free_port());
    s.client.add_mapping(Mapping::new("web", ok)).await.unwrap();
}

/// §8: the server's refusals become `MappingError`s, and nothing is kept.
#[tokio::test]
async fn refusals_are_mapping_errors() {
    let s = setup(Some(policy())).await;
    let denied = s
        .client
        .add_mapping(Mapping::new(
            "web",
            format!("R:0.0.0.0:{}:x:1", free_port()),
        ))
        .await;
    match mapping_error(denied) {
        MappingError::Denied(text) => assert!(text.contains("not allowed"), "{text}"),
        other => panic!("{other:?}"),
    }
    let remote = format!("R:127.0.0.1:{}:x:1", free_port());
    s.client
        .add_mapping(Mapping::new("web", remote.clone()))
        .await
        .unwrap();
    let duplicate = s.client.add_mapping(Mapping::new("web", remote)).await;
    assert!(matches!(mapping_error(duplicate), MappingError::Duplicate));
    let invalid = s
        .client
        .add_mapping(Mapping::new(
            "a b",
            format!("R:127.0.0.1:{}:x:1", free_port()),
        ))
        .await;
    assert!(matches!(mapping_error(invalid), MappingError::Invalid(_)));
    let unsupported = s.client.add_mapping(Mapping::new("s", "socks")).await;
    assert!(matches!(
        mapping_error(unsupported),
        MappingError::Unsupported(_)
    ));
    let missing = s.client.remove_mapping("nope", Duration::ZERO).await;
    assert!(matches!(mapping_error(missing), MappingError::NotFound));
    assert_eq!(s.client.mappings().len(), 1, "only web");
}

/// The connection is closed: it reads EOF or an error.
async fn assert_closed(conn: std::net::TcpStream) {
    blocking(move || {
        let mut conn = conn;
        let mut buf = [0u8; 1];
        assert!(
            matches!(conn.read(&mut buf), Ok(0) | Err(_)),
            "the live connection is closed"
        );
    })
    .await;
}

/// §8, §5: a forward mapping listens locally and its connections reach the destination the
/// server dials; once `remove_mapping` returns, the local listener and its live connections
/// are closed.
#[tokio::test]
async fn a_forward_mapping_listens_locally_and_is_removed() {
    let s = setup(Some(policy())).await;
    let target = echo();
    let local = format!("127.0.0.1:{}", free_port());
    let remote = format!("{local}:{target}");
    let stats = s
        .client
        .add_mapping(Mapping::new("db", remote.clone()))
        .await
        .unwrap();
    assert_eq!(
        (stats.remote.as_str(), &stats.state, &stats.bound),
        (remote.as_str(), &MappingState::Active, &None)
    );
    let conn = {
        let local = local.clone();
        blocking(move || round_trip(&local)).await
    };
    let closed = s.client.remove_mapping("db", Duration::ZERO).await.unwrap();
    assert_eq!(closed, 1);
    assert!(free(&local), "the local listener is closed");
    assert_closed(conn).await;
    assert!(s.client.mappings().is_empty());
}

/// The open connection `conn` echoes once more.
async fn ping_again(conn: std::net::TcpStream) -> std::net::TcpStream {
    blocking(move || {
        let mut conn = conn;
        conn.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        conn
    })
    .await
}

/// 0011 §5 with a Drain (crs-5xdo): a forward mapping stops listening at once, its live
/// connection keeps working while it drains, and `remove_mapping` returns once the deadline
/// has closed it.
#[tokio::test]
async fn a_forward_mapping_drains_before_it_closes_its_connections() {
    let s = setup(Some(policy())).await;
    let local = format!("127.0.0.1:{}", free_port());
    s.client
        .add_mapping(Mapping::new("db", format!("{local}:{}", echo())))
        .await
        .unwrap();
    let conn = {
        let local = local.clone();
        blocking(move || round_trip(&local)).await
    };
    let started = std::time::Instant::now();
    let removal = async {
        let closed = s
            .client
            .remove_mapping("db", Duration::from_millis(1500))
            .await
            .unwrap();
        (closed, started.elapsed())
    };
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(free(&local), "the local listener is closed at once");
        ping_again(conn).await
    };
    let ((closed, took), conn) = tokio::join!(removal, meanwhile);
    assert_eq!(closed, 1, "the connection that was live");
    assert!(
        took >= Duration::from_millis(1200),
        "returned after {took:?}"
    );
    assert_closed(conn).await;
    assert!(s.client.mappings().is_empty());
}

/// The same for a reverse mapping: the call returns once the server has stopped listening,
/// and the connection is closed at the deadline.
#[tokio::test]
async fn a_reverse_mapping_drains_its_connections_on_the_server() {
    let s = setup(Some(policy())).await;
    let port = free_port();
    s.client
        .add_mapping(Mapping::new(
            "web",
            format!("R:127.0.0.1:{port}:{}", echo()),
        ))
        .await
        .unwrap();
    let bound = format!("127.0.0.1:{port}");
    let conn = {
        let bound = bound.clone();
        blocking(move || round_trip(&bound)).await
    };
    let closed = s
        .client
        .remove_mapping("web", Duration::from_millis(800))
        .await
        .unwrap();
    assert_eq!(closed, 1, "the connection that was live");
    assert!(free(&bound), "the bind is closed");
    let conn = ping_again(conn).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_closed(conn).await;
}

/// A forward mapping whose local port is taken fails before asking the server, and
/// nothing is kept.
#[tokio::test]
async fn a_taken_local_port_is_bind_failed() {
    let s = setup(Some(policy())).await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote = format!("{}:{}", taken.local_addr().unwrap(), echo());
    let add = s.client.add_mapping(Mapping::new("db", remote)).await;
    assert!(matches!(mapping_error(add), MappingError::BindFailed(_)));
    assert!(s.client.mappings().is_empty());
    let local = format!("127.0.0.1:{}", free_port());
    s.client
        .add_mapping(Mapping::new("db", format!("{local}:{}", echo())))
        .await
        .expect("the id is free on the server too");
}

/// §4: `replace_mapping` moves a mapping atomically: the new one works, the old bind is
/// closed, and the list shows the new remote.
#[tokio::test]
async fn replace_moves_a_reverse_mapping() {
    let s = setup(Some(policy())).await;
    let target = echo();
    let (old, new) = (free_port(), free_port());
    let remote = |port: u16| format!("R:127.0.0.1:{port}:{target}");
    s.client
        .add_mapping(Mapping::new("web", remote(old)))
        .await
        .unwrap();
    let stats = s
        .client
        .replace_mapping(Mapping::new("web", remote(new)))
        .await
        .unwrap();
    let bound = format!("127.0.0.1:{new}");
    assert_eq!(stats.bound.as_deref(), Some(bound.as_str()));
    assert!(free(&format!("127.0.0.1:{old}")), "the old bind is closed");
    blocking(move || round_trip(&bound)).await;
    let listed = s.client.mappings();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].remote, remote(new));
}

/// §4: a replacement the server refuses leaves the old mapping in place; replacing an
/// unknown id is `NotFound`.
#[tokio::test]
async fn a_refused_replace_keeps_the_old_mapping() {
    let s = setup(Some(policy())).await;
    let target = echo();
    let port = free_port();
    let remote = format!("R:127.0.0.1:{port}:{target}");
    s.client
        .add_mapping(Mapping::new("web", remote.clone()))
        .await
        .unwrap();
    let refused = s
        .client
        .replace_mapping(Mapping::new(
            "web",
            format!("R:0.0.0.0:{}:x:1", free_port()),
        ))
        .await;
    assert!(matches!(mapping_error(refused), MappingError::Denied(_)));
    assert_eq!(s.client.mappings()[0].remote, remote);
    blocking(move || round_trip(&format!("127.0.0.1:{port}"))).await;
    let unknown = s
        .client
        .replace_mapping(Mapping::new(
            "nope",
            format!("R:127.0.0.1:{}:x:1", free_port()),
        ))
        .await;
    assert!(matches!(mapping_error(unknown), MappingError::NotFound));
}

/// §4: replacing a forward mapping on the same local port keeps the listener (it could not
/// be bound twice); the old connections are closed and new ones work.
#[tokio::test]
async fn replace_on_the_same_local_port_keeps_the_listener() {
    let s = setup(Some(policy())).await;
    let local = format!("127.0.0.1:{}", free_port());
    s.client
        .add_mapping(Mapping::new("db", format!("{local}:{}", echo())))
        .await
        .unwrap();
    let conn = {
        let local = local.clone();
        blocking(move || round_trip(&local)).await
    };
    s.client
        .replace_mapping(Mapping::new("db", format!("{local}:{}", echo())))
        .await
        .unwrap();
    assert_closed(conn).await;
    blocking(move || round_trip(&local)).await;
}

/// Poll `done` until it holds, for up to `LONG`.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    timeout(LONG, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// Whether `addr` echoes now.
fn echoes(addr: &str) -> bool {
    let Ok(mut conn) = std::net::TcpStream::connect(addr) else {
        return false;
    };
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 4];
    conn.write_all(b"ping").is_ok() && conn.read_exact(&mut buf).is_ok() && &buf == b"ping"
}

/// A client connected to its server through a relay.
struct Relayed {
    client: Client,
    server: chisel_server::Server,
    relay: Relay,
    file: TempFile,
    key: test_keys::PrivateKey,
}

/// A client of a server with `mappings` for alice, through a relay; it lists the server's
/// mappings every `list`.
async fn relayed(mappings: serde_json::Value, list: Duration) -> Relayed {
    let key = test_keys::ed25519();
    let file = identities(&key, Some(mappings));
    let server = server(&file, "0").await;
    let relay = Relay::start("127.0.0.1:0", server.local_addr().unwrap()).await;
    let mut config = Config::default();
    config.server = relay.addr.to_string();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identity = test_keys::openssh(&key);
    config.min_retry_interval = Duration::from_millis(50);
    config.max_retry_interval = Duration::from_millis(200);
    config.mappings_list_interval = list;
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    Relayed {
        client,
        server,
        relay,
        file,
        key,
    }
}

impl Relayed {
    /// Cut the connection, wait until the client has seen it go, then let it back.
    async fn outage(&mut self) {
        self.cut().await;
        self.restore().await;
    }

    /// Cut the connection and wait until the client has seen it go. It cannot reconnect
    /// until [`Relayed::restore`].
    async fn cut(&mut self) {
        self.relay.stop().await;
        let client = &self.client;
        eventually("the client saw the outage", || {
            client.extensions().is_none()
        })
        .await;
    }

    /// Let the client reach the server again.
    async fn restore(&mut self) {
        let to = self.server.local_addr().unwrap();
        self.relay = Relay::start(&self.relay.addr.to_string(), to).await;
    }

    /// Give alice `mappings` in the server's identities file.
    fn set_policy(&self, mappings: serde_json::Value) {
        let alice = serde_json::json!({
            "keys": [self.key.public_key().to_openssh().unwrap()],
            "remotes": ["*"],
            "mappings": mappings,
        });
        std::fs::write(
            self.file.path(),
            serde_json::json!({ "alice": alice }).to_string(),
        )
        .unwrap();
    }
}

/// §9: mappings belong to the client, not the session. After a reconnect each one is added
/// again; the forward listener stays bound throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_re_adds_every_mapping() {
    let mut r = relayed(policy(), Duration::from_secs(3600)).await;
    let target = echo();
    let reverse = format!("127.0.0.1:{}", free_port());
    let local = format!("127.0.0.1:{}", free_port());
    r.client
        .add_mapping(Mapping::new("web", format!("R:{reverse}:{target}")))
        .await
        .unwrap();
    r.client
        .add_mapping(Mapping::new("db", format!("{local}:{target}")))
        .await
        .unwrap();
    assert!(!free(&reverse), "the probe sees the live reverse listener");
    // The client stays cut off while the bind is checked: once it reconnects, the re-add
    // binds it again within milliseconds.
    r.cut().await;
    eventually("the session's end closed its reverse bind", || {
        free(&reverse)
    })
    .await;
    assert!(
        std::net::TcpStream::connect(&local).is_ok(),
        "the forward listener stays bound"
    );
    r.restore().await;
    assert!(timeout(LONG, r.client.ready()).await.unwrap());
    eventually("the reverse mapping came back", || echoes(&reverse)).await;
    eventually("the forward mapping works again", || echoes(&local)).await;
    let states: Vec<MappingState> = r.client.mappings().into_iter().map(|m| m.state).collect();
    assert_eq!(states, [MappingState::Active, MappingState::Active]);
}

/// §9: a re-add the new policy refuses marks that mapping `Failed`; the others come up,
/// and a failed one can still be removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_re_add_is_failed() {
    let mut r = relayed(policy(), Duration::from_secs(3600)).await;
    let target = echo();
    let reverse = format!("127.0.0.1:{}", free_port());
    let local = format!("127.0.0.1:{}", free_port());
    r.client
        .add_mapping(Mapping::new("web", format!("R:{reverse}:{target}")))
        .await
        .unwrap();
    r.client
        .add_mapping(Mapping::new("db", format!("{local}:{target}")))
        .await
        .unwrap();
    r.set_policy(serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}]
    }));
    eventually("the server applied the new policy", || free(&reverse)).await;
    r.outage().await;
    assert!(timeout(LONG, r.client.ready()).await.unwrap());
    eventually("the forward mapping works again", || echoes(&local)).await;
    let listed = r.client.mappings();
    match &listed[0].state {
        MappingState::Failed(why) => assert!(why.contains("not allowed"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(listed[1].state, MappingState::Active);
    assert_eq!(
        r.client
            .remove_mapping("web", Duration::ZERO)
            .await
            .unwrap(),
        0
    );
    assert_eq!(r.client.mappings().len(), 1);
}

/// §5: v1 has no server-to-client notifications. A mapping the server tears down after a
/// policy reload shows as `Failed` after the client's next periodic list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_periodic_list_finds_a_mapping_the_server_removed() {
    let r = relayed(policy(), Duration::from_millis(100)).await;
    let reverse = format!("127.0.0.1:{}", free_port());
    r.client
        .add_mapping(Mapping::new("web", format!("R:{reverse}:{}", echo())))
        .await
        .unwrap();
    r.set_policy(serde_json::json!({
        "max": 8,
        "reverse": [{"bind": "127.0.0.1", "ports": "1-1023"}]
    }));
    let client = &r.client;
    eventually("the client never saw the teardown", || {
        matches!(client.mappings()[0].state, MappingState::Failed(_))
    })
    .await;
}

/// crs-vsmm: a host-name deny refuses a forward by the name it asked for, where the same
/// destination as an address is not covered by it.
#[tokio::test]
async fn a_host_name_deny_refuses_the_forward_by_name() {
    let target = echo();
    let port = target.rsplit(':').next().unwrap().to_owned();
    let s = setup(Some(serde_json::json!({
        "max": 8,
        "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}, {"to": "localhost", "ports": "1024-65535"}],
        "deny": ["localhost", "*.blocked.example"]
    })))
    .await;
    let by_name = format!("127.0.0.1:{}:localhost:{port}", free_port());
    match mapping_error(s.client.add_mapping(Mapping::new("web", by_name)).await) {
        MappingError::Denied(text) => assert!(text.contains("not allowed: deny[0]"), "{text}"),
        other => panic!("{other:?}"),
    }
    let by_address = format!("127.0.0.1:{}:{target}", free_port());
    s.client
        .add_mapping(Mapping::new("web", by_address))
        .await
        .unwrap();
}

/// crs-vsmm: a source-CIDR deny matches the pool address of an identity that has one, so a
/// mapping of that identity is refused by it; a CIDR that does not hold the address does not.
#[tokio::test]
async fn a_source_cidr_deny_matches_the_identitys_pool_address() {
    for (from, refused) in [("100.99.0.0/16", true), ("100.98.0.0/16", false)] {
        let key = test_keys::ed25519();
        let file = TempFile::new(
            "identities.json",
            &serde_json::json!({"alice": {
                "keys": [key.public_key().to_openssh().unwrap()],
                "vpn": {"allow": ["10.0.0.0/8"]},
                "mappings": {
                    "max": 8,
                    "forward": [{"to": "127.0.0.0/8", "ports": "1024-65535"}],
                    "deny": [format!("{from} -> 127.0.0.1")]
                }
            }})
            .to_string(),
        );
        let mut config = chisel_server::Config::default();
        config.key_seed = "client-mappings-test".into();
        config.extended = true;
        config.extension_domain = DOMAIN.into();
        config.identities = file.path().to_owned();
        config.vpn = true;
        config.vpn_pool = vec!["100.99.0.0/16".into(), "fd00:99::/48".into()];
        let server = chisel_server::Server::new(config).unwrap();
        server.start("127.0.0.1", "0").await.unwrap();
        let client = client(&server, &key);
        client.start().await.unwrap();
        assert!(timeout(LONG, client.ready()).await.expect("connects"));
        let remote = format!("127.0.0.1:{}:{}", free_port(), echo());
        let added = client.add_mapping(Mapping::new("web", remote)).await;
        if refused {
            match mapping_error(added) {
                MappingError::Denied(text) => {
                    assert!(text.contains("not allowed: deny[0]"), "{from}: {text}")
                }
                other => panic!("{from}: {other:?}"),
            }
        } else {
            added.unwrap_or_else(|e| panic!("{from}: {e}"));
        }
    }
}

/// Decision 0010 §4, slice G0: each dynamic mapping counts its open connections and the bytes
/// it carried each way: into the tunnel (sent) and out of it (received).
#[tokio::test]
async fn dynamic_mappings_count_connections_and_bytes_each_way() {
    use common::{PING, PONG, ping_pong, replier};
    let s = setup(Some(policy())).await;
    let target = replier();
    let local = format!("127.0.0.1:{}", free_port());
    let bind = format!("127.0.0.1:{}", free_port());
    for (id, remote) in [
        ("fwd", format!("{local}:{target}")),
        ("rev", format!("R:{bind}:{target}")),
    ] {
        let added = s
            .client
            .add_mapping(Mapping::new(id, remote))
            .await
            .unwrap();
        assert_eq!(
            (added.connections, added.bytes_sent, added.bytes_received),
            (0, 0, 0)
        );
    }
    let counters = |id: &str| {
        let m = s
            .client
            .mappings()
            .into_iter()
            .find(|m| m.id.as_deref() == Some(id));
        m.map(|m| (m.connections, m.bytes_sent, m.bytes_received))
    };
    let (ping, pong) = (PING.len() as u64, PONG.len() as u64);
    let conns = blocking(move || (ping_pong(&local), ping_pong(&bind))).await;
    eventually("both connections open and counted", || {
        counters("fwd") == Some((1, ping, pong)) && counters("rev") == Some((1, pong, ping))
    })
    .await;
    drop(conns);
    eventually("both closed, their bytes kept", || {
        counters("fwd") == Some((0, ping, pong)) && counters("rev") == Some((0, pong, ping))
    })
    .await;
}
