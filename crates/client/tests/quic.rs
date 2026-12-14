//! The QUIC data path, slice 1 (decision 0008, amendment 1; crs-10g.10): an extended pair
//! with `quic` on attaches a QUIC connection to the SSH session through the `quic-endpoint`
//! request, and anything short of that stays on the websocket path.

use std::time::Duration;

use chisel_client::{Client, Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

#[allow(dead_code)]
mod common;
use common::{LONG, Lines, capture, echo, free_port, round_trips, said};

const DOMAIN: &str = "chisel.test";

/// Waits for a log line to appear.
async fn hears(lines: &Lines, text: &str) -> bool {
    timeout(LONG, async {
        while !said(lines, text) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

struct Pair {
    _authfile: Option<chisel_test_keys::TempFile>,
    client: Client,
    client_log: Lines,
    server_log: Lines,
    server: chisel_server::Server,
}

#[derive(Clone)]
struct Setup {
    server_quic: bool,
    client_quic: bool,
    require_pq: bool,
    /// The server's `--socks5`.
    socks5: bool,
    /// The server's `--reverse`.
    reverse: bool,
    advertise: &'static str,
    /// The client's remotes.
    remotes: Vec<String>,
    /// An authfile's contents (`{"user:pass": ["address regex"]}`), with the client logging in.
    authfile: Option<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            server_quic: true,
            client_quic: true,
            require_pq: false,
            socks5: false,
            reverse: false,
            advertise: "",
            remotes: Vec::new(),
            authfile: None,
        }
    }
}

async fn connected(setup: Setup) -> Pair {
    match started(setup).await {
        Ok(pair) => pair,
        Err(s) => panic!("the client stopped: {}; {:?}", s.why, s.client_log),
    }
}

/// Why a client stopped before it was ready (at its first failure), and both ends' logs.
struct Stopped {
    why: String,
    client_log: Vec<String>,
    server_log: Vec<String>,
}

/// A started pair whose client is ready, or why it stopped: a listener it could not bind, as it
/// was made or after, or a remote the server refused, say.
async fn started(setup: Setup) -> Result<Pair, Stopped> {
    let (server_sink, server_log) = capture();
    let (client_sink, client_log) = capture();
    let mut sconfig = chisel_server::Config::default();
    sconfig.key_seed = "quic-test".into();
    sconfig.extended = true;
    sconfig.extension_domain = DOMAIN.into();
    sconfig.quic = setup.server_quic;
    sconfig.quic_advertise = setup.advertise.into();
    sconfig.require_pq = setup.require_pq;
    sconfig.socks5 = setup.socks5;
    sconfig.reverse = setup.reverse;
    sconfig.verbose = true;
    let authfile = setup
        .authfile
        .map(|json| chisel_test_keys::TempFile::new("users.json", json));
    if let Some(file) = &authfile {
        sconfig.auth_file = file.path().into();
    }
    sconfig.log = Some(server_sink);
    let server = chisel_server::Server::new(sconfig).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let mut config = Config::default();
    config.server = format!("http://127.0.0.1:{port}");
    config.extended = true;
    config.quic = setup.client_quic;
    config.require_pq = setup.require_pq;
    config.log = Some(client_sink);
    config.verbose = true;
    config.max_retry_count = Some(0);
    config.remotes = setup.remotes;
    if setup.authfile.is_some() {
        config.auth = "user:pass".into();
    }
    config.fingerprint = server.fingerprint().to_owned();
    let stopped = |why: String| Stopped {
        why,
        client_log: client_log.lock().unwrap().clone(),
        server_log: server_log.lock().unwrap().clone(),
    };
    let client = Client::new(config).map_err(|e| stopped(e.to_string()))?;
    client.start().await.map_err(|e| stopped(e.to_string()))?;
    if !timeout(LONG, client.ready()).await.unwrap() {
        let why = client.wait().await.err().map(|e| e.to_string());
        return Err(stopped(why.unwrap_or_default()));
    }
    Ok(Pair {
        _authfile: authfile,
        client,
        client_log,
        server_log,
        server,
    })
}

#[tokio::test]
async fn an_extended_pair_with_quic_attaches_a_quic_connection() {
    let p = connected(Setup::default()).await;
    let port = p.server.local_addr().unwrap().port();
    assert!(
        hears(
            &p.client_log,
            &format!("QUIC data path: connected to 127.0.0.1:{port}")
        )
        .await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
    assert!(
        hears(&p.server_log, "QUIC attached from 127.0.0.1:").await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
}

#[tokio::test]
async fn the_hybrid_groups_alone_still_attach_with_require_pq() {
    let p = connected(Setup {
        require_pq: true,
        ..Setup::default()
    })
    .await;
    assert!(hears(&p.server_log, "QUIC attached from").await);
    assert!(hears(&p.client_log, "QUIC data path: connected to").await);
}

#[tokio::test]
async fn a_server_without_quic_leaves_a_client_that_asks_on_the_websocket_path() {
    let p = connected(Setup {
        server_quic: false,
        ..Setup::default()
    })
    .await;
    sleep(Duration::from_millis(500)).await;
    assert!(!said(&p.client_log, "QUIC data path"));
    assert!(!said(&p.server_log, "QUIC attached"));
    assert!(p.client.negotiated().is_some(), "the session is fine");
}

#[tokio::test]
async fn a_client_that_does_not_ask_is_never_offered_quic() {
    let p = connected(Setup {
        client_quic: false,
        ..Setup::default()
    })
    .await;
    sleep(Duration::from_millis(500)).await;
    assert!(!said(&p.client_log, "QUIC"));
    assert!(!said(&p.server_log, "QUIC attached"));
}

#[tokio::test]
async fn an_endpoint_nothing_answers_at_falls_back_to_the_websocket_path() {
    let p = connected(Setup {
        advertise: "127.0.0.1:9",
        ..Setup::default()
    })
    .await;
    assert!(
        hears(&p.client_log, "QUIC unavailable (").await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
    assert!(said(&p.client_log, "using the websocket path"));
    assert!(p.client.negotiated().is_some(), "the session stays up");
}

#[tokio::test]
async fn the_quic_connection_ends_with_its_session() {
    let p = connected(Setup::default()).await;
    assert!(hears(&p.server_log, "QUIC attached from").await);
    p.client.close();
    timeout(LONG, p.client.wait()).await.unwrap().unwrap();
    assert!(
        hears(&p.server_log, "QUIC path closed with the session").await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
}

/// The message of a refused setting: `new` must have failed.
fn refusal<T>(result: Result<T, impl std::fmt::Display>) -> String {
    match result {
        Ok(_) => panic!("the setting was accepted"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn quic_is_an_extension_setting_that_needs_the_extension_domain() {
    let mut config = Config::default();
    config.server = "http://127.0.0.1:1".into();
    config.quic = true;
    assert!(refusal(Client::new(config)).contains("quic requires extended"));

    let mut sconfig = chisel_server::Config::default();
    sconfig.quic = true;
    assert!(refusal(chisel_server::Server::new(sconfig)).contains("quic requires extended"));

    let mut sconfig = chisel_server::Config::default();
    sconfig.extended = true;
    sconfig.quic = true;
    assert!(
        refusal(chisel_server::Server::new(sconfig)).contains("quic requires extension_domain")
    );
}

/// Waits until both sides say the QUIC connection is attached.
async fn attached(p: &Pair) {
    assert!(hears(&p.server_log, "QUIC attached from").await);
    assert!(hears(&p.client_log, "QUIC data path: connected to").await);
}

#[tokio::test]
async fn a_forward_tunnel_goes_over_quic_once_attached() {
    let target = echo().await;
    let to = format!("127.0.0.1:{target}");
    let (p, local) = forwarded_on(free_port, &to, Setup::default()).await;
    attached(&p).await;
    assert!(round_trips(local).await);
    assert!(
        hears(&p.server_log, &format!("QUIC stream to 127.0.0.1:{target}")).await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
    assert!(
        hears(&p.client_log, "tun: proxy#127.0.0.1").await,
        "the entry side logs as it does over SSH"
    );
}

#[tokio::test]
async fn a_tunnel_goes_over_the_websocket_path_when_quic_is_unavailable() {
    let target = echo().await;
    let to = format!("127.0.0.1:{target}");
    let (p, local) = forwarded_on(
        free_port,
        &to,
        Setup {
            advertise: "127.0.0.1:9",
            ..Setup::default()
        },
    )
    .await;
    assert!(hears(&p.client_log, "QUIC unavailable (").await);
    assert!(round_trips(local).await);
    assert!(!said(&p.server_log, "QUIC stream to"));
}

#[tokio::test]
async fn a_tunnel_over_quic_works_with_require_pq() {
    let target = echo().await;
    let to = format!("127.0.0.1:{target}");
    let (p, local) = forwarded_on(
        free_port,
        &to,
        Setup {
            require_pq: true,
            ..Setup::default()
        },
    )
    .await;
    attached(&p).await;
    assert!(round_trips(local).await);
    assert!(said(&p.server_log, "QUIC stream to"));
}

#[tokio::test]
async fn the_acl_refuses_a_tunnel_over_quic_as_it_does_over_ssh() {
    let target = echo().await;
    let allowed =
        Box::leak(format!(r#"{{"user:pass": ["^127\\.0\\.0\\.1:{target}$"]}}"#).into_boxed_str());
    let to = format!("127.0.0.1:{target}");
    let (p, local) = forwarded_on(
        free_port,
        &to,
        Setup {
            authfile: Some(allowed),
            ..Setup::default()
        },
    )
    .await;
    attached(&p).await;
    assert!(round_trips(local).await, "allowed at first");
    // The ACL is re-read for every tunnel, so a reload applies to a connected client.
    std::fs::write(
        p._authfile.as_ref().unwrap().path(),
        r#"{"user:pass": ["^127\\.0\\.0\\.1:1$"]}"#,
    )
    .unwrap();
    let refused = timeout(LONG, async {
        while round_trips(local).await {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(refused.is_ok(), "the reload never took effect");
    assert!(hears(&p.server_log, "Denied connection to").await);
    assert!(hears(&p.client_log, "Stream error: access denied").await);
    assert!(
        hears(&p.server_log, "QUIC stream to").await,
        "the refusal came over QUIC"
    );
}

/// A port no UDP socket has: `free_port` checks TCP only, and a parallel test's echo server
/// may hold the same number on UDP.
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A UDP echo server on loopback; its port.
async fn udp_echo() -> u16 {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    port
}

/// Sends `payload` to the local UDP `port` and returns what comes back within [`LONG`].
async fn udp_round_trip(port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(payload, ("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 2048];
    let n = timeout(LONG, socket.recv(&mut buf)).await.ok()?.ok()?;
    Some(buf[..n].to_vec())
}

#[tokio::test]
async fn a_udp_tunnel_goes_over_quic_datagrams_once_attached() {
    let target = udp_echo().await;
    let to = format!("127.0.0.1:{target}/udp");
    let (p, local) = forwarded_on(free_udp_port, &to, Setup::default()).await;
    attached(&p).await;
    assert_eq!(
        udp_round_trip(local, b"datagram").await.as_deref(),
        Some(&b"datagram"[..])
    );
    assert!(
        hears(
            &p.server_log,
            &format!("QUIC flow to 127.0.0.1:{target}/udp")
        )
        .await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
}

#[tokio::test]
async fn a_udp_tunnel_goes_over_the_websocket_path_when_quic_is_unavailable() {
    let target = udp_echo().await;
    let to = format!("127.0.0.1:{target}/udp");
    let (p, local) = forwarded_on(
        free_udp_port,
        &to,
        Setup {
            advertise: "127.0.0.1:9",
            ..Setup::default()
        },
    )
    .await;
    assert!(hears(&p.client_log, "QUIC unavailable (").await);
    assert_eq!(
        udp_round_trip(local, b"over ssh").await.as_deref(),
        Some(&b"over ssh"[..])
    );
    assert!(!said(&p.server_log, "QUIC flow to"));
}

/// crs-gna0: a forward remote's port can be taken between `free_udp_port` picking it and the
/// client binding it, and the client then stops, so the pair moves to another port rather than
/// fail.
#[tokio::test]
async fn a_forward_port_taken_before_the_client_binds_it_is_tried_again() {
    let target = udp_echo().await;
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let mut ports = [taken]
        .into_iter()
        .chain(std::iter::repeat_with(free_udp_port));
    let to = format!("127.0.0.1:{target}/udp");
    let (p, local) = forwarded_on(|| ports.next().unwrap(), &to, Setup::default()).await;
    assert_ne!(local, taken);
    attached(&p).await;
    assert_eq!(
        udp_round_trip(local, b"moved").await.as_deref(),
        Some(&b"moved"[..])
    );
}

#[tokio::test]
async fn a_udp_tunnel_over_quic_works_with_require_pq() {
    let target = udp_echo().await;
    let to = format!("127.0.0.1:{target}/udp");
    let (p, local) = forwarded_on(
        free_udp_port,
        &to,
        Setup {
            require_pq: true,
            ..Setup::default()
        },
    )
    .await;
    attached(&p).await;
    assert_eq!(
        udp_round_trip(local, b"pq").await.as_deref(),
        Some(&b"pq"[..])
    );
    assert!(said(&p.server_log, "QUIC flow to"));
}

/// A port free on both TCP and UDP, as a `udpsocks` remote needs.
fn free_shared_port() -> u16 {
    loop {
        let port = free_udp_port();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A connected pair with one `udpsocks` remote, and its local port.
async fn udpsocks(setup: Setup) -> (Pair, u16) {
    forwarded_on(free_shared_port, "udpsocks", setup).await
}

/// A SOCKS5 request for `command` (1 CONNECT, 3 UDP ASSOCIATE) to loopback `port`: the control
/// connection, the reply code and the bound port.
async fn socks_request(local: u16, command: u8, port: u16) -> (TcpStream, u8, u16) {
    let mut control = TcpStream::connect(("127.0.0.1", local)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let [hi, lo] = port.to_be_bytes();
    control
        .write_all(&[5, command, 0, 1, 127, 0, 0, 1, hi, lo])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(LONG, control.read_exact(&mut reply))
        .await
        .expect("a SOCKS reply in time")
        .unwrap();
    (control, reply[1], u16::from_be_bytes([reply[8], reply[9]]))
}

/// Associates on `local` and sends `payload` to a UDP echo server through the relay.
async fn socks_udp_round_trips(local: u16, payload: &[u8]) {
    let target = udp_echo().await;
    let (_control, code, relay) = socks_request(local, 3, 0).await;
    assert_eq!(code, 0);
    let [hi, lo] = target.to_be_bytes();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1, hi, lo];
    packet.extend_from_slice(payload);
    assert_eq!(udp_round_trip(relay, &packet).await, Some(packet));
}

#[tokio::test]
async fn a_socks_udp_association_goes_over_quic_datagrams_once_attached() {
    let (p, local) = udpsocks(Setup {
        socks5: true,
        ..Setup::default()
    })
    .await;
    attached(&p).await;
    socks_udp_round_trips(local, b"associate").await;
    assert!(
        hears(&p.server_log, "QUIC flow to socks-udp-v1").await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
}

#[tokio::test]
async fn a_socks_connect_on_a_udpsocks_remote_goes_over_quic_once_attached() {
    let (p, local) = udpsocks(Setup {
        socks5: true,
        ..Setup::default()
    })
    .await;
    attached(&p).await;
    let (mut control, code, _) = socks_request(local, 1, echo().await).await;
    assert_eq!(code, 0);
    control.write_all(b"connect").await.unwrap();
    let mut buf = [0u8; 7];
    control.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"connect");
    assert!(
        hears(&p.server_log, "QUIC stream to socks").await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
}

#[tokio::test]
async fn a_socks_udp_association_goes_over_the_websocket_path_when_quic_is_unavailable() {
    let (p, local) = udpsocks(Setup {
        socks5: true,
        advertise: "127.0.0.1:9",
        ..Setup::default()
    })
    .await;
    assert!(hears(&p.client_log, "QUIC unavailable (").await);
    socks_udp_round_trips(local, b"over ssh").await;
    assert!(!said(&p.server_log, "QUIC flow to"));
}

#[tokio::test]
async fn a_socks_udp_association_over_quic_works_with_require_pq() {
    let (p, local) = udpsocks(Setup {
        socks5: true,
        require_pq: true,
        ..Setup::default()
    })
    .await;
    attached(&p).await;
    socks_udp_round_trips(local, b"pq").await;
    assert!(said(&p.server_log, "QUIC flow to socks-udp-v1"));
}

#[tokio::test]
async fn a_server_without_socks_refuses_an_association_over_quic_as_over_ssh() {
    let (p, local) = udpsocks(Setup::default()).await;
    attached(&p).await;
    let (_control, code, _) = socks_request(local, 3, 0).await;
    assert_eq!(code, 2, "not allowed by ruleset");
    assert!(hears(&p.server_log, "QUIC stream to socks-udp-v1").await);
    assert!(
        hears(
            &p.client_log,
            "SOCKS UDP channel unavailable: SOCKS5 is not enabled"
        )
        .await
    );
}

/// The pair `setup_for(port)` gives, with `port` from `pick`, and the port: another one if the
/// client stopped because the port was taken before it or the server bound it (by a parallel
/// test's socket, say: `free_port` and its kin release what they pick). Any other stop fails,
/// with both ends' word on it (crs-gna0).
async fn connected_on(
    mut pick: impl FnMut() -> u16,
    setup_for: impl Fn(u16) -> Setup,
) -> (Pair, u16) {
    const TRIES: usize = 5;
    for _ in 0..TRIES {
        let port = pick();
        let s = match started(setup_for(port)).await {
            Ok(pair) => return (pair, port),
            Err(s) => s,
        };
        // The client finds a forward remote's port taken when it checks a TCP one as it is made
        // (Go's text) or binds its listener after (its one remote, so the error needn't name the
        // port); the server, a reverse remote's when it checks the config (Go's text again) or
        // binds it after.
        let log = &s.server_log;
        let taken = s
            .why
            .contains(&format!("Client cannot listen on 127.0.0.1:{port}=>"))
            || s.why.contains("Address already in use")
            || [
                format!("Server cannot listen on R:127.0.0.1:{port}=>"),
                format!("reverse listen on 127.0.0.1:{port} failed"),
            ]
            .iter()
            .any(|t| log.iter().any(|l| l.contains(t.as_str())));
        assert!(taken, "the client stopped: {}; server: {log:?}", s.why);
    }
    panic!("every one of {TRIES} ports was taken");
}

/// A pair whose client has the reverse remote `R:127.0.0.1:<local>:<to>`, and its `local`,
/// from `pick` ([`connected_on`]).
async fn reversed_on(pick: impl FnMut() -> u16, to: &str, setup: Setup) -> (Pair, u16) {
    let setup_for = |local| Setup {
        reverse: true,
        remotes: vec![format!("R:127.0.0.1:{local}:{to}")],
        ..setup.clone()
    };
    connected_on(pick, setup_for).await
}

/// A pair whose client has the forward remote `127.0.0.1:<local>:<to>`, and its `local`, from
/// `pick` ([`connected_on`]).
async fn forwarded_on(pick: impl FnMut() -> u16, to: &str, setup: Setup) -> (Pair, u16) {
    let setup_for = |local| Setup {
        remotes: vec![format!("127.0.0.1:{local}:{to}")],
        ..setup.clone()
    };
    connected_on(pick, setup_for).await
}

/// [`reversed_on`] a free TCP port.
async fn reversed(to: &str, setup: Setup) -> (Pair, u16) {
    reversed_on(free_port, to, setup).await
}

/// crs-gna0: a reverse remote's port can be taken between `free_port` picking it and the server
/// binding it (by a parallel test's connection, say), and the server then ends the session, so
/// the pair moves to another port rather than fail.
#[tokio::test]
async fn a_reverse_port_taken_before_the_server_binds_it_is_tried_again() {
    let target = echo().await;
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let mut ports = [taken].into_iter().chain(std::iter::repeat_with(free_port));
    let to = format!("127.0.0.1:{target}");
    let (p, local) = reversed_on(|| ports.next().unwrap(), &to, Setup::default()).await;
    assert_ne!(local, taken);
    attached(&p).await;
    assert!(round_trips(local).await);
}

#[tokio::test]
async fn a_reverse_tunnel_goes_over_quic_once_attached() {
    let target = echo().await;
    let (p, local) = reversed(&format!("127.0.0.1:{target}"), Setup::default()).await;
    attached(&p).await;
    assert!(round_trips(local).await);
    assert!(
        hears(&p.client_log, &format!("QUIC stream to 127.0.0.1:{target}")).await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
}

#[tokio::test]
async fn a_reverse_tunnel_goes_over_the_websocket_path_when_quic_is_unavailable() {
    let target = echo().await;
    let (p, local) = reversed(
        &format!("127.0.0.1:{target}"),
        Setup {
            advertise: "127.0.0.1:9",
            ..Setup::default()
        },
    )
    .await;
    assert!(hears(&p.client_log, "QUIC unavailable (").await);
    assert!(round_trips(local).await);
    assert!(!said(&p.client_log, "QUIC stream to"));
}

#[tokio::test]
async fn a_reverse_tunnel_over_quic_works_with_require_pq() {
    let target = echo().await;
    let (p, local) = reversed(
        &format!("127.0.0.1:{target}"),
        Setup {
            require_pq: true,
            ..Setup::default()
        },
    )
    .await;
    attached(&p).await;
    assert!(round_trips(local).await);
    assert!(hears(&p.client_log, "QUIC stream to").await);
}

#[tokio::test]
async fn a_reverse_dial_failure_over_quic_is_logged_as_over_ssh() {
    let target = free_port();
    let (p, local) = reversed(&format!("127.0.0.1:{target}"), Setup::default()).await;
    attached(&p).await;
    assert!(!round_trips(local).await);
    assert!(
        hears(&p.server_log, "Stream error: dial tcp").await,
        "{:?}",
        p.server_log.lock().unwrap()
    );
    assert!(
        hears(&p.client_log, "QUIC stream to").await,
        "the refusal came over QUIC"
    );
}

#[tokio::test]
async fn a_reverse_udp_tunnel_goes_over_quic_datagrams_once_attached() {
    let target = udp_echo().await;
    let to = format!("127.0.0.1:{target}/udp");
    let (p, local) = reversed_on(free_udp_port, &to, Setup::default()).await;
    attached(&p).await;
    assert_eq!(
        udp_round_trip(local, b"datagram").await.as_deref(),
        Some(&b"datagram"[..])
    );
    assert!(
        hears(
            &p.client_log,
            &format!("QUIC flow to 127.0.0.1:{target}/udp")
        )
        .await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
}

#[tokio::test]
async fn a_reverse_socks_connect_and_association_go_over_quic_once_attached() {
    let (p, local) = reversed_on(free_shared_port, "udpsocks", Setup::default()).await;
    attached(&p).await;
    let (mut control, code, _) = socks_request(local, 1, echo().await).await;
    assert_eq!(code, 0);
    control.write_all(b"connect").await.unwrap();
    let mut buf = [0u8; 7];
    control.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"connect");
    assert!(
        hears(&p.client_log, "QUIC stream to socks").await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
    socks_udp_round_trips(local, b"associate").await;
    assert!(
        hears(&p.client_log, "QUIC flow to socks-udp-v1").await,
        "{:?}",
        p.client_log.lock().unwrap()
    );
}
