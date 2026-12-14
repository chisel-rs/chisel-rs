//! Decision 0007 §2.1, §2.2, §2.4, §4, both sides: a chisel-rs client's VPN against an embedded
//! chisel-rs server, in process. Keys and passwords are made up at run time.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use chisel_client::vpn::{
    DeviceEnd, Offer, OfferError, OfferStatus, VpnConfig, VpnError, VpnSetup, packet_device,
};
use chisel_client::{Client, Config, Error};
use chisel_core::log::LogSink;
use chisel_core::vpn::icmp::{Echo, reply_packet, request_packet};
use chisel_test_keys as test_keys;
use chisel_test_keys::TempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
#[path = "common/relay.rs"]
mod relay;
use relay::Relay;

const LONG: Duration = Duration::from_secs(10);
const DOMAIN: &str = "jlcodesource.github.io";

use common::{Lines, capture as sink};

/// Waits until a line containing `want` has been logged.
async fn logged(lines: &Lines, want: &str) {
    let found = timeout(LONG, async {
        loop {
            if lines.lock().unwrap().iter().any(|l| l.contains(want)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "no line with {want:?} in {:#?}",
        lines.lock().unwrap()
    );
}

/// An extended server binding `key` to `alice`, with `vpn` (`null`: no entry), and VPN mode
/// as `vpn_mode` says; its verbose log lines, and the identities file.
async fn server(
    key: &test_keys::PrivateKey,
    vpn: serde_json::Value,
    vpn_mode: bool,
) -> (chisel_server::Server, Lines, TempFile) {
    configured_server(key, vpn, |config| config.vpn = vpn_mode).await
}

/// [`server`], with `configure` applied to its config last.
async fn configured_server(
    key: &test_keys::PrivateKey,
    vpn: serde_json::Value,
    configure: impl FnOnce(&mut chisel_server::Config),
) -> (chisel_server::Server, Lines, TempFile) {
    configured_server_at("127.0.0.1", key, vpn, configure).await
}

/// [`configured_server`], listening on `host`.
async fn configured_server_at(
    host: &str,
    key: &test_keys::PrivateKey,
    vpn: serde_json::Value,
    configure: impl FnOnce(&mut chisel_server::Config),
) -> (chisel_server::Server, Lines, TempFile) {
    let line = key.public_key().to_openssh().unwrap();
    let mut alice = serde_json::json!({"keys": [line], "remotes": ["*"]});
    if !vpn.is_null() {
        alice["vpn"] = vpn;
    }
    let file = TempFile::new(
        "identities.json",
        &serde_json::json!({ "alice": alice }).to_string(),
    );
    let (log, lines) = sink();
    let mut config = chisel_server::Config::default();
    config.key_seed = "client-vpn-test".into();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.identities = file.path().to_owned();
    config.verbose = true;
    config.log = Some(log);
    configure(&mut config);
    // With QUIC the UDP socket takes the TCP port's number, which another test's UDP socket may
    // hold: try again on a new port.
    let mut attempts = 0;
    let server = loop {
        let server = chisel_server::Server::new(config.clone()).unwrap();
        match server.start(host, "0").await {
            Ok(()) => break server,
            Err(e) if attempts < 5 && e.to_string().contains("Address already in use") => {
                attempts += 1;
            }
            Err(e) => panic!("{e}"),
        }
    };
    (server, lines, file)
}

/// A started extended client of `server` authenticating with `key`, with a VPN asking for
/// `routes`; the device's other end and the client's log lines.
async fn client(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    routes: &[&str],
) -> (Client, DeviceEnd, Lines) {
    let (device, end) = packet_device(16);
    let (log, lines) = sink();
    let client = started(server, key, VpnConfig::new(device), routes, log).await;
    (client, end, lines)
}

/// The config of an extended client of the server at `addr` (with `fingerprint`),
/// authenticating with `key`, with `vpn`.
fn vpn_client_config(
    addr: impl std::fmt::Display,
    fingerprint: &str,
    key: &test_keys::PrivateKey,
    vpn: VpnConfig,
) -> Config {
    let mut config = Config::default();
    config.server = format!("http://{addr}");
    config.fingerprint = fingerprint.into();
    config.extended = true;
    config.identity = test_keys::openssh(key);
    config.vpn = Some(vpn);
    config
}

/// A client of `server` with `vpn` asking for `routes`, logging to `log`, started and
/// connected, which gives up when the connection ends.
async fn started(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    vpn: VpnConfig,
    routes: &[&str],
    log: LogSink,
) -> Client {
    started_with(server, key, vpn, routes, log, |_| {}).await
}

/// [`started`], with `configure` applied to the client's config last.
async fn started_with(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    mut vpn: VpnConfig,
    routes: &[&str],
    log: LogSink,
    configure: impl FnOnce(&mut Config),
) -> Client {
    vpn.routes = routes.iter().map(|r| r.parse().unwrap()).collect();
    let mut addr = server.local_addr().unwrap();
    if addr.ip().is_unspecified() {
        // A server listening on every address is reached through loopback.
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    let mut config = vpn_client_config(addr, server.fingerprint(), key, vpn);
    config.max_retry_count = Some(0);
    config.log = Some(log);
    configure(&mut config);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    client
}

/// The VPN's outcome on the current connection, once it is known.
async fn vpn_outcome(client: &Client) -> Result<VpnSetup, VpnError> {
    timeout(LONG, async {
        loop {
            if let Some(outcome) = client.vpn() {
                return outcome;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the VPN is set up or refused")
}

/// §2.1: the client asks for its routes and gets them narrowed to the identity's policy.
#[tokio::test]
async fn the_client_is_granted_routes_within_policy() {
    let key = test_keys::ed25519();
    let (server, _, _file) = server(&key, serde_json::json!({"allow": ["10.0.0.0/8"]}), true).await;
    let (client, _end, lines) = client(&server, &key, &["10.1.0.0/16", "192.168.0.0/16"]).await;
    let setup = vpn_outcome(&client).await.expect("granted");
    let routes: Vec<String> = setup.routes.iter().map(|r| r.to_string()).collect();
    assert_eq!(routes, ["10.1.0.0/16"]);
    assert_eq!(setup.mtu, 1400);
    logged(&lines, "client: VPN: routes 10.1.0.0/16 (mtu 1400)").await;
    client.close();
}

/// §3: the client gets its identity's addresses from the server's pool, and the resolvers
/// its policy reaches, and logs them.
#[tokio::test]
async fn the_client_gets_its_addresses_and_resolvers() {
    let key = test_keys::ed25519();
    let vpn = serde_json::json!({"allow": ["10.0.0.0/8"], "address4": "100.99.0.7"});
    let (server, _, _file) = configured_server(&key, vpn, |config| {
        config.vpn = true;
        config.vpn_pool = vec!["100.99.0.0/16".into(), "fd00:99::/48".into()];
        config.vpn_dns = vec!["10.0.0.53".into(), "8.8.8.8".into()];
    })
    .await;
    let (client, _end, lines) = client(&server, &key, &[]).await;
    let setup = vpn_outcome(&client).await.expect("granted");
    assert_eq!(setup.address4, Some(std::net::Ipv4Addr::new(100, 99, 0, 7)));
    let address6 = setup.address6.expect("an IPv6 address");
    let pool: chisel_client::vpn::Route = "fd00:99::/48".parse().unwrap();
    assert!(pool.contains(address6.into()), "{address6}");
    assert_eq!(
        setup.dns,
        ["10.0.0.53".parse::<std::net::IpAddr>().unwrap()]
    );
    logged(
        &lines,
        &format!("client: VPN: addresses 100.99.0.7, {address6}"),
    )
    .await;
    logged(&lines, "client: VPN: resolvers 10.0.0.53").await;
    client.close();
}

/// §2.2, §4: a ping from the device to a host the policy names crosses the packet channel,
/// and the server answers it from an unprivileged ICMP socket: the reply reaches the device
/// from that host, to the client's address, with its identifier. A server without ICMP
/// sockets (Windows, Linux without ping sockets for its group) says so instead.
#[tokio::test]
async fn a_ping_through_the_vpn_is_answered() {
    let key = test_keys::ed25519();
    let (server, server_lines, _file) =
        server(&key, serde_json::json!({"allow": ["127.0.0.1/32"]}), true).await;
    let (client, mut end, _) = client(&server, &key, &[]).await;
    let setup = vpn_outcome(&client).await.expect("granted");
    let me = setup.address4.expect("an IPv4 address");
    let host = std::net::Ipv4Addr::LOCALHOST;
    let request = Echo {
        src: me.into(),
        dst: host.into(),
        id: 0x0bee,
        seq: 3,
        data: b"through the vpn".to_vec(),
    };
    match ping(&mut end, &server_lines, &request).await {
        Some(reply) => assert_eq!(
            reply,
            reply_packet(&Echo {
                src: request.dst,
                dst: request.src,
                ..request
            })
        ),
        None => {
            if cfg!(target_os = "macos") {
                panic!("macOS has ICMP sockets, yet the server refused ICMP echo");
            }
            logged(&server_lines, "vpn: no egress takes packets; dropping them").await;
        }
    }
    client.close();
}

/// Sends the echo `request` from the device; the reply that reaches the device, or `None`
/// when the server says it has no ICMP sockets (Windows, Linux without ping sockets for its
/// group).
async fn ping(end: &mut DeviceEnd, server_lines: &Lines, request: &Echo) -> Option<Vec<u8>> {
    end.to_tunnel.send(request_packet(request)).await.unwrap();
    let unsupported = "vpn: ICMP echo is unsupported on this server: ";
    timeout(LONG, async {
        loop {
            tokio::select! {
                reply = end.from_tunnel.recv() => return Some(reply.expect("the device is open")),
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    if server_lines.lock().unwrap().iter().any(|l| l.contains(unsupported)) {
                        return None;
                    }
                }
            }
        }
    })
    .await
    .expect("a reply, or the server's refusal")
}

/// 0018 §7: once QUIC is attached, a stream-mode VPN's packet channel gains a datagram lane,
/// and packets cross it both ways; without QUIC there is none and the SSH channel carries them.
/// Either way the server judges each packet by the same policy: a ping to a host the `deny`
/// names is dropped and counted, and a ping the `allow` covers is answered.
#[tokio::test]
async fn the_packet_channel_takes_a_datagram_lane_with_quic_and_judges_packets_alike() {
    for quic in [false, true] {
        let key = test_keys::ed25519();
        let vpn = serde_json::json!({"allow": ["127.0.0.0/8"], "deny": ["127.0.0.2/32"]});
        let (server, server_lines, _file) = configured_server(&key, vpn, |config| {
            config.vpn = true;
            config.quic = quic;
        })
        .await;
        let (device, mut end) = packet_device(16);
        let (log, lines) = sink();
        let vpn = VpnConfig::new(device);
        let client = started_with(&server, &key, vpn, &[], log, |c| c.quic = quic).await;
        let me = vpn_outcome(&client)
            .await
            .expect("granted")
            .address4
            .unwrap();
        if quic {
            logged(&lines, "VPN: packet channel: QUIC datagram lane up").await;
            logged(
                &server_lines,
                "vpn: packet channel: QUIC datagram lane added",
            )
            .await;
        }
        let echo = |dst: [u8; 4], seq| Echo {
            src: me.into(),
            dst: std::net::Ipv4Addr::from(dst).into(),
            id: 0x0bee,
            seq,
            data: b"over a lane".to_vec(),
        };
        let denied = echo([127, 0, 0, 2], 1);
        end.to_tunnel.send(request_packet(&denied)).await.unwrap();
        // The ping after it settles that the denied one has been judged.
        let answered = ping(&mut end, &server_lines, &echo([127, 0, 0, 1], 2)).await;
        client.close();
        let (sent, received, dropped) = if answered.is_some() {
            (1, 1, 1)
        } else {
            (0, 0, 2)
        };
        let datagrams = if quic { sent + received + dropped } else { 0 };
        logged(
            &server_lines,
            &format!(
                "vpn: packet channel closed (sent {sent}, received {received}, \
                 dropped {dropped}), over datagrams {datagrams}"
            ),
        )
        .await;
        if !quic {
            let lines = lines.lock().unwrap();
            assert!(
                !lines.iter().any(|l| l.contains("datagram lane")),
                "{lines:#?}"
            );
        }
    }
}

/// §2.1: an identity without a `vpn` entry is refused; plain remotes keep running (0005 §3).
#[tokio::test]
async fn a_refused_setup_is_the_clients_vpn_error() {
    let key = test_keys::ed25519();
    let (server, _, _file) = server(&key, serde_json::Value::Null, true).await;
    let (client, _end, lines) = client(&server, &key, &[]).await;
    assert_eq!(
        vpn_outcome(&client).await,
        Err(VpnError::Refused("vpn not allowed for this user".into()))
    );
    logged(
        &lines,
        "client: VPN: vpn-setup refused: vpn not allowed for this user",
    )
    .await;
    assert!(client.ready().await, "the connection stays up");
    client.close();
}

/// §2.4: a server without `--vpn` does not agree `vpn`: the VPN fails with the named error,
/// and the connection stays up.
#[tokio::test]
async fn a_server_without_vpn_mode_is_the_named_error() {
    let key = test_keys::ed25519();
    let (server, _, _file) =
        server(&key, serde_json::json!({"allow": ["10.0.0.0/8"]}), false).await;
    let (client, _end, lines) = client(&server, &key, &[]).await;
    assert_eq!(vpn_outcome(&client).await, Err(VpnError::NotNegotiated));
    logged(&lines, &format!("client: VPN: {}", VpnError::NotNegotiated)).await;
    assert!(client.ready().await, "the connection stays up");
    client.close();
}

/// 0007 §9: a VPN is an extension setting.
#[test]
fn a_vpn_without_extended_is_an_extension_error() {
    let (device, _end) = packet_device(1);
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.vpn = Some(VpnConfig::new(device));
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
    assert_eq!(err.to_string(), "vpn requires extended");
}

/// 0007 §8, §9: an adapter learns each connection's setup from `vpn_updates`, the first at
/// once and another after every reconnect, so it can re-apply addresses and routes.
#[tokio::test]
async fn vpn_updates_deliver_a_setup_on_each_connection() {
    let key = test_keys::ed25519();
    let (server, _, _file) = server(&key, serde_json::json!({"allow": ["10.0.0.0/8"]}), true).await;
    let relay = Relay::start("127.0.0.1:0", server.local_addr().unwrap()).await;
    let (device, _end) = packet_device(16);
    let vpn = VpnConfig::new(device);
    let mut config = vpn_client_config(relay.addr, server.fingerprint(), &key, vpn);
    config.min_retry_interval = Duration::from_millis(50);
    let client = Client::new(config).unwrap();
    let mut updates = client
        .vpn_updates()
        .expect("a client with a VPN has updates");
    client.start().await.unwrap();
    let first = timeout(LONG, updates.next())
        .await
        .expect("the first setup");
    let routes: Vec<String> = first
        .unwrap()
        .unwrap()
        .routes
        .iter()
        .map(|r| r.to_string())
        .collect();
    assert_eq!(routes, ["10.0.0.0/8"]);
    relay.cut();
    let again = timeout(LONG, updates.next())
        .await
        .expect("a setup after the reconnect");
    assert!(again.unwrap().is_ok());
    client.close();
}

/// Without a VPN there is nothing to update.
#[test]
fn a_client_without_a_vpn_has_no_vpn_updates() {
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    let client = Client::new(config).unwrap();
    assert!(client.vpn_updates().is_none());
    assert!(client.vpn().is_none());
}

/// A started extended client of `server` authenticating with `key`, with a VPN in userspace
/// mode (no device) asking for `routes`, and a SOCKS5 proxy into it on `socks` if given.
async fn userspace_client(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    routes: &[&str],
    socks: Option<SocketAddr>,
) -> Client {
    let mut vpn = VpnConfig::default();
    vpn.socks = socks;
    let client = started(server, key, vpn, routes, sink().0).await;
    vpn_outcome(&client).await.expect("the VPN is set up");
    client
}

/// A server whose identity may reach loopback, and its echo server's address.
async fn loopback_server(
    key: &test_keys::PrivateKey,
) -> (chisel_server::Server, Lines, TempFile, SocketAddr) {
    let (server, lines, file) =
        server(key, serde_json::json!({"allow": ["127.0.0.0/8"]}), true).await;
    let echo = SocketAddr::from(([127, 0, 0, 1], common::echo().await));
    (server, lines, file, echo)
}

/// Bytes written to `conn` come back.
async fn echoes<S: AsyncReadExt + AsyncWriteExt + Unpin>(conn: &mut S) {
    conn.write_all(b"through the vpn").await.unwrap();
    let mut got = [0u8; 15];
    timeout(LONG, conn.read_exact(&mut got))
        .await
        .expect("the echo comes back")
        .unwrap();
    assert_eq!(&got, b"through the vpn");
}

/// 0007 §1, §2.3, crs-10g.3: in userspace mode `vpn_connect` opens a `vpn-tcp@D` flow, and
/// the server connects to the destination on its own network.
#[tokio::test]
async fn vpn_connect_reaches_a_tcp_server_behind_the_server() {
    let key = test_keys::ed25519();
    let (server, _, _file, echo) = loopback_server(&key).await;
    let client = userspace_client(&server, &key, &[], None).await;
    let mut conn = client.vpn_connect(echo).await.expect("a flow");
    echoes(&mut conn).await;
    client.close();
}

/// 0013 §10: a `deny` in the identity's `vpn` entry wins over the `allow` that covers the
/// destination; the flow is refused and the server logs which rule did it.
#[tokio::test]
async fn a_deny_entry_refuses_a_flow_the_allow_covers() {
    let key = test_keys::ed25519();
    let (denied, open) = (common::echo().await, common::echo().await);
    let vpn = serde_json::json!({
        "allow": ["127.0.0.0/8"],
        "deny": [format!("127.0.0.1:{denied}")]
    });
    let (server, lines, _file) = server(&key, vpn, true).await;
    let client = userspace_client(&server, &key, &[], None).await;
    let dst = |port| SocketAddr::from(([127, 0, 0, 1], port));
    assert!(client.vpn_connect(dst(denied)).await.is_err());
    logged(
        &lines,
        &format!("Denied tcp flow to 127.0.0.1:{denied} for"),
    )
    .await;
    logged(&lines, "deny[0]").await;
    let mut conn = client.vpn_connect(dst(open)).await.expect("not denied");
    echoes(&mut conn).await;
    client.close();
}

/// 0013 §10: `--vpn-policy FILE` is the server-wide list: its deny refuses the flow for an
/// identity whose own entry allows it.
#[tokio::test]
async fn the_global_policy_file_refuses_a_flow() {
    let key = test_keys::ed25519();
    let denied = common::echo().await;
    let policy = TempFile::new(
        "vpn-policy.json",
        &serde_json::json!({"deny": [format!("127.0.0.1:{denied}")]}).to_string(),
    );
    let vpn = serde_json::json!({"allow": ["127.0.0.0/8"]});
    let (server, lines, _file) = configured_server(&key, vpn, |config| {
        config.vpn = true;
        config.vpn_policy = policy.path().to_owned();
    })
    .await;
    let client = userspace_client(&server, &key, &[], None).await;
    let dst = SocketAddr::from(([127, 0, 0, 1], denied));
    assert!(client.vpn_connect(dst).await.is_err());
    logged(&lines, "global deny[0]").await;
    client.close();
}

/// 0007 §5: a closed port behind the VPN is refused, as on a real network.
#[tokio::test]
async fn vpn_connect_to_a_closed_port_is_refused() {
    let key = test_keys::ed25519();
    let (server, _, _file, _) = loopback_server(&key).await;
    let client = userspace_client(&server, &key, &[], None).await;
    let closed = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let err = client.vpn_connect(closed).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err}");
    client.close();
}

/// 0007 §3: the client opens flows only to its granted routes; nothing reaches the server.
#[tokio::test]
async fn vpn_connect_outside_the_routes_is_unreachable() {
    let key = test_keys::ed25519();
    let (server, server_lines, _file, _) = loopback_server(&key).await;
    let client = userspace_client(&server, &key, &[], None).await;
    let err = client
        .vpn_connect("10.1.2.3:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NetworkUnreachable, "{err}");
    assert_eq!(err.to_string(), "no VPN route to 10.1.2.3:80");
    assert!(
        !server_lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("tcp flow")),
        "no flow was opened"
    );
    client.close();
}

/// Without a VPN on the connection there is nothing to connect through.
#[tokio::test]
async fn vpn_connect_without_a_vpn_is_not_connected() {
    let key = test_keys::ed25519();
    let (server, _, _file) =
        server(&key, serde_json::json!({"allow": ["127.0.0.0/8"]}), false).await;
    let (client, _end, _) = client(&server, &key, &[]).await;
    assert_eq!(vpn_outcome(&client).await, Err(VpnError::NotNegotiated));
    let err = client
        .vpn_connect("127.0.0.1:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotConnected, "{err}");
    assert_eq!(
        err.to_string(),
        format!("no VPN: {}", VpnError::NotNegotiated)
    );
    client.close();
}

/// A SOCKS5 `CONNECT` to `dst` on the proxy at `socks`: the connection and the reply code.
async fn socks_connect(socks: SocketAddr, dst: &[u8]) -> (TcpStream, u8) {
    let mut conn = timeout(LONG, async {
        loop {
            if let Ok(c) = TcpStream::connect(socks).await {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the proxy listens");
    conn.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    conn.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0], "no authentication");
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(dst);
    conn.write_all(&request).await.unwrap();
    let mut head = [0u8; 4];
    timeout(LONG, conn.read_exact(&mut head))
        .await
        .expect("a reply")
        .unwrap();
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        other => panic!("reply address type {other}"),
    };
    let mut bound = vec![0u8; rest];
    conn.read_exact(&mut bound).await.unwrap();
    (conn, head[1])
}

/// SOCKS5's IPv4 address form of `addr`.
fn socks_v4(addr: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(a) = addr else {
        panic!("IPv4 only")
    };
    let mut out = vec![1];
    out.extend_from_slice(&a.ip().octets());
    out.extend_from_slice(&a.port().to_be_bytes());
    out
}

/// crs-10g.3: userspace mode's SOCKS5 proxy carries a `CONNECT` through the VPN.
#[tokio::test]
async fn the_socks_proxy_connects_through_the_vpn() {
    let key = test_keys::ed25519();
    let (server, _, _file, echo) = loopback_server(&key).await;
    let socks = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = userspace_client(&server, &key, &[], Some(socks)).await;
    let (mut conn, code) = socks_connect(socks, &socks_v4(echo)).await;
    assert_eq!(code, 0, "succeeded");
    echoes(&mut conn).await;
    client.close();
}

/// crs-10g.3: the proxy answers a failed flow with the SOCKS5 reply that names it: refused
/// (5) for a closed port, network unreachable (3) outside the routes, and host unreachable
/// (4) for a name that does not resolve.
#[tokio::test]
async fn the_socks_proxy_replies_with_why_a_flow_failed() {
    let key = test_keys::ed25519();
    let (server, _, _file, _) = loopback_server(&key).await;
    let socks = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = userspace_client(&server, &key, &[], Some(socks)).await;
    let closed = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    assert_eq!(socks_connect(socks, &socks_v4(closed)).await.1, 5);
    let outside: SocketAddr = "10.1.2.3:80".parse().unwrap();
    assert_eq!(socks_connect(socks, &socks_v4(outside)).await.1, 3);
    assert_eq!(
        socks_connect(socks, &socks_name("no-such-host.invalid", 80))
            .await
            .1,
        4
    );
    client.close();
}

/// SOCKS5's name form of `host:port`.
fn socks_name(host: &str, port: u16) -> Vec<u8> {
    let mut out = vec![3, u8::try_from(host.len()).unwrap()];
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// 0007 §3: with no resolvers granted the client keeps the OS resolver, so a name reaches the
/// VPN at its address within the granted routes.
#[tokio::test]
async fn the_socks_proxy_resolves_names_with_the_os_when_no_resolver_is_granted() {
    let key = test_keys::ed25519();
    let (server, _, _file, echo) = loopback_server(&key).await;
    let socks = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = userspace_client(&server, &key, &[], Some(socks)).await;
    let (mut conn, code) = socks_connect(socks, &socks_name("localhost", echo.port())).await;
    assert_eq!(code, 0, "succeeded");
    echoes(&mut conn).await;
    client.close();
}

/// A UDP echo server on loopback; its address.
async fn udp_echo() -> SocketAddr {
    udp_echo_at("127.0.0.1").await
}

/// A UDP echo server on `host` (`127.0.0.1`, `[::1]`); its address.
async fn udp_echo_at(host: &str) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(format!("{host}:0"))
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// crs-10g.3: a SOCKS5 `UDP ASSOCIATE` relays each datagram as a `vpn-udp@D` flow, and the
/// reply comes back with a header naming the responder.
#[tokio::test]
async fn the_socks_proxy_relays_udp_through_the_vpn() {
    let key = test_keys::ed25519();
    let (server, _, _file, _) = loopback_server(&key).await;
    let echo = udp_echo().await;
    let socks = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = userspace_client(&server, &key, &[], Some(socks)).await;
    let mut control = timeout(LONG, async {
        loop {
            if let Ok(c) = TcpStream::connect(socks).await {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the proxy listens");
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    timeout(LONG, control.read_exact(&mut reply))
        .await
        .expect("a reply")
        .unwrap();
    assert_eq!(reply[..4], [5, 0, 0, 1], "associated over IPv4");
    let relay = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut datagram = vec![0, 0, 0];
    datagram.extend(socks_v4(echo));
    datagram.extend_from_slice(b"ping over the vpn");
    let mut buf = [0u8; 2048];
    // UDP may drop the first datagram while the flow opens; send until one comes back.
    let n = timeout(LONG, async {
        loop {
            udp.send_to(&datagram, relay).await.unwrap();
            let got = timeout(Duration::from_millis(500), udp.recv_from(&mut buf)).await;
            if let Ok(Ok((n, _))) = got {
                return n;
            }
        }
    })
    .await
    .expect("the echo comes back");
    assert_eq!(
        &buf[..n],
        &datagram[..],
        "the responder's header, then the payload"
    );
    client.close();
}

/// An HTTP proxy client's `CONNECT` to `target` at the proxy at `http`: the connection and
/// the status code.
async fn http_connect(http: SocketAddr, target: &str) -> (TcpStream, u16) {
    let mut conn = timeout(LONG, async {
        loop {
            if let Ok(c) = TcpStream::connect(http).await {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the proxy listens");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    timeout(LONG, async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(conn.read_u8().await.unwrap());
        }
    })
    .await
    .expect("a response");
    let line = String::from_utf8(head).unwrap();
    let code = line.split(' ').nth(1).unwrap().parse().unwrap();
    (conn, code)
}

/// A started userspace client of `server` whose VPN has an HTTP proxy at `http`.
async fn http_proxy_client(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    http: SocketAddr,
) -> Client {
    let mut vpn = VpnConfig::default();
    vpn.http = Some(http);
    let client = started(server, key, vpn, &[], sink().0).await;
    vpn_outcome(&client).await.expect("the VPN is set up");
    client
}

/// crs-10g.3: userspace mode's HTTP proxy carries a `CONNECT` through the VPN.
#[tokio::test]
async fn the_http_proxy_connects_through_the_vpn() {
    let key = test_keys::ed25519();
    let (server, _, _file, echo) = loopback_server(&key).await;
    let http = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = http_proxy_client(&server, &key, http).await;
    let (mut conn, code) = http_connect(http, &echo.to_string()).await;
    assert_eq!(code, 200);
    echoes(&mut conn).await;
    let (mut conn, code) = http_connect(http, &format!("localhost:{}", echo.port())).await;
    assert_eq!(code, 200, "a name, resolved");
    echoes(&mut conn).await;
    client.close();
}

/// crs-10g.3: a failed `CONNECT` is answered with the status that names it: 502 for a closed
/// port or a name that does not resolve, 403 outside the routes.
#[tokio::test]
async fn the_http_proxy_answers_a_failed_connect_with_its_status() {
    let key = test_keys::ed25519();
    let (server, _, _file, _) = loopback_server(&key).await;
    let http = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let client = http_proxy_client(&server, &key, http).await;
    let closed = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    assert_eq!(http_connect(http, &closed.to_string()).await.1, 502);
    assert_eq!(http_connect(http, "10.1.2.3:80").await.1, 403);
    assert_eq!(http_connect(http, "no-such-host.invalid:80").await.1, 502);
    client.close();
}

/// 0007 §1, §5, §6, crs-10g.3: with the `vpn` feature, the client's stack (smoltcp)
/// terminates the TCP and UDP a packet device carries and opens a flow for each; other
/// packets still cross the packet channel. These tests are the app's side of the device,
/// with packets built by hand.
#[cfg(feature = "vpn")]
mod engine {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        Icmpv4Packet, Icmpv6Packet, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr,
        Ipv6Packet, Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// What the device gave back, as far as the tests look.
    #[derive(Debug, PartialEq, Eq)]
    enum Seen {
        Tcp {
            src: SocketAddr,
            dst: SocketAddr,
            control: TcpControl,
            seq: u32,
            ack: Option<u32>,
            payload: Vec<u8>,
        },
        Udp {
            src: SocketAddr,
            dst: SocketAddr,
            payload: Vec<u8>,
        },
        /// An ICMP or ICMPv6 message.
        Icmp {
            src: IpAddr,
            dst: IpAddr,
            kind: u8,
            code: u8,
            /// Bytes 4..8 of the message: the next-hop MTU of a "fragmentation needed" or
            /// "packet too big" message.
            rest: [u8; 4],
        },
        Other(Vec<u8>),
    }

    /// An IP packet from `src` to `dst` carrying `body`; both addresses of one family.
    fn ip(src: IpAddr, dst: IpAddr, protocol: IpProtocol, body: &[u8]) -> Vec<u8> {
        let mut packet;
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let repr = Ipv4Repr {
                    src_addr: src,
                    dst_addr: dst,
                    next_header: protocol,
                    payload_len: body.len(),
                    hop_limit: 64,
                };
                packet = vec![0; repr.buffer_len() + body.len()];
                let mut ip = Ipv4Packet::new_unchecked(&mut packet);
                repr.emit(&mut ip, &ChecksumCapabilities::default());
                ip.payload_mut().copy_from_slice(body);
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let repr = Ipv6Repr {
                    src_addr: src,
                    dst_addr: dst,
                    next_header: protocol,
                    payload_len: body.len(),
                    hop_limit: 64,
                };
                packet = vec![0; repr.buffer_len() + body.len()];
                let mut ip = Ipv6Packet::new_unchecked(&mut packet);
                repr.emit(&mut ip);
                ip.payload_mut().copy_from_slice(body);
            }
            _ => panic!("{src} and {dst} are of different families"),
        }
        packet
    }

    /// A TCP segment from `src` to `dst`; a SYN offers an MSS of 1360.
    fn tcp(
        src: SocketAddr,
        dst: SocketAddr,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
            window_len: 65535,
            window_scale: None,
            max_seg_size: (control == TcpControl::Syn).then_some(1360),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let mut body = vec![0; repr.buffer_len()];
        repr.emit(
            &mut TcpPacket::new_unchecked(&mut body),
            &src.ip().into(),
            &dst.ip().into(),
            &ChecksumCapabilities::default(),
        );
        ip(src.ip(), dst.ip(), IpProtocol::Tcp, &body)
    }

    fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let repr = UdpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
        };
        let mut body = vec![0; 8 + payload.len()];
        repr.emit(
            &mut UdpPacket::new_unchecked(&mut body),
            &src.ip().into(),
            &dst.ip().into(),
            payload.len(),
            |b| b.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        ip(src.ip(), dst.ip(), IpProtocol::Udp, &body)
    }

    /// `packet`, read; its checksums must be right.
    fn seen(packet: Vec<u8>) -> Seen {
        let (src, dst, protocol, payload) = match packet.first().map(|b| b >> 4) {
            Some(4) => {
                let Ok(ip) = Ipv4Packet::new_checked(&packet[..]) else {
                    return Seen::Other(packet);
                };
                assert!(ip.verify_checksum(), "the IPv4 header checksum");
                (
                    IpAddr::V4(ip.src_addr()),
                    IpAddr::V4(ip.dst_addr()),
                    ip.next_header(),
                    ip.payload(),
                )
            }
            Some(6) => {
                let Ok(ip) = Ipv6Packet::new_checked(&packet[..]) else {
                    return Seen::Other(packet);
                };
                (
                    IpAddr::V6(ip.src_addr()),
                    IpAddr::V6(ip.dst_addr()),
                    ip.next_header(),
                    ip.payload(),
                )
            }
            _ => return Seen::Other(packet),
        };
        let (src_ip, dst_ip): (IpAddress, IpAddress) = (src.into(), dst.into());
        match protocol {
            IpProtocol::Tcp => {
                let segment = TcpPacket::new_checked(payload).unwrap();
                assert!(
                    segment.verify_checksum(&src_ip, &dst_ip),
                    "the TCP checksum"
                );
                let repr =
                    TcpRepr::parse(&segment, &src_ip, &dst_ip, &ChecksumCapabilities::default())
                        .unwrap();
                Seen::Tcp {
                    src: SocketAddr::new(src, repr.src_port),
                    dst: SocketAddr::new(dst, repr.dst_port),
                    control: repr.control,
                    seq: repr.seq_number.0 as u32,
                    ack: repr.ack_number.map(|a| a.0 as u32),
                    payload: repr.payload.to_vec(),
                }
            }
            IpProtocol::Udp => {
                let datagram = UdpPacket::new_checked(payload).unwrap();
                assert!(
                    datagram.verify_checksum(&src_ip, &dst_ip),
                    "the UDP checksum"
                );
                Seen::Udp {
                    src: SocketAddr::new(src, datagram.src_port()),
                    dst: SocketAddr::new(dst, datagram.dst_port()),
                    payload: datagram.payload().to_vec(),
                }
            }
            IpProtocol::Icmp | IpProtocol::Icmpv6 => {
                if protocol == IpProtocol::Icmp {
                    let message = Icmpv4Packet::new_checked(payload).unwrap();
                    assert!(message.verify_checksum(), "the ICMP checksum");
                } else {
                    let message = Icmpv6Packet::new_checked(payload).unwrap();
                    let (IpAddr::V6(src6), IpAddr::V6(dst6)) = (src, dst) else {
                        panic!("ICMPv6 over IPv4");
                    };
                    assert!(message.verify_checksum(&src6, &dst6), "the ICMPv6 checksum");
                }
                Seen::Icmp {
                    src,
                    dst,
                    kind: payload[0],
                    code: payload[1],
                    rest: payload[4..8].try_into().unwrap(),
                }
            }
            _ => Seen::Other(packet),
        }
    }

    /// The next packet from the device that `pick` keeps, read; anything else is skipped.
    async fn next<T>(end: &mut DeviceEnd, mut pick: impl FnMut(Seen) -> Option<T>) -> T {
        timeout(LONG, async {
            loop {
                let packet = end.from_tunnel.recv().await.expect("the device is open");
                if let Some(kept) = pick(seen(packet)) {
                    return kept;
                }
            }
        })
        .await
        .expect("the packet comes back")
    }

    /// A client of a server that lets it reach loopback, with a device; the client, the
    /// device's other end and the client's granted setup.
    async fn device_client(
        server: &chisel_server::Server,
        key: &test_keys::PrivateKey,
    ) -> (Client, DeviceEnd, VpnSetup) {
        let (client, end, _) = client(server, key, &[]).await;
        let setup = vpn_outcome(&client).await.expect("granted");
        (client, end, setup)
    }

    /// [`device_client`], and its IPv4 address.
    async fn device_client4(
        server: &chisel_server::Server,
        key: &test_keys::PrivateKey,
    ) -> (Client, DeviceEnd, IpAddr) {
        let (client, end, setup) = device_client(server, key).await;
        (client, end, setup.address4.expect("an IPv4 address").into())
    }

    /// [`device_client`], and its IPv6 address.
    async fn device_client6(
        server: &chisel_server::Server,
        key: &test_keys::PrivateKey,
    ) -> (Client, DeviceEnd, IpAddr) {
        let (client, end, setup) = device_client(server, key).await;
        (client, end, setup.address6.expect("an IPv6 address").into())
    }

    /// A server whose identity may reach IPv6 loopback, and its TCP echo server's address.
    async fn loopback_server6(
        key: &test_keys::PrivateKey,
    ) -> (chisel_server::Server, Lines, TempFile, SocketAddr) {
        let (server, lines, file) =
            server(key, serde_json::json!({"allow": ["::1/128"]}), true).await;
        (server, lines, file, common::echo_at("[::1]").await)
    }

    /// The app on `me` connects to `echo` through the device and its bytes come back.
    async fn tcp_echo_scenario(end: &mut DeviceEnd, me: IpAddr, echo: SocketAddr) {
        let app = SocketAddr::new(me, 40000);
        let send = |end: &DeviceEnd, packet| end.to_tunnel.try_send(packet).unwrap();
        send(end, tcp(app, echo, TcpControl::Syn, 1000, None, b""));
        let isn = next(end, |s| match s {
            Seen::Tcp {
                src,
                dst,
                control: TcpControl::Syn,
                seq,
                ack: Some(1001),
                ..
            } if src == echo && dst == app => Some(seq),
            _ => None,
        })
        .await;
        send(
            end,
            tcp(
                app,
                echo,
                TcpControl::Psh,
                1001,
                Some(isn + 1),
                b"through the vpn",
            ),
        );
        let echoed = next(end, |s| match s {
            Seen::Tcp {
                src, dst, payload, ..
            } if src == echo && dst == app && !payload.is_empty() => Some(payload),
            _ => None,
        })
        .await;
        assert_eq!(echoed, b"through the vpn");
    }

    /// A SYN from the app on `me` to `closed`, where nothing listens, is reset.
    async fn closed_port_scenario(end: &mut DeviceEnd, me: IpAddr, closed: SocketAddr) {
        let app = SocketAddr::new(me, 40001);
        end.to_tunnel
            .try_send(tcp(app, closed, TcpControl::Syn, 7, None, b""))
            .unwrap();
        let reset = next(end, |s| match s {
            Seen::Tcp {
                src,
                dst,
                control: TcpControl::Rst,
                ack,
                ..
            } if src == closed && dst == app => Some(ack),
            _ => None,
        })
        .await;
        assert_eq!(reset, Some(8));
    }

    /// A SYN from the app on `me` to `away`, outside the routes, is answered by `away` with
    /// ICMP `unreachable` (kind, code), and the server logs no flow.
    async fn outside_routes_scenario(
        end: &mut DeviceEnd,
        server_lines: &Lines,
        me: IpAddr,
        away: SocketAddr,
        unreachable: (u8, u8),
    ) {
        let app = SocketAddr::new(me, 40002);
        end.to_tunnel
            .try_send(tcp(app, away, TcpControl::Syn, 7, None, b""))
            .unwrap();
        let got = next(end, |s| match s {
            Seen::Icmp {
                src,
                dst,
                kind,
                code,
                ..
            } if src == away.ip() && dst == me => Some((kind, code)),
            _ => None,
        })
        .await;
        assert_eq!(got, unreachable, "destination unreachable");
        assert!(
            !server_lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("tcp flow")),
            "no flow was opened"
        );
    }

    /// Datagrams from the app on `me` to the UDP echo server `echo` are answered.
    async fn udp_scenario(end: &mut DeviceEnd, me: IpAddr, echo: SocketAddr) {
        let app = SocketAddr::new(me, 40003);
        for payload in [&b"first"[..], b"second"] {
            end.to_tunnel.try_send(udp(app, echo, payload)).unwrap();
            let reply = next(end, |s| match s {
                Seen::Udp { src, dst, payload } if src == echo && dst == app => Some(payload),
                _ => None,
            })
            .await;
            assert_eq!(reply, payload);
        }
    }

    /// An ICMP echo request from `me` to `host`, over the MTU, is answered by `host` with
    /// the error (kind, code) `too_big`, naming the MTU, 1400.
    async fn too_big_scenario(end: &mut DeviceEnd, me: IpAddr, host: IpAddr, too_big: (u8, u8)) {
        let big = request_packet(&Echo {
            src: me,
            dst: host,
            id: 0x0bee,
            seq: 1,
            data: vec![7; 1450],
        });
        end.to_tunnel.try_send(big).unwrap();
        let (kind, code, rest) = next(end, |s| match s {
            Seen::Icmp {
                src,
                dst,
                kind,
                code,
                rest,
            } if src == host && dst == me => Some((kind, code, rest)),
            _ => None,
        })
        .await;
        assert_eq!((kind, code), too_big);
        assert_eq!(u32::from_be_bytes(rest), 1400, "the next-hop MTU");
    }

    /// §1, §5: a SYN from the device to a server behind the VPN is answered once the flow
    /// is open, and the connection's bytes cross it.
    #[tokio::test]
    async fn a_tcp_connection_from_the_device_reaches_a_server_behind_the_vpn() {
        let key = test_keys::ed25519();
        let (server, _, _file, echo) = loopback_server(&key).await;
        let (client, mut end, me) = device_client4(&server, &key).await;
        tcp_echo_scenario(&mut end, me, echo).await;
        client.close();
    }

    /// §1, §5, crs-71o1: the same over IPv6, to a server on `[::1]`.
    #[tokio::test]
    async fn an_ipv6_tcp_connection_from_the_device_reaches_a_server_behind_the_vpn() {
        let key = test_keys::ed25519();
        let (server, _, _file, echo) = loopback_server6(&key).await;
        let (client, mut end, me) = device_client6(&server, &key).await;
        tcp_echo_scenario(&mut end, me, echo).await;
        client.close();
    }

    /// §5: a SYN to a closed port is reset, as on a real network.
    #[tokio::test]
    async fn a_syn_to_a_closed_port_is_reset() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server(&key).await;
        let (client, mut end, me) = device_client4(&server, &key).await;
        let closed = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), common::free_port());
        closed_port_scenario(&mut end, me, closed).await;
        client.close();
    }

    /// §5, crs-71o1: the same over IPv6.
    #[tokio::test]
    async fn an_ipv6_syn_to_a_closed_port_is_reset() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server6(&key).await;
        let (client, mut end, me) = device_client6(&server, &key).await;
        let closed = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), common::free_port_at("[::1]"));
        closed_port_scenario(&mut end, me, closed).await;
        client.close();
    }

    /// §3, §5: a SYN outside the granted routes never reaches the server; the device hears
    /// "network unreachable" from where it was going.
    #[tokio::test]
    async fn a_syn_outside_the_routes_is_network_unreachable() {
        let key = test_keys::ed25519();
        let (server, server_lines, _file, _) = loopback_server(&key).await;
        let (client, mut end, me) = device_client4(&server, &key).await;
        let away = SocketAddr::new(Ipv4Addr::new(10, 1, 2, 3).into(), 80);
        outside_routes_scenario(&mut end, &server_lines, me, away, (3, 0)).await;
        client.close();
    }

    /// §3, §5, crs-71o1: the same over IPv6; the device hears ICMPv6 "no route to
    /// destination".
    #[tokio::test]
    async fn an_ipv6_syn_outside_the_routes_is_network_unreachable() {
        let key = test_keys::ed25519();
        let (server, server_lines, _file, _) = loopback_server6(&key).await;
        let (client, mut end, me) = device_client6(&server, &key).await;
        let away = SocketAddr::new("2001:db8::1".parse::<Ipv6Addr>().unwrap().into(), 80);
        outside_routes_scenario(&mut end, &server_lines, me, away, (1, 0)).await;
        client.close();
    }

    /// §1: a UDP datagram from the device is a `vpn-udp@D` flow; the reply comes back to
    /// the device from where it was sent.
    #[tokio::test]
    async fn a_udp_datagram_from_the_device_is_answered() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server(&key).await;
        let (client, mut end, me) = device_client4(&server, &key).await;
        udp_scenario(&mut end, me, udp_echo().await).await;
        client.close();
    }

    /// §1, crs-71o1: the same over IPv6.
    #[tokio::test]
    async fn an_ipv6_udp_datagram_from_the_device_is_answered() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server6(&key).await;
        let (client, mut end, me) = device_client6(&server, &key).await;
        udp_scenario(&mut end, me, udp_echo_at("[::1]").await).await;
        client.close();
    }

    /// §5, §10: a UDP flow with no datagram either way for the deadline expires, which the
    /// server sees as its flow closing; the app's next datagram opens a new one.
    #[tokio::test]
    async fn an_idle_udp_flow_expires_and_the_next_datagram_opens_a_new_one() {
        let key = test_keys::ed25519();
        let (server, server_lines, _file, _) = loopback_server(&key).await;
        let (device, mut end) = packet_device(16);
        let mut vpn = VpnConfig::new(device);
        vpn.udp_deadline = Some(Duration::from_millis(300));
        let client = started(&server, &key, vpn, &[], sink().0).await;
        let setup = vpn_outcome(&client).await.expect("granted");
        let me = IpAddr::from(setup.address4.expect("an IPv4 address"));
        let echo = udp_echo().await;
        udp_scenario(&mut end, me, echo).await;
        logged(&server_lines, &format!("udp flow to {echo} closed")).await;
        udp_scenario(&mut end, me, echo).await;
        let opened = server_lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(&format!("udp flow to {echo} for")))
            .count();
        assert_eq!(opened, 2, "one flow before the expiry and one after");
        client.close();
    }

    /// §6: an ICMP packet larger than the packet channel's MTU is answered "fragmentation
    /// needed", naming that MTU, instead of being dropped silently.
    #[tokio::test]
    async fn an_icmp_packet_over_the_mtu_is_answered_fragmentation_needed() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server(&key).await;
        let (client, mut end, me) = device_client4(&server, &key).await;
        too_big_scenario(&mut end, me, Ipv4Addr::LOCALHOST.into(), (3, 4)).await;
        client.close();
    }

    /// §6, crs-71o1: the same over IPv6: ICMPv6 "packet too big".
    #[tokio::test]
    async fn an_icmpv6_packet_over_the_mtu_is_answered_packet_too_big() {
        let key = test_keys::ed25519();
        let (server, _, _file, _) = loopback_server6(&key).await;
        let (client, mut end, me) = device_client6(&server, &key).await;
        too_big_scenario(&mut end, me, Ipv6Addr::LOCALHOST.into(), (2, 0)).await;
        client.close();
    }

    // ---- A TCP of the test's own (smoltcp), for transfers a hand-built packet cannot make. ----

    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
    use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant as StackInstant;
    use smoltcp::wire::HardwareAddress;

    /// The packet channel's MTU (granted 1400): the stack sends no packet over it.
    const STACK_MTU: usize = 1400;

    /// The test stack's side of the device: packets in, packets out.
    struct Loop {
        rx: std::collections::VecDeque<Vec<u8>>,
        tx: std::collections::VecDeque<Vec<u8>>,
    }

    struct LoopRx(Vec<u8>);
    struct LoopTx<'t>(&'t mut std::collections::VecDeque<Vec<u8>>);

    impl Device for Loop {
        type RxToken<'t> = LoopRx;
        type TxToken<'t> = LoopTx<'t>;

        fn receive(&mut self, _: StackInstant) -> Option<(LoopRx, LoopTx<'_>)> {
            let packet = self.rx.pop_front()?;
            Some((LoopRx(packet), LoopTx(&mut self.tx)))
        }

        fn transmit(&mut self, _: StackInstant) -> Option<LoopTx<'_>> {
            Some(LoopTx(&mut self.tx))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = STACK_MTU;
            caps
        }
    }

    impl phy::RxToken for LoopRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }

    impl phy::TxToken for LoopTx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut packet = vec![0; len];
            let result = f(&mut packet);
            self.0.push_back(packet);
            result
        }
    }

    /// An app's TCP stack on the device's other end, driven by the test: its sockets connect
    /// through the VPN, and the test decides when each one sends and reads.
    struct TestStack {
        iface: Interface,
        phy: Loop,
        sockets: SocketSet<'static>,
        end: DeviceEnd,
        start: std::time::Instant,
        me: IpAddr,
    }

    impl TestStack {
        fn new(mut end: DeviceEnd, me: Ipv4Addr) -> TestStack {
            let mut phy = Loop {
                rx: Default::default(),
                tx: Default::default(),
            };
            let mut config = IfaceConfig::new(HardwareAddress::Ip);
            config.random_seed = 7;
            let mut iface = Interface::new(config, &mut phy, StackInstant::from_millis(0));
            iface.update_ip_addrs(|addrs| {
                addrs.push(IpCidr::new(IpAddress::Ipv4(me), 32)).unwrap();
            });
            // Nothing is on link: every destination goes through a gateway that is never
            // asked for (the medium has no link layer).
            iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(192, 0, 2, 1))
                .unwrap();
            // Packets the engine sent before the stack existed are not for it.
            while end.from_tunnel.try_recv().is_ok() {}
            TestStack {
                iface,
                phy,
                sockets: SocketSet::new(Vec::new()),
                end,
                start: std::time::Instant::now(),
                me: me.into(),
            }
        }

        /// A TCP socket, with a receive window of `window` bytes, connecting from the stack's
        /// address at `port` to `remote`.
        fn connect(&mut self, port: u16, remote: SocketAddr, window: usize) -> SocketHandle {
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; window]),
                tcp::SocketBuffer::new(vec![0; 64 * 1024]),
            );
            let local = SocketAddr::new(self.me, port);
            socket
                .connect(self.iface.context(), remote, local)
                .expect("a connection to start");
            self.sockets.add(socket)
        }

        fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut::<tcp::Socket>(handle)
        }

        /// Everything `handle`'s socket has received so far, appended to `into`.
        fn read_into(&mut self, handle: SocketHandle, into: &mut Vec<u8>) {
            let socket = self.socket(handle);
            if socket.can_recv() {
                socket
                    .recv(|bytes| {
                        into.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
            }
        }

        /// Move packets between the device and the stack, once.
        fn poll(&mut self) {
            while let Ok(packet) = self.end.from_tunnel.try_recv() {
                self.phy.rx.push_back(packet);
            }
            let now = StackInstant::from_millis(self.start.elapsed().as_millis() as i64);
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
            // A full device queue holds the packet back, as a busy link would.
            while let Some(packet) = self.phy.tx.front() {
                if self.end.to_tunnel.try_send(packet.clone()).is_err() {
                    break;
                }
                self.phy.tx.pop_front();
            }
        }

        /// Poll until `done` holds, or fail after [`LONG`] saying `what` did not happen.
        async fn until(&mut self, what: &str, mut done: impl FnMut(&mut TestStack) -> bool) {
            let reached = timeout(LONG, async {
                loop {
                    self.poll();
                    if done(self) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            assert!(reached.is_ok(), "timed out: {what}");
        }

        /// Poll `step` until it reports done, giving up when its progress count has not moved
        /// for `stall`. Returns whether it finished. The bound is on a stall, not on the whole
        /// transfer, so a slow machine that keeps moving is not failed.
        async fn try_until_progress(
            &mut self,
            stall: Duration,
            mut step: impl FnMut(&mut TestStack) -> (usize, bool),
        ) -> bool {
            let (mut best, mut moved) = (usize::MAX, std::time::Instant::now());
            loop {
                self.poll();
                let (progress, done) = step(self);
                if done {
                    return true;
                }
                if progress != best {
                    (best, moved) = (progress, std::time::Instant::now());
                } else if moved.elapsed() > stall {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        /// [`try_until_progress`](Self::try_until_progress), failing with "timed out: `what`".
        async fn until_progress(
            &mut self,
            stall: Duration,
            what: &str,
            step: impl FnMut(&mut TestStack) -> (usize, bool),
        ) {
            assert!(
                self.try_until_progress(stall, step).await,
                "timed out: {what}"
            );
        }
    }

    /// A client of `server` whose device holds `capacity` packets each way, with a test stack
    /// on it.
    async fn stack_client(
        server: &chisel_server::Server,
        key: &test_keys::PrivateKey,
        capacity: usize,
    ) -> (Client, TestStack) {
        let (device, end) = packet_device(capacity);
        let client = started(server, key, VpnConfig::new(device), &[], sink().0).await;
        let setup = vpn_outcome(&client).await.expect("granted");
        let me = setup.address4.expect("an IPv4 address");
        (client, TestStack::new(end, me))
    }

    /// Byte `i` of the test's stream pattern.
    fn pattern(i: usize) -> u8 {
        (i * 31 % 251) as u8
    }

    /// §10: a bulk transfer through the engine: 1 MiB out to an echo server and back, from a
    /// TCP that is not the engine's own, arrives whole and in order.
    #[tokio::test]
    async fn a_bulk_transfer_through_the_device_arrives_whole_and_in_order() {
        const TOTAL: usize = 1 << 20;
        let key = test_keys::ed25519();
        let (server, _, _file, echo) = loopback_server(&key).await;
        let (client, mut stack) = stack_client(&server, &key, 512).await;
        let (got, _) = echo_round(&mut stack, 40100, echo, TOTAL).await;
        assert!(
            got.iter().enumerate().all(|(i, b)| *b == pattern(i)),
            "the echoed bytes differ from the sent ones"
        );
        client.close();
    }

    /// The wait for a transfer is a bound on a stall, not on the whole transfer: a transfer
    /// that keeps moving is never failed for taking long (a slow CI runner), one that stops
    /// is. Checked with a short stall bound on a counter that moves every 50 ms.
    #[tokio::test]
    async fn a_wait_for_progress_fails_on_a_stall_not_on_slowness() {
        let key = test_keys::ed25519();
        let (server, _, _file, _echo) = loopback_server(&key).await;
        let (client, mut stack) = stack_client(&server, &key, 8).await;
        let stall = Duration::from_millis(300);
        let (mut count, mut last) = (0, std::time::Instant::now());
        let started = std::time::Instant::now();
        stack
            .until_progress(stall, "a slow but moving count", |_| {
                if last.elapsed() >= Duration::from_millis(50) {
                    count += 1;
                    last = std::time::Instant::now();
                }
                (count, count == 20)
            })
            .await;
        assert!(
            started.elapsed() > stall * 2,
            "the wait outlasted the stall bound"
        );
        let stalled = tokio::time::timeout(
            Duration::from_secs(5),
            stack.try_until_progress(stall, |_| (7, false)),
        )
        .await
        .expect("a stalled wait gives up");
        assert!(!stalled, "a count that never moves is a stall");
        client.close();
    }

    /// A TCP server that sends `total` bytes of the pattern to each connection, then closes.
    async fn firehose(total: usize) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let data: Vec<u8> = (0..total).map(pattern).collect();
                    let _ = conn.write_all(&data).await;
                });
            }
        });
        addr
    }

    /// Connects from `port` to the echo server, sends `total` bytes of the pattern, waits for
    /// all of them to come back, and returns them with how long that took.
    async fn echo_round(
        stack: &mut TestStack,
        port: u16,
        echo: SocketAddr,
        total: usize,
    ) -> (Vec<u8>, Duration) {
        let flow = stack.connect(port, echo, 64 * 1024);
        let data: Vec<u8> = (0..total).map(pattern).collect();
        let (mut sent, mut got) = (0, Vec::with_capacity(total));
        let started = std::time::Instant::now();
        stack
            .until_progress(LONG, "the echo round to finish", |s| {
                let socket = s.socket(flow);
                if socket.can_send() && sent < total {
                    sent += socket.send_slice(&data[sent..]).unwrap();
                }
                s.read_into(flow, &mut got);
                (sent + got.len(), got.len() == total)
            })
            .await;
        (got, started.elapsed())
    }

    /// §5, §10: a flow whose app reads nothing backs up only itself. While one connection's
    /// receive window is full and its server still has megabytes to send, another connection
    /// to an echo server completes a transfer; reading the stalled one afterwards still
    /// delivers all of its bytes, in order.
    #[tokio::test]
    async fn a_slow_reader_on_one_flow_does_not_delay_another() {
        const SLOW_TOTAL: usize = 2 << 20;
        const FAST_TOTAL: usize = 512 << 10;
        let key = test_keys::ed25519();
        let (server, _, _file, echo) = loopback_server(&key).await;
        let slow_server = firehose(SLOW_TOTAL).await;
        let (client, mut stack) = stack_client(&server, &key, 512).await;
        let (_, baseline) = echo_round(&mut stack, 40100, echo, FAST_TOTAL).await;
        let slow = stack.connect(40101, slow_server, 8 * 1024);
        stack
            .until("the slow flow to connect and fill its window", |s| {
                s.socket(slow).recv_queue() >= 8 * 1024 - 1400
            })
            .await;
        let (_, stalled) = echo_round(&mut stack, 40102, echo, FAST_TOTAL).await;
        // A bound that does not depend on the machine: the same transfer, timed before the
        // stalled flow existed, on the same stack and server (a slow CI runner slows both).
        assert!(
            stalled < baseline * 3 + Duration::from_secs(1),
            "the fast flow took {stalled:?} beside a stalled flow, against {baseline:?} alone"
        );
        assert!(
            stack.socket(slow).recv_queue() <= 8 * 1024,
            "the stalled flow holds no more than its window"
        );
        // Reading the stalled flow now delivers everything its server sent.
        let mut read = Vec::with_capacity(SLOW_TOTAL);
        stack
            .until_progress(LONG, "the stalled flow's bytes", |s| {
                s.read_into(slow, &mut read);
                (read.len(), read.len() == SLOW_TOTAL)
            })
            .await;
        assert!(
            read.iter().enumerate().all(|(i, b)| *b == pattern(i)),
            "the stalled flow's bytes arrive in order"
        );
        client.close();
    }
}

/// An extended client of `server` that offers `offers`, with a userspace VPN.
async fn offering_client(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    offers: &[&str],
) -> (Client, Lines) {
    let mut vpn = VpnConfig::default();
    vpn.offers = offers.iter().map(|o| o.parse().unwrap()).collect();
    let (log, lines) = sink();
    let client = started(server, key, vpn, &[], log).await;
    (client, lines)
}

/// The offers' outcome on the current connection, once it is known.
async fn offer_outcome(client: &Client) -> Result<OfferStatus, OfferError> {
    timeout(LONG, async {
        loop {
            if let Some(outcome) = client.offers() {
                return outcome;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the offers are accepted or refused")
}

/// 0013 §2: the client declares its offers after `config`, each is judged on its own, and the
/// client learns which were accepted and which refused with why.
#[tokio::test]
async fn the_client_learns_which_offers_were_accepted() {
    let key = test_keys::ed25519();
    let (server, server_lines, _file) = configured_server(
        &key,
        serde_json::json!({"allow": ["10.0.0.0/8"], "offer": [
            {"to": "192.168.1.0/24", "ports": "22,443", "proto": "tcp"},
            {"to": "10.9.0.0/16"}
        ]}),
        |config| {
            config.vpn = true;
            config.vpn_offer = true;
        },
    )
    .await;
    let (client, lines) = offering_client(
        &server,
        &key,
        &["192.168.1.0/24:22/tcp", "10.9.0.0/16", "172.16.0.0/12"],
    )
    .await;
    let status = offer_outcome(&client).await.unwrap();
    let shown = |offers: &[Offer]| offers.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(
        shown(&status.accepted),
        ["192.168.1.0/24:22/tcp", "10.9.0.0/16"]
    );
    assert_eq!(status.refused.len(), 1, "{status:?}");
    assert_eq!(status.refused[0].offer.to_string(), "172.16.0.0/12");
    assert_eq!(status.refused[0].code, "not-authorised");
    logged(&lines, "VPN: offering 192.168.1.0/24:22/tcp, 10.9.0.0/16").await;
    // 0013 §7: each refusal is reported as the CLI shows it, each accepted offer as offered.
    logged(
        &lines,
        "VPN: server refused offer 172.16.0.0/12: not-authorised (",
    )
    .await;
    logged(&lines, "VPN: offer 10.9.0.0/16 accepted").await;
    logged(&server_lines, "vpn: accepted offer 10.9.0.0/16 from alice").await;
}

/// 0013 §2: against a server that does not accept offers, `offers()` is the named error and
/// the VPN keeps working.
#[tokio::test]
async fn a_server_without_vpn_offer_is_the_named_error() {
    let key = test_keys::ed25519();
    let (server, _, _file) = server(&key, serde_json::json!({"allow": ["10.0.0.0/8"]}), true).await;
    let (client, _) = offering_client(&server, &key, &["10.9.0.0/16"]).await;
    let err = offer_outcome(&client).await.unwrap_err();
    assert_eq!(err, OfferError::NotNegotiated);
    assert_eq!(
        err.to_string(),
        "server did not negotiate the vpn-offer extension (Go chisel, or chisel-rs without \
         --extended --vpn-offer)"
    );
    assert!(vpn_outcome(&client).await.is_ok());
}

/// 0013 §2: an identity with no `offer` rights has the whole request failed, with the reason;
/// its VPN is unaffected.
#[tokio::test]
async fn an_identity_without_offer_rights_is_refused() {
    let key = test_keys::ed25519();
    let (server, _, _file) = configured_server(
        &key,
        serde_json::json!({"allow": ["10.0.0.0/8"]}),
        |config| {
            config.vpn = true;
            config.vpn_offer = true;
        },
    )
    .await;
    let (client, _) = offering_client(&server, &key, &["10.9.0.0/16"]).await;
    assert_eq!(
        offer_outcome(&client).await.unwrap_err(),
        OfferError::Refused("vpn-offer not allowed for this identity".into())
    );
    assert!(vpn_outcome(&client).await.is_ok());
}

/// 0013 §3: an identity that only offers, with no `allow`, still connects and offers; its own
/// VPN setup is refused as it has nothing to reach.
#[tokio::test]
async fn an_identity_may_offer_without_reaching_anything() {
    let key = test_keys::ed25519();
    let (server, _, _file) = configured_server(
        &key,
        serde_json::json!({"offer": [{"to": "10.9.0.0/16"}]}),
        |config| {
            config.vpn = true;
            config.vpn_offer = true;
        },
    )
    .await;
    let (client, _) = offering_client(&server, &key, &["10.9.0.0/16"]).await;
    let status = offer_outcome(&client).await.unwrap();
    assert_eq!(status.accepted.len(), 1, "{status:?}");
}

/// A client with offers needs `extended`, and a VPN to carry them.
#[test]
fn offers_without_extended_are_an_extension_error() {
    let mut vpn = VpnConfig::default();
    vpn.offers = vec!["10.9.0.0/16".parse().unwrap()];
    let mut config = Config::default();
    config.server = "127.0.0.1:1".into();
    config.vpn = Some(vpn);
    let err = Client::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
}

/// An extended server with VPN mode that accepts offers, whose proxies listen on free
/// loopback ports and reach `local` as `@local`, and whose identity `alice` may offer
/// `127.0.0.1/32`. The server listens on every address, so that loopback is not its own
/// (0013 §3) and the tests need no second loopback address, which macOS lacks.
async fn proxy_server(
    key: &test_keys::PrivateKey,
    local: &[&str],
) -> (chisel_server::Server, Lines, TempFile) {
    configured_server_at(
        "0.0.0.0",
        key,
        serde_json::json!({"offer": [{"to": "127.0.0.1/32"}]}),
        |config| {
            config.vpn = true;
            config.vpn_offer = true;
            config.vpn_offer_socks = "127.0.0.1:0".into();
            config.vpn_offer_http = "127.0.0.1:0".into();
            config.vpn_offer_local = local.iter().map(|r| (*r).into()).collect();
        },
    )
    .await
}

/// 0013 §5: an app on the server's host reaches a client's offered network through the SOCKS5
/// proxy, and through the HTTP proxy, as `@local`.
#[tokio::test]
async fn the_server_proxies_reach_a_clients_offered_network() {
    let key = test_keys::ed25519();
    let (server, _, _file) = proxy_server(&key, &["127.0.0.1/32"]).await;
    let echo = common::echo_at("127.0.0.1").await;
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    let (mut conn, code) = socks_connect(socks, &socks_v4(echo)).await;
    assert_eq!(code, 0, "succeeded");
    echoes(&mut conn).await;
    let http = server.offer_http_addr().expect("the HTTP proxy listens");
    let (mut conn, status) = http_connect(http, &echo.to_string()).await;
    assert_eq!(status, 200);
    echoes(&mut conn).await;
    client.close();
}

/// 0013 §5, §8: a destination outside the offers is network unreachable and never reaches the
/// server's own network; one whose owner is away fails at once, as host unreachable.
#[tokio::test]
async fn the_server_proxies_fail_at_once_outside_the_offers_and_for_an_absent_owner() {
    let key = test_keys::ed25519();
    let (server, _, _file) = proxy_server(&key, &["127.0.0.0/8"]).await;
    let echo = common::echo_at("127.0.0.1").await;
    // Never dialled: it fails at once, so nothing needs to listen there.
    let elsewhere = SocketAddr::from(([127, 0, 0, 9], 80));
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    assert_eq!(socks_connect(socks, &socks_v4(elsewhere)).await.1, 3);
    client.close();
    client.wait().await.unwrap();
    let absent = timeout(LONG, async {
        loop {
            if socks_connect(socks, &socks_v4(echo)).await.1 == 4 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(absent.is_ok(), "an absent owner is host unreachable");
}

/// 0013 §5: `@local` reaches an offer only with a rule of its own.
#[tokio::test]
async fn the_server_proxies_need_a_local_rule() {
    let key = test_keys::ed25519();
    let (server, _, _file) = proxy_server(&key, &[]).await;
    let echo = common::echo_at("127.0.0.1").await;
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    assert_eq!(
        socks_connect(socks, &socks_v4(echo)).await.1,
        2,
        "not allowed"
    );
    client.close();
}

/// [`proxy_server`] whose `@local` rules are the global policy file `policy` and the flag
/// rules `local`.
async fn proxy_server_with_policy(
    key: &test_keys::PrivateKey,
    local: &[&str],
    policy: &TempFile,
) -> (chisel_server::Server, Lines, TempFile) {
    configured_server_at(
        "0.0.0.0",
        key,
        serde_json::json!({"offer": [{"to": "127.0.0.1/32"}]}),
        |config| {
            config.vpn = true;
            config.vpn_offer = true;
            config.vpn_offer_socks = "127.0.0.1:0".into();
            config.vpn_policy = policy.path().to_owned();
            config.vpn_offer_local = local.iter().map(|r| (*r).into()).collect();
        },
    )
    .await
}

/// 0013 §10: `@local`'s allow rules come from the global policy file, with no
/// `--vpn-offer-local`; a deny in the file that names `@local` refuses what the flag allows.
#[tokio::test]
async fn the_global_policy_file_decides_what_the_server_proxies_reach() {
    let key = test_keys::ed25519();
    let echo = common::echo_at("127.0.0.1").await;
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let allow = TempFile::new(
        "vpn-policy.json",
        r#"{"allow": [{"from": "@local", "to": "127.0.0.1/32"}]}"#,
    );
    let (server, _, _file) = proxy_server_with_policy(&key, &[], &allow).await;
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    let (mut conn, code) = socks_connect(socks, &socks_v4(echo)).await;
    assert_eq!(code, 0, "the file's rule allows it");
    echoes(&mut conn).await;
    client.close();

    let deny = TempFile::new(
        "vpn-policy.json",
        r#"{"deny": [{"from": "@local", "to": "127.0.0.1/32"}]}"#,
    );
    let (server, _, _file) = proxy_server_with_policy(&key, &["127.0.0.1/32"], &deny).await;
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    assert_eq!(socks_connect(socks, &socks_v4(echo)).await.1, 2, "denied");
    client.close();
}

/// crs-wwxa.19: with a consumers file, the proxies take a login only, and each consumer
/// reaches what its own rules allow.
#[tokio::test]
async fn the_server_proxies_serve_named_consumers_from_a_file() {
    let key = test_keys::ed25519();
    let echo = common::echo_at("127.0.0.1").await;
    let consumers =
        std::env::temp_dir().join(format!("chisel-consumers-{}.json", std::process::id()));
    std::fs::write(
        &consumers,
        serde_json::json!({"ann": {"password": "s3cret", "allow": ["127.0.0.1/32"]}}).to_string(),
    )
    .unwrap();
    let path = consumers.to_str().unwrap().to_owned();
    let (server, _, _file) = configured_server_at(
        "0.0.0.0",
        &key,
        serde_json::json!({"offer": [{"to": "127.0.0.1/32"}]}),
        move |config| {
            config.vpn = true;
            config.vpn_offer = true;
            config.vpn_offer_socks = "127.0.0.1:0".into();
            config.vpn_offer_consumers = path.clone();
        },
    )
    .await;
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    let mut anon = TcpStream::connect(socks).await.unwrap();
    anon.write_all(&[5, 1, 0]).await.unwrap();
    let mut chosen = [0u8; 2];
    anon.read_exact(&mut chosen).await.unwrap();
    assert_eq!(chosen, [5, 255], "no login, no method");
    let mut ann = TcpStream::connect(socks).await.unwrap();
    ann.write_all(&[5, 1, 2]).await.unwrap();
    ann.read_exact(&mut chosen).await.unwrap();
    assert_eq!(chosen, [5, 2]);
    ann.write_all(b"\x01\x03ann\x06s3cret").await.unwrap();
    ann.read_exact(&mut chosen).await.unwrap();
    assert_eq!(chosen, [1, 0], "logged in");
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&socks_v4(echo));
    ann.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    ann.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "succeeded");
    echoes(&mut ann).await;
    client.close();
    let _ = std::fs::remove_file(consumers);
}

/// Log in to the SOCKS5 proxy at `socks` as `user`; the stream when the server accepts it.
async fn socks_login(socks: SocketAddr, user: &str, pass: &str) -> Option<TcpStream> {
    let mut conn = TcpStream::connect(socks).await.unwrap();
    conn.write_all(&[5, 1, 2]).await.unwrap();
    let mut chosen = [0u8; 2];
    conn.read_exact(&mut chosen).await.unwrap();
    assert_eq!(chosen, [5, 2]);
    let mut login = vec![1, u8::try_from(user.len()).unwrap()];
    login.extend_from_slice(user.as_bytes());
    login.push(u8::try_from(pass.len()).unwrap());
    login.extend_from_slice(pass.as_bytes());
    conn.write_all(&login).await.unwrap();
    conn.read_exact(&mut chosen).await.unwrap();
    (chosen == [1, 0]).then_some(conn)
}

/// crs-3j2z, B-390: the consumers file reloads live. A new consumer logs in, a changed
/// password locks the old one out and ends its open session, and a file that does not parse
/// keeps the consumers the proxies had.
#[tokio::test]
async fn the_consumers_file_reloads_live() {
    let key = test_keys::ed25519();
    let echo = common::echo_at("127.0.0.1").await;
    let consumers = std::env::temp_dir().join(format!("chisel-reload-{}.json", std::process::id()));
    let write = |entries: serde_json::Value| std::fs::write(&consumers, entries.to_string());
    write(serde_json::json!({"ann": {"password": "s3cret", "allow": ["127.0.0.1/32"]}})).unwrap();
    let path = consumers.to_str().unwrap().to_owned();
    let (server, _, _file) = configured_server_at(
        "0.0.0.0",
        &key,
        serde_json::json!({"offer": [{"to": "127.0.0.1/32"}]}),
        move |config| {
            config.vpn = true;
            config.vpn_offer = true;
            config.vpn_offer_socks = "127.0.0.1:0".into();
            config.vpn_offer_consumers = path.clone();
        },
    )
    .await;
    let offer = format!("127.0.0.1/32:{}/tcp", echo.port());
    let (client, _) = offering_client(&server, &key, &[&offer]).await;
    offer_outcome(&client).await.unwrap();
    let socks = server.offer_socks_addr().expect("the SOCKS5 proxy listens");
    // ann has a session open through the proxy.
    let mut ann = socks_login(socks, "ann", "s3cret")
        .await
        .expect("logged in");
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&socks_v4(echo));
    ann.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    ann.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "succeeded");
    echoes(&mut ann).await;
    // A file that does not parse changes nothing.
    std::fs::write(&consumers, "{ not json").unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(socks_login(socks, "ann", "s3cret").await.is_some(), "kept");
    // ann's password changes and bob joins.
    write(serde_json::json!({
        "ann": {"password": "n3w", "allow": ["127.0.0.1/32"]},
        "bob": {"password": "hunter2", "allow": ["127.0.0.1/32"]},
    }))
    .unwrap();
    timeout(LONG, async {
        while socks_login(socks, "bob", "hunter2").await.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("bob can log in once the file is reloaded");
    assert!(
        socks_login(socks, "ann", "s3cret").await.is_none(),
        "old password"
    );
    assert!(
        socks_login(socks, "ann", "n3w").await.is_some(),
        "new password"
    );
    // The session that logged in with the old password ends.
    let mut rest = Vec::new();
    timeout(LONG, ann.read_to_end(&mut rest))
        .await
        .expect("the old session is closed")
        .ok();
    client.close();
    let _ = std::fs::remove_file(consumers);
}

/// What the L3 tests' identity may reach, over IPv4 and IPv6.
const L3_ALLOW: &[&str] = &["10.0.0.0/8", "2001:db8::/32"];

/// A client of `server` that asks for the L3 mode as `preference` says, over QUIC, with
/// `device`; and its log.
async fn l3_client(
    server: &chisel_server::Server,
    key: &test_keys::PrivateKey,
    preference: chisel_client::vpn::L3Preference,
    device: chisel_client::vpn::PacketDevice,
    quic: bool,
) -> (Client, Lines) {
    let (log, lines) = sink();
    let mut vpn = VpnConfig::new(device);
    vpn.l3 = preference;
    let mut config =
        vpn_client_config(server.local_addr().unwrap(), server.fingerprint(), key, vpn);
    config.quic = quic;
    config.max_retry_count = Some(0);
    config.log = Some(log);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    (client, lines)
}

/// 0019 §3, §8: the L3 mode's negotiation. One server (`--vpn-l3`,
/// the identity's `vpn.l3`) and one client (`--vpn-l3`) with or without QUIC; the client's
/// outcome and its log.
async fn l3_pair(
    preference: chisel_client::vpn::L3Preference,
    server_l3: bool,
    identity_l3: bool,
    quic: bool,
) -> (Result<VpnSetup, VpnError>, Lines) {
    let key = test_keys::ed25519();
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": identity_l3});
    let (device_at_server, _server_end) = packet_device(16);
    let (server, _, _file) = configured_server(&key, vpn, |config| {
        config.vpn = true;
        config.vpn_l3 = server_l3;
        config.vpn_device = server_l3.then_some(device_at_server);
        // The server's own addresses, injected: a host without Linux's `/proc` tables has
        // none to read and is refused L3 (fail closed).
        config.vpn_local_addresses = server_l3.then(Vec::new);
        config.quic = quic;
    })
    .await;
    let (device, _end) = packet_device(16);
    let (client, lines) = l3_client(&server, &key, preference, device, quic).await;
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    let outcome = vpn_outcome(&client).await;
    client.close();
    (outcome, lines)
}

/// 0019 §8: with the server, the identity, the client and a QUIC path all opted in, the
/// server grants L3 and the client reports it.
#[tokio::test]
async fn l3_is_granted_when_every_party_opts_in_and_quic_is_attached() {
    use chisel_client::vpn::{L3Mode, L3Preference};
    for preference in [L3Preference::Auto, L3Preference::Strict] {
        let (outcome, _) = l3_pair(preference, true, true, true).await;
        assert_eq!(outcome.expect("granted").mode, L3Mode::L3, "{preference}");
    }
}

/// 0019 §3: without QUIC, `auto` falls back to stream mode with one log line, and the VPN
/// still comes up; `off` is stream mode, as today.
#[tokio::test]
async fn auto_falls_back_to_stream_mode_without_quic() {
    use chisel_client::vpn::{L3Mode, L3Preference};
    let (outcome, lines) = l3_pair(L3Preference::Auto, true, true, false).await;
    assert_eq!(outcome.expect("granted").mode, L3Mode::Stream);
    logged(&lines, "L3 VPN unavailable (QUIC: ").await;
    logged(&lines, "): using the stream mode").await;
    let (outcome, lines) = l3_pair(L3Preference::Off, true, true, true).await;
    assert_eq!(outcome.expect("granted").mode, L3Mode::Stream);
    assert!(
        !lines.lock().unwrap().iter().any(|l| l.contains("L3 VPN")),
        "off says nothing about L3"
    );
}

/// 0019 §3: `strict` fails the VPN setup with the reason, so nothing is routed.
#[tokio::test]
async fn strict_refuses_without_quic() {
    use chisel_client::vpn::L3Preference;
    let (outcome, _) = l3_pair(L3Preference::Strict, true, true, false).await;
    let err = outcome.expect_err("refused").to_string();
    assert!(err.contains("L3 VPN unavailable (QUIC: "), "{err}");
}

/// 0019 §8: any one of the three opt-ins missing gives stream mode, or under `strict` an
/// error: a server without `--vpn-l3`, an identity without `vpn.l3`.
#[tokio::test]
async fn a_missing_opt_in_gives_stream_mode_or_a_strict_error() {
    use chisel_client::vpn::{L3Mode, L3Preference};
    for (server_l3, identity_l3) in [(false, true), (true, false), (false, false)] {
        let (outcome, lines) = l3_pair(L3Preference::Auto, server_l3, identity_l3, true).await;
        assert_eq!(outcome.expect("granted").mode, L3Mode::Stream);
        logged(&lines, "L3 VPN unavailable").await;
        let (outcome, _) = l3_pair(L3Preference::Strict, server_l3, identity_l3, true).await;
        let err = outcome.expect_err("refused").to_string();
        assert!(err.contains("L3 VPN unavailable"), "{err}");
    }
}

/// A UDP packet (IPv6) from `src` to `dst`, each with its port, carrying `len` bytes.
fn udp6(src: (&str, u16), dst: (&str, u16), len: usize) -> Vec<u8> {
    let addr = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap().octets();
    let udp_len = u16::try_from(8 + len).unwrap().to_be_bytes();
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&udp_len);
    p.extend_from_slice(&[17, 64]);
    p.extend_from_slice(&addr(src.0));
    p.extend_from_slice(&addr(dst.0));
    p.extend_from_slice(&src.1.to_be_bytes());
    p.extend_from_slice(&dst.1.to_be_bytes());
    p.extend_from_slice(&udp_len);
    p.extend_from_slice(&[0, 0]);
    p.resize(48 + len, 0x5a);
    p
}

/// A UDP packet (IPv4, don't fragment) from `src` to `dst`, each with its port, carrying `len`
/// bytes.
fn udp4(src: (&str, u16), dst: (&str, u16), len: usize) -> Vec<u8> {
    let addr = |a: &str| a.parse::<std::net::Ipv4Addr>().unwrap().octets();
    let udp_len = u16::try_from(8 + len).unwrap().to_be_bytes();
    let total = u16::try_from(28 + len).unwrap().to_be_bytes();
    let mut p = vec![0x45, 0, total[0], total[1], 0, 0, 0x40, 0, 64, 17, 0, 0];
    p.extend_from_slice(&addr(src.0));
    p.extend_from_slice(&addr(dst.0));
    p.extend_from_slice(&src.1.to_be_bytes());
    p.extend_from_slice(&dst.1.to_be_bytes());
    p.extend_from_slice(&udp_len);
    p.extend_from_slice(&[0, 0]);
    p.resize(28 + len, 0x5a);
    p
}

/// Another host of `address`'s `/24`.
fn neighbour(address: std::net::Ipv4Addr) -> std::net::Ipv4Addr {
    let [a, b, c, d] = address.octets();
    std::net::Ipv4Addr::new(a, b, c, if d == 1 { 2 } else { d - 1 })
}

/// An L3 session between two in-memory packet devices.
struct L3 {
    server: chisel_server::Server,
    client: Client,
    /// The server's TUN, as the test holds it.
    at_server: DeviceEnd,
    /// The client's TUN, as the test holds it.
    at_client: DeviceEnd,
    setup: VpnSetup,
    /// The client's address.
    address: String,
    server_lines: Lines,
    identities: TempFile,
    key: test_keys::PrivateKey,
}

async fn l3_session() -> L3 {
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": true});
    l3_session_with(vpn, &[]).await
}

/// [`l3_session`] for an identity whose `vpn` entry is `vpn`, on a server whose own addresses
/// are `local`. Always given, never the host's: a host without Linux's `/proc` tables (macOS,
/// Windows) has no own set to read, and the server refuses L3 there (fail closed).
async fn l3_session_with(vpn: serde_json::Value, local: &[&str]) -> L3 {
    let key = test_keys::ed25519();
    let (device_at_server, at_server) = packet_device(64);
    let (server, server_lines, identities) = configured_server(&key, vpn, |config| {
        config.vpn = true;
        config.vpn_l3 = true;
        config.vpn_device = Some(device_at_server);
        config.vpn_local_addresses = Some(local.iter().map(|a| a.to_string()).collect());
        config.quic = true;
    })
    .await;
    let (device, at_client) = packet_device(64);
    let strict = chisel_client::vpn::L3Preference::Strict;
    let (client, lines) = l3_client(&server, &key, strict, device, true).await;
    let setup = vpn_outcome(&client).await.expect("granted");
    logged(&lines, "L3 VPN: carrying").await;
    let address = setup.address6.expect("an address").to_string();
    L3 {
        server,
        client,
        at_server,
        at_client,
        setup,
        address,
        server_lines,
        identities,
        key,
    }
}

/// The next packet a device is handed.
async fn delivered(end: &mut DeviceEnd) -> Vec<u8> {
    timeout(LONG, end.from_tunnel.recv())
        .await
        .expect("a packet in time")
        .expect("the device is open")
}

/// 0019 §1, §2, §4: a packet that enters one device leaves through the other, unchanged, both
/// ways; the grant has both families (slice L4), with an MTU that holds IPv6's minimum.
#[tokio::test]
async fn l3_packets_cross_between_the_two_devices() {
    let mut l3 = l3_session().await;
    assert!(l3.setup.address4.is_some(), "an IPv4 address");
    for v6 in [false, true] {
        assert!(
            l3.setup
                .routes
                .iter()
                .any(|r| r.to_string().contains(':') == v6),
            "{:?}",
            l3.setup.routes
        );
    }
    assert!((1280..1500).contains(&l3.setup.mtu), "mtu {}", l3.setup.mtu);
    let out = udp6((&l3.address, 1000), ("2001:db8::1", 53), 100);
    l3.at_client.to_tunnel.send(out.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, out);
    let back = udp6(("2001:db8::1", 53), (&l3.address, 1000), 200);
    l3.at_server.to_tunnel.send(back.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_client).await, back);
    l3.client.close();
    l3.server.close();
}

/// 0019 §6: a forged source and a destination outside `allow` never reach the server's
/// device, and only a reply to a flow the client started reaches the client.
#[tokio::test]
async fn l3_drops_what_the_policy_and_the_flows_do_not_admit() {
    let mut l3 = l3_session().await;
    let spoofed = udp6(("fd00::99", 1000), ("2001:db8::1", 53), 10);
    let forbidden = udp6((&l3.address, 1000), ("2001:dead::1", 53), 10);
    let good = udp6((&l3.address, 1000), ("2001:db8::1", 53), 10);
    for packet in [spoofed, forbidden, good.clone()] {
        l3.at_client.to_tunnel.send(packet).await.unwrap();
    }
    assert_eq!(delivered(&mut l3.at_server).await, good);
    let unsolicited = udp6(("2001:db8::1", 53), (&l3.address, 2000), 10);
    let reply = udp6(("2001:db8::1", 53), (&l3.address, 1000), 10);
    for packet in [unsolicited, reply.clone()] {
        l3.at_server.to_tunnel.send(packet).await.unwrap();
    }
    assert_eq!(delivered(&mut l3.at_client).await, reply);
    l3.client.close();
    l3.server.close();
}

/// 0019 §7: a packet over the lane's budget is answered at the node whose device sent it
/// with ICMPv6 "packet too big", and is not carried.
#[tokio::test]
async fn l3_answers_an_oversize_packet_with_packet_too_big() {
    let mut l3 = l3_session().await;
    let mtu_of = |p: &[u8]| {
        assert_eq!((p[6], p[40]), (58, 2), "an ICMPv6 packet too big");
        u32::from_be_bytes(p[44..48].try_into().unwrap()) as usize
    };
    let big = udp6((&l3.address, 1000), ("2001:db8::1", 53), 2000);
    l3.at_client.to_tunnel.send(big).await.unwrap();
    let answer = delivered(&mut l3.at_client).await;
    assert!((1280..1500).contains(&mtu_of(&answer)));
    // The server's side of the same, for a reply of a live flow.
    let small = udp6((&l3.address, 1000), ("2001:db8::1", 53), 10);
    l3.at_client.to_tunnel.send(small.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, small);
    let big = udp6(("2001:db8::1", 53), (&l3.address, 1000), 2000);
    l3.at_server.to_tunnel.send(big).await.unwrap();
    let answer = delivered(&mut l3.at_server).await;
    assert!((1280..1500).contains(&mtu_of(&answer)));
    l3.client.close();
    l3.server.close();
}

/// 0019 §4, §6 (slice L4): IPv4 crosses as IPv6 does, from the session's own IPv4 address and
/// back to it; a forged IPv4 source never reaches the server's device.
#[tokio::test]
async fn l3_carries_ipv4_from_the_sessions_own_address() {
    let mut l3 = l3_session().await;
    let address = l3.setup.address4.expect("an IPv4 address");
    let (me, forged) = (address.to_string(), neighbour(address).to_string());
    let spoofed = udp4((&forged, 1000), ("10.0.0.1", 53), 10);
    let out = udp4((&me, 1000), ("10.0.0.1", 53), 100);
    for packet in [spoofed, out.clone()] {
        l3.at_client.to_tunnel.send(packet).await.unwrap();
    }
    assert_eq!(delivered(&mut l3.at_server).await, out);
    let back = udp4(("10.0.0.1", 53), (&me, 1000), 200);
    l3.at_server.to_tunnel.send(back.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_client).await, back);
    l3.client.close();
    l3.server.close();
}

/// 0019 §7 (slice L4): an IPv4 packet over the budget is answered with ICMP "fragmentation
/// needed" and the lane's MTU, at the node whose device sent it, at either end.
#[tokio::test]
async fn l3_answers_an_oversize_ipv4_packet_with_fragmentation_needed() {
    let mut l3 = l3_session().await;
    let me = l3.setup.address4.expect("an IPv4 address").to_string();
    let mtu_of = |p: &[u8]| {
        assert_eq!(
            (p[9], p[20], p[21]),
            (1, 3, 4),
            "an ICMP fragmentation needed"
        );
        usize::from(u16::from_be_bytes([p[26], p[27]]))
    };
    let big = udp4((&me, 1000), ("10.0.0.1", 53), 2000);
    l3.at_client.to_tunnel.send(big).await.unwrap();
    assert!((1280..1500).contains(&mtu_of(&delivered(&mut l3.at_client).await)));
    let small = udp4((&me, 1000), ("10.0.0.1", 53), 10);
    l3.at_client.to_tunnel.send(small.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, small);
    let big = udp4(("10.0.0.1", 53), (&me, 1000), 2000);
    l3.at_server.to_tunnel.send(big).await.unwrap();
    assert!((1280..1500).contains(&mtu_of(&delivered(&mut l3.at_server).await)));
    l3.client.close();
    l3.server.close();
}

/// Address reuse (slice L4): a reload that gives the identity another address closes the lane
/// that holds the old one, which may now be another identity's.
#[tokio::test]
async fn a_reload_that_moves_the_address_closes_the_lane() {
    let l3 = l3_session().await;
    let moved = neighbour(l3.setup.address4.expect("an IPv4 address"));
    let line = l3.key.public_key().to_openssh().unwrap();
    let alice = serde_json::json!({"alice": {"keys": [line], "remotes": ["*"],
        "vpn": {"allow": L3_ALLOW, "l3": true, "address4": moved.to_string()}}});
    std::fs::write(l3.identities.path(), alice.to_string()).unwrap();
    logged(&l3.server_lines, "vpn: L3 lane closed").await;
    l3.client.close();
    l3.server.close();
}

/// Puts `count` copies of `packet` on `end`'s device and counts what comes back to it.
async fn answers_to(end: &mut DeviceEnd, packet: Vec<u8>, count: usize) -> usize {
    let mut answers = 0;
    for _ in 0..count {
        end.to_tunnel.send(packet.clone()).await.unwrap();
        while end.from_tunnel.try_recv().is_ok() {
            answers += 1;
        }
    }
    let quiet = Duration::from_millis(300);
    while timeout(quiet, end.from_tunnel.recv()).await.is_ok() {
        answers += 1;
    }
    answers
}

/// RFC 4443 §2.4(f): a stream of oversize packets draws far fewer "packet too big" than
/// packets, at either end.
#[tokio::test]
async fn l3_rate_limits_packet_too_big() {
    let mut l3 = l3_session().await;
    let big = udp6((&l3.address, 1000), ("2001:db8::1", 53), 2000);
    let answers = answers_to(&mut l3.at_client, big, 1000).await;
    assert!((1..400).contains(&answers), "client: {answers}");
    let small = udp6((&l3.address, 1000), ("2001:db8::1", 53), 10);
    l3.at_client.to_tunnel.send(small.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, small);
    let big = udp6(("2001:db8::1", 53), (&l3.address, 1000), 2000);
    let answers = answers_to(&mut l3.at_server, big, 1000).await;
    assert!((1..400).contains(&answers), "server: {answers}");
    l3.client.close();
    l3.server.close();
}

/// A second session of an identity has the first one's address: it gets no L3 mode, and
/// the first keeps its packets.
#[tokio::test]
async fn a_second_session_of_an_identity_gets_no_l3() {
    use chisel_client::vpn::{L3Mode, L3Preference};
    let mut l3 = l3_session().await;
    let (device, _end) = packet_device(16);
    let auto = L3Preference::Auto;
    let (second, _) = l3_client(&l3.server, &l3.key, auto, device, true).await;
    assert_eq!(
        vpn_outcome(&second).await.expect("granted").mode,
        L3Mode::Stream
    );
    logged(&l3.server_lines, "vpn: L3 unavailable: another session").await;
    let out = udp6((&l3.address, 1000), ("2001:db8::1", 53), 10);
    l3.at_client.to_tunnel.send(out.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, out);
    let back = udp6(("2001:db8::1", 53), (&l3.address, 1000), 10);
    l3.at_server.to_tunnel.send(back.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_client).await, back);
    second.close();
    l3.client.close();
    l3.server.close();
}

/// 0019 §6: a reload that takes `vpn.l3` away closes the lane.
#[tokio::test]
async fn a_reload_that_withdraws_l3_closes_the_lane() {
    let l3 = l3_session().await;
    let line = l3.key.public_key().to_openssh().unwrap();
    let alice = serde_json::json!({"alice": {"keys": [line], "remotes": ["*"],
        "vpn": {"allow": L3_ALLOW}}});
    std::fs::write(l3.identities.path(), alice.to_string()).unwrap();
    logged(&l3.server_lines, "vpn: L3 lane closed").await;
    l3.client.close();
    l3.server.close();
}

/// A client with no packet device has nothing to carry packets on: stream mode, or under
/// `strict` an error.
#[tokio::test]
async fn l3_needs_a_packet_device_at_both_ends() {
    use chisel_client::vpn::{L3Mode, L3Preference};
    let key = test_keys::ed25519();
    // A server with `--vpn-l3` and no device.
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": true});
    let (server, _, _file) = configured_server(&key, vpn.clone(), |config| {
        config.vpn = true;
        config.vpn_l3 = true;
        config.vpn_local_addresses = Some(Vec::new());
        config.quic = true;
    })
    .await;
    let (device, _end) = packet_device(16);
    let auto = L3Preference::Auto;
    let (client, lines) = l3_client(&server, &key, auto, device, true).await;
    assert_eq!(
        vpn_outcome(&client).await.expect("granted").mode,
        L3Mode::Stream
    );
    logged(&lines, "L3 VPN unavailable").await;
    client.close();
    server.close();
}

// ---- slice L5: the per-packet policy in full (0019 §6, threat model 4.15) ----

/// An IPv6 packet of protocol `next` from `src` to `dst`, with an 8-byte payload.
fn ipv6_raw(next: u8, src: &str, dst: &str) -> Vec<u8> {
    let mut p = udp6((src, 0), (dst, 0), 0);
    p[6] = next;
    p
}

/// Writes the identities file with `vpn` as alice's entry: a reload.
fn reload_vpn(l3: &L3, vpn: serde_json::Value) {
    let line = l3.key.public_key().to_openssh().unwrap();
    let alice = serde_json::json!({"alice": {"keys": [line], "remotes": ["*"], "vpn": vpn}});
    std::fs::write(l3.identities.path(), alice.to_string()).unwrap();
}

/// Sends `packet` from the client's device until the server's device has it, so a reload has
/// been read: what was dropped before is not counted.
async fn once_through(l3: &mut L3, packet: Vec<u8>) {
    let got = timeout(LONG, async {
        loop {
            l3.at_client.to_tunnel.send(packet.clone()).await.unwrap();
            let wait = Duration::from_millis(100);
            if let Ok(Some(p)) = timeout(wait, l3.at_server.from_tunnel.recv()).await
                && p == packet
            {
                return;
            }
        }
    })
    .await;
    assert!(got.is_ok(), "the packet never came through");
}

/// T-L3-2, 0019 §6.4: every address of the server is internal. Inside `allow`, the server's
/// own address, loopback and a multicast group are dropped, while an address beside them
/// passes; once `allow` names the server's address exactly, a reload lets it through.
#[tokio::test]
async fn l3_never_reaches_the_servers_own_addresses_unless_allow_names_one() {
    let vpn = serde_json::json!({"allow": ["::/0"], "l3": true});
    let own = "2001:db8::53";
    let mut l3 = l3_session_with(vpn, &["2001:db8::53/128", "192.0.2.1/32"]).await;
    let me = l3.address.clone();
    let good = udp6((&me, 1000), ("2001:db8::1", 53), 10);
    for dst in [own, "::1", "ff02::1", "fe80::1"] {
        l3.at_client
            .to_tunnel
            .send(udp6((&me, 1000), (dst, 53), 10))
            .await
            .unwrap();
    }
    l3.at_client.to_tunnel.send(good.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, good);
    logged(&l3.server_lines, "internal-address").await;
    reload_vpn(
        &l3,
        serde_json::json!({"allow": ["::/0", format!("{own}/128:53/udp")], "l3": true}),
    );
    once_through(&mut l3, udp6((&me, 1000), (own, 53), 10)).await;
    // Named with a port: other ports of the server's address stay closed.
    let other_port = udp6((&me, 1000), (own, 22), 10);
    l3.at_client.to_tunnel.send(other_port).await.unwrap();
    l3.at_client.to_tunnel.send(good.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, good);
    l3.client.close();
    l3.server.close();
}

/// T-L3-4, 0019 §6.5 as built: the server's network starts a flow toward a client only
/// through the client's own `vpn.inbound`, from a source and to a port it names; the client's
/// replies to such a flow pass, though its `allow` does not cover the caller.
#[tokio::test]
async fn l3_lets_the_network_start_a_flow_only_by_an_inbound_entry() {
    // The caller is inside a granted route, as the client end admits nothing else; `allow`
    // names one port, so the answer crosses by the inbound flow alone.
    let vpn = serde_json::json!({"allow": ["2001:db8::/32:53/udp"], "l3": true,
        "inbound": ["2001:db8:dead::/48:5353/udp"]});
    let mut l3 = l3_session_with(vpn, &[]).await;
    let me = l3.address.clone();
    let caller = "2001:db8:dead::7";
    let wrong_port = udp6((caller, 40000), (&me, 5354), 10);
    let wrong_source = udp6(("2001:db8:beef::7", 40000), (&me, 5353), 10);
    let permitted = udp6((caller, 40000), (&me, 5353), 10);
    for packet in [wrong_port, wrong_source, permitted.clone()] {
        l3.at_server.to_tunnel.send(packet).await.unwrap();
    }
    assert_eq!(delivered(&mut l3.at_client).await, permitted);
    let answer = udp6((&me, 5353), (caller, 40000), 10);
    let unasked = udp6((&me, 5353), (caller, 40001), 10);
    l3.at_client.to_tunnel.send(unasked).await.unwrap();
    l3.at_client.to_tunnel.send(answer.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, answer);
    l3.client.close();
    l3.server.close();
}

/// T-L3-4, 0013 §6: `reach` is what an identity may reach, never who may reach it. An identity
/// that may reach every offer and the server's network (`@any -> *`) and is given `l3` is not
/// reachable unsolicited: only the reply to its own flow arrives.
#[tokio::test]
async fn a_wide_reach_rule_does_not_make_an_l3_client_reachable() {
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": true,
        "reach": [{"from": "@any", "to": "*"}]});
    let mut l3 = l3_session_with(vpn, &[]).await;
    let me = l3.address.clone();
    let out = udp6((&me, 1000), ("2001:db8::1", 53), 10);
    l3.at_client.to_tunnel.send(out.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, out);
    let unsolicited = [
        udp6(("2001:db8::9", 40000), (&me, 22), 10),
        udp6(("2001:dead::7", 40000), (&me, 5353), 10),
    ];
    for packet in unsolicited {
        l3.at_server.to_tunnel.send(packet).await.unwrap();
    }
    let reply = udp6(("2001:db8::1", 53), (&me, 1000), 10);
    l3.at_server.to_tunnel.send(reply.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_client).await, reply);
    l3.client.close();
    l3.server.close();
}

/// T-L3-3, 0019 §6.3: a protocol beyond the default four crosses only while the identity's
/// `vpn.protocols` lists it, and a reload that withdraws it applies to the next packet.
#[tokio::test]
async fn l3_carries_a_listed_protocol_until_a_reload_withdraws_it() {
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": true, "protocols": ["gre"]});
    let mut l3 = l3_session_with(vpn, &[]).await;
    let me = l3.address.clone();
    let gre = ipv6_raw(47, &me, "2001:db8::1");
    l3.at_client.to_tunnel.send(gre.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, gre);
    reload_vpn(&l3, serde_json::json!({"allow": L3_ALLOW, "l3": true}));
    // A UDP packet to a destination only the new file allows proves the reload was read.
    reload_vpn(
        &l3,
        serde_json::json!({"allow": [L3_ALLOW[0], L3_ALLOW[1], "2001:db9::/32"], "l3": true}),
    );
    once_through(&mut l3, udp6((&me, 1000), ("2001:db9::1", 53), 10)).await;
    let good = udp6((&me, 1000), ("2001:db8::1", 53), 10);
    l3.at_client.to_tunnel.send(gre).await.unwrap();
    l3.at_client.to_tunnel.send(good.clone()).await.unwrap();
    assert_eq!(delivered(&mut l3.at_server).await, good);
    l3.client.close();
    l3.server.close();
}

/// T-L3-6, 0019 §6.6: over the identity's `vpn.rate`, packets are dropped, and the drop is
/// logged without a line for each.
#[tokio::test]
async fn l3_drops_what_is_over_the_identitys_rate() {
    let vpn = serde_json::json!({"allow": L3_ALLOW, "l3": true, "rate": {"packets": 5}});
    let mut l3 = l3_session_with(vpn, &[]).await;
    let me = l3.address.clone();
    let out = udp6((&me, 1000), ("2001:db8::1", 53), 10);
    for _ in 0..100 {
        l3.at_client.to_tunnel.send(out.clone()).await.unwrap();
    }
    let mut passed = 0;
    while timeout(Duration::from_millis(500), l3.at_server.from_tunnel.recv())
        .await
        .is_ok()
    {
        passed += 1;
    }
    assert!((5..=10).contains(&passed), "passed {passed}");
    logged(&l3.server_lines, "rate-limit").await;
    let said = l3.server_lines.lock().unwrap();
    let lines = said.iter().filter(|l| l.contains("dropped")).count();
    assert!(lines < 5, "{lines} drop lines for 90 drops");
    drop(said);
    l3.client.close();
    l3.server.close();
}

/// 0019 §6, live reload: a reload that narrows `allow` stops a live flow's replies at the
/// next packet, without closing the lane. (Both flows stay inside the routes granted at
/// setup, which the client itself holds replies to.)
#[tokio::test]
async fn a_reload_that_narrows_allow_stops_a_live_flow() {
    let mut l3 = l3_session().await;
    let me = l3.address.clone();
    for dst in ["2001:db8::2", "2001:db8::1"] {
        let out = udp6((&me, 1000), (dst, 53), 10);
        l3.at_client.to_tunnel.send(out.clone()).await.unwrap();
        assert_eq!(delivered(&mut l3.at_server).await, out);
    }
    reload_vpn(
        &l3,
        serde_json::json!({"allow": ["2001:db8::1/128", "2001:db9::/32"], "l3": true}),
    );
    // Only the new file allows this one: once through, the reload has been read.
    once_through(&mut l3, udp6((&me, 1000), ("2001:db9::1", 53), 10)).await;
    let stale_reply = udp6(("2001:db8::2", 53), (&me, 1000), 10);
    let kept_reply = udp6(("2001:db8::1", 53), (&me, 1000), 10);
    l3.at_server.to_tunnel.send(stale_reply).await.unwrap();
    l3.at_server
        .to_tunnel
        .send(kept_reply.clone())
        .await
        .unwrap();
    assert_eq!(delivered(&mut l3.at_client).await, kept_reply);
    l3.client.close();
    l3.server.close();
}
