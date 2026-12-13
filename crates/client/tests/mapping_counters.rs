//! Decision 0010 §4 and 0011 §8, slice G0: `Client::mappings` lists the static remotes too,
//! and every mapping counts its open connections and the bytes it carried each way, against
//! an embedded server.

use chisel_client::{Client, Config, MappingState, MappingStats};
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, PING, PONG, eventually, free_port, ping_pong, replier};

/// An embedded server, allowing reverse remotes.
async fn server() -> chisel_server::Server {
    let mut config = chisel_server::Config::default();
    config.key_seed = "client-mapping-counters-test".into();
    config.reverse = true;
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

/// A connected client of `server` with `remotes`.
async fn connected(server: &chisel_server::Server, remotes: &[String]) -> Client {
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{}", server.local_addr().unwrap().port());
    config.remotes = remotes.to_vec();
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    client
}

/// The only mapping `client` lists.
fn only(client: &Client) -> MappingStats {
    let listed = client.mappings();
    assert_eq!(listed.len(), 1, "{listed:?}");
    listed.into_iter().next().unwrap()
}

/// What a mapping's counters say: open connections, bytes sent into the tunnel, bytes
/// received from it.
fn counters(m: &MappingStats) -> (u64, u64, u64) {
    (m.connections, m.bytes_sent, m.bytes_received)
}

#[tokio::test]
async fn a_static_forward_remote_is_listed_with_its_counters() {
    let server = server().await;
    let target = replier();
    let local = format!("127.0.0.1:{}", free_port());
    let remote = format!("{local}:{target}");
    let client = connected(&server, std::slice::from_ref(&remote)).await;
    let listed = only(&client);
    assert_eq!(listed.id, None, "a static remote has no id");
    assert_eq!(listed.remote, remote);
    assert_eq!(listed.state, MappingState::Active);
    assert_eq!(counters(&listed), (0, 0, 0));

    let conn = tokio::task::spawn_blocking(move || ping_pong(&local))
        .await
        .unwrap();
    let (sent, received) = (PING.len() as u64, PONG.len() as u64);
    eventually("one open connection, its bytes counted", || {
        counters(&only(&client)) == (1, sent, received)
    })
    .await;
    drop(conn);
    eventually("the connection closed, its bytes kept", || {
        counters(&only(&client)) == (0, sent, received)
    })
    .await;
}

#[tokio::test]
async fn a_static_reverse_remote_is_listed_with_its_counters() {
    let server = server().await;
    let target = replier();
    let bind = format!("127.0.0.1:{}", free_port());
    let remote = format!("R:{bind}:{target}");
    let client = connected(&server, std::slice::from_ref(&remote)).await;
    let listed = only(&client);
    assert_eq!(
        (listed.id.as_deref(), listed.remote.as_str()),
        (None, remote.as_str())
    );
    assert_eq!(listed.state, MappingState::Active);

    let conn = tokio::task::spawn_blocking(move || ping_pong(&bind))
        .await
        .unwrap();
    // The target's answer goes into the tunnel; the user's bytes come out of it.
    let (sent, received) = (PONG.len() as u64, PING.len() as u64);
    eventually("one open connection, its bytes counted", || {
        counters(&only(&client)) == (1, sent, received)
    })
    .await;
    drop(conn);
    eventually("the connection closed, its bytes kept", || {
        counters(&only(&client)) == (0, sent, received)
    })
    .await;
}

/// Static remotes come first, in the configured order.
#[tokio::test]
async fn static_remotes_are_listed_in_their_order() {
    let server = server().await;
    let remotes = vec![
        format!("R:127.0.0.1:{}:127.0.0.1:1", free_port()),
        format!("127.0.0.1:{}:127.0.0.1:1", free_port()),
    ];
    let client = connected(&server, &remotes).await;
    let listed: Vec<String> = client.mappings().into_iter().map(|m| m.remote).collect();
    assert_eq!(listed, remotes);
}
