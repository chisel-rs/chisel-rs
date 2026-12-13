//! Decision 0010 §4, slice G0, by symmetry (0017): a server lists its sessions, each with its
//! user, address, remotes, open connections and the bytes it carried each way, and says when
//! the list changes. Against an embedded server and client.

use chisel_client::{Client, Config};
use chisel_server::SessionStats;
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, PING, PONG, eventually, free_port, ping_pong, replier};

/// An embedded server with user `alice`, allowing reverse remotes.
async fn server() -> chisel_server::Server {
    let mut config = chisel_server::Config::default();
    config.key_seed = "server-sessions-test".into();
    config.auth = "alice:secret".into();
    config.reverse = true;
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

/// A connected client of `server`, as `alice`, with `remotes`.
async fn connected(server: &chisel_server::Server, remotes: &[String]) -> Client {
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{}", server.local_addr().unwrap().port());
    config.auth = "alice:secret".into();
    config.remotes = remotes.to_vec();
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.expect("connects"));
    client
}

/// What a session's counters say: open connections, bytes sent into the tunnel (towards the
/// client), bytes received from it.
fn counters(s: &SessionStats) -> (u64, u64, u64) {
    (s.connections, s.bytes_sent, s.bytes_received)
}

/// The next session list `changes` yields, within [`LONG`].
async fn next(changes: &mut chisel_server::SessionChanges) -> Vec<SessionStats> {
    let listed = timeout(LONG, changes.next()).await.expect("a change");
    listed.expect("the server is alive")
}

/// The server's only session.
fn only(server: &chisel_server::Server) -> SessionStats {
    let sessions = server.sessions();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    sessions.into_iter().next().unwrap()
}

#[tokio::test]
async fn a_session_is_listed_with_its_user_remotes_and_counters() {
    let server = server().await;
    let target = replier();
    let local = format!("127.0.0.1:{}", free_port());
    let bind = format!("127.0.0.1:{}", free_port());
    let remotes = vec![format!("{local}:{target}"), format!("R:{bind}:{target}")];
    let _client = connected(&server, &remotes).await;
    eventually("the session is listed", || server.sessions().len() == 1).await;
    let session = only(&server);
    assert_eq!(session.user.as_deref(), Some("alice"));
    assert_eq!(session.remotes, remotes);
    assert!(session.addr.starts_with("127.0.0.1:"), "{}", session.addr);
    assert!(session.since <= std::time::SystemTime::now());
    assert_eq!(counters(&session), (0, 0, 0));

    let (ping, pong) = (PING.len() as u64, PONG.len() as u64);
    // A forward connection: the target's answer goes to the client.
    let forward = tokio::task::spawn_blocking(move || ping_pong(&local))
        .await
        .unwrap();
    eventually("the forward connection counted", || {
        counters(&only(&server)) == (1, pong, ping)
    })
    .await;
    // A reverse connection: the user's bytes go to the client.
    let reverse = tokio::task::spawn_blocking(move || ping_pong(&bind))
        .await
        .unwrap();
    let both = ping + pong;
    eventually("the reverse connection counted", || {
        counters(&only(&server)) == (2, both, both)
    })
    .await;
    drop((forward, reverse));
    eventually("both closed, their bytes kept", || {
        counters(&only(&server)) == (0, both, both)
    })
    .await;
}

#[tokio::test]
async fn session_changes_follow_clients_coming_and_going() {
    let server = server().await;
    let mut changes = server.session_changes();
    assert!(next(&mut changes).await.is_empty(), "the list now first");
    let client = connected(&server, &[]).await;
    let listed = next(&mut changes).await;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].user.as_deref(), Some("alice"));
    let id = listed[0].id;
    client.close();
    client.wait().await.unwrap();
    let left = timeout(LONG, async {
        loop {
            let listed = changes.next().await.expect("alive");
            if listed.iter().all(|s| s.id != id) {
                return listed;
            }
        }
    })
    .await
    .expect("the session leaves the list");
    assert!(left.is_empty());
}
