//! Decision 0010 §4, slice G0: a client's status now and as a stream of changes (idle,
//! connecting, connected with its latency, retrying, stopped with the error), against an
//! embedded server.

use std::time::Duration;

use chisel_client::{Client, Config, Status, StatusChanges};
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, free_port};

async fn server() -> chisel_server::Server {
    let mut config = chisel_server::Config::default();
    config.key_seed = "client-status-test".into();
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

/// A client of the server at `port`, retrying quickly.
fn client(port: u16, retries: Option<u32>) -> Client {
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{port}");
    config.max_retry_count = retries;
    config.min_retry_interval = Duration::from_millis(50);
    config.max_retry_interval = Duration::from_millis(50);
    Client::new(config).unwrap()
}

/// The statuses `changes` yields until one matches `last`, that one included.
async fn until(changes: &mut StatusChanges, last: impl Fn(&Status) -> bool) -> Vec<Status> {
    let mut seen = Vec::new();
    timeout(LONG, async {
        loop {
            let status = changes.next().await.expect("the client is alive");
            let done = last(&status);
            seen.push(status);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no matching status in {seen:?}"));
    seen
}

#[tokio::test]
async fn a_new_client_is_idle() {
    let client = client(free_port(), None);
    assert_eq!(client.status(), Status::Idle);
}

#[tokio::test]
async fn a_client_connects_and_reports_the_latency_go_logs() {
    let server = server().await;
    let client = client(server.local_addr().unwrap().port(), None);
    let mut changes = client.status_changes();
    client.start().await.unwrap();
    let seen = until(&mut changes, |s| matches!(s, Status::Connected { .. })).await;
    assert_eq!(
        seen[0],
        Status::Idle,
        "the first is the status at subscription"
    );
    assert!(seen.contains(&Status::Connecting), "{seen:?}");
    let Status::Connected { latency, .. } = client.status() else {
        panic!("{:?}", client.status());
    };
    assert!(latency > Duration::ZERO && latency < LONG, "{latency:?}");
}

#[tokio::test]
async fn a_client_that_runs_out_of_retries_stops_with_the_error() {
    let client = client(free_port(), Some(1));
    let mut changes = client.status_changes();
    client.start().await.unwrap();
    let seen = until(&mut changes, |s| matches!(s, Status::Stopped { .. })).await;
    let retrying = seen.iter().find_map(|s| match s {
        Status::Retrying { attempt, next, .. } => Some((*attempt, *next)),
        _ => None,
    });
    let (attempt, next) = retrying.unwrap_or_else(|| panic!("no retry in {seen:?}"));
    assert_eq!(attempt, 1);
    assert!(next <= std::time::Instant::now() + LONG, "{next:?}");
    let error = client.wait().await.unwrap_err().to_string();
    assert_eq!(
        client.status(),
        Status::Stopped { error: Some(error) },
        "the error is the one wait returns"
    );
}

#[tokio::test]
async fn a_closed_client_stops_without_an_error() {
    let server = server().await;
    let client = client(server.local_addr().unwrap().port(), None);
    let mut changes = client.status_changes();
    client.start().await.unwrap();
    until(&mut changes, |s| matches!(s, Status::Connected { .. })).await;
    client.close();
    let seen = until(&mut changes, |s| matches!(s, Status::Stopped { .. })).await;
    assert_eq!(seen.last(), Some(&Status::Stopped { error: None }));
    client.wait().await.unwrap();
}

/// A client whose listener cannot be bound never connects: it stops with Go's listen error.
#[tokio::test]
async fn a_client_whose_listener_fails_stops_with_that_error() {
    // `new` checks only TCP ports, so a taken UDP port fails at `start`, in the background.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let mut config = Config::default();
    config.server = format!("127.0.0.1:{}", free_port());
    config.remotes = vec![format!("127.0.0.1:{port}:127.0.0.1:1/udp")];
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    let error = timeout(LONG, client.wait())
        .await
        .unwrap()
        .unwrap_err()
        .to_string();
    assert_eq!(client.status(), Status::Stopped { error: Some(error) });
}
