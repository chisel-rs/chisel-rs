//! The engine manager (decision 0010 §4, §14, crs-jnep.30): client and server in process over
//! the embedding API, against a real in-process server on port 0, seen only through the control
//! API's types: connect, status changes, counters sampled and sent as deltas, a reconnect for a
//! mapping change, a refused fingerprint as a typed event, and a bounded event stream.

use std::time::Duration;

use chisel_app::api::{ClientStatus, Event, EventKind, MappingState, ServerStatus, Traffic};
use chisel_app::engine::{Engine, EngineOptions, Events};
use chisel_app::profile::{Mapping, Profile, SecretId, SecretKind};
use chisel_app::secrets::Secret;
use chisel_rs::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const LONG: Duration = Duration::from_secs(20);

/// A server on a free loopback port, with one user.
async fn server() -> server::Server {
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-engine-test".into();
    config.auth = "alice:pa55word".into();
    let server = server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A TCP echo server on a free loopback port.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// A profile of `server`, pinned to its fingerprint, signing in as alice, mapping a free local
/// port to `target`.
fn profile(server: &server::Server, target: u16) -> (Profile, u16) {
    let local = free_port();
    let mut p = Profile::new(
        "office",
        "Office",
        &format!("http://{}", server.local_addr().unwrap()),
    );
    p.fingerprint = server.fingerprint().to_owned();
    p.user = Some("alice".into());
    p.remotes = vec![Mapping::parse(&format!("127.0.0.1:{local}:127.0.0.1:{target}")).unwrap()];
    (p, local)
}

fn secrets() -> Vec<(SecretId, Secret)> {
    vec![(
        SecretId::new("office", SecretKind::Auth),
        Secret::new("pa55word"),
    )]
}

fn fast() -> EngineOptions {
    EngineOptions {
        sample_every: Duration::from_millis(50),
        ..EngineOptions::default()
    }
}

/// The first event `pick` takes, within [`LONG`].
async fn wait_for<T>(events: &mut Events, mut pick: impl FnMut(&Event) -> Option<T>) -> T {
    timeout(LONG, async {
        loop {
            let event = events.next().await.expect("the engine is alive");
            // Every event is a control API message: it round trips through its JSON.
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(serde_json::from_value::<Event>(json).unwrap(), event);
            if let Some(found) = pick(&event) {
                return found;
            }
        }
    })
    .await
    .expect("the event came")
}

fn client_status(event: &Event) -> Option<ClientStatus> {
    match &event.event {
        EventKind::Status(status) => status.client.clone(),
        _ => None,
    }
}

fn traffic(event: &Event) -> Option<Traffic> {
    match &event.event {
        EventKind::Traffic(t) => Some(t.clone()),
        _ => None,
    }
}

/// Waits until the engine says its link is connected.
async fn connected(engine: &Engine) {
    timeout(LONG, async {
        while !matches!(engine.status().client, Some(ClientStatus::Connected { .. })) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connected");
}

/// Sends `n` bytes through the local port and reads them back.
async fn round_trip(port: u16, n: usize) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let data = vec![7u8; n];
    conn.write_all(&data).await.unwrap();
    let mut back = vec![0u8; n];
    timeout(LONG, conn.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, data);
}

#[tokio::test]
async fn a_profile_connects_and_its_status_changes_are_sent() {
    let server = server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let (profile, _) = profile(&server, echo().await);
    engine.connect(&profile, &secrets()).await.unwrap();
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Connecting)).then_some(())
    })
    .await;
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Connected { .. })).then_some(())
    })
    .await;
    let status = engine.status();
    assert!(
        matches!(status.client, Some(ClientStatus::Connected { .. })),
        "{status:?}"
    );
    assert!(status.server.is_none());
    let mappings = engine.mappings().mappings;
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].state, MappingState::Active);
    assert_eq!(engine.connected_profile().as_deref(), Some("office"));
    engine.disconnect().await;
    let stopped = engine.status().client;
    assert!(
        matches!(stopped, Some(ClientStatus::Stopped { error: None })),
        "{stopped:?}"
    );
}

#[tokio::test]
async fn counters_are_sampled_and_sent_as_deltas() {
    let server = server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let (profile, local) = profile(&server, echo().await);
    engine.connect(&profile, &secrets()).await.unwrap();
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Connected { .. })).then_some(())
    })
    .await;
    round_trip(local, 4096).await;
    let (mut sent, mut received) = (0, 0);
    wait_for(&mut events, |e| {
        let t = traffic(e)?;
        assert_eq!(t.interval_ms, 50);
        sent += t.mappings.iter().map(|m| m.sent).sum::<u64>();
        received += t.mappings.iter().map(|m| m.received).sum::<u64>();
        (sent >= 4096 && received >= 4096).then_some(())
    })
    .await;
    // Deltas, not totals: once the bytes are counted, quiet intervals carry none.
    assert_eq!((sent, received), (4096, 4096));
    let quiet = wait_for(&mut events, traffic).await;
    assert!(
        quiet
            .mappings
            .iter()
            .all(|m| m.sent == 0 && m.received == 0),
        "{quiet:?}"
    );
    // The totals stay in the mapping list.
    let m = &engine.mappings().mappings[0];
    assert_eq!((m.bytes_sent, m.bytes_received), (4096, 4096));
}

#[tokio::test]
async fn a_mapping_change_reconnects_the_link() {
    let server = server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let target = echo().await;
    let (profile, old) = profile(&server, target);
    engine.connect(&profile, &secrets()).await.unwrap();
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Connected { .. })).then_some(())
    })
    .await;
    let new = free_port();
    let mut changed = profile.clone();
    changed.remotes = vec![Mapping::parse(&format!("127.0.0.1:{new}:127.0.0.1:{target}")).unwrap()];
    assert!(
        engine.update(&changed, &secrets()).await.unwrap(),
        "reconnected"
    );
    wait_for(&mut events, |e| match &e.event {
        EventKind::Mappings(m) => m
            .mappings
            .iter()
            .any(|m| m.remote.contains(&new.to_string()))
            .then_some(()),
        _ => None,
    })
    .await;
    // The new link may connect before or after its mapping is sampled: asked, not awaited.
    connected(&engine).await;
    round_trip(new, 16).await;
    assert!(
        TcpStream::connect(("127.0.0.1", old)).await.is_err(),
        "the old port is closed"
    );
    // The same profile again changes nothing.
    assert!(!engine.update(&changed, &secrets()).await.unwrap());
}

#[tokio::test]
async fn a_fingerprint_mismatch_is_refused_and_sent_as_a_typed_event() {
    let server = server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let (mut profile, _) = profile(&server, echo().await);
    let pinned = "a".repeat(43) + "=";
    profile.fingerprint = pinned.clone();
    engine.connect(&profile, &secrets()).await.unwrap();
    let refused = wait_for(&mut events, |e| match &e.event {
        EventKind::FingerprintMismatch(f) => Some(f.clone()),
        _ => None,
    })
    .await;
    assert_eq!(refused.profile, "office");
    assert_eq!(refused.pinned.as_deref(), Some(pinned.as_str()));
    assert_eq!(refused.presented, server.fingerprint());
    // Never accepted: the link stops, with the reason, and is not retried.
    let error = wait_for(&mut events, |e| match client_status(e)? {
        ClientStatus::Stopped { error } => Some(error),
        _ => None,
    })
    .await
    .expect("stopped with an error");
    assert!(error.contains("fingerprint"), "{error}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        engine.status().client,
        Some(ClientStatus::Stopped { .. })
    ));
    assert!(
        server.sessions().is_empty(),
        "no session, so no password was sent"
    );
}

#[tokio::test]
async fn a_link_lets_go_of_its_secrets_when_it_ends() {
    let server = server().await;
    let engine = Engine::new(fast());
    let (profile, _) = profile(&server, echo().await);
    engine.connect(&profile, &secrets()).await.unwrap();
    connected(&engine).await;
    assert!(
        engine.holds_secrets(),
        "a live link keeps what it reconnects with"
    );
    engine.disconnect().await;
    assert!(!engine.holds_secrets(), "disconnected");
    // A link that stops by itself (here at a refused host key) lets go too.
    let mut events = engine.events();
    let mut pinned_elsewhere = profile.clone();
    pinned_elsewhere.fingerprint = "a".repeat(43) + "=";
    engine.connect(&pinned_elsewhere, &secrets()).await.unwrap();
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Stopped { .. })).then_some(())
    })
    .await;
    timeout(LONG, async {
        while engine.holds_secrets() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("stopped, so its secrets are gone");
    assert_eq!(
        engine.connected_profile(),
        None,
        "a stopped link is gone, its client with it"
    );
    assert!(matches!(
        engine.status().client,
        Some(ClientStatus::Stopped { error: Some(_) })
    ));
}

/// A server anyone may use, so a full connect to it would open a session.
async fn open_server() -> server::Server {
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-engine-test".into();
    let server = server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

#[tokio::test]
async fn an_unpinned_profile_only_learns_the_key_and_sends_nothing() {
    let server = open_server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let (mut profile, local) = profile(&server, echo().await);
    profile.fingerprint.clear();
    engine.connect(&profile, &secrets()).await.unwrap();
    let shown = wait_for(&mut events, |e| match &e.event {
        EventKind::FingerprintUnpinned(f) => Some(f.clone()),
        _ => None,
    })
    .await;
    assert_eq!(shown.pinned, None);
    assert_eq!(shown.presented, server.fingerprint());
    let error = wait_for(&mut events, |e| match client_status(e)? {
        ClientStatus::Stopped { error } => Some(error),
        _ => None,
    })
    .await
    .expect("stopped, saying why");
    assert!(error.contains("not pinned"), "{error}");
    assert_eq!(
        engine.presented(&profile).as_deref(),
        Some(server.fingerprint())
    );
    assert!(
        server.sessions().is_empty(),
        "no session: nothing was sent past the host key"
    );
    let mut moved = profile.clone();
    moved.server = "http://127.0.0.1:1".into();
    assert_eq!(
        engine.presented(&moved),
        None,
        "a key is the one its own server presented"
    );
    assert!(engine.mappings().mappings.is_empty());
    std::net::TcpListener::bind(("127.0.0.1", local)).expect("the mapping's port was never bound");
    assert!(!engine.holds_secrets());
}

#[tokio::test]
async fn pinning_the_presented_key_then_connects() {
    let server = server().await;
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let (mut profile, _) = profile(&server, echo().await);
    profile.fingerprint.clear();
    engine.connect(&profile, &secrets()).await.unwrap();
    wait_for(&mut events, |e| {
        matches!(client_status(e), Some(ClientStatus::Stopped { .. })).then_some(())
    })
    .await;
    profile.fingerprint = engine.presented(&profile).expect("the key it was shown");
    engine.connect(&profile, &secrets()).await.unwrap();
    connected(&engine).await;
}

#[tokio::test]
async fn the_engine_runs_a_server_and_sends_its_sessions_and_their_traffic() {
    let engine = Engine::new(fast());
    let mut events = engine.events();
    let mut config = server::Config::default();
    config.key_seed = "chisel-app-engine-test".into();
    config.auth = "alice:pa55word".into();
    let addr = engine.serve(config, "127.0.0.1", "0").await.unwrap();
    wait_for(&mut events, |e| match &e.event {
        EventKind::Status(s) => {
            matches!(s.server, Some(ServerStatus::Listening { .. })).then_some(())
        }
        _ => None,
    })
    .await;
    // Both roles in one engine (decision 0017): its own client links to its own server.
    let target = echo().await;
    let local = free_port();
    let mut profile = Profile::new("office", "Office", &format!("http://{addr}"));
    profile.fingerprint = engine.server_fingerprint().unwrap();
    profile.user = Some("alice".into());
    profile.remotes =
        vec![Mapping::parse(&format!("127.0.0.1:{local}:127.0.0.1:{target}")).unwrap()];
    engine.connect(&profile, &secrets()).await.unwrap();
    wait_for(&mut events, |e| match &e.event {
        EventKind::Sessions(s) => (s.sessions.len() == 1).then_some(()),
        _ => None,
    })
    .await;
    round_trip(local, 1000).await;
    let mut received = 0;
    wait_for(&mut events, |e| {
        received += traffic(e)?.sessions.iter().map(|s| s.received).sum::<u64>();
        (received >= 1000).then_some(())
    })
    .await;
    let status = engine.status();
    assert!(
        status.client.is_some() && status.server.is_some(),
        "{status:?}"
    );
    assert_eq!(engine.sessions().sessions[0].user.as_deref(), Some("alice"));
    engine.stop_server().await;
    assert!(matches!(
        engine.status().server,
        Some(ServerStatus::Stopped { .. })
    ));
}

#[tokio::test]
async fn a_slow_reader_never_holds_more_than_the_bound() {
    let server = server().await;
    let engine = Engine::new(EngineOptions {
        sample_every: Duration::from_millis(5),
        event_capacity: 8,
    });
    let mut events = engine.events();
    let (profile, _) = profile(&server, echo().await);
    engine.connect(&profile, &secrets()).await.unwrap();
    // Not read for long enough to fall well behind.
    tokio::time::sleep(Duration::from_millis(600)).await;
    // What it can still take is no more than the bound (the test runs on one thread, so
    // nothing is sent while it drains); the rest was skipped.
    let mut held = 0;
    while events.try_next().is_some() {
        held += 1;
    }
    assert!(held <= 8, "{held} held");
    assert!(events.skipped() > 0);
    // And it goes on.
    wait_for(&mut events, traffic).await;
}

#[tokio::test]
async fn a_profile_without_its_secrets_does_not_connect() {
    let server = server().await;
    let engine = Engine::new(fast());
    let (profile, _) = profile(&server, echo().await);
    assert!(engine.connect(&profile, &[]).await.is_err());
    assert!(engine.status().client.is_none());
}
