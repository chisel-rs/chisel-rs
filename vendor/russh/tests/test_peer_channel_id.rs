#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! CHISEL PATCH 18: a channel the peer opened knows the peer's number for it
//! (`Channel::peer_id`), the one the peer's own `Channel::id` gives, so both ends can name it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::server::{Auth, ChannelOpenHandle};
use russh::*;
use ssh_key::PrivateKey;

/// What one end saw of the channels its peer opened: the data each carried (the peer's
/// tag), the number the peer gave it, and the number this end gave it.
type Seen = Arc<Mutex<Vec<(Vec<u8>, Option<u32>, u32)>>>;

/// Channels the peer opened, held open for the test's length.
type Held<M> = Arc<Mutex<Vec<Channel<M>>>>;

struct TestServer(Seen, Held<server::Msg>);

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_unknown(
        &mut self,
        channel: Channel<server::Msg>,
        _typ: &str,
        data: &[u8],
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let own = u32::from(channel.id());
        self.0
            .lock()
            .unwrap()
            .push((data.to_vec(), channel.peer_id(), own));
        self.1.lock().unwrap().push(channel);
        reply.accept().await;
        Ok(())
    }
}

struct TestClient(Seen, Held<client::Msg>);

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn server_channel_open_custom(
        &mut self,
        channel: Channel<client::Msg>,
        _typ: &str,
        data: &[u8],
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let own = u32::from(channel.id());
        self.0
            .lock()
            .unwrap()
            .push((data.to_vec(), channel.peer_id(), own));
        self.1.lock().unwrap().push(channel);
        reply.accept().await;
        Ok(())
    }
}

/// How many channels each end opens.
const EACH: u8 = 16;

/// Channels opened from both ends at once: each end's numbers for them drift apart, and still
/// each end knows the peer's number for every channel the peer opened.
#[tokio::test]
async fn a_channel_the_peer_opened_knows_the_peers_number_for_it() {
    tokio::time::timeout(Duration::from_secs(20), run())
        .await
        .expect("in time");
}

async fn run() {
    let mut config = server::Config::default();
    config.inactivity_timeout = None;
    config
        .keys
        .push(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let (server_saw, client_saw): (Seen, Seen) = Default::default();
    let (server_io, client_io) = tokio::io::duplex(256 * 1024);
    let handler = TestServer(server_saw.clone(), Default::default());
    // The server's handshake needs the client's, so the two run together.
    let (running, session) = tokio::join!(
        server::run_stream(Arc::new(config), server_io, handler),
        client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            TestClient(client_saw.clone(), Default::default()),
        )
    );
    let running = running.unwrap();
    let server = running.handle();
    tokio::spawn(running);
    let mut session = session.unwrap();
    assert!(session.authenticate_none("user").await.unwrap().success());

    let from_client = futures::future::join_all((0..EACH).map(|i| {
        let session = &session;
        async move { session.channel_open_custom("c", &[i][..]).await.unwrap() }
    }));
    let from_server = futures::future::join_all((0..EACH).map(|i| {
        let server = &server;
        async move { server.channel_open_custom("s", &[i][..]).await.unwrap() }
    }));
    let (from_client, from_server) = tokio::join!(from_client, from_server);

    let client_numbers: Vec<_> = from_client.iter().map(|c| c.id()).collect();
    let drifted_here = check(&from_client, &server_saw);
    let drifted_there = check(&from_server, &client_saw);
    assert!(
        drifted_here || drifted_there,
        "the ends' numbers never drifted apart, so the test proves nothing: {client_numbers:?}"
    );
    session
        .disconnect(Disconnect::ByApplication, "", "")
        .await
        .unwrap();
}

/// Checks that every channel `seen` by the end the opener's peer was given the opener's own
/// number for it; whether any end's numbers drifted apart.
fn check<M: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static>(
    opened: &[Channel<M>],
    seen: &Seen,
) -> bool {
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), usize::from(EACH));
    let mut drifted = false;
    for (tag, peer_id, own) in seen.iter() {
        let opener = u32::from(opened[usize::from(tag[0])].id());
        assert_eq!(*peer_id, Some(opener), "channel {tag:?}");
        drifted |= opener != *own;
    }
    drifted
}

/// A channel this end opened has no peer-opened number to give.
#[tokio::test]
async fn a_channel_this_end_opened_has_no_peer_id() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut config = server::Config::default();
        config.inactivity_timeout = None;
        config
            .keys
            .push(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let handler = TestServer(Default::default(), Default::default());
        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(Arc::new(config), server_io, handler).await {
                let _ = running.await;
            }
        });
        let mut session = client::connect_stream(
            Arc::new(client::Config::default()),
            client_io,
            TestClient(Default::default(), Default::default()),
        )
        .await
        .unwrap();
        assert!(session.authenticate_none("user").await.unwrap().success());
        let channel = session.channel_open_custom("c", &b"x"[..]).await.unwrap();
        assert_eq!(channel.peer_id(), None);
    })
    .await
    .expect("in time");
}
