//! The client's side of the extension API's run time ([`chisel_core::ext::Host`]): what it
//! sends over its side of the session, and the gate its SSH handler reads, which opens once
//! the server has answered the offer.
//!
//! Compiled only with the `ext` feature.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use chisel_core::ext::{BoxFuture, ExtChannel, Host, Link, Role, Session as Agreed, Who};
use chisel_core::extensions::{Extensions, Negotiation, Offer};
use chisel_core::log::Logger;
use russh::GlobalRequestReply;
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::connect::Session;

/// What a session's extensions are, as its SSH handler sees them.
#[derive(Clone)]
pub(crate) enum Gate {
    /// The server has not answered the offer.
    Pending,
    Open(Arc<Agreed>),
    Closed,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

/// How long a request or channel from the server waits for the gate to open.
const GATE_WAIT: Duration = Duration::from_secs(30);

/// The agreed extensions, once the gate leaves [`Gate::Pending`].
pub(crate) async fn agreed(gate: &mut watch::Receiver<Gate>) -> Option<Arc<Agreed>> {
    let settled = gate.wait_for(|g| !matches!(g, Gate::Pending));
    match &*tokio::time::timeout(GATE_WAIT, settled).await.ok()?.ok()? {
        Gate::Open(agreed) => Some(agreed.clone()),
        _ => None,
    }
}

/// What extensions send, over the client's side of the session.
struct ClientLink(Arc<Session>);

impl Link for ClientLink {
    fn request(
        &self,
        name: String,
        payload: Vec<u8>,
    ) -> BoxFuture<'static, Option<GlobalRequestReply>> {
        let session = self.0.clone();
        Box::pin(async move { session.global_request(name, &payload).await.ok() })
    }

    fn open(
        &self,
        typ: String,
        payload: Vec<u8>,
    ) -> BoxFuture<'static, Result<ExtChannel, String>> {
        let session = self.0.clone();
        Box::pin(async move {
            let channel = session.channel_open_custom(typ, &payload).await;
            let channel = channel.map_err(|e| e.to_string())?;
            Ok(ExtChannel::new(channel.into_stream()))
        })
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        let session = self.0.clone();
        Box::pin(async move {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        })
    }
}

/// The session numbers extensions see, one per connection of this process.
static SESSIONS: AtomicU32 = AtomicU32::new(0);

/// One connection's extensions between connecting and the answer to the offer.
pub(crate) struct Offering(chisel_core::ext::Dialing);

impl Offering {
    pub(crate) fn new(host: &Arc<Host>, session: &Arc<Session>, log: &Logger) -> Offering {
        let who = Who {
            role: Role::Dialer,
            id: SESSIONS.fetch_add(1, Ordering::Relaxed) + 1,
            // No peers file yet (0017 §4): the server is not a principal.
            principal: None,
            peer: None,
            post_quantum: false,
            // The client presents a certificate; it verifies none of the server's.
            mtls_identity: None,
        };
        let link = Arc::new(ClientLink(session.clone()));
        Offering(host.dial(who, link, log))
    }

    /// `ours` with the extensions' capabilities added, and the offer of it with their data.
    pub(crate) fn offer(&self, ours: &Negotiation) -> (Negotiation, Offer) {
        let mut ours = ours.clone();
        ours.capabilities.extend(self.0.capabilities());
        let mut offer = Offer::of(&ours.capabilities);
        offer.data = self.0.data();
        (ours, offer)
    }

    /// Open `gate` on what the server `agreed`: spawn each agreed extension's `on_negotiated`,
    /// and what closes the session for them. Returns the tasks that end with the session.
    pub(crate) fn open(
        self,
        agreed: &Extensions,
        post_quantum: bool,
        gate: &watch::Sender<Gate>,
    ) -> Vec<AbortHandle> {
        let (agreed, jobs) = self.0.agree(agreed, post_quantum);
        let tasks = agreed
            .supervise()
            .into_iter()
            .map(|job| tokio::spawn(job).abort_handle())
            .collect();
        gate.send_replace(Gate::Open(Arc::new(agreed)));
        // Not among the session's tasks: a handler gets its grace period (0016 §5).
        for job in jobs {
            tokio::spawn(job);
        }
        tasks
    }
}
