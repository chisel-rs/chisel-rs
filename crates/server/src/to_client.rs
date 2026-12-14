//! What the server opens towards a session's client, in one place: reverse listeners, reverse
//! mappings, flows into a VPN offer and extensions' channels all open through [`ToClient`], so a
//! certificate session's `notAfter` (decision 0006 §11.3.2, B-544) stops every one of them, even
//! before the expiry timer closes the session.

use russh::Channel;
use russh::server::{self, Msg};

use crate::log::debug;
use crate::session::Deadline;
use chisel_core::log::Logger;

/// Why an open towards a client is refused past its certificate's `notAfter`.
const EXPIRED: &str = "the client certificate has expired";

/// A session's way to open channels towards its client.
#[derive(Clone)]
pub(crate) struct ToClient {
    handle: server::Handle,
    /// The session's certificate deadline; `None` for a session that did not sign in by one.
    deadline: Option<Deadline>,
    log: Logger,
    /// The session's number, for log lines.
    id: u32,
}

impl ToClient {
    pub(crate) fn new(
        handle: server::Handle,
        deadline: Option<Deadline>,
        log: Logger,
        id: u32,
    ) -> ToClient {
        ToClient {
            handle,
            deadline,
            log,
            id,
        }
    }

    /// The session's handle, for what is not an open (a disconnect, a request).
    pub(crate) fn handle(&self) -> &server::Handle {
        &self.handle
    }

    /// `Ok` while the session may be opened `what`; past its certificate's `notAfter` an
    /// `administratively prohibited` refusal, logged at debug as the session's own refusals are.
    pub(crate) fn admit(&self, what: &str) -> Result<(), russh::Error> {
        if !self.deadline.as_ref().is_some_and(Deadline::passed) {
            return Ok(());
        }
        debug!(
            self.log,
            "session#{}: Denied {what} to the client: {EXPIRED}", self.id
        );
        Err(russh::Error::ChannelOpenFailure(
            chisel_tunnel::ssh::prohibited(EXPIRED),
        ))
    }

    /// Open a channel of type `typ` with `data` to the client, once [`ToClient::admit`] allows.
    pub(crate) async fn channel_open_custom(
        &self,
        typ: impl Into<String>,
        data: &[u8],
    ) -> Result<Channel<Msg>, russh::Error> {
        let typ = typ.into();
        self.admit(&format!("{typ:?} channel"))?;
        self.handle.channel_open_custom(typ, data).await
    }
}
