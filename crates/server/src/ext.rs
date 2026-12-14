//! The server's side of the extension API's run time ([`chisel_core::ext::Host`]): what is
//! particular to its transport, answering a channel open and sending.
//!
//! Compiled only with the `ext` feature.

use std::sync::Arc;

use chisel_core::ext::{BoxFuture, ExtChannel, Link, Session};
use russh::server::{ChannelOpenHandle, GlobalRequestReply, Msg};
use russh::{Channel, ChannelOpenFailure};

use crate::session::hang_up;
use crate::to_client::ToClient;

/// What extensions send, over the server's side of the session.
struct ServerLink(ToClient);

impl Link for ServerLink {
    fn request(
        &self,
        name: String,
        payload: Vec<u8>,
    ) -> BoxFuture<'static, Option<GlobalRequestReply>> {
        let handle = self.0.handle().clone();
        Box::pin(async move { handle.global_request(name, &payload).await.ok() })
    }

    fn open(
        &self,
        typ: String,
        payload: Vec<u8>,
    ) -> BoxFuture<'static, Result<ExtChannel, String>> {
        let handle = self.0.clone();
        Box::pin(async move {
            let channel = handle.channel_open_custom(typ, &payload).await;
            let channel = channel.map_err(|e| e.to_string())?;
            Ok(ExtChannel::new(channel.into_stream()))
        })
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        let handle = self.0.handle().clone();
        Box::pin(async move { hang_up(&handle).await })
    }
}

/// The [`Link`] of the session `to_client` opens towards.
pub(crate) fn link(to_client: ToClient) -> Arc<dyn Link> {
    Arc::new(ServerLink(to_client))
}

/// A channel open for an agreed extension (the caller checked [`Session::owns`]): reject it
/// over a limit, else confirm it and return the job that runs the handler.
pub(crate) async fn open(
    session: &Session,
    channel: Channel<Msg>,
    typ: &str,
    payload: &[u8],
    reply: ChannelOpenHandle,
) -> Option<BoxFuture<'static, ()>> {
    let Some(admitted) = session.admit(typ, payload) else {
        reply.reject(ChannelOpenFailure::ResourceShortage).await;
        return None;
    };
    reply.accept().await;
    Some(admitted.run(channel.into_stream()))
}
