//! The stream mode's packet channel over QUIC datagrams (decision 0018 §7): the channel opens
//! on SSH, and each time a QUIC connection is attached it gains a datagram lane, registered by
//! name over a setup stream. A server that refuses the lane leaves the packets on the channel.

use chisel_core::log::Logger;
use chisel_core::vpn::PACKETS;
use chisel_tunnel::quic::OpenError;
use chisel_tunnel::quic_flows::Lane;
use tokio::sync::mpsc;

use crate::connect::QuicSlot;
use crate::log::{debug, info};
use crate::quic::DEADLINE;

/// Opens the packet channel's lane on each QUIC connection `quic` attaches, and hands it to
/// `lanes`. Ends with the server's refusal text when it refuses one, or with `None` once
/// nothing takes lanes or the session's QUIC slot is gone.
pub(super) async fn watch(
    mut quic: QuicSlot,
    lanes: mpsc::Sender<Lane>,
    log: &Logger,
) -> Option<String> {
    loop {
        let path = quic.borrow_and_update().path();
        if let Some(path) = path {
            // A server that never answers gives way to the next path.
            let opened = tokio::time::timeout(DEADLINE, path.open_lane(PACKETS)).await;
            let opened = opened.unwrap_or_else(|_| Err(OpenError::Transport("timed out".into())));
            match opened {
                Ok(lane) => {
                    if lanes.send(lane).await.is_err() {
                        return None;
                    }
                    info!(log, "VPN: packet channel: QUIC datagram lane up");
                }
                Err(OpenError::Refused(why)) => {
                    info!(
                        log,
                        "VPN: packet channel: QUIC datagram lane refused ({why:?}): \
                         packets stay on the SSH channel"
                    );
                    return Some(why);
                }
                Err(OpenError::Transport(why)) => {
                    debug!(log, "VPN: packet channel: QUIC datagram lane: {why}");
                }
            }
        }
        if quic.changed().await.is_err() {
            return None;
        }
    }
}

/// [`watch`] for as long as the packet channel is served: it never ends. Without QUIC there
/// is nothing to watch, and the channel carries every packet.
pub(super) async fn serve(quic: Option<QuicSlot>, lanes: mpsc::Sender<Lane>, log: &Logger) {
    if let Some(quic) = quic {
        watch(quic, lanes, log).await;
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::State;
    use chisel_tunnel::quic::{Event, Incoming, Listener, Path, Settings, TunnelHandler, connect};
    use std::sync::Arc;
    use tokio::sync::watch;

    /// `f`, or a failure after ten seconds: a red test fails, it never hangs.
    async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), f)
            .await
            .expect("in time")
    }

    /// How a test listener answers a lane.
    #[derive(Clone, Copy)]
    enum Answer {
        /// Accepts the packet lane and keeps it.
        Accept,
        /// Refuses every lane with this text.
        Refuse(&'static str),
        /// Never answers.
        Silent,
    }

    /// A QUIC listener whose exit side answers lanes as `answer` says; its events, kept so
    /// that it attaches connections.
    fn listener(answer: Answer) -> (Listener, mpsc::UnboundedReceiver<Event>) {
        let handler: TunnelHandler = Arc::new(move |_, incoming: Incoming| {
            tokio::spawn(async move {
                match answer {
                    Answer::Accept if incoming.lane_name() == Some(PACKETS) => {
                        let mut lane = incoming.accept_lane().await.unwrap();
                        while lane.recv().await.is_some() {}
                    }
                    Answer::Accept => incoming.refuse("not the packet lane").await,
                    Answer::Refuse(text) => incoming.refuse(text).await,
                    Answer::Silent => std::future::pending().await,
                }
            });
        });
        Listener::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            Settings::default(),
            Some(handler),
        )
        .unwrap()
    }

    /// An attached path to `listener` for `session`.
    async fn path(listener: &Listener, session: u32) -> Path {
        let token = listener.issue(session);
        let conn = connect(
            listener.local_addr(),
            &listener.cert_sha256(),
            &token,
            false,
        )
        .await
        .unwrap();
        Path::new(conn)
    }

    /// 0018 §7: the lane is registered once QUIC is attached, and again on each new path.
    #[tokio::test]
    async fn a_lane_is_opened_once_quic_is_up_and_again_on_each_new_path() {
        let (listener, _events) = listener(Answer::Accept);
        let (state, slot) = watch::channel(State::Pending);
        let (tx, mut lanes) = mpsc::channel(1);
        let watcher = tokio::spawn(async move { watch(slot, tx, crate::log::stderr()).await });
        state.send_replace(State::Up(soon(path(&listener, 1)).await));
        let first = soon(lanes.recv()).await.expect("a lane once QUIC is up");
        state.send_replace(State::Down);
        state.send_replace(State::Up(soon(path(&listener, 2)).await));
        let second = soon(lanes.recv()).await.expect("a lane on the new path");
        assert!(first.max_packet().is_some() && second.max_packet().is_some());
        watcher.abort();
    }

    /// 0018 §7: a server that refuses the lane (one from before it) leaves the packets on the
    /// SSH channel, and the refusal is final.
    #[tokio::test]
    async fn a_refused_lane_leaves_the_packets_on_the_channel() {
        let (listener, _events) = listener(Answer::Refuse("no such lane for this session"));
        let (_state, slot) = watch::channel(State::Up(soon(path(&listener, 1)).await));
        let (tx, mut lanes) = mpsc::channel(1);
        let refused = soon(watch(slot, tx, crate::log::stderr())).await;
        assert_eq!(refused.as_deref(), Some("no such lane for this session"));
        assert!(soon(lanes.recv()).await.is_none(), "no lane was handed on");
    }

    /// A log that keeps its lines.
    fn captured() -> (Logger, Arc<std::sync::Mutex<Vec<String>>>) {
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "client",
            false,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line());
            })),
        );
        (log, lines)
    }

    /// The server's refusal text is quoted in the log, so a server cannot write lines of
    /// its own into it.
    #[tokio::test]
    async fn a_refusal_is_logged_quoted_on_one_line() {
        let (listener, _events) = listener(Answer::Refuse("no\nclient: forged"));
        let (_state, slot) = watch::channel(State::Up(soon(path(&listener, 1)).await));
        let (tx, _lanes) = mpsc::channel(1);
        let (log, lines) = captured();
        soon(watch(slot, tx, &log)).await;
        let lines = lines.lock().unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.contains(r#"refused ("no\nclient: forged")"#)),
            "{lines:#?}"
        );
        assert!(!lines.iter().any(|l| l.contains('\n')), "{lines:#?}");
    }

    /// A server that never answers the lane holds nothing up: the next path still gets one.
    #[tokio::test]
    async fn an_unanswered_lane_gives_way_to_the_next_path() {
        let (silent, _silent_events) = listener(Answer::Silent);
        let (answering, _events) = listener(Answer::Accept);
        let (state, slot) = watch::channel(State::Up(soon(path(&silent, 1)).await));
        let (tx, mut lanes) = mpsc::channel(1);
        let watcher = tokio::spawn(async move { watch(slot, tx, crate::log::stderr()).await });
        state.send_replace(State::Up(soon(path(&answering, 1)).await));
        assert!(
            soon(lanes.recv()).await.is_some(),
            "a lane on the next path"
        );
        watcher.abort();
    }
}
