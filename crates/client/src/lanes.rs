//! Datagram lanes for channels opened on SSH (decision 0018 §7): each time a QUIC connection is
//! attached, the client registers a lane for the channel by name over a setup stream. The VPN
//! packet channel's lane is `vpn-packets`; a datagram flow's (a UDP remote, a SOCKS UDP
//! association, a `vpn-udp@D` flow) is `flow/<n>`, n the client's number for its channel.

use chisel_core::log::Logger;
use chisel_core::vpn::PACKETS;
use chisel_tunnel::flow_lanes::{Framing, Laned, lane_name};
use chisel_tunnel::quic::{Duplex, OpenError};
use chisel_tunnel::quic_flows::Lane;
use tokio::sync::mpsc;

use crate::connect::QuicSlot;
use crate::log::{debug, info};

/// Opens the lane `name` on each QUIC connection `quic` attaches, and hands it to `lanes`.
/// Ends with the server's refusal text when it refuses one (a refusal is final), or with
/// `None` once the channel that takes the lanes has ended or the session's QUIC slot is gone.
pub(crate) async fn watch(
    mut quic: QuicSlot,
    name: &str,
    lanes: mpsc::Sender<Lane>,
    log: &Logger,
) -> Option<String> {
    let packets = name == PACKETS;
    loop {
        let path = quic.borrow_and_update().path();
        if let Some(path) = path {
            // A server that never answers gives way to the next path (the open is bounded).
            match path.open_lane(name).await {
                Ok(lane) => {
                    if lanes.send(lane).await.is_err() {
                        return None;
                    }
                    if packets {
                        info!(log, "VPN: packet channel: QUIC datagram lane up");
                    } else {
                        debug!(log, "tun: {name}: QUIC datagram lane up");
                    }
                }
                // The text is quoted, so a server cannot write lines of its own into the log.
                Err(OpenError::Refused(why)) => {
                    if packets {
                        info!(
                            log,
                            "VPN: packet channel: QUIC datagram lane refused ({why:?}): \
                             packets stay on the SSH channel"
                        );
                    } else {
                        debug!(
                            log,
                            "tun: {name}: QUIC datagram lane refused ({why:?}): \
                             datagrams stay on the SSH channel"
                        );
                    }
                    return Some(why);
                }
                Err(OpenError::Transport(why)) => {
                    debug!(log, "tun: {name}: QUIC datagram lane: {why}");
                }
            }
        }
        tokio::select! {
            changed = quic.changed() => if changed.is_err() {
                return None;
            },
            () = lanes.closed() => return None,
        }
    }
}

/// The framing of a channel to `dest` that is a datagram flow: a UDP remote's gob stream, or a
/// SOCKS UDP association's frames; `None` for any other channel.
pub(crate) fn framing_for(dest: &str) -> Option<Framing> {
    if dest == chisel_tunnel::SOCKS_UDP_DESTINATION {
        Some(Framing::U32)
    } else if dest.ends_with("/udp") {
        Some(Framing::Gob)
    } else {
        None
    }
}

/// A datagram flow's `stream`, on the channel this end numbered `channel`, with the lanes that
/// `quic` gives it from now on (0018 §7). Without QUIC it has none, and carries everything on
/// the channel.
pub(crate) fn with_lanes<S>(
    stream: S,
    channel: u32,
    framing: Framing,
    quic: Option<QuicSlot>,
    log: &Logger,
) -> Laned<S> {
    let (to_flow, lanes) = mpsc::channel(1);
    if let Some(quic) = quic {
        let log = log.clone();
        tokio::spawn(async move { watch(quic, &lane_name(channel), to_flow, &log).await });
    }
    Laned::new(stream, framing, lanes)
}

/// The stream of a `chisel` channel to `dest`: with lanes when it is a datagram flow (the SOCKS
/// exit's ready marker stays on the channel), as it is otherwise.
pub(crate) fn channel_stream(
    channel: russh::Channel<russh::client::Msg>,
    dest: &str,
    quic: &QuicSlot,
    log: &Logger,
) -> Box<dyn Duplex> {
    let Some(framing) = framing_for(dest) else {
        return Box::new(channel.into_stream());
    };
    let number = channel.id().into();
    let ready = match framing {
        Framing::U32 => chisel_tunnel::socks_udp::READY.len(),
        _ => 0,
    };
    let stream = with_lanes(
        channel.into_stream(),
        number,
        framing,
        Some(quic.clone()),
        log,
    );
    Box::new(stream.with_preambles(ready, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::State;
    use chisel_core::vpn::encode_datagram;
    use chisel_tunnel::flow_lanes::Framing;
    use chisel_tunnel::quic::{Incoming, Listener, Path, Settings, TunnelHandler, connect};
    use chisel_tunnel::quic_flows::Lane;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::{mpsc, watch};

    /// `f`, or a failure after ten seconds: a red test fails, it never hangs.
    async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("in time")
    }

    /// How a test listener answers a lane.
    #[derive(Clone, Copy)]
    enum Answer {
        /// Accepts the lane of this name and hands it on; refuses any other.
        Accept(&'static str),
        /// Refuses every lane with this text.
        Refuse(&'static str),
        /// Never answers.
        Silent,
    }

    /// A QUIC listener whose exit side answers lanes as `answer` says; its events, kept so
    /// that it attaches connections, and the lanes it accepted.
    fn listener(
        answer: Answer,
    ) -> (
        Listener,
        mpsc::UnboundedReceiver<chisel_tunnel::quic::Event>,
        mpsc::UnboundedReceiver<Lane>,
    ) {
        let (lanes, accepted) = mpsc::unbounded_channel();
        let handler: TunnelHandler = Arc::new(move |_, incoming: Incoming| {
            let lanes = lanes.clone();
            tokio::spawn(async move {
                match answer {
                    Answer::Accept(name) if incoming.lane_name() == Some(name) => {
                        let _ = lanes.send(incoming.accept_lane().await.unwrap());
                    }
                    Answer::Accept(_) => incoming.refuse("no such lane for this session").await,
                    Answer::Refuse(text) => incoming.refuse(text).await,
                    Answer::Silent => {
                        let _held = incoming;
                        std::future::pending().await
                    }
                }
            });
        });
        let (listener, events) = Listener::bind_with(
            "127.0.0.1:0".parse().unwrap(),
            Settings::default(),
            Some(handler),
        )
        .unwrap();
        (listener, events, accepted)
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

    /// 0018 §7: the lane is registered once QUIC is attached, and again on each new path.
    #[tokio::test]
    async fn a_lane_is_opened_once_quic_is_up_and_again_on_each_new_path() {
        let (listener, _events, _accepted) = listener(Answer::Accept(PACKETS));
        let (state, slot) = watch::channel(State::Pending);
        let (tx, mut lanes) = mpsc::channel(1);
        let watcher =
            tokio::spawn(async move { watch(slot, PACKETS, tx, crate::log::stderr()).await });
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
        let refuse = Answer::Refuse("no such lane for this session");
        let (listener, _events, _accepted) = listener(refuse);
        let (_state, slot) = watch::channel(State::Up(soon(path(&listener, 1)).await));
        let (tx, mut lanes) = mpsc::channel(1);
        let refused = soon(watch(slot, PACKETS, tx, crate::log::stderr())).await;
        assert_eq!(refused.as_deref(), Some("no such lane for this session"));
        assert!(soon(lanes.recv()).await.is_none(), "no lane was handed on");
    }

    /// The server's refusal text is quoted in the log, so a server cannot write lines of
    /// its own into it.
    #[tokio::test]
    async fn a_refusal_is_logged_quoted_on_one_line() {
        let (listener, _events, _accepted) = listener(Answer::Refuse("no\nclient: forged"));
        let (_state, slot) = watch::channel(State::Up(soon(path(&listener, 1)).await));
        let (tx, _lanes) = mpsc::channel(1);
        let (log, lines) = captured();
        soon(watch(slot, PACKETS, tx, &log)).await;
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
        let (silent, _silent_events, _none) = listener(Answer::Silent);
        let (answering, _events, _accepted) = listener(Answer::Accept(PACKETS));
        let (state, slot) = watch::channel(State::Up(soon(path(&silent, 1)).await));
        let (tx, mut lanes) = mpsc::channel(1);
        let watcher =
            tokio::spawn(async move { watch(slot, PACKETS, tx, crate::log::stderr()).await });
        state.send_replace(State::Up(soon(path(&answering, 1)).await));
        assert!(
            soon(lanes.recv()).await.is_some(),
            "a lane on the next path"
        );
        watcher.abort();
    }

    fn u16_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        encode_datagram(payload, &mut frame);
        frame
    }

    /// 0018 §7: a flow opened on SSH before QUIC is attached gains its lane once it is, named
    /// by the flow's channel, and its frames then cross it.
    #[tokio::test]
    async fn a_flow_opened_on_ssh_takes_its_lane_once_quic_is_up() {
        let (listener, _events, mut accepted) = listener(Answer::Accept("flow/7"));
        let (state, slot) = watch::channel(State::Pending);
        let (channel, _peer) = tokio::io::duplex(64 * 1024);
        let mut flow = with_lanes(channel, 7, Framing::U16, Some(slot), crate::log::stderr());
        state.send_replace(State::Up(soon(path(&listener, 1)).await));
        let mut exit = soon(accepted.recv()).await.expect("the lane is registered");
        // The client takes the lane a moment after the exit side has it.
        let crossed = soon(async {
            loop {
                flow.write_all(&u16_frame(b"over the lane")).await.unwrap();
                let wait = Duration::from_millis(50);
                if let Ok(Some(frame)) = tokio::time::timeout(wait, exit.recv()).await {
                    break frame;
                }
            }
        })
        .await;
        assert_eq!(crossed, u16_frame(b"over the lane"));
    }

    /// A flow's lane watch ends with the flow, though QUIC never changes.
    #[tokio::test]
    async fn the_lane_watch_ends_with_its_flow() {
        let (_state, slot) = watch::channel(State::Down);
        let (lanes, flow) = mpsc::channel(1);
        let watching =
            tokio::spawn(async move { watch(slot, "flow/7", lanes, crate::log::stderr()).await });
        drop(flow);
        assert_eq!(soon(watching).await.unwrap(), None);
    }

    /// The channels that are datagram flows, and their framing.
    #[test]
    fn a_flows_framing_comes_from_its_destination() {
        assert_eq!(framing_for("127.0.0.1:53/udp"), Some(Framing::Gob));
        assert_eq!(
            framing_for(chisel_tunnel::SOCKS_UDP_DESTINATION),
            Some(Framing::U32)
        );
        assert_eq!(framing_for("127.0.0.1:80"), None);
        assert_eq!(framing_for(chisel_tunnel::SOCKS_DESTINATION), None);
    }
}
