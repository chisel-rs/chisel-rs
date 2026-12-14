//! Datagram lanes for channels opened on SSH (decision 0018 §7): each time a QUIC connection is
//! attached, the client registers a lane for the channel by name over a setup stream. The VPN
//! packet channel's lane is `vpn-packets`; a datagram flow's (a UDP remote, a SOCKS UDP
//! association, a `vpn-udp@D` flow) is `flow/<n>`, n the client's number for its channel.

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

    /// A QUIC listener whose exit side accepts the lane `name` and hands it on, and refuses
    /// any other; its events, kept so that it attaches connections.
    fn listener(
        name: &'static str,
    ) -> (
        Listener,
        mpsc::UnboundedReceiver<chisel_tunnel::quic::Event>,
        mpsc::UnboundedReceiver<Lane>,
    ) {
        let (lanes, accepted) = mpsc::unbounded_channel();
        let handler: TunnelHandler = Arc::new(move |_, incoming: Incoming| {
            let lanes = lanes.clone();
            tokio::spawn(async move {
                if incoming.lane_name() == Some(name) {
                    let _ = lanes.send(incoming.accept_lane().await.unwrap());
                } else {
                    incoming.refuse("no such lane for this session").await;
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

    /// An attached path to `listener`.
    async fn path(listener: &Listener) -> Path {
        let token = listener.issue(1);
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

    fn u16_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        encode_datagram(payload, &mut frame);
        frame
    }

    /// 0018 §7: a flow opened on SSH before QUIC is attached gains its lane once it is, named
    /// by the flow's channel, and its frames then cross it.
    #[tokio::test]
    async fn a_flow_opened_on_ssh_takes_its_lane_once_quic_is_up() {
        let (listener, _events, mut accepted) = listener("flow/7");
        let (state, slot) = watch::channel(State::Pending);
        let (channel, _peer) = tokio::io::duplex(64 * 1024);
        let mut flow = with_lanes(channel, 7, Framing::U16, Some(slot), crate::log::stderr());
        state.send_replace(State::Up(soon(path(&listener)).await));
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
        let watching = tokio::spawn(async move {
            watch(slot, "flow/7", lanes, crate::log::stderr()).await
        });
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
