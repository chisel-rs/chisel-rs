//! Datagram flows opened on SSH, with a QUIC datagram lane once there is one (decision 0018 §7).
//!
//! A UDP remote's channel, a SOCKS UDP association's and a `vpn-udp@D` flow's carry framed
//! datagrams on a byte stream. [`Laned`] is that stream with lanes: a whole frame written to it
//! takes the lane when it fits the lane's budget, and the channel otherwise; reads take the
//! channel's frames and the lane's datagrams, each a whole frame, so the flow's own reader sees
//! the stream it always did. A lane datagram is only ever handed out between two of the
//! channel's frames, and one that is not whole frames is dropped and counted.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::tests::lane_pair;
    use crate::quic_flows::{Lane, Sent};
    use chisel_core::vpn::encode_datagram;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::mpsc;

    /// `f`, or a failure after ten seconds: a red test fails, it never hangs.
    async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), f)
            .await
            .expect("in time")
    }

    /// A `vpn-udp@D` frame: a `u16` length and `payload`.
    fn u16_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        encode_datagram(payload, &mut frame);
        frame
    }

    /// A flow under test with `framing`: the wrapped end, the channel's other end, and where
    /// its lanes go.
    fn laned(framing: Framing) -> (Laned<DuplexStream>, DuplexStream, mpsc::Sender<Lane>) {
        let (ours, channel) = tokio::io::duplex(64 * 1024);
        let (lanes, from_lanes) = mpsc::channel(1);
        (Laned::new(ours, framing, from_lanes), channel, lanes)
    }

    /// Reads exactly `n` bytes from `r`.
    async fn read_n(r: &mut (impl tokio::io::AsyncRead + Unpin), n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        soon(r.read_exact(&mut buf)).await.unwrap();
        buf
    }

    /// 0018 §7: a frame from the lane is read as a frame from the channel is.
    #[tokio::test]
    async fn a_frame_from_the_lane_is_read_as_one_from_the_channel_is() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, mut channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        assert_eq!(peer.send(&u16_frame(b"lane")), Sent::Sent);
        assert_eq!(read_n(&mut flow, 6).await, u16_frame(b"lane"));
        channel.write_all(&u16_frame(b"chan")).await.unwrap();
        assert_eq!(read_n(&mut flow, 6).await, u16_frame(b"chan"));
        assert_eq!(flow.counts().datagrams(), 1);
        assert_eq!(flow.counts().dropped(), 0);
    }

    /// A lane datagram never lands inside a channel frame: a frame that has begun on the
    /// channel is read whole before the lane's.
    #[tokio::test]
    async fn a_lane_frame_waits_for_the_channel_frame_under_way() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, mut channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        let chan = u16_frame(b"channel frame");
        channel.write_all(&chan[..5]).await.unwrap();
        assert_eq!(read_n(&mut flow, 5).await, chan[..5]);
        assert_eq!(peer.send(&u16_frame(b"lane")), Sent::Sent);
        // The lane's datagram has time to arrive; it must still wait.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        channel.write_all(&chan[5..]).await.unwrap();
        assert_eq!(read_n(&mut flow, chan.len() - 5).await, chan[5..]);
        assert_eq!(read_n(&mut flow, 6).await, u16_frame(b"lane"));
    }

    /// A lane datagram that is not whole frames is dropped and counted, and the flow carries on.
    #[tokio::test]
    async fn a_lane_datagram_that_is_not_whole_frames_is_dropped_and_counted() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, _channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        let mut long = u16_frame(b"abc");
        long.push(0);
        assert_eq!(peer.send(&long), Sent::Sent);
        assert_eq!(peer.send(&u16_frame(b"abc")[..4]), Sent::Sent);
        assert_eq!(peer.send(&[1]), Sent::Sent);
        assert_eq!(peer.send(&u16_frame(b"ok")), Sent::Sent);
        assert_eq!(read_n(&mut flow, 4).await, u16_frame(b"ok"));
        assert_eq!(flow.counts().dropped(), 3);
        assert_eq!(flow.counts().datagrams(), 1);
    }

    /// 0018 §7: a frame for the peer takes the lane when it fits, and the channel when it is
    /// too big for the lane, so nothing the channel carried is dropped.
    #[tokio::test]
    async fn a_frame_for_the_peer_takes_the_lane_when_it_fits_and_the_channel_when_not() {
        let (lane, mut peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, mut channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        soon(flow.write_all(&u16_frame(b"small"))).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), u16_frame(b"small"));
        // Over loopback's datagram ceiling (1452).
        let big = u16_frame(&[7u8; 4000]);
        soon(flow.write_all(&big)).await.unwrap();
        assert_eq!(read_n(&mut channel, big.len()).await, big);
        assert_eq!(flow.counts().datagrams(), 1);
    }

    /// A frame written in pieces is not whole frames, so it stays on the channel.
    #[tokio::test]
    async fn a_frame_written_in_pieces_stays_on_the_channel() {
        let (lane, mut peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, mut channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        let frame = u16_frame(b"in pieces");
        soon(flow.write_all(&frame[..2])).await.unwrap();
        soon(flow.write_all(&frame[2..])).await.unwrap();
        assert_eq!(read_n(&mut channel, frame.len()).await, frame);
        // The next whole frame takes the lane again.
        soon(flow.write_all(&u16_frame(b"whole"))).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), u16_frame(b"whole"));
        assert_eq!(flow.counts().datagrams(), 1);
    }

    /// 0018 §7: when the lane is gone, the next frame takes the channel.
    #[tokio::test]
    async fn when_the_lane_is_gone_frames_take_the_channel() {
        let (lane, mut peer, conn, _l) = soon(lane_pair()).await;
        let (mut flow, mut channel, lanes) = laned(Framing::U16);
        lanes.send(lane).await.unwrap();
        soon(flow.write_all(&u16_frame(b"one"))).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), u16_frame(b"one"));
        conn.close(0u32.into(), b"gone");
        soon(flow.write_all(&u16_frame(b"two"))).await.unwrap();
        assert_eq!(read_n(&mut channel, 5).await, u16_frame(b"two"));
    }

    /// A UDP remote's gob stream: the first frame carries the type definition, and a lane
    /// datagram holding it with the first value is whole frames.
    #[tokio::test]
    async fn a_gob_stream_takes_the_lane_from_its_first_frame() {
        let (lane, mut peer, _conn, _l) = soon(lane_pair()).await;
        let (mut flow, _channel, lanes) = laned(Framing::Gob);
        lanes.send(lane).await.unwrap();
        let mut enc = crate::udp::Encoder::new();
        let first = enc.encode("127.0.0.1:1", b"hello");
        soon(flow.write_all(&first)).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), first);
        let second = enc.encode("127.0.0.1:1", b"again");
        assert_eq!(peer.send(&second), Sent::Sent);
        let read = soon(crate::udp::read_packet(&mut flow)).await.unwrap().unwrap();
        assert_eq!(read.payload, b"again");
        assert_eq!(flow.counts().dropped(), 0);
    }

    /// A SOCKS UDP association's exit writes its ready marker on the channel before any frame,
    /// and its entry reads it there: a preamble each way that is never a frame.
    #[tokio::test]
    async fn a_preamble_stays_on_the_channel_both_ways() {
        let (lane, mut peer, _conn, _l) = soon(lane_pair()).await;
        let (ours, mut channel) = tokio::io::duplex(64 * 1024);
        let (lanes, from_lanes) = mpsc::channel(1);
        let ready = crate::socks_udp::READY;
        let mut flow = Laned::new(ours, Framing::U32, from_lanes)
            .with_preambles(ready.len(), ready.len());
        lanes.send(lane).await.unwrap();
        soon(flow.write_all(ready)).await.unwrap();
        assert_eq!(read_n(&mut channel, ready.len()).await, ready);
        channel.write_all(ready).await.unwrap();
        assert_eq!(read_n(&mut flow, ready.len()).await, ready);
        let frame = [&5u32.to_be_bytes()[..], b"hello"].concat();
        soon(flow.write_all(&frame)).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), frame);
    }

    /// Lanes are named by the number the flow's opener gave its SSH channel.
    #[test]
    fn a_flow_lane_is_named_by_its_channel_number() {
        assert_eq!(lane_name(7), "flow/7");
        assert_eq!(channel_of("flow/7"), Some(7));
        assert_eq!(channel_of("flow/x"), None);
        assert_eq!(channel_of("flow/+7"), None);
        assert_eq!(channel_of("vpn-packets"), None);
    }
}
