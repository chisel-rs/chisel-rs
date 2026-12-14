//! The VPN packet channel's pump (decision 0007 §2.2), the same at both ends: frames from
//! the peer are split into packets and handed on, and packets for the peer are framed and
//! written, until the peer ends the channel or sends a malformed frame. Once QUIC is
//! attached the channel may also gain a datagram lane (decision 0018 §7): see [`pump_lanes`].

use chisel_core::vpn::{FrameError, FrameReader, MIN_PACKET, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use bytes::Bytes;

use crate::quic_flows::{Lane, Sent};

/// What one packet channel carried.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Packets from the peer that `deliver` took.
    pub from_peer: u64,
    /// Packets written to the peer.
    pub to_peer: u64,
    /// Packets dropped either way: refused by `deliver`, or outside 20..=MTU.
    pub dropped: u64,
    /// Packets either way that crossed a datagram lane, taken or dropped, of those above.
    pub datagrams: u64,
}

/// Pump `stream` until the peer ends it: each packet from the peer goes to `deliver`, which
/// says whether it took it (it must never wait, 0007 §5), and each packet from `outgoing`
/// is framed to the peer. When `outgoing` closes, the channel stays open for the peer. A
/// malformed frame ends it with the [`FrameError`].
pub async fn pump<S>(
    stream: S,
    mtu: usize,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
    deliver: impl FnMut(Vec<u8>) -> bool,
) -> (Counts, Option<FrameError>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut counts = Counts::default();
    let error = pump_counting(stream, mtu, outgoing, deliver, &mut counts).await;
    (counts, error)
}

/// [`pump`], adding to the caller's `counts` as it goes, so that a caller whose future is
/// dropped mid-pump (a session that ended) still has what the channel carried.
pub async fn pump_counting<S>(
    stream: S,
    mtu: usize,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
    deliver: impl FnMut(Vec<u8>) -> bool,
    counts: &mut Counts,
) -> Option<FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (_, mut no_lanes) = mpsc::channel(1);
    pump_lanes(stream, mtu, outgoing, &mut no_lanes, deliver, counts).await
}

/// [`pump_counting`] for a channel that may gain datagram lanes (decision 0018 §7): each lane
/// from `lanes` replaces the one before. A packet for the peer takes the lane when it fits
/// and the channel otherwise; packets from the peer are taken from both, judged alike.
pub async fn pump_lanes<S>(
    stream: S,
    mtu: usize,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
    lanes: &mut mpsc::Receiver<Lane>,
    mut deliver: impl FnMut(Vec<u8>) -> bool,
    counts: &mut Counts,
) -> Option<FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_peer, mut to_peer) = tokio::io::split(stream);
    let mut frames = FrameReader::new(mtu);
    let (mut buf, mut out) = (vec![0u8; 16 * 1024], Vec::new());
    let (mut outgoing_open, mut lanes_open) = (true, true);
    let mut lane: Option<Lane> = None;
    let fits = |len: usize| (MIN_PACKET..=mtu).contains(&len);
    let error = 'serve: loop {
        // A new lane is taken before anything else, and the rest is served fairly.
        let step = tokio::select! {
            biased;
            new = lanes.recv(), if lanes_open => Step::Lane(new),
            step = async {
                tokio::select! {
                    datagram = next_datagram(&mut lane) => Step::Datagram(datagram),
                    read = from_peer.read(&mut buf) => Step::Read(read.unwrap_or(0)),
                    packet = outgoing.recv(), if outgoing_open => Step::Outgoing(packet),
                }
            } => step,
        };
        match step {
            Step::Lane(Some(new)) => lane = Some(new),
            Step::Lane(None) => lanes_open = false,
            Step::Datagram(None) => lane = None,
            Step::Datagram(Some(packet)) => {
                counts.datagrams += 1;
                if fits(packet.len()) && deliver(packet.to_vec()) {
                    counts.from_peer += 1;
                } else {
                    counts.dropped += 1;
                }
            }
            Step::Read(0) => break None,
            Step::Read(n) => {
                frames.push(&buf[..n]);
                loop {
                    match frames.next_packet() {
                        Ok(Some(packet)) => {
                            if deliver(packet) {
                                counts.from_peer += 1;
                            } else {
                                counts.dropped += 1;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => break 'serve Some(e),
                    }
                }
            }
            Step::Outgoing(None) => outgoing_open = false,
            Step::Outgoing(Some(p)) if !fits(p.len()) => counts.dropped += 1,
            Step::Outgoing(Some(p)) => {
                match lane.as_ref().map(|l| send_if_it_fits(l, &p)) {
                    Some(Sent::Sent) => {
                        counts.to_peer += 1;
                        counts.datagrams += 1;
                        continue;
                    }
                    Some(Sent::Closed) => lane = None,
                    Some(Sent::TooBig) | None => {}
                }
                out.clear();
                encode_frame(&p, &mut out);
                if to_peer.write_all(&out).await.is_err() {
                    break None;
                }
                counts.to_peer += 1;
            }
        }
    };
    let _ = to_peer.shutdown().await;
    error
}

/// What the pump does next.
enum Step {
    /// A new lane, or `None` once no more can come.
    Lane(Option<Lane>),
    /// A packet from the lane, or `None` once it has ended.
    Datagram(Option<Bytes>),
    /// Bytes read from the channel; 0 at its end, or on an error.
    Read(usize),
    /// A packet for the peer, or `None` once there will be no more.
    Outgoing(Option<Vec<u8>>),
}

/// The next packet from `lane`; never, without one.
async fn next_datagram(lane: &mut Option<Lane>) -> Option<Bytes> {
    match lane {
        Some(lane) => lane.recv().await,
        None => std::future::pending().await,
    }
}

/// Sends `packet` on `lane` when the lane's budget takes it; [`Sent::TooBig`] (not counted as
/// a drop, since the channel carries it instead) when not.
fn send_if_it_fits(lane: &Lane, packet: &[u8]) -> Sent {
    match lane.max_packet() {
        None => Sent::Closed,
        Some(max) if packet.len() > max => Sent::TooBig,
        Some(_) => lane.send(packet),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::tests::lane_pair;
    use chisel_core::vpn::FrameReader;
    use tokio::io::DuplexStream;
    use tokio::task::JoinHandle;

    /// Larger than any loopback datagram budget, so a packet can be too big for the lane
    /// and still fit the channel.
    const MTU: usize = 4000;

    /// `f`, or a failure after ten seconds: a red test fails, it never hangs.
    async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), f)
            .await
            .expect("in time")
    }

    /// A packet of `len` bytes, all `fill`.
    fn packet(len: usize, fill: u8) -> Vec<u8> {
        vec![fill; len]
    }

    /// A pump under test, with the peer's ends: the channel, the packets for the peer, the
    /// lanes, and what `deliver` took.
    struct Running {
        channel: DuplexStream,
        out: mpsc::Sender<Vec<u8>>,
        lanes: mpsc::Sender<Lane>,
        delivered: mpsc::UnboundedReceiver<Vec<u8>>,
        pumped: JoinHandle<Counts>,
    }

    /// Runs [`pump_lanes`] with an `mtu`, whose `deliver` refuses a packet starting with
    /// `0xee`, as a policy would.
    fn run(mtu: usize) -> Running {
        let (channel, ours) = tokio::io::duplex(64 * 1024);
        let (out, mut outgoing) = mpsc::channel(16);
        let (lanes, mut from_lanes) = mpsc::channel(1);
        let (took, delivered) = mpsc::unbounded_channel();
        let pumped = tokio::spawn(async move {
            let deliver = |p: Vec<u8>| p[0] != 0xee && took.send(p).is_ok();
            let mut counts = Counts::default();
            pump_lanes(
                ours,
                mtu,
                &mut outgoing,
                &mut from_lanes,
                deliver,
                &mut counts,
            )
            .await;
            counts
        });
        Running {
            channel,
            out,
            lanes,
            delivered,
            pumped,
        }
    }

    impl Running {
        /// Ends the channel from the peer's side; what the pump counted.
        async fn end(self) -> Counts {
            drop((self.channel, self.out));
            soon(self.pumped).await.unwrap()
        }
    }

    /// Writes `p` to the pump as a channel frame.
    async fn frame(channel: &mut DuplexStream, p: &[u8]) {
        let mut out = Vec::new();
        encode_frame(p, &mut out);
        channel.write_all(&out).await.unwrap();
    }

    /// Reads the next packet the pump framed to the peer.
    async fn next_frame(channel: &mut DuplexStream) -> Vec<u8> {
        let mut frames = FrameReader::new(MTU);
        let mut buf = vec![0u8; 8192];
        loop {
            if let Some(p) = frames.next_packet().unwrap() {
                return p;
            }
            let n = channel.read(&mut buf).await.unwrap();
            assert!(n > 0, "the channel ended");
            frames.push(&buf[..n]);
        }
    }

    /// 0018 §7: the receiver takes packets from the lane as from the channel.
    #[tokio::test]
    async fn a_packet_from_the_lane_is_delivered_as_one_from_the_channel_is() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let mut r = run(MTU);
        r.lanes.send(lane).await.unwrap();
        assert_eq!(peer.send(&packet(100, 1)), Sent::Sent);
        assert_eq!(soon(r.delivered.recv()).await.unwrap(), packet(100, 1));
        frame(&mut r.channel, &packet(100, 2)).await;
        assert_eq!(soon(r.delivered.recv()).await.unwrap(), packet(100, 2));
        let counts = r.end().await;
        assert_eq!(
            counts,
            Counts {
                from_peer: 2,
                datagrams: 1,
                ..Counts::default()
            }
        );
    }

    /// 0018 §7: a packet for the peer takes the lane when it fits, and the channel when it
    /// is too big for the lane, so nothing the channel carried is dropped.
    #[tokio::test]
    async fn a_packet_for_the_peer_takes_the_lane_when_it_fits_and_the_channel_when_not() {
        let (lane, mut peer, _conn, _l) = soon(lane_pair()).await;
        let mut r = run(MTU);
        r.lanes.send(lane).await.unwrap();
        r.out.send(packet(100, 3)).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), packet(100, 3));
        // The budget grows as path-MTU discovery settles, but never past a UDP packet on
        // loopback's default ceiling (1452): the MTU is well over it.
        r.out.send(packet(MTU, 4)).await.unwrap();
        assert_eq!(soon(next_frame(&mut r.channel)).await, packet(MTU, 4));
        let counts = r.end().await;
        assert_eq!(
            counts,
            Counts {
                to_peer: 2,
                datagrams: 1,
                ..Counts::default()
            }
        );
    }

    /// The channel's bounds hold on the lane: a packet outside 20..=MTU is dropped and
    /// counted, never delivered, and the lane carries on.
    #[tokio::test]
    async fn a_lane_packet_outside_the_mtu_is_dropped_and_counted() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let mut r = run(600);
        r.lanes.send(lane).await.unwrap();
        assert_eq!(peer.send(&packet(601, 5)), Sent::Sent);
        assert_eq!(peer.send(&packet(19, 6)), Sent::Sent);
        assert_eq!(peer.send(&packet(600, 7)), Sent::Sent);
        assert_eq!(soon(r.delivered.recv()).await.unwrap(), packet(600, 7));
        let counts = r.end().await;
        assert_eq!(
            counts,
            Counts {
                from_peer: 1,
                dropped: 2,
                datagrams: 3,
                ..Counts::default()
            }
        );
    }

    /// The policy is the channel's: what `deliver` refuses from the lane is dropped as from
    /// the channel.
    #[tokio::test]
    async fn a_packet_refused_from_the_lane_is_dropped_as_from_the_channel() {
        let (lane, peer, _conn, _l) = soon(lane_pair()).await;
        let mut r = run(MTU);
        r.lanes.send(lane).await.unwrap();
        assert_eq!(peer.send(&packet(100, 0xee)), Sent::Sent);
        assert_eq!(peer.send(&packet(100, 8)), Sent::Sent);
        assert_eq!(soon(r.delivered.recv()).await.unwrap(), packet(100, 8));
        frame(&mut r.channel, &packet(100, 0xee)).await;
        frame(&mut r.channel, &packet(100, 9)).await;
        assert_eq!(soon(r.delivered.recv()).await.unwrap(), packet(100, 9));
        let counts = r.end().await;
        assert_eq!(
            counts,
            Counts {
                from_peer: 2,
                dropped: 2,
                datagrams: 2,
                ..Counts::default()
            }
        );
    }

    /// 0018 §7: when the lane dies, the next packet takes the channel.
    #[tokio::test]
    async fn when_the_lane_is_gone_packets_for_the_peer_take_the_channel() {
        let (lane, mut peer, conn, _l) = soon(lane_pair()).await;
        let mut r = run(MTU);
        r.lanes.send(lane).await.unwrap();
        r.out.send(packet(100, 10)).await.unwrap();
        assert_eq!(soon(peer.recv()).await.unwrap(), packet(100, 10));
        conn.close(0u32.into(), b"gone");
        r.out.send(packet(100, 11)).await.unwrap();
        assert_eq!(soon(next_frame(&mut r.channel)).await, packet(100, 11));
        let counts = r.end().await;
        assert_eq!(
            counts,
            Counts {
                to_peer: 2,
                datagrams: 1,
                ..Counts::default()
            }
        );
    }
}
