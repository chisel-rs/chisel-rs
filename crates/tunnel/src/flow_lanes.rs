//! Datagram flows opened on SSH, with a QUIC datagram lane once there is one (decision 0018 §7).
//!
//! A UDP remote's channel, a SOCKS UDP association's and a `vpn-udp@D` flow's carry framed
//! datagrams on a byte stream. [`Laned`] is that stream with lanes: a whole frame written to it
//! takes the lane when it fits the lane's budget, and the channel otherwise; reads take the
//! channel's frames and the lane's datagrams, each a whole frame, so the flow's own reader sees
//! the stream it always did. A lane datagram is only ever handed out between two of the
//! channel's frames, and one that is not whole frames is dropped and counted.
//!
//! Nothing is buffered beyond one frame header: the channel's bytes pass through as they come,
//! so each flow's own reader keeps its size limits.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::quic_flows::{Lane, Sent};

/// The prefix of a flow lane's name; the rest is the opener's number for the flow's channel.
const LANE_PREFIX: &str = "flow/";

/// The name of the lane of the flow whose opener numbered its SSH channel `channel`.
pub fn lane_name(channel: u32) -> String {
    format!("{LANE_PREFIX}{channel}")
}

/// The opener's channel number a flow lane's name gives; `None` for any other name.
pub fn channel_of(lane: &str) -> Option<u32> {
    let digits = lane.strip_prefix(LANE_PREFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The largest gob message Go's decoder takes (`tooBig`, 1 GiB), as [`crate::udp`] reads.
const MAX_GOB: u64 = 1 << 30;

/// How a flow's byte stream is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// A UDP remote's `encoding/gob` messages: a gob uint length, then the message.
    Gob,
    /// A SOCKS UDP association's frames: a `u32` big-endian length (not 0), then the bytes.
    U32,
    /// A `vpn-udp@D` flow's datagrams: a `u16` big-endian length, then the bytes.
    U16,
}

/// What the start of a frame says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// The whole frame's length, header included.
    Frame(usize),
    /// Not enough bytes yet to say.
    Incomplete,
    /// Not a frame of this framing.
    Bad,
}

impl Framing {
    /// The frame that `buf` begins with.
    fn header(self, buf: &[u8]) -> Header {
        // The length field's place in the header, and the header's size.
        let (from, head) = match self {
            Framing::U16 => (0, 2),
            Framing::U32 => (0, 4),
            Framing::Gob => match buf.first() {
                None => return Header::Incomplete,
                Some(&b) if b < 0x80 => return Header::Frame(1 + usize::from(b)),
                Some(&b) => match usize::from(b.wrapping_neg()) {
                    n @ 1..=8 => (1, 1 + n),
                    _ => return Header::Bad,
                },
            },
        };
        let Some(field) = buf.get(from..head) else {
            return Header::Incomplete;
        };
        let len = field.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let bad = match self {
            Framing::U16 => false,
            Framing::U32 => len == 0,
            Framing::Gob => len > MAX_GOB,
        };
        if bad {
            return Header::Bad;
        }
        usize::try_from(len)
            .ok()
            .and_then(|len| len.checked_add(head))
            .map_or(Header::Bad, Header::Frame)
    }

    /// Whether `buf` is one or more whole frames and nothing else.
    fn whole_frames(self, mut buf: &[u8]) -> bool {
        if buf.is_empty() {
            return false;
        }
        while !buf.is_empty() {
            match self.header(buf) {
                Header::Frame(len) if len <= buf.len() => buf = &buf[len..],
                _ => return false,
            }
        }
        true
    }
}

/// What a flow's lanes carried.
#[derive(Debug, Default)]
pub struct Counts {
    datagrams: AtomicU64,
    dropped: AtomicU64,
}

impl Counts {
    /// Datagrams either way that crossed a lane and were taken.
    pub fn datagrams(&self) -> u64 {
        self.datagrams.load(Ordering::Relaxed)
    }

    /// Lane datagrams dropped because they were not whole frames.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn count(n: &AtomicU64) {
        n.fetch_add(1, Ordering::Relaxed);
    }
}

/// Where one direction of a flow's channel stands in its framing.
#[derive(Debug, Default)]
struct Position {
    /// Bytes of a preamble still to pass: never a frame.
    preamble: usize,
    /// Bytes of the frame under way still to pass.
    left: usize,
    /// The framing broke: everything passes on the channel, unframed, as it always did.
    raw: bool,
}

impl Position {
    /// Between frames, where a lane's frame may go.
    fn at_boundary(&self) -> bool {
        self.preamble == 0 && self.left == 0 && !self.raw
    }

    /// How much of `available` bytes may pass now, at most; `None` when the next frame's
    /// header must be read first (at a boundary).
    fn passable(&self, available: usize) -> Option<usize> {
        if self.raw {
            Some(available)
        } else if self.preamble > 0 {
            Some(available.min(self.preamble))
        } else if self.left > 0 {
            Some(available.min(self.left))
        } else {
            None
        }
    }

    /// `n` bytes passed.
    fn passed(&mut self, n: usize) {
        if self.raw {
            return;
        }
        let from_preamble = n.min(self.preamble);
        self.preamble -= from_preamble;
        self.left -= (n - from_preamble).min(self.left);
    }

    /// A frame begins with `header`: sets what is left of it, or breaks the framing.
    fn begin(&mut self, header: Header) {
        match header {
            Header::Frame(len) => self.left = len,
            Header::Bad => self.raw = true,
            Header::Incomplete => {}
        }
    }
}

/// A framed datagram flow on its SSH channel `S`, with the lanes from `lanes` (each replacing
/// the one before): see the module's documentation.
pub struct Laned<S> {
    stream: S,
    framing: Framing,
    lanes: mpsc::Receiver<Lane>,
    lane: Option<Lane>,
    counts: Arc<Counts>,
    /// The channel's bytes read and not yet handed out.
    from_channel: Vec<u8>,
    /// A lane frame being handed out.
    from_lane: Bytes,
    read: Position,
    write: Position,
}

impl<S> Laned<S> {
    /// `stream`, the flow's channel, framed by `framing`, taking its lanes from `lanes`.
    pub fn new(stream: S, framing: Framing, lanes: mpsc::Receiver<Lane>) -> Laned<S> {
        Laned {
            stream,
            framing,
            lanes,
            lane: None,
            counts: Arc::default(),
            from_channel: Vec::new(),
            from_lane: Bytes::new(),
            read: Position::default(),
            write: Position::default(),
        }
    }

    /// Bytes that begin the channel before any frame, which stay on the channel: `read` from
    /// the peer, `write` to it.
    pub fn with_preambles(mut self, read: usize, write: usize) -> Laned<S> {
        self.read.preamble = read;
        self.write.preamble = write;
        self
    }

    /// What the flow's lanes carried, kept up to date.
    pub fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }

    /// Takes the newest lane handed over.
    fn take_lanes(&mut self, cx: &mut Context<'_>) {
        while let Poll::Ready(Some(lane)) = self.lanes.poll_recv(cx) {
            self.lane = Some(lane);
        }
    }

    /// The next whole-frames datagram from the lane, dropping and counting others.
    fn poll_lane(&mut self, cx: &mut Context<'_>) -> Poll<Bytes> {
        loop {
            let Some(lane) = self.lane.as_mut() else {
                return Poll::Pending;
            };
            match ready!(lane.poll_recv(cx)) {
                None => self.lane = None,
                Some(datagram) if self.framing.whole_frames(&datagram) => {
                    Counts::count(&self.counts.datagrams);
                    return Poll::Ready(datagram);
                }
                Some(_) => Counts::count(&self.counts.dropped),
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Laned<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.take_lanes(cx);
        loop {
            if !this.from_lane.is_empty() {
                let n = this.from_lane.len().min(buf.remaining());
                buf.put_slice(&this.from_lane[..n]);
                this.from_lane.advance(n);
                return Poll::Ready(Ok(()));
            }
            if !this.from_channel.is_empty() {
                match this.read.passable(this.from_channel.len()) {
                    Some(n) => {
                        let n = n.min(buf.remaining());
                        buf.put_slice(&this.from_channel[..n]);
                        this.from_channel.drain(..n);
                        this.read.passed(n);
                        return Poll::Ready(Ok(()));
                    }
                    None => {
                        let header = this.framing.header(&this.from_channel);
                        if header != Header::Incomplete {
                            this.read.begin(header);
                            continue;
                        }
                    }
                }
            }
            // More of the channel, or (between frames) a lane's frame.
            let mut chunk = [0u8; 16 * 1024];
            let mut chunk = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.stream).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(())) if chunk.filled().is_empty() => {
                    // The channel ended: so does the flow, with any half frame.
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) => this.from_channel.extend_from_slice(chunk.filled()),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // A lane's frames are read only while the channel is idle at a frame
                    // boundary: a channel that is always busy starves the lane, whose
                    // datagrams then queue and are dropped (and counted) past its bound.
                    if !(this.from_channel.is_empty() && this.read.at_boundary()) {
                        return Poll::Pending;
                    }
                    this.from_lane = ready!(this.poll_lane(cx));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Laned<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.take_lanes(cx);
        if this.write.at_boundary() && this.framing.whole_frames(buf) {
            match this.lane.as_ref().map(|lane| lane.send_if_it_fits(buf)) {
                Some(Sent::Sent) => {
                    Counts::count(&this.counts.datagrams);
                    return Poll::Ready(Ok(buf.len()));
                }
                Some(Sent::Closed) => this.lane = None,
                Some(Sent::TooBig) | None => {}
            }
        }
        if this.write.passable(buf.len()).is_none() {
            this.write.begin(this.framing.header(buf));
            if this.write.at_boundary() {
                // Not even a whole header: the framing is unknown from here on.
                this.write.raw = true;
            }
        }
        let n = this.write.passable(buf.len()).unwrap_or(buf.len());
        let n = ready!(Pin::new(&mut this.stream).poll_write(cx, &buf[..n]))?;
        this.write.passed(n);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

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
        let read = soon(crate::udp::read_packet(&mut flow))
            .await
            .unwrap()
            .unwrap();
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
        let mut flow =
            Laned::new(ours, Framing::U32, from_lanes).with_preambles(ready.len(), ready.len());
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
