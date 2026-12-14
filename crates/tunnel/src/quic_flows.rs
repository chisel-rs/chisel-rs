//! UDP flows over QUIC datagrams (decision 0008 §5, amendment 1): a flow is set up on a
//! stream (the exit decision and its answer), then its packets travel as unreliable QUIC
//! datagrams, `u32 flow id | bytes`. A [`FlowStream`] presents one flow as the byte stream
//! the existing UDP forwarding already speaks, one frame per datagram.
//!
//! Flow ids are chosen by the exit side and registered by the entry side. Either end of a
//! connection is an exit for the other's flows, so the client's ids have the top bit set and
//! the server's have it clear: the two sets share one router without colliding.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// The flow id's size on the wire.
pub const ID_LEN: usize = 4;

/// Datagrams queued for one flow before the newest are dropped (UDP's own answer to a
/// receiver that cannot keep up).
const FLOW_QUEUE: usize = 256;

/// The same for a packet lane ([`Lane`]): a VPN's packets come in bursts far larger than
/// one UDP flow's.
const LANE_QUEUE: usize = 2048;

/// The first flow id a client allocates; a server's start at 1.
const CLIENT_IDS: u32 = 1 << 31;

/// The datagram router of one attached connection.
#[derive(Clone)]
pub struct FlowMux {
    inner: Arc<Inner>,
}

struct Inner {
    conn: quinn::Connection,
    flows: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
    next: AtomicU32,
    dropped: AtomicU64,
}

impl Inner {
    fn count_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn remove(&self, id: u32) {
        self.flows.lock().unwrap().remove(&id);
    }
}

impl FlowMux {
    /// Starts routing the connection's incoming datagrams to the flows registered here.
    /// The router ends with the connection.
    pub fn start(conn: quinn::Connection) -> FlowMux {
        let first = match conn.side() {
            quinn::Side::Client => CLIENT_IDS | 1,
            quinn::Side::Server => 1,
        };
        let inner = Arc::new(Inner {
            conn,
            flows: Mutex::default(),
            next: AtomicU32::new(first),
            dropped: AtomicU64::new(0),
        });
        let router = inner.clone();
        tokio::spawn(async move {
            while let Ok(mut datagram) = router.conn.read_datagram().await {
                if datagram.len() < ID_LEN {
                    router.count_drop();
                    continue;
                }
                let id = u32::from_be_bytes(datagram[..ID_LEN].try_into().expect("4 bytes"));
                datagram.advance(ID_LEN);
                let tx = router.flows.lock().unwrap().get(&id).cloned();
                match tx {
                    Some(tx) if tx.try_send(datagram).is_ok() => {}
                    _ => router.count_drop(),
                }
            }
        });
        FlowMux { inner }
    }

    /// Datagrams dropped because they were too big for the path, or had no flow to go to.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Registers a flow under a fresh id (the exit side allocates) and returns it.
    pub fn register_new(&self) -> (u32, FlowStream) {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        (id, self.register(id))
    }

    /// Registers a flow under the id the exit side chose.
    pub fn register(&self, id: u32) -> FlowStream {
        self.register_queued(id, FLOW_QUEUE)
    }

    /// Registers a packet lane under the id the exit side chose: a flow with a longer queue.
    pub(crate) fn register_lane(&self, id: u32) -> Lane {
        Lane(self.register_queued(id, LANE_QUEUE))
    }

    /// [`FlowMux::register_new`] for a packet lane.
    pub(crate) fn register_new_lane(&self) -> (u32, Lane) {
        let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        (id, self.register_lane(id))
    }

    fn register_queued(&self, id: u32, queue: usize) -> FlowStream {
        let (tx, rx) = mpsc::channel(queue);
        self.inner.flows.lock().unwrap().insert(id, tx);
        FlowStream {
            rx,
            id,
            inner: self.inner.clone(),
            pending: Bytes::new(),
            setup: None,
        }
    }
}

/// What became of a packet given to a [`Lane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// Queued as one datagram. The datagram may still be lost, as any may.
    Sent,
    /// Over the lane's budget ([`Lane::max_packet`]): not sent.
    TooBig,
    /// The lane or its connection is gone, or carries no datagrams.
    Closed,
}

/// A packet lane (decision 0019 §2, 0018 §7): a flow that carries whole packets, one per
/// datagram, registered by name over a setup stream. Nothing is reordered or retransmitted.
pub struct Lane(FlowStream);

impl Lane {
    /// Ties the lane's end to its setup stream, as [`FlowStream::bind_setup`].
    pub(crate) fn bind_setup(&mut self, send: quinn::SendStream, recv: quinn::RecvStream) {
        self.0.bind_setup(send, recv);
    }

    /// The largest packet the lane carries now: the path's datagram budget less the id.
    /// It changes with the path.
    pub fn max_packet(&self) -> Option<usize> {
        self.0.inner.conn.max_datagram_size()?.checked_sub(ID_LEN)
    }

    /// Sends one packet as one datagram.
    pub fn send(&self, packet: &[u8]) -> Sent {
        self.0.send_datagram(packet)
    }

    /// The lane rule of decision 0018 §7: sends `packet` when the lane's budget takes it, and
    /// says [`Sent::TooBig`] (not counted as a drop, since the SSH channel carries it instead)
    /// when not.
    pub fn send_if_it_fits(&self, packet: &[u8]) -> Sent {
        match self.max_packet() {
            None => Sent::Closed,
            Some(max) if packet.len() > max => Sent::TooBig,
            Some(_) => self.send(packet),
        }
    }

    /// The next packet from the peer; `None` once the lane has ended.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.0.rx.recv().await
    }

    /// [`Lane::recv`], polled.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        self.0.rx.poll_recv(cx)
    }
}

/// One flow as a byte stream: each write is one datagram, each datagram is read in turn.
/// Too big for the path, a write is dropped and counted, as an IP path would (0008 §8).
pub struct FlowStream {
    rx: mpsc::Receiver<Bytes>,
    id: u32,
    inner: Arc<Inner>,
    /// The unread rest of a datagram bigger than the reader's buffer.
    pending: Bytes,
    setup: Option<(quinn::SendStream, JoinHandle<()>)>,
}

impl FlowStream {
    /// Sends `payload` as one datagram of this flow.
    fn send_datagram(&self, payload: &[u8]) -> Sent {
        let registered = self.inner.flows.lock().unwrap().contains_key(&self.id);
        let Some(max) = self.inner.conn.max_datagram_size() else {
            return Sent::Closed;
        };
        if !registered || self.inner.conn.close_reason().is_some() {
            return Sent::Closed;
        }
        if ID_LEN + payload.len() > max {
            self.inner.count_drop();
            return Sent::TooBig;
        }
        let mut datagram = Vec::with_capacity(ID_LEN + payload.len());
        datagram.extend_from_slice(&self.id.to_be_bytes());
        datagram.extend_from_slice(payload);
        match self.inner.conn.send_datagram(datagram.into()) {
            Ok(()) => Sent::Sent,
            Err(_) => Sent::Closed,
        }
    }

    /// Ties the flow's end to its setup stream: when `send` is dropped the peer sees the
    /// flow end, and when the peer ends its half the flow ends here.
    pub fn bind_setup(&mut self, send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let inner = self.inner.clone();
        let id = self.id;
        let watch = tokio::spawn(async move {
            let mut scratch = [0u8; 64];
            while let Ok(Some(_)) = recv.read(&mut scratch).await {}
            inner.remove(id);
        });
        self.setup = Some((send, watch));
    }
}

impl Drop for FlowStream {
    fn drop(&mut self) {
        self.inner.remove(self.id);
        if let Some((mut send, watch)) = self.setup.take() {
            watch.abort();
            let _ = send.reset(quinn::VarInt::from_u32(0));
        }
    }
}

impl AsyncRead for FlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(datagram)) => self.pending = datagram,
                // The flow ended: end of stream.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = self.pending.len().min(buf.remaining());
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FlowStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(max) = self.inner.conn.max_datagram_size() else {
            return Poll::Ready(Err(io::Error::other("quic datagrams are not available")));
        };
        if ID_LEN + buf.len() > max {
            self.inner.count_drop();
            return Poll::Ready(Ok(buf.len()));
        }
        let mut datagram = Vec::with_capacity(ID_LEN + buf.len());
        datagram.extend_from_slice(&self.id.to_be_bytes());
        datagram.extend_from_slice(buf);
        match self.inner.conn.send_datagram(datagram.into()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((send, _)) = self.setup.as_mut() {
            let _ = send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for FlowMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowMux")
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}
