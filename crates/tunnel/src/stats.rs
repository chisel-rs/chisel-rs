//! The tunnel copies and what their debug-level lines print: the copy helpers every tunnel
//! site uses ([`COPY_BUF_SIZE`] chunks), Go's `cnet.ConnCount` (`[open/total]`) and
//! `sizestr.ToString` (`28B`, `1.5KB`).

use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::task::{Context, Poll};

/// Go's `cnet.ConnCount`: connections ever seen and currently open.
#[derive(Debug, Default)]
pub struct ConnCount {
    count: AtomicI32,
    open: AtomicI32,
}

impl ConnCount {
    /// A counter with nothing seen yet; `const`, so it can live in a `static`.
    pub const fn new() -> Self {
        ConnCount {
            count: AtomicI32::new(0),
            open: AtomicI32::new(0),
        }
    }

    /// The next connection number, starting at 1 (`ConnCount.New`).
    pub fn new_conn(&self) -> i32 {
        self.count.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// A connection became active (`ConnCount.Open`).
    pub fn open(&self) {
        self.open.fetch_add(1, Ordering::Relaxed);
    }

    /// A connection finished (`ConnCount.Close`).
    pub fn close(&self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl fmt::Display for ConnCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}/{}]",
            self.open.load(Ordering::Relaxed),
            self.count.load(Ordering::Relaxed)
        )
    }
}

/// Live counters of the connections one mapping or session carries (decision 0010 §4): how
/// many are open, and the bytes sent into the tunnel and received from it. Relaxed atomics,
/// added to once per write, so the data path takes no lock.
#[derive(Debug, Default)]
pub struct Traffic {
    open: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
}

impl Traffic {
    /// Connections open now.
    pub fn open(&self) -> u64 {
        self.open.load(Ordering::Relaxed)
    }

    /// Bytes written into the tunnel, towards the peer.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    /// Bytes that came out of the tunnel, from the peer.
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// Count a connection as open until the guard drops.
    fn conn(&self) -> OpenConn<'_> {
        self.open.fetch_add(1, Ordering::Relaxed);
        OpenConn(self)
    }
}

/// An open connection of a [`Traffic`]; closes it when dropped.
struct OpenConn<'a>(&'a Traffic);

impl Drop for OpenConn<'_> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// [`pipe`] between a tunnel side and a local side, counted on `traffic` when there is one:
/// open while it runs, and each write added as it happens. The bytes written into the tunnel
/// side, then into the local side.
pub async fn pipe_traffic<T, L>(
    tunnel: &mut T,
    local: &mut L,
    traffic: Option<&Traffic>,
) -> (u64, u64)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let _open = traffic.map(Traffic::conn);
    let mut tunnel = Counted::adding_to(tunnel, traffic.map(|t| &t.sent));
    let mut local = Counted::adding_to(local, traffic.map(|t| &t.received));
    let _ = copy_both(&mut tunnel, &mut local).await;
    (tunnel.written(), local.written())
}

/// `sizestr.ToString`: three significant figures with a decimal (1000-based) scale.
pub fn size_str(n: u64) -> String {
    const SCALES: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "XB"];
    let mut f = n as f64;
    let mut i = 0;
    while i + 1 < SCALES.len() && f >= 1000.0 {
        f /= 1000.0;
        i += 1;
    }
    let f = to_precision(f, 3.0);
    if f == 1000.0 && i + 1 < SCALES.len() {
        return format!("1{}", SCALES[i + 1]);
    }
    format!("{f}{}", SCALES[i])
}

/// `sizestr.ToPrecision`: `n` rounded to `p` significant figures.
fn to_precision(n: f64, p: f64) -> f64 {
    if n == 0.0 {
        return 0.0;
    }
    let e = n.abs().log10().floor();
    let f = ((e - p + 1.0).abs() * std::f64::consts::LN_10)
        .exp()
        .round();
    if e - p + 1.0 < 0.0 {
        (n * f).round() / f
    } else {
        (n / f).round() * f
    }
}

/// The copy buffer of each direction, close to Go's 32 KiB `io.Copy` buffer so reads (and so SSH
/// packets) are about as big as a Go peer's, yet 128 bytes short of 32 KiB: the SSH packet that
/// carries a chunk (length, padding, headers, tag) then stays within 32768 bytes. Go's websocket
/// reader grows a buffer for each message, and a message over 32768 bytes lands in a large
/// (40 KiB) allocation, which cost the Go client extra zeroing and GC (crs-0yi profile).
pub const COPY_BUF_SIZE: usize = 32 * 1024 - 128;

/// Room for the SSH framing around a chunk (length, padding, message header, tag or MAC).
const SSH_FRAMING_ALLOWANCE: usize = 128;

// One SSH packet carrying a chunk must stay within 32768 bytes (see above).
const _: () = assert!(COPY_BUF_SIZE + SSH_FRAMING_ALLOWANCE <= 32 * 1024);

/// [`tokio::io::copy_bidirectional`] with [`COPY_BUF_SIZE`] buffers: the copy to use at every
/// tunnel site.
pub async fn copy_both<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    tokio::io::copy_bidirectional_with_sizes(a, b, COPY_BUF_SIZE, COPY_BUF_SIZE).await
}

/// One-way copy from `reader` to `writer` until `reader`'s EOF (Go's `io.Copy`), sized like
/// [`copy_both`], for the copies that are not a socket pair (stdio, discarded bodies).
pub async fn copy_one_way<R, W>(reader: &mut R, writer: &mut W) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut reader = tokio::io::BufReader::with_capacity(COPY_BUF_SIZE, reader);
    tokio::io::copy_buf(&mut reader, writer).await
}

/// Copy both ways until either side finishes (Go's `cio.Pipe`), returning the bytes sent
/// (`a` to `b`) and received (`b` to `a`). The bytes are counted as they are written, so a
/// failed copy still reports what it moved, as Go's `io.Copy` does.
pub async fn pipe<A, B>(a: &mut A, b: &mut B) -> (u64, u64)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    pipe_traffic(b, a, None).await
}

/// A stream that counts the bytes written into it, so a copy that fails still says what it
/// moved (Go's `io.Copy` count).
pub struct Counted<'a, T: ?Sized> {
    inner: &'a mut T,
    written: u64,
    /// A shared counter each write is added to as well.
    total: Option<&'a AtomicU64>,
}

impl<'a, T: ?Sized> Counted<'a, T> {
    /// Wraps `inner` with nothing written yet.
    pub fn new(inner: &'a mut T) -> Self {
        Counted::adding_to(inner, None)
    }

    /// Wraps `inner`, adding each write to `total` too, when there is one.
    fn adding_to(inner: &'a mut T, total: Option<&'a AtomicU64>) -> Self {
        Counted {
            inner,
            written: 0,
            total,
        }
    }

    /// The bytes written through this wrapper so far.
    pub fn written(&self) -> u64 {
        self.written
    }
}

impl<T: tokio::io::AsyncRead + Unpin + ?Sized> tokio::io::AsyncRead for Counted<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin + ?Sized> tokio::io::AsyncWrite for Counted<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = written {
            self.written += n as u64;
            if let Some(total) = self.total {
                total.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Why [`pipe_remote`] had no channel to pipe through.
#[derive(Debug)]
pub enum Unopened {
    /// There was no SSH session to open it on (Go: `No remote connection`).
    NoTunnel,
    /// The peer refused the channel; the text Go logs after `Stream error: `.
    Refused(String),
}

/// Go's `Proxy.pipeRemote` (`share/tunnel/tunnel_in_proxy.go:158-183`) for one connection a
/// listening proxy accepted: `Open`, then the channel `open` yields, piped both ways (`local`
/// first, so "sent" is what `local` sent into the tunnel), then `Close (sent X received Y)`.
/// The connection counts on `traffic`, if given, once its channel is open.
/// `debug` and `info` print a line at that level under the connection's logger (`conn#N`).
pub async fn pipe_remote<L, S>(
    mut local: L,
    open: impl std::future::Future<Output = Result<S, Unopened>>,
    traffic: Option<&Traffic>,
    debug: impl Fn(&str),
    info: impl Fn(&str),
) where
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let piped = |mut remote: S| async move { pipe_traffic(&mut remote, &mut local, traffic).await };
    pipe_remote_with(open, piped, debug, info).await;
}

/// [`pipe_remote`] with the pipe step given: `pipe` relays the opened channel and returns the
/// bytes (sent, received), for a local side that is not one stream (a stdio pass).
pub async fn pipe_remote_with<S, P, F>(
    open: impl std::future::Future<Output = Result<S, Unopened>>,
    pipe: P,
    debug: impl Fn(&str),
    info: impl Fn(&str),
) where
    P: FnOnce(S) -> F,
    F: std::future::Future<Output = (u64, u64)>,
{
    debug("Open");
    let remote = match open.await {
        Ok(remote) => remote,
        Err(Unopened::NoTunnel) => return debug("No remote connection"),
        Err(Unopened::Refused(text)) => return info(&format!("Stream error: {text}")),
    };
    let (sent, received) = pipe(remote).await;
    debug(&format!(
        "Close (sent {} received {})",
        size_str(sent),
        size_str(received)
    ));
}

/// Pipe one tunnelled connection (`a` is the tunnel side, `b` the target or local side) and
/// report Go's `tun: conn#N` lines through `log`: `Open [a/b]`, `sent X received Y`, `Close [a/b]`
/// (`tunnel_out_ssh.go:93-119`).
/// The connection also counts on `traffic`, if given.
pub async fn counted_pipe<A, B>(
    conns: &ConnCount,
    a: &mut A,
    b: &mut B,
    traffic: Option<&Traffic>,
    log: impl Fn(String),
) where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let n = conns.new_conn();
    conns.open();
    log(format!("conn#{n}: Open {conns}"));
    // Go's line names the bytes written into `b` "sent".
    let (received, sent) = pipe_traffic(a, b, traffic).await;
    log(format!(
        "conn#{n}: sent {} received {}",
        size_str(sent),
        size_str(received)
    ));
    conns.close();
    log(format!("conn#{n}: Close {conns}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    #[tokio::test]
    async fn counted_pipe_logs_open_traffic_and_close() {
        let conns = ConnCount::new();
        let (mut tunnel, mut far) = tokio::io::duplex(64);
        let (mut target, mut near) = tokio::io::duplex(64);
        far.write_all(b"hello").await.unwrap();
        far.shutdown().await.unwrap();
        let echo = tokio::spawn(async move {
            let mut buf = Vec::new();
            near.read_to_end(&mut buf).await.unwrap();
            near.write_all(&buf).await.unwrap();
            near.shutdown().await.unwrap();
        });
        let lines = Mutex::new(Vec::new());
        counted_pipe(&conns, &mut tunnel, &mut target, None, |l| {
            lines.lock().unwrap().push(l)
        })
        .await;
        echo.await.unwrap();
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "conn#1: Open [1/1]",
                "conn#1: sent 5B received 5B",
                "conn#1: Close [0/1]"
            ]
        );
    }

    /// The lines [`pipe_remote`] printed, as `(level, line)`.
    type Lines = Mutex<Vec<(&'static str, String)>>;

    async fn run_pipe_remote<S>(
        local: tokio::io::DuplexStream,
        open: Result<S, Unopened>,
    ) -> Vec<(&'static str, String)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let lines = Lines::default();
        pipe_remote(
            local,
            std::future::ready(open),
            None,
            |l| lines.lock().unwrap().push(("debug", l.to_owned())),
            |l| lines.lock().unwrap().push(("info", l.to_owned())),
        )
        .await;
        lines.into_inner().unwrap()
    }

    /// Go's order: the accepted side's bytes into the tunnel are "sent".
    #[tokio::test]
    async fn pipe_remote_logs_open_and_close_with_the_local_side_sending() {
        let (local, mut user) = tokio::io::duplex(1024);
        let (remote, mut target) = tokio::io::duplex(1024);
        let user = tokio::spawn(async move {
            user.write_all(b"ping").await.unwrap();
            user.shutdown().await.unwrap();
            let mut answer = Vec::new();
            user.read_to_end(&mut answer).await.unwrap();
            answer.len()
        });
        let target = tokio::spawn(async move {
            let mut request = Vec::new();
            target.read_to_end(&mut request).await.unwrap();
            target.write_all(&[0; 100]).await.unwrap();
            target.shutdown().await.unwrap();
        });
        let lines = run_pipe_remote(local, Ok(remote)).await;
        target.await.unwrap();
        assert_eq!(user.await.unwrap(), 100);
        assert_eq!(
            lines,
            [
                ("debug", "Open".to_owned()),
                ("debug", "Close (sent 4B received 100B)".to_owned())
            ]
        );
    }

    #[tokio::test]
    async fn pipe_remote_logs_a_refused_channel_as_a_stream_error() {
        let (local, _user) = tokio::io::duplex(64);
        let refused = Err::<tokio::io::DuplexStream, _>(Unopened::Refused("ssh: rejected".into()));
        assert_eq!(
            run_pipe_remote(local, refused).await,
            [
                ("debug", "Open".to_owned()),
                ("info", "Stream error: ssh: rejected".to_owned())
            ]
        );
    }

    #[tokio::test]
    async fn pipe_remote_logs_a_missing_tunnel() {
        let (local, _user) = tokio::io::duplex(64);
        let missing = Err::<tokio::io::DuplexStream, _>(Unopened::NoTunnel);
        assert_eq!(
            run_pipe_remote(local, missing).await,
            [
                ("debug", "Open".to_owned()),
                ("debug", "No remote connection".to_owned())
            ]
        );
    }

    /// Records the size of every `poll_write`; reads as an empty stream.
    struct WriteSizes(Arc<Mutex<Vec<usize>>>);

    impl WriteSizes {
        /// A recorder and the shared list of the write sizes it sees.
        fn recorder() -> (WriteSizes, Arc<Mutex<Vec<usize>>>) {
            let sizes = Arc::new(Mutex::new(Vec::new()));
            (WriteSizes(sizes.clone()), sizes)
        }
    }

    impl AsyncRead for WriteSizes {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WriteSizes {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A read that fails like a peer's reset.
    struct ResetRead;

    impl AsyncRead for ResetRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }

    /// A stream that yields `data` and then fails to read; its writes are discarded.
    fn resets_after(data: &'static [u8]) -> impl AsyncRead + AsyncWrite + Unpin {
        tokio::io::join(data.chain(ResetRead), tokio::io::sink())
    }

    /// A stream with nothing to read; its writes are discarded.
    fn quiet() -> impl AsyncRead + AsyncWrite + Unpin {
        tokio::io::join(tokio::io::empty(), tokio::io::sink())
    }

    /// Go's `cio.Pipe` keeps each direction's `io.Copy` count when the copy fails.
    #[tokio::test]
    async fn pipe_counts_what_a_failed_copy_moved() {
        assert_eq!(
            pipe(&mut resets_after(b"hello"), &mut quiet()).await,
            (5, 0)
        );
        assert_eq!(pipe(&mut quiet(), &mut resets_after(b"abc")).await, (0, 3));
    }

    /// A copy chunk is read at most `COPY_BUF_SIZE` at a time and written as one write.
    #[tokio::test]
    async fn pipe_forwards_a_full_buffer_as_one_write() {
        let (mut backend, mut feed) = tokio::io::duplex(64 * 1024);
        feed.write_all(&vec![1u8; COPY_BUF_SIZE]).await.unwrap();
        feed.shutdown().await.unwrap();
        let (mut writer, sizes) = WriteSizes::recorder();
        pipe(&mut backend, &mut writer).await;
        assert_eq!(*sizes.lock().unwrap(), [COPY_BUF_SIZE]);
    }

    /// The one-way copy reads and writes a chunk the same size as the tunnel copies do.
    #[tokio::test]
    async fn copy_one_way_forwards_a_full_buffer_as_one_write() {
        let data = vec![1u8; COPY_BUF_SIZE];
        let (mut writer, sizes) = WriteSizes::recorder();
        let copied = copy_one_way(&mut &data[..], &mut writer).await.unwrap();
        assert_eq!(copied, COPY_BUF_SIZE as u64);
        assert_eq!(*sizes.lock().unwrap(), [COPY_BUF_SIZE]);
    }

    #[test]
    fn size_str_matches_sizestr() {
        let cases = [
            (0, "0B"),
            (28, "28B"),
            (999, "999B"),
            (1000, "1KB"),
            (1234, "1.23KB"),
            (1500, "1.5KB"),
            (12_345, "12.3KB"),
            (999_999, "1MB"),
            (2_500_000, "2.5MB"),
            (3_000_000_000, "3GB"),
        ];
        for (n, want) in cases {
            assert_eq!(size_str(n), want, "{n}");
        }
    }

    #[test]
    fn conn_count_prints_open_over_total() {
        let c = ConnCount::default();
        assert_eq!(c.to_string(), "[0/0]");
        assert_eq!(c.new_conn(), 1);
        c.open();
        assert_eq!(c.new_conn(), 2);
        c.open();
        assert_eq!(c.to_string(), "[2/2]");
        c.close();
        assert_eq!(c.to_string(), "[1/2]");
    }
}
