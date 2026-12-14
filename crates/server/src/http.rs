//! The server's front door (`server/server_handler.go:19-53`): reads one request head and
//! decides between a chisel WebSocket, the `--backend` reverse proxy, and chisel's own routes.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use chisel_core::BUILD_VERSION;
use chisel_tunnel::{PROTOCOL_VERSION, Prefixed};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::log::info;
use chisel_core::log::Logger;

/// A parsed request head. Only the parts routing needs.
pub struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Head {
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut Prefixed<S>) -> Result<Head, String> {
        let raw = stream
            .read_head(chisel_tunnel::MAX_HEAD)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Head::parse(&raw))
    }

    /// Parses a request head as read by [`Prefixed::read_head`] (up to the blank line).
    fn parse(raw: &[u8]) -> Head {
        let text = String::from_utf8_lossy(raw).into_owned();
        let mut lines = text.split("\r\n");
        let mut request_line = lines.next().unwrap_or("").split_whitespace();
        let method = request_line.next().unwrap_or("").to_owned();
        let target = request_line.next().unwrap_or("").to_owned();
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        Head {
            method,
            target,
            headers,
        }
    }

    /// First value of header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn path(&self) -> &str {
        self.target.split(['?', '#']).next().unwrap_or("")
    }

    /// True if any header called `name` lists `token` (comma separated, case-insensitive),
    /// like gorilla's `tokenListContainsValue`.
    fn has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    }

    /// Decides what this request is (`server_handler.go:19-31`). Upgrades with another
    /// subprotocol are logged and treated as plain HTTP.
    pub fn route(&self, log: &Logger) -> Route {
        let upgrade = self.header("Upgrade").unwrap_or("");
        if !upgrade.eq_ignore_ascii_case("websocket") {
            return Route::Plain;
        }
        let protocol = self.header("Sec-WebSocket-Protocol").unwrap_or("");
        if protocol != PROTOCOL_VERSION {
            info!(
                log,
                "ignored client connection using protocol '{protocol}', expected '{PROTOCOL_VERSION}'"
            );
            return Route::Plain;
        }
        match self.handshake_error() {
            Some(rejection) => Route::Rejected(rejection),
            None => Route::Chisel(self.header("Sec-WebSocket-Key").unwrap_or("").to_owned()),
        }
    }

    /// gorilla/websocket `Upgrader.Upgrade` checks (`server.go:128-160`) that apply here:
    /// the failing status and its reason phrase.
    fn handshake_error(&self) -> Option<(u16, &'static str)> {
        let bad = (400, "Bad Request");
        if !self.has_token("Connection", "upgrade") || !self.has_token("Upgrade", "websocket") {
            return Some(bad);
        }
        if self.method != "GET" {
            return Some((405, "Method Not Allowed"));
        }
        if !self.has_token("Sec-WebSocket-Version", "13") {
            return Some(bad);
        }
        if !is_valid_challenge_key(self.header("Sec-WebSocket-Key").unwrap_or("")) {
            return Some(bad);
        }
        None
    }
}

/// Where a request goes.
pub enum Route {
    /// A chisel tunnel; carries the client's `Sec-WebSocket-Key`.
    Chisel(String),
    /// A bad chisel upgrade, answered with this status and reason phrase.
    Rejected((u16, &'static str)),
    /// Anything else: backend, `/health`, `/version` or 404.
    Plain,
}

/// A `Sec-WebSocket-Key` is the base64 of 16 bytes (`gorilla util.go:286`).
fn is_valid_challenge_key(key: &str) -> bool {
    let data = key.strip_suffix("==").unwrap_or("");
    key.len() == 24
        && data.len() == 22
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Answers a rejected upgrade the way gorilla does: `Sec-Websocket-Version: 13` and the
/// status text as the body (`server.go:82-83`).
pub async fn reject<S: AsyncWrite + Unpin>(
    stream: &mut S,
    (status, reason): (u16, &str),
    request: Option<&RequestLog>,
) -> Result<(), String> {
    let body = format!("{reason}\n");
    let resp = text_response(
        &format!("{status} {reason}"),
        "Sec-Websocket-Version: 13\r\n",
        &body,
    );
    respond(stream, resp.as_bytes(), (status, body.len()), request).await?;
    stream.shutdown().await.map_err(|e| e.to_string())
}

/// Writes `resp`, a complete response the server answers itself, then records its status
/// and body length in the request log (`answer` is `(status, body length)`).
async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &[u8],
    (status, body_len): (u16, usize),
    request: Option<&RequestLog>,
) -> Result<(), String> {
    stream.write_all(resp).await.map_err(|e| e.to_string())?;
    if let Some(request) = request {
        request.finish(status, body_len as u64);
    }
    Ok(())
}

/// A complete `text/plain` response that closes the connection, the shape of everything
/// the server answers itself; `extra` is any further header lines, each ending in CRLF.
fn text_response(status: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// `--backend` target: where plain HTTP requests are proxied to.
#[derive(Clone)]
pub struct Backend {
    /// The URL's host as written: what `Host:` is rewritten to.
    host: String,
    /// `host:port` to dial (the scheme's default port when none was given).
    addr: String,
    /// For `https://` backends: the TLS client and the name to verify.
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl Backend {
    /// Mirrors `server.go:121-134`: the URL needs a host.
    pub fn parse(url: &str) -> Result<Backend, String> {
        let (scheme, rest) = url.split_once("://").unwrap_or(("", ""));
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() {
            return Err(format!("server: Missing protocol ({url})"));
        }
        let https = scheme.eq_ignore_ascii_case("https");
        let has_port = host.rsplit_once(':').is_some_and(|(h, p)| {
            !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !h.ends_with(':')
        });
        let addr = match (has_port, https) {
            (true, _) => host.to_owned(),
            (false, true) => format!("{host}:443"),
            (false, false) => format!("{host}:80"),
        };
        let tls = https.then(|| tls_for(&addr)).transpose()?;
        Ok(Backend {
            host: host.to_owned(),
            addr,
            tls,
        })
    }
}

/// A TLS client trusting the system roots (Go's default transport), verifying the backend's
/// host name.
fn tls_for(addr: &str) -> Result<(TlsConnector, ServerName<'static>), String> {
    let config = ClientConfig::builder()
        .with_root_certificates(chisel_core::tls::system_roots())
        .with_no_client_auth();
    let name = addr
        .rsplit_once(':')
        .map_or(addr, |(h, _)| h)
        .trim_matches(['[', ']']);
    let name = ServerName::try_from(name.to_owned())
        .map_err(|e| format!("server: invalid backend host ({addr}): {e}"))?;
    Ok((TlsConnector::from(Arc::new(config)), name))
}

/// Answers a non-chisel request: the backend if configured, else `/health`, `/version`, 404.
pub async fn serve_plain<S>(
    stream: S,
    head: Head,
    backend: Option<&Backend>,
    peer: Option<IpAddr>,
    request: Option<&RequestLog>,
    log: &Logger,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(backend) = backend {
        return proxy(stream, &head, backend, peer, request, log).await;
    }
    let answer = match head.path() {
        "/health" => (200, "200 OK", "OK\n"),
        "/version" => (200, "200 OK", BUILD_VERSION),
        _ => NOT_FOUND,
    };
    answer_plain(stream, &head, answer, request).await
}

/// The answer to a path the server does not serve.
const NOT_FOUND: (u16, &str, &str) = (404, "404 Not Found", "Not found");

/// Answers every plain request with 404: the node's own admin listener (0015 §2) serves no
/// health check, version or decoy, so it tells a scanner nothing.
pub async fn not_found<S>(
    stream: S,
    head: &Head,
    request: Option<&RequestLog>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    answer_plain(stream, head, NOT_FOUND, request).await
}

/// Writes a plain answer the server makes itself, `(code, status line, body)`, reads off the
/// request's body and closes.
async fn answer_plain<S>(
    mut stream: S,
    head: &Head,
    (code, status, body): (u16, &str, &str),
    request: Option<&RequestLog>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let resp = text_response(status, "", body);
    respond(&mut stream, resp.as_bytes(), (code, body.len()), request).await?;
    discard_body(&mut stream, head).await;
    stream.shutdown().await.map_err(|e| e.to_string())
}

/// Like Go's `net/http`, which reads the rest of a request body the handler left unread
/// (up to 256 KiB) before it finishes the request: a client that stalls mid-body keeps the
/// request in flight, which is what the shutdown drain waits for.
async fn discard_body<S: AsyncRead + Unpin>(stream: &mut S, head: &Head) {
    const MAX_DISCARD: u64 = 256 << 10;
    let len = head
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        .min(MAX_DISCARD);
    let _ = chisel_tunnel::stats::copy_one_way(&mut stream.take(len), &mut tokio::io::sink()).await;
}

/// Forwards the request with `Host` rewritten to the backend's (`server.go:132-136`), then
/// pipes bytes both ways until either side closes.
async fn proxy<S>(
    mut stream: S,
    head: &Head,
    backend: &Backend,
    peer: Option<IpAddr>,
    request: Option<&RequestLog>,
    log: &Logger,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tcp = match chisel_tunnel::tcp::connect(&backend.addr).await {
        Ok(tcp) => tcp,
        Err(e) => {
            let err = chisel_tunnel::tcp::dial_error_text(&backend.addr, &e);
            return bad_gateway(&mut stream, &err, request, log).await;
        }
    };
    let ends = (tcp.local_addr(), tcp.peer_addr());
    let upgrading = head.header("Upgrade").is_some();
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        head.method, head.target, backend.host
    );
    for (name, value) in &head.headers {
        let skip = name.eq_ignore_ascii_case("host")
            || (!upgrading && name.eq_ignore_ascii_case("connection"));
        if !skip {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if let Some(ip) = peer {
        req.push_str(&format!("X-Forwarded-For: {ip}\r\n"));
    }
    if !upgrading {
        req.push_str("Connection: close\r\n");
    }
    req.push_str("\r\n");
    let (piped, answer, hangup) = match &backend.tls {
        Some((connector, name)) => match connector.connect(name.clone(), tcp).await {
            Ok(upstream) => relay(&mut stream, upstream, &req).await,
            Err(e) => return bad_gateway(&mut stream, &e.to_string(), request, log).await,
        },
        None => relay(&mut stream, tcp, &req).await,
    };
    if let Some(e) = hangup {
        return bad_gateway(&mut stream, &hangup_text(&e, ends), request, log).await;
    }
    if let (Some(request), Some((code, size))) = (request, answer) {
        request.finish(code, size);
    }
    piped
}

/// Go's transport error for a backend that hung up on the connection between `ends`
/// (local, peer) before its response head was complete. Before any byte: `EOF` for a
/// clean close, else the read error. Part way through the head, Go's line reader takes
/// a reset with the partial line and then sees EOF, so either way the head was cut short.
fn hangup_text(hangup: &Hangup, ends: (io::Result<SocketAddr>, io::Result<SocketAddr>)) -> String {
    let err = match hangup {
        Hangup::MidHead => {
            return "net/http: HTTP/1.x transport connection broken: unexpected EOF".to_owned();
        }
        Hangup::BeforeAnswer(err) => err,
    };
    match (err.kind(), ends) {
        (io::ErrorKind::UnexpectedEof, _) => "EOF".to_owned(),
        (_, (Ok(local), Ok(peer))) => chisel_tunnel::tcp::read_error_text(local, peer, err),
        _ => err.to_string(),
    }
}

/// What Go's `httputil.ReverseProxy` does when the backend fails (`defaultErrorHandler`):
/// logs `http: proxy error: <err>` on the standard logger, then answers `502 Bad Gateway`
/// with no body, which the request log records as a 502 with no size.
async fn bad_gateway<S: AsyncWrite + Unpin>(
    stream: &mut S,
    err: &str,
    request: Option<&RequestLog>,
    log: &Logger,
) -> Result<(), String> {
    log.unprefixed(format_args!("http: proxy error: {err}"));
    let resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    respond(stream, resp, (502, 0), request).await?;
    stream.shutdown().await.map_err(|e| e.to_string())
}

/// Sends `req` upstream, then copies both ways until either side closes. Also returns the
/// backend's status and body size for the request log, once its response head went by, and
/// how the backend hung up if it did so before its head was complete (nothing has then
/// reached the client, which is still open for a 502).
async fn relay<C, U>(
    client: &mut C,
    upstream: U,
    req: &str,
) -> (Result<(), String>, Option<(u16, u64)>, Option<Hangup>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = Metered::new(upstream);
    let piped = match upstream.write_all(req.as_bytes()).await {
        Ok(()) => chisel_tunnel::stats::copy_both(client, &mut upstream)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let answer = upstream.answer();
    (piped, answer, upstream.hangup)
}

/// One line of Go's request log: with `-v` the server wraps its handler in
/// jpillora/requestlog with `TrustProxy` (`server/server.go:175-179`), which prints on stdout,
/// once a request is answered,
/// `<2006/01/02 15:04:05.000> <METHOD> <path> <code> <duration>[ <size>][ (<ip>)]`.
pub struct RequestLog {
    log: Logger,
    start: Instant,
    stamp: String,
    method: String,
    path: String,
    ip: String,
}

impl RequestLog {
    /// Starts the clock for the request `head` from `peer`, to be logged through `log`.
    pub fn start(head: &Head, peer: Option<IpAddr>, log: Logger) -> Self {
        RequestLog {
            log,
            start: Instant::now(),
            stamp: crate::stamp::request(&jiff::ZonedDateTime::now()),
            method: head.method.clone(),
            path: head.path().to_owned(),
            ip: client_ip(head, peer),
        }
    }

    /// Logs the line for an answer with status `code` and a body of `size` bytes.
    pub fn finish(&self, code: u16, size: u64) {
        self.log
            .request(&self.line(code, size, self.start.elapsed()));
    }

    fn line(&self, code: u16, size: u64, took: Duration) -> String {
        let mut line = format!(
            "{} {} {} {code} {}",
            self.stamp,
            self.method,
            self.path,
            whole_duration(took)
        );
        // sizestr, and only for a non-empty body.
        if size > 0 {
            line.push(' ');
            line.push_str(&chisel_core::signal::size_string(size));
        }
        if !self.ip.is_empty() {
            line.push_str(&format!(" ({})", self.ip));
        }
        line
    }
}

/// requestlog's `fmtDuration`: Go's `Duration.String` with every fraction cut off
/// (`2.5µs` -> `2µs`, `1m5.2s` -> `1m5s`).
fn whole_duration(d: Duration) -> String {
    let full = chisel_core::duration::format_duration(d);
    let mut out = String::with_capacity(full.len());
    let mut chars = full.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '.' && chars.peek().is_some_and(char::is_ascii_digit) {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The client IP the request log shows: tomasen/realip's `FromRequest` (the first public
/// address in `X-Forwarded-For`, else `X-Real-Ip`, else the peer), blank for localhost.
fn client_ip(head: &Head, peer: Option<IpAddr>) -> String {
    let real = head.header("X-Real-Ip").unwrap_or("");
    let forwarded = head.header("X-Forwarded-For").unwrap_or("");
    let ip = if real.is_empty() && forwarded.is_empty() {
        peer.map(|p| p.to_string()).unwrap_or_default()
    } else {
        forwarded
            .split(',')
            .map(str::trim)
            .find(|a| a.parse::<IpAddr>().is_ok_and(|ip| !is_private(ip)))
            .unwrap_or(real)
            .to_owned()
    };
    if ip == "127.0.0.1" || ip == "::1" {
        String::new()
    } else {
        ip
    }
}

/// realip's private blocks: loopback, RFC 1918, link-local, and IPv6 unique-local.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
    }
}

/// The backend's side of a proxied request, read as it passes: the response head is held
/// back until it is complete, as Go's transport reads it whole before the proxy answers,
/// then the status code is taken from it and the body bytes after it are counted (what
/// Go's `ResponseWriter` counts).
struct Metered<U> {
    inner: U,
    /// The response head so far, until it is released; then the bytes of it, and any after
    /// it, not yet read out.
    held: Vec<u8>,
    /// Whether the head is complete (or past `MAX_HEAD`, relayed unparsed) and goes out.
    released: bool,
    code: Option<u16>,
    body: u64,
    /// How the backend hung up before its response head was complete.
    hangup: Option<Hangup>,
}

/// A backend that hung up before its response head was complete, which Go's
/// `httputil.ReverseProxy` answers with a 502.
#[derive(Debug)]
enum Hangup {
    /// Before sending a byte: the read error, or `UnexpectedEof` for a clean close.
    BeforeAnswer(io::Error),
    /// Part way through the head.
    MidHead,
}

impl<U> Metered<U> {
    fn new(inner: U) -> Self {
        Metered {
            inner,
            held: Vec::new(),
            released: false,
            code: None,
            body: 0,
            hangup: None,
        }
    }

    /// The status and body size, once a response head went by. A `101` upgrade has no
    /// body: Go's proxy hijacks the connection after it.
    fn answer(&self) -> Option<(u16, u64)> {
        self.code
            .map(|code| (code, if code == 101 { 0 } else { self.body }))
    }

    /// Keeps how the backend hung up, `err`, before its head was complete, and hands the
    /// copy an error of the same kind.
    fn hang_up(&mut self, err: io::Error) -> io::Error {
        let kind = err.kind();
        self.hangup = Some(if self.held.is_empty() {
            Hangup::BeforeAnswer(err)
        } else {
            Hangup::MidHead
        });
        kind.into()
    }

    /// Takes `bytes` from the backend: into the held head until it is complete, then into
    /// the body count.
    fn observe(&mut self, bytes: &[u8]) {
        if self.released {
            self.body += bytes.len() as u64;
            return;
        }
        // Only the tail can complete the "\r\n\r\n" the earlier bytes did not.
        let from = self.held.len().saturating_sub(3);
        self.held.extend_from_slice(bytes);
        if let Some(at) = self.held[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = from + at;
            let status = String::from_utf8_lossy(&self.held[..end]);
            self.code = status
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse().ok());
            self.body = (self.held.len() - end - 4) as u64;
            self.released = true;
        } else if self.held.len() >= chisel_tunnel::MAX_HEAD {
            self.released = true;
        }
    }
}

impl<U: AsyncRead + Unpin> AsyncRead for Metered<U> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.released {
            let mut chunk = [0u8; 8192];
            let mut fresh = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut fresh) {
                Poll::Ready(Ok(())) if !fresh.filled().is_empty() => self.observe(fresh.filled()),
                // A hang-up before the head is complete is an error, not an EOF, so the
                // copy stops without shutting the client's side: Go answers it with a 502.
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(Err(self.hang_up(io::ErrorKind::UnexpectedEof.into())));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(self.hang_up(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.held.is_empty() {
            let n = self.held.len().min(buf.remaining());
            buf.put_slice(&self.held[..n]);
            self.held.drain(..n);
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.body += (buf.filled().len() - before) as u64;
        polled
    }
}

impl<U: AsyncWrite + Unpin> AsyncWrite for Metered<U> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The head reader and parser over `data`, handed out `chunk` bytes per read, for `fuzz/`
/// (feature `fuzzing`): the length of the head and every byte read after it.
#[cfg(feature = "fuzzing")]
pub async fn fuzz_read_head(data: &[u8], chunk: usize) -> Result<(usize, Vec<u8>), String> {
    let mut stream = Prefixed::new(Chunks {
        data,
        chunk: chunk.max(1),
    });
    let raw = stream
        .read_head(chisel_tunnel::MAX_HEAD)
        .await
        .map_err(|e| e.to_string())?;
    let head = Head::parse(&raw);
    // Routing may log (an upgrade with another subprotocol); a discarding sink keeps it quiet.
    let quiet = Logger::new(
        "server",
        false,
        Some(chisel_core::log::LogSink::new(|_| {})),
    );
    let _ = head.route(&quiet);
    let mut rest = Vec::new();
    stream
        .read_to_end(&mut rest)
        .await
        .map_err(|e| e.to_string())?;
    Ok((raw.len(), rest))
}

/// A byte slice read at most `chunk` bytes at a time.
#[cfg(feature = "fuzzing")]
struct Chunks<'a> {
    data: &'a [u8],
    chunk: usize,
}

#[cfg(feature = "fuzzing")]
impl AsyncRead for Chunks<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.chunk.min(buf.remaining()).min(self.data.len());
        let (now, later) = self.data.split_at(n);
        buf.put_slice(now);
        self.data = later;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client socket that hands out `data` at most `chunk` bytes per read and counts reads.
    struct Socket {
        data: Vec<u8>,
        pos: usize,
        chunk: usize,
        reads: usize,
    }

    impl Socket {
        fn new(data: Vec<u8>, chunk: usize) -> Prefixed<Socket> {
            Prefixed::new(Socket {
                data,
                pos: 0,
                chunk,
                reads: 0,
            })
        }
    }

    impl AsyncRead for Socket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads += 1;
            let n = buf
                .remaining()
                .min(self.chunk)
                .min(self.data.len() - self.pos);
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    const UPGRADE: &str = "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n";
    /// A websocket frame the client sent right behind its head.
    const FRAME: &[u8] = b"\x82\x05hello";

    async fn rest<S: AsyncRead + Unpin>(stream: &mut Prefixed<S>) -> Vec<u8> {
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        rest
    }

    fn head(text: &str) -> Head {
        let mut stream = Prefixed::new(text.as_bytes());
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(Head::read(&mut stream))
            .unwrap()
    }

    /// requestlog's `fmtDuration` cuts every fraction off Go's `Duration.String`.
    #[test]
    fn request_log_durations_have_no_fraction() {
        let cases = [
            (Duration::ZERO, "0s"),
            (Duration::from_nanos(750), "750ns"),
            (Duration::from_nanos(2_500), "2µs"),
            (Duration::from_micros(26_400), "26ms"),
            (Duration::from_millis(1_500), "1s"),
            (Duration::from_millis(65_200), "1m5s"),
            (Duration::from_secs(3_725), "1h2m5s"),
        ];
        for (d, want) in cases {
            assert_eq!(whole_duration(d), want, "{d:?}");
        }
    }

    /// realip: the first public address in `X-Forwarded-For`, else `X-Real-Ip`, else the
    /// peer; requestlog then hides localhost.
    #[test]
    fn request_log_client_ip_follows_realip() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let ip = |headers: &str, peer| {
            client_ip(&head(&format!("GET / HTTP/1.1\r\n{headers}\r\n")), peer)
        };
        assert_eq!(ip("", Some(peer)), "192.0.2.1");
        assert_eq!(ip("", Some("127.0.0.1".parse().unwrap())), "");
        assert_eq!(ip("", Some("::1".parse().unwrap())), "");
        assert_eq!(
            ip(
                "X-Forwarded-For: 10.0.0.1, 172.16.0.1, 192.168.1.1, 203.0.113.7\r\n",
                None
            ),
            "203.0.113.7"
        );
        assert_eq!(
            ip("X-Forwarded-For: fd00::1, 2001:db8::5\r\n", None),
            "2001:db8::5"
        );
        assert_eq!(ip("X-Forwarded-For: fe80::1, 169.254.0.1\r\n", None), "");
        assert_eq!(
            ip(
                "X-Forwarded-For: 10.0.0.1\r\nX-Real-Ip: 198.51.100.9\r\n",
                Some(peer)
            ),
            "198.51.100.9"
        );
        assert_eq!(ip("X-Real-Ip: 127.0.0.1\r\n", Some(peer)), "");
    }

    /// The line: timestamp, method, path without query, code, duration, size only for a
    /// non-empty body, IP only when known.
    #[test]
    fn request_log_line_shape() {
        let log = RequestLog::start(
            &head("POST /x?y=1 HTTP/1.1\r\n\r\n"),
            None,
            crate::log::stderr(),
        );
        let line = log.line(404, 1_500, Duration::from_micros(42));
        let (stamp, rest) = line.split_at(23);
        // `2006/01/02 15:04:05.000`, as requestlog prints it (crs-96ql keeps it byte for byte).
        assert_eq!(stamp.len(), "2006/01/02 15:04:05.000".len());
        for (i, b) in stamp.bytes().enumerate() {
            match i {
                4 | 7 => assert_eq!(b, b'/', "{stamp}"),
                10 => assert_eq!(b, b' ', "{stamp}"),
                13 | 16 => assert_eq!(b, b':', "{stamp}"),
                19 => assert_eq!(b, b'.', "{stamp}"),
                _ => assert!(b.is_ascii_digit(), "{stamp}"),
            }
        }
        assert_eq!(rest, " POST /x 404 42µs 1.5KB");
        let log = RequestLog::start(
            &head("GET / HTTP/1.1\r\nX-Real-Ip: 198.51.100.9\r\n\r\n"),
            None,
            crate::log::stderr(),
        );
        assert!(
            log.line(200, 0, Duration::from_secs(1))
                .ends_with(" GET / 200 1s (198.51.100.9)")
        );
    }

    /// The backend's status and body size are read off its byte stream, however it is cut.
    #[test]
    fn metered_backend_reads_status_and_body_size() {
        let mut m = Metered::new(());
        for chunk in [
            &b"HTTP/1.1 404 Not"[..],
            b" Found\r\nContent-Length: 19\r",
            b"\n\r\n404 page",
            b" not found\n",
        ] {
            m.observe(chunk);
        }
        assert_eq!(m.answer(), Some((404, 19)));

        let mut m = Metered::new(());
        assert_eq!(m.answer(), None, "no response head yet");
        m.observe(b"HTTP/1.1 101 Switching Protocols\r\n\r\n\x82\x05hello");
        assert_eq!(m.answer(), Some((101, 0)), "an upgrade has no body");
    }

    /// Reads `metered` to its end, or to the error that stops it.
    async fn read_all<U: AsyncRead + Unpin>(metered: &mut Metered<U>) -> (Vec<u8>, io::Result<()>) {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match metered.read(&mut buf).await {
                Ok(0) => return (out, Ok(())),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => return (out, Err(e)),
            }
        }
    }

    /// A head that trickles in is held back only until it is complete: it goes out then,
    /// whole, without waiting for a body that has not come yet.
    #[tokio::test]
    async fn metered_backend_releases_a_slow_head_once_complete() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let (mut backend, proxy) = tokio::io::duplex(1024);
        let mut m = Metered::new(proxy);
        for piece in head.chunks(3) {
            backend.write_all(piece).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut got = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), m.read(&mut got))
            .await
            .expect("the complete head is released before any body")
            .unwrap();
        assert_eq!(&got[..n], head);
        backend.write_all(b"hello").await.unwrap();
        drop(backend);
        let (body, end) = read_all(&mut m).await;
        assert_eq!((body.as_slice(), end.ok()), (&b"hello"[..], Some(())));
        assert_eq!(m.answer(), Some((200, 5)));
    }

    /// A head close to `MAX_HEAD`, arriving in small pieces, is relayed byte for byte, and
    /// so is one over it (unparsed, as before heads were held back).
    #[tokio::test]
    async fn metered_backend_relays_large_heads_whole() {
        for (filler, code) in [
            (chisel_tunnel::MAX_HEAD - 100, Some(200)),
            (chisel_tunnel::MAX_HEAD, None),
        ] {
            let stream = [
                b"HTTP/1.1 200 OK\r\nX-Big: ".as_slice(),
                &vec![b'a'; filler],
                b"\r\n\r\nbody",
            ]
            .concat();
            let (mut backend, proxy) = tokio::io::duplex(64);
            let mut m = Metered::new(proxy);
            let sent = stream.clone();
            let writer = tokio::spawn(async move { backend.write_all(&sent).await });
            let (got, end) = read_all(&mut m).await;
            writer.await.unwrap().unwrap();
            assert!(end.is_ok() && got == stream, "{filler}-byte header");
            assert_eq!(m.answer().map(|(c, _)| c), code, "{filler}-byte header");
            assert!(m.hangup.is_none());
        }
    }

    /// A backend that hangs up part way through its head is a hang-up, and none of the
    /// partial head is read out.
    #[tokio::test]
    async fn metered_backend_holds_a_cut_head_back() {
        let (mut backend, proxy) = tokio::io::duplex(1024);
        let mut m = Metered::new(proxy);
        backend.write_all(b"HTTP/1.1 200").await.unwrap();
        drop(backend);
        let (got, end) = read_all(&mut m).await;
        assert!(got.is_empty() && end.is_err());
        assert!(matches!(m.hangup, Some(Hangup::MidHead)));
    }

    #[test]
    fn text_responses_keep_their_exact_bytes() {
        assert_eq!(
            text_response("404 Not Found", "", "Not found"),
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Length: 9\r\nConnection: close\r\n\r\nNot found"
        );
        assert_eq!(
            text_response(
                "400 Bad Request",
                "Sec-Websocket-Version: 13\r\n",
                "Bad Request\n"
            ),
            "HTTP/1.1 400 Bad Request\r\nSec-Websocket-Version: 13\r\n\
             Content-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\
             Connection: close\r\n\r\nBad Request\n"
        );
    }

    #[tokio::test]
    async fn head_is_read_in_one_read_not_one_per_byte() {
        let mut stream = Socket::new([UPGRADE.as_bytes(), FRAME].concat(), usize::MAX);
        let head = Head::read(&mut stream).await.unwrap();
        assert_eq!(head.header("Upgrade"), Some("websocket"));
        assert_eq!(
            stream.get_ref().reads,
            1,
            "reads to get a {}-byte head",
            UPGRADE.len()
        );
        assert_eq!(rest(&mut stream).await, FRAME);
    }

    #[tokio::test]
    async fn bytes_after_a_head_split_across_reads_reach_the_websocket() {
        for chunk in 1..=UPGRADE.len() + FRAME.len() {
            let mut stream = Socket::new([UPGRADE.as_bytes(), FRAME].concat(), chunk);
            let head = Head::read(&mut stream).await.unwrap();
            assert_eq!(head.header("Host"), Some("example.com"), "chunk {chunk}");
            assert_eq!(rest(&mut stream).await, FRAME, "chunk {chunk}");
        }
    }

    #[tokio::test]
    async fn an_oversized_head_is_refused() {
        let endless = vec![b'a'; chisel_tunnel::MAX_HEAD + 1];
        let mut stream = Socket::new(endless, 4096);
        assert_eq!(
            Head::read(&mut stream).await.err().as_deref(),
            Some("HTTP head too large")
        );
    }

    #[tokio::test]
    async fn a_connection_closed_mid_head_is_an_error() {
        let mut stream = Socket::new(b"GET / HTTP/1.1\r\n".to_vec(), usize::MAX);
        assert!(Head::read(&mut stream).await.is_err());
    }
}
