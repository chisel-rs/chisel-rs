//! The loopback listener: HTTP/1.1 and the WebSocket, each request through the guard first.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::http::header::{self, HeaderValue};
use hyper::http::{Method, Request, Response, StatusCode};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};
use zeroize::Zeroizing;

use super::guard::{self, API, Guard, LAUNCH_PARAM, PROTOCOL, Verdict};
use super::throttle::Throttle;
use super::token::Token;
use super::{Access, Options};
use crate::api::{Outcome, Reply};
use crate::app::App;

/// The WebSocket's path, under the API's.
const SOCKET: &str = "/api/ws";

/// Headers on every answer: nothing may frame, cache or sniff it, and no address leaves in a
/// `Referer`. The frontend's own policy (G4) may narrow this; it never needs more.
const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "content-security-policy",
        "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; \
         form-action 'self'; object-src 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("x-frame-options", "DENY"),
];

/// What the shell hands its user once, to open the UI: the launch URL and its token. Both are
/// secrets: `Debug` shows neither.
#[derive(Clone)]
pub struct Launch {
    url: Zeroizing<String>,
    token: Token,
}

impl Launch {
    /// The launch URL, `http://127.0.0.1:<port>/#token=…`: the token is in the fragment, which
    /// the browser never sends, and the page keeps it in its own origin's storage.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The token, for a caller that sends it as `Authorization: Bearer` itself.
    pub fn bearer(&self) -> &str {
        self.token.expose()
    }
}

impl std::fmt::Debug for Launch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Launch([redacted])")
    }
}

/// A bound listener, not yet serving.
pub struct Listener {
    tcp: TcpListener,
    launch: Launch,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("addr", &self.tcp.local_addr().ok())
            .field("options", &self.shared.options)
            .finish_non_exhaustive()
    }
}

/// What every connection of a listener shares.
struct Shared {
    guard: Guard,
    options: Options,
}

impl Shared {
    fn log(&self, line: &str) {
        if let Some(log) = &self.options.log {
            log(line);
        }
    }
}

impl Listener {
    /// Binds `addr`, which must be `127.0.0.1` or `[::1]` (any port, 0 for one the system
    /// picks): anything else is refused, with no way to override it (decision 0010 §15.6). A
    /// new token is drawn for this listener.
    pub async fn bind(addr: SocketAddr, options: Options) -> io::Result<Listener> {
        if !is_loopback(addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the UI listens on loopback only (127.0.0.1 or [::1]), not on {}",
                    addr.ip()
                ),
            ));
        }
        let tcp = TcpListener::bind(addr).await?;
        let local = tcp.local_addr()?;
        let token = Token::generate()?;
        let host = match local.ip() {
            IpAddr::V4(ip) => format!("{ip}:{}", local.port()),
            IpAddr::V6(ip) => format!("[{ip}]:{}", local.port()),
        };
        let url = Zeroizing::new(format!("http://{host}/#{LAUNCH_PARAM}={}", token.expose()));
        let limits = &options.limits;
        let throttle = Throttle::new(limits.failed_tokens, limits.failed_token_refill);
        let guard = Guard::new(local.port(), token.clone(), throttle);
        Ok(Listener {
            tcp,
            launch: Launch { url, token },
            shared: Arc::new(Shared { guard, options }),
        })
    }

    /// The address it is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.tcp
            .local_addr()
            .expect("a bound listener has an address")
    }

    /// The launch URL and token, for the shell to hand its user.
    pub fn launch(&self) -> &Launch {
        &self.launch
    }

    /// Serves `app` until the task is dropped.
    pub async fn serve(self, app: Arc<App>) {
        let places = Arc::new(Semaphore::new(self.shared.options.limits.max_connections));
        loop {
            let (stream, peer) = match self.tcp.accept().await {
                Ok(accepted) => accepted,
                // Out of descriptors, or a connection gone before it was taken: try again
                // shortly, rather than stop serving.
                Err(e) => {
                    self.shared
                        .log(&format!("ui: accepting a connection failed: {e}"));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(place) = places.clone().try_acquire_owned() else {
                self.shared.log(&format!(
                    "ui: closed a connection from {peer}: {} are open already",
                    self.shared.options.limits.max_connections
                ));
                drop(stream);
                continue;
            };
            tokio::spawn(connection(
                stream,
                peer,
                place,
                self.shared.clone(),
                app.clone(),
            ));
        }
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

/// One connection, holding its place until it closes, WebSocket included.
async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    place: OwnedSemaphorePermit,
    shared: Arc<Shared>,
    app: Arc<App>,
) {
    let place = Arc::new(place);
    let header_timeout = shared.options.limits.header_timeout;
    let service = service_fn(move |request| {
        let (shared, app, place) = (shared.clone(), app.clone(), place.clone());
        async move { Ok::<_, Infallible>(answer(request, peer, shared, app, place).await) }
    });
    let _ = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(16 * 1024)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

type Answer = Response<Full<Bytes>>;

async fn answer(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: Arc<Shared>,
    app: Arc<App>,
    place: Arc<OwnedSemaphorePermit>,
) -> Answer {
    let upgrade = is_websocket(&request);
    let verdict = shared
        .guard
        .check(request.method(), request.uri(), request.headers(), upgrade);
    let mut answer = match verdict {
        Verdict::Pass => route(request, upgrade, &shared, app, place).await,
        Verdict::Forbidden(why) => {
            shared.log(&format!(
                "ui: refused {} {} from {peer}: {}",
                request.method(),
                request.uri().path(),
                why.text()
            ));
            status(StatusCode::FORBIDDEN)
        }
        Verdict::Throttled(wait) => {
            shared.log(&format!(
                "ui: refused {} {} from {peer}: too many wrong tokens, none is tried for now",
                request.method(),
                request.uri().path()
            ));
            let mut answer = status(StatusCode::TOO_MANY_REQUESTS);
            let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            answer
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
            answer
        }
    };
    for (name, value) in SECURITY_HEADERS {
        answer
            .headers_mut()
            .insert(*name, HeaderValue::from_static(value));
    }
    answer
}

/// A request that passed the guard.
async fn route(
    request: Request<Incoming>,
    upgrade: bool,
    shared: &Arc<Shared>,
    app: Arc<App>,
    place: Arc<OwnedSemaphorePermit>,
) -> Answer {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    match (path.as_str(), method) {
        (SOCKET, Method::GET) if upgrade => accept_websocket(request, shared, app, place),
        (API, Method::POST) => call(request, shared, &app).await,
        (API | SOCKET, _) => status(StatusCode::METHOD_NOT_ALLOWED),
        (path, Method::GET | Method::HEAD) => match (shared.options.assets)(path) {
            Some(asset) => {
                let mut answer = Response::new(Full::new(Bytes::from_static(asset.body)));
                if let Ok(value) = HeaderValue::from_str(asset.content_type) {
                    answer.headers_mut().insert(header::CONTENT_TYPE, value);
                }
                answer
            }
            None => status(StatusCode::NOT_FOUND),
        },
        _ => status(StatusCode::METHOD_NOT_ALLOWED),
    }
}

/// `POST /api`: one request, as JSON, within the body bound.
async fn call(request: Request<Incoming>, shared: &Shared, app: &App) -> Answer {
    let json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limits = &shared.options.limits;
    let read = Limited::new(request.into_body(), limits.max_request_bytes).collect();
    let body = match tokio::time::timeout(limits.body_timeout, read).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(Err(_)) => return status(StatusCode::BAD_REQUEST),
        // The rest of the body is not read, so the connection cannot carry another request.
        Err(_) => {
            let mut answer = status(StatusCode::REQUEST_TIMEOUT);
            answer
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return answer;
        }
    };
    let response = app.handle_json_as(&body, shared.options.access).await;
    let mut answer = Response::new(Full::new(Bytes::from(
        serde_json::to_vec(&response).unwrap_or_default(),
    )));
    answer.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    answer
}

fn is_websocket(request: &Request<Incoming>) -> bool {
    let has = |name: header::HeaderName, token: &str| {
        request.headers().get_all(name).iter().any(|v| {
            v.to_str()
                .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    has(header::CONNECTION, "upgrade") && has(header::UPGRADE, "websocket")
}

/// `GET /api/ws`: answers the upgrade and runs the socket on the upgraded connection.
fn accept_websocket(
    request: Request<Incoming>,
    shared: &Arc<Shared>,
    app: Arc<App>,
    place: Arc<OwnedSemaphorePermit>,
) -> Answer {
    let version = request.headers().get(header::SEC_WEBSOCKET_VERSION);
    let key = request.headers().get(header::SEC_WEBSOCKET_KEY);
    let (Some(version), Some(key)) = (version, key) else {
        return status(StatusCode::BAD_REQUEST);
    };
    if version.as_bytes() != b"13" {
        return status(StatusCode::BAD_REQUEST);
    }
    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
    let offers_protocol = guard::offers_protocol(request.headers());
    let limits = &shared.options.limits;
    let config = WebSocketConfig::default()
        .max_message_size(Some(limits.max_message_bytes))
        .max_frame_size(Some(limits.max_frame_bytes));
    let access = shared.options.access;
    let idle = limits.idle_timeout;
    let write = limits.write_timeout;
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(request).await else {
            return;
        };
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        run_socket(socket, app, access, idle, write).await;
        drop(place);
    });
    let mut answer = status(StatusCode::SWITCHING_PROTOCOLS);
    let headers = answer.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(accept) = HeaderValue::from_str(&accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    }
    // The fixed name only: the credential offered beside it is never echoed.
    if offers_protocol {
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(PROTOCOL),
        );
    }
    answer
}

/// The socket: each text message a request, answered in order; after `watch`, the engine's
/// events too. Pinged at half of `idle`, and closed once its client is silent for `idle`. A
/// message its client does not take within `write` closes it, unsent.
async fn run_socket<S>(
    socket: WebSocketStream<S>,
    app: Arc<App>,
    access: Access,
    idle: Duration,
    write: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut out, mut incoming) = socket.split();
    let mut events = None;
    let every = (idle / 2).max(Duration::from_millis(1));
    let mut ping = tokio::time::interval_at(Instant::now() + every, every);
    let mut heard = Instant::now();
    loop {
        let message = tokio::select! {
            message = incoming.next() => message,
            _ = ping.tick() => {
                if heard.elapsed() >= idle {
                    return close(&mut out, CloseCode::Away, "idle", write).await;
                }
                if !send(&mut out, Message::Ping(Bytes::new()), write).await {
                    return;
                }
                continue;
            }
            Some(event) = next_event(&mut events) => {
                let Ok(text) = serde_json::to_string(&event) else { continue };
                if !send(&mut out, Message::Text(text.into()), write).await {
                    return;
                }
                continue;
            }
        };
        if matches!(message, Some(Ok(_))) {
            heard = Instant::now();
        }
        let refusal = match message {
            Some(Ok(Message::Text(text))) => {
                let response = app.handle_json_as(text.as_bytes(), access).await;
                if events.is_none() && matches!(response.outcome, Outcome::Ok(Reply::Watch)) {
                    events = Some(app.engine().events());
                }
                let text = serde_json::to_string(&response).unwrap_or_default();
                if !send(&mut out, Message::Text(text.into()), write).await {
                    return;
                }
                continue;
            }
            Some(Ok(Message::Binary(_))) => (CloseCode::Unsupported, "requests are text"),
            Some(Ok(Message::Close(_))) | None => return,
            Some(Ok(_)) => continue,
            Some(Err(tungstenite::Error::Capacity(_))) => (CloseCode::Size, "too large"),
            Some(Err(_)) => return,
        };
        let (code, reason) = refusal;
        return close(&mut out, code, reason, write).await;
    }
}

/// Ends a socket with `code`: the close frame is sent, and whether it arrives is the client's.
async fn close<S>(out: &mut S, code: CloseCode, reason: &'static str, write: Duration)
where
    S: futures_util::Sink<Message> + Unpin,
{
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    send(out, Message::Close(Some(frame)), write).await;
}

/// Sends `message` within `write`: false if the socket failed, or its client did not take the
/// message in time, and so must be closed.
async fn send<S>(out: &mut S, message: Message, write: Duration) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    matches!(
        tokio::time::timeout(write, out.send(message)).await,
        Ok(Ok(()))
    )
}

async fn next_event(events: &mut Option<crate::engine::Events>) -> Option<crate::api::Event> {
    match events {
        Some(events) => events.next().await,
        None => std::future::pending().await,
    }
}

fn status(code: StatusCode) -> Answer {
    let mut answer = Response::new(Full::new(Bytes::new()));
    *answer.status_mut() = code;
    answer
}
