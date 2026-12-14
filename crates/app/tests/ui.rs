//! The node-served UI's transport (decision 0010 §5, §15.6, crs-9ukk): the app endpoint over
//! HTTP and a WebSocket on loopback, behind a per-launch token, Host and Origin checks, a
//! read-only mode and bounds on everything a caller sends. Driven as a browser or another
//! local process would drive it, over real sockets.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_app::app::{App, COMMANDS};
use chisel_app::secrets::{MemoryStore, Secrets};
use chisel_app::ui::{Access, Asset, Launch, Limits, Listener, Options};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

#[allow(dead_code)]
mod common;
use common::{FP, TempDir, engine, free_port};

const LONG: Duration = Duration::from_secs(10);

const PAGE: &[u8] = b"<!doctype html><title>chisel</title>";

fn page(path: &str) -> Option<Asset> {
    (path == "/").then_some(Asset {
        content_type: "text/html; charset=utf-8",
        body: PAGE,
    })
}

/// A listener serving an app, with what the tests need of it.
struct Ui {
    addr: SocketAddr,
    launch: Launch,
    app: Arc<App>,
    logs: Arc<Mutex<Vec<String>>>,
    _dir: TempDir,
}

impl Ui {
    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port())
    }

    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port())
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.launch.bearer())
    }

    /// What a browser sends of its own accord to this listener: its Host, no credential.
    fn browser(&self) -> Vec<(String, String)> {
        vec![("Host".into(), self.host())]
    }

    /// The headers of a request from the listener's own page, before its credential.
    fn page(&self) -> Vec<(String, String)> {
        with(&self.browser(), "Origin", &self.origin())
    }

    /// The headers of a request from the app's own frontend, holding the token.
    fn own(&self) -> Vec<(String, String)> {
        with(&self.page(), "Authorization", &self.bearer())
    }

    fn logged(&self) -> String {
        self.logs.lock().unwrap().join("\n")
    }
}

fn app(dir: &TempDir) -> App {
    let secrets = Secrets::with_keychain(Arc::new(MemoryStore::default()));
    App::open(dir.file(), secrets, engine()).unwrap()
}

/// The profile `office` of `server`, pinned, signing in as alice with a secret header.
fn profile(server: &str) -> Value {
    common::profile(server, FP, free_port(), free_port())
}

async fn serve(access: Access, limits: Limits) -> Ui {
    serve_app(access, limits, &[]).await
}

/// Serves an app that was sent `setup` first, straight through the endpoint, with `access`
/// and `limits`.
async fn serve_app(access: Access, limits: Limits, setup: &[Value]) -> Ui {
    let dir = TempDir::new("ui");
    let app = app(&dir);
    for request in setup {
        let answer = app.handle_json(request.to_string().as_bytes()).await;
        let answer = serde_json::to_value(&answer).unwrap();
        assert!(answer.get("ok").is_some(), "{answer}");
    }
    let app = Arc::new(app);
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = logs.clone();
    let options = Options {
        access,
        limits,
        assets: page,
        log: Some(Arc::new(move |line: &str| {
            sink.lock().unwrap().push(line.to_string())
        })),
    };
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), options)
        .await
        .unwrap();
    let addr = listener.local_addr();
    let launch = listener.launch().clone();
    tokio::spawn(listener.serve(app.clone()));
    Ui {
        addr,
        launch,
        app,
        logs,
        _dir: dir,
    }
}

async fn full() -> Ui {
    serve(Access::Full, Limits::default()).await
}

/// An HTTP answer: its status, its header lines (lower-cased names) and its body.
#[derive(Debug)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn all(&self) -> String {
        let headers: Vec<String> = self
            .headers
            .iter()
            .map(|(n, v)| format!("{n}: {v}"))
            .collect();
        format!("{} {}\n{}", self.status, headers.join("\n"), self.body)
    }
}

/// Sends one HTTP/1.1 request, exactly as given (no header is added but `Connection: close`
/// and the body's length), and reads the answer.
async fn http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Answer {
    let mut head = format!("{method} {target} HTTP/1.1\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    timeout(LONG, stream.read_to_end(&mut raw))
        .await
        .expect("an answer")
        .ok();
    parse(&raw)
}

fn parse(raw: &[u8]) -> Answer {
    let text = String::from_utf8_lossy(raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Answer {
        status,
        headers,
        body: body.to_string(),
    }
}

fn with(headers: &[(String, String)], name: &str, value: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(n, _)| !n.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    out.push((name.into(), value.into()));
    out
}

fn without(headers: &[(String, String)], name: &str) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(n, _)| !n.eq_ignore_ascii_case(name))
        .cloned()
        .collect()
}

fn json_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    with(headers, "Content-Type", "application/json")
}

/// Sends `request` (without `v` and `id`, which are added) to `/api` as the app's frontend.
async fn api(ui: &Ui, mut request: Value) -> Value {
    request["v"] = json!(1);
    request["id"] = json!(7);
    let answer = http(
        ui.addr,
        "POST",
        "/api",
        &json_headers(&ui.own()),
        request.to_string().as_bytes(),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.all());
    serde_json::from_str(&answer.body).unwrap()
}

fn refused(response: &Value) -> &str {
    response["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("not refused: {response}"))
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Opens the WebSocket with exactly `headers` beside the upgrade's own.
async fn websocket(
    ui: &Ui,
    headers: &[(String, String)],
    limits: Option<usize>,
) -> Result<Socket, Box<tungstenite::Error>> {
    websocket_answered(ui, headers, limits)
        .await
        .map(|(socket, _)| socket)
}

/// Opens the WebSocket as [`websocket`] does, with the server's `101` answer.
async fn websocket_answered(
    ui: &Ui,
    headers: &[(String, String)],
    limits: Option<usize>,
) -> Result<(Socket, tungstenite::http::Response<Option<Vec<u8>>>), Box<tungstenite::Error>> {
    websocket_receiving(ui, headers, limits, None).await
}

/// Opens the WebSocket as [`websocket_answered`] does, over a connection whose receive buffer
/// is `receive_buffer` bytes when given, so a client that stops reading stalls the listener's
/// writes soon.
async fn websocket_receiving(
    ui: &Ui,
    headers: &[(String, String)],
    limits: Option<usize>,
    receive_buffer: Option<u32>,
) -> Result<(Socket, tungstenite::http::Response<Option<Vec<u8>>>), Box<tungstenite::Error>> {
    let mut request = tungstenite::http::Request::builder()
        .uri(format!("ws://{}/api/ws", ui.addr))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tungstenite::handshake::client::generate_key(),
        );
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let request = request.body(()).unwrap();
    let stream = match receive_buffer {
        None => TcpStream::connect(ui.addr).await.unwrap(),
        Some(bytes) => {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(bytes).unwrap();
            socket.connect(ui.addr).await.unwrap()
        }
    };
    let config = limits.map(|n| {
        tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(n * 4))
            .max_frame_size(Some(n * 4))
    });
    tokio_tungstenite::client_async_with_config(request, MaybeTlsStream::Plain(stream), config)
        .await
        .map_err(Box::new)
}

/// The launch URL's target as a browser asks for it: the fragment never leaves the browser.
fn launch_target(ui: &Ui) -> String {
    let url = ui.launch.url();
    let rest = &url[url.find(&ui.host()).unwrap() + ui.host().len()..];
    rest.split('#').next().unwrap().to_string()
}

/// The `Sec-WebSocket-Protocol` the frontend offers: the fixed name, then its credential.
fn offer(secret: &str) -> String {
    format!("chisel-ui, chisel-ui-token.{secret}")
}

/// The headers of the frontend's socket upgrade: its origin and its credential, no header.
fn frontend_socket(ui: &Ui) -> Vec<(String, String)> {
    with(
        &ui.page(),
        "Sec-WebSocket-Protocol",
        &offer(ui.launch.bearer()),
    )
}

fn refused_upgrade(result: Result<Socket, Box<tungstenite::Error>>) -> u16 {
    match result.map_err(|e| *e) {
        Err(tungstenite::Error::Http(response)) => response.status().as_u16(),
        Err(e) => panic!("refused otherwise: {e}"),
        Ok(_) => panic!("the upgrade was accepted"),
    }
}

async fn ask(socket: &mut Socket, mut request: Value) -> Value {
    request["v"] = json!(1);
    request["id"] = json!(3);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    loop {
        let message = timeout(LONG, socket.next())
            .await
            .expect("an answer")
            .expect("open")
            .expect("readable");
        if let Message::Text(text) = message {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value.get("event").is_none() {
                return value;
            }
        }
    }
}

/// The close code the server ends the socket with.
async fn closed_with(socket: &mut Socket) -> Option<CloseCode> {
    loop {
        match timeout(LONG, socket.next()).await.expect("a close") {
            Some(Ok(Message::Close(frame))) => return frame.map(|f: CloseFrame| f.code),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return None,
        }
    }
}

/// Whether a new connection is served within [`LONG`]: one over the connection limit is closed
/// at once, so this waits for a place to be freed.
async fn served_again(ui: &Ui) -> bool {
    timeout(LONG, async {
        while http(ui.addr, "GET", "/", &ui.own(), b"").await.status != 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

/// A server address that nothing answers on.
fn nowhere() -> String {
    format!("http://127.0.0.1:{}", free_port())
}

/// The request that saves `office`, for a setup.
fn save_office() -> Value {
    json!({"v": 1, "id": 1, "cmd": "profile.save", "profile": profile(&nowhere())})
}

/// The profiles the app holds, as it answers them.
async fn profiles(app: &App) -> Value {
    let answer = app
        .handle_json(br#"{"v":1,"id":1,"cmd":"profiles.list"}"#)
        .await;
    serde_json::to_value(&answer).unwrap()
}

// --- the token ---

#[tokio::test]
async fn a_request_without_the_token_is_refused_and_told_nothing() {
    let ui = full().await;
    let bare = without(&ui.own(), "Authorization");
    let read = http(ui.addr, "GET", "/api", &bare, b"").await;
    let call = http(
        ui.addr,
        "POST",
        "/api",
        &json_headers(&bare),
        br#"{"v":1,"id":1,"cmd":"hello"}"#,
    )
    .await;
    assert_eq!(read.status, 403, "{}", read.all());
    assert_eq!(call.status, 403, "{}", call.all());
    assert_eq!(read.body, call.body, "one refusal for every reason");
    assert_eq!(refused_upgrade(websocket(&ui, &bare, None).await), 403);
}

#[tokio::test]
async fn a_wrong_token_is_refused_exactly_as_a_missing_one() {
    let ui = full().await;
    let body = br#"{"v":1,"id":1,"cmd":"status.get"}"#;
    let missing = http(
        ui.addr,
        "POST",
        "/api",
        &json_headers(&without(&ui.own(), "Authorization")),
        body,
    )
    .await;
    assert_eq!(missing.status, 403, "{}", missing.all());
    let wrong = "0".repeat(ui.launch.bearer().len());
    for (what, headers) in [
        (
            "a wrong bearer",
            with(&ui.own(), "Authorization", &format!("Bearer {wrong}")),
        ),
        (
            "an empty bearer",
            with(&ui.own(), "Authorization", "Bearer "),
        ),
        (
            "the token as Basic",
            with(
                &ui.own(),
                "Authorization",
                &format!("Basic {}", ui.launch.bearer()),
            ),
        ),
        (
            "a cookie",
            with(
                &without(&ui.own(), "Authorization"),
                "Cookie",
                &format!("chisel_ui_{}={wrong}", ui.port()),
            ),
        ),
        (
            "the token as a subprotocol on a POST",
            with(
                &without(&ui.own(), "Authorization"),
                "Sec-WebSocket-Protocol",
                &offer(ui.launch.bearer()),
            ),
        ),
    ] {
        let answer = http(ui.addr, "POST", "/api", &json_headers(&headers), body).await;
        assert_eq!(answer.status, missing.status, "{what}");
        assert_eq!(answer.body, missing.body, "{what}");
    }
    let guessed = http(
        ui.addr,
        "POST",
        &format!("/api?token={wrong}"),
        &json_headers(&without(&ui.own(), "Authorization")),
        body,
    )
    .await;
    assert_eq!(guessed.status, 403, "{}", guessed.all());
    assert_eq!(guessed.body, missing.body);
}

#[tokio::test]
async fn the_bearer_token_opens_every_request() {
    let ui = full().await;
    let page = http(ui.addr, "GET", "/", &ui.own(), b"").await;
    assert_eq!(page.status, 200, "{}", page.all());
    assert_eq!(page.body.as_bytes(), PAGE);
    let hello = api(&ui, json!({"cmd": "hello"})).await;
    assert!(hello["ok"]["commands"].is_array(), "{hello}");
    let mut socket = websocket(
        &ui,
        &without(&ui.own(), "Authorization")
            .into_iter()
            .chain([("Authorization".to_string(), ui.bearer())])
            .collect::<Vec<_>>(),
        None,
    )
    .await
    .unwrap();
    let hello = ask(&mut socket, json!({"cmd": "hello"})).await;
    assert!(hello["ok"]["commands"].is_array(), "{hello}");
}

// --- the port-scoped credential (crs-gfbg) ---

#[tokio::test]
async fn the_launch_url_carries_the_token_in_its_fragment_only() {
    let ui = full().await;
    let url = ui.launch.url();
    let (before, fragment) = url.split_once('#').expect("the launch URL has a fragment");
    assert_eq!(
        before,
        format!("http://{}/", ui.host()),
        "no query, no path"
    );
    assert!(
        fragment == format!("token={}", ui.launch.bearer()),
        "the fragment is token=<the bearer token>"
    );
    // Opening it asks for `/` alone: the page is served, and nothing is set in the browser.
    let browser = ui.browser();
    let opened = http(ui.addr, "GET", &launch_target(&ui), &browser, b"").await;
    assert_eq!(opened.status, 200, "{}", opened.all());
    assert_eq!(opened.body.as_bytes(), PAGE);
    assert!(opened.header("set-cookie").is_none(), "no cookie is set");
}

#[tokio::test]
async fn what_a_browser_sends_to_another_loopback_port_cannot_drive_or_read_the_endpoint() {
    let ui = full().await;
    // The user opens the launch URL, and the browser keeps any cookie it is given; browsers
    // send a cookie to every port of a host, so a server on another loopback port learns them.
    let browser = ui.browser();
    let opened = http(ui.addr, "GET", &launch_target(&ui), &browser, b"").await;
    let mut jar: Vec<String> = opened
        .headers
        .iter()
        .filter(|(name, _)| name == "set-cookie")
        .filter_map(|(_, value)| value.split(';').next().map(str::to_string))
        .collect();
    // And one that other server planted under this listener's old cookie name.
    jar.push(format!("chisel_ui_{}={}", ui.port(), "a".repeat(64)));
    // It replays them as a non-browser client, with this listener's Host and Origin and
    // without the header only this listener's own page can send.
    let replay = with(&ui.page(), "Cookie", &jar.join("; "));
    for cmd in ["status.get", "profiles.list", "link.disconnect"] {
        let body = json!({"v": 1, "id": 1, "cmd": cmd}).to_string();
        let answer = http(
            ui.addr,
            "POST",
            "/api",
            &json_headers(&replay),
            body.as_bytes(),
        )
        .await;
        assert_eq!(
            answer.status, 403,
            "{cmd} with what the browser sends alone"
        );
    }
    assert_eq!(
        refused_upgrade(websocket(&ui, &replay, None).await),
        403,
        "the socket with what the browser sends alone"
    );
    // The opposite case: the full credential opens both, the cookies beside it or not.
    let full = with(&replay, "Authorization", &ui.bearer());
    let body = br#"{"v":1,"id":1,"cmd":"status.get"}"#;
    let answer = http(ui.addr, "POST", "/api", &json_headers(&full), body).await;
    assert_eq!(answer.status, 200, "the bearer opens the API");
    let mut socket = websocket(&ui, &frontend_socket(&ui), None)
        .await
        .expect("the subprotocol opens the socket");
    let status = ask(&mut socket, json!({"cmd": "status.get"})).await;
    assert!(status.get("ok").is_some(), "{status}");
}

#[tokio::test]
async fn the_socket_takes_the_credential_as_a_subprotocol_and_never_echoes_it() {
    let ui = full().await;
    let (mut socket, answer) = websocket_answered(&ui, &frontend_socket(&ui), None)
        .await
        .expect("the frontend's offer opens the socket");
    let chosen: Vec<&str> = answer
        .headers()
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(chosen, ["chisel-ui"], "only the fixed name is chosen");
    assert!(
        !format!("{:?}", answer.headers()).contains(ui.launch.bearer()),
        "the answer never carries the secret"
    );
    let hello = ask(&mut socket, json!({"cmd": "hello"})).await;
    assert!(hello["ok"]["commands"].is_array(), "{hello}");

    let token = ui.launch.bearer();
    let wrong = "0".repeat(token.len());
    for (what, protocols) in [
        ("a wrong one", offer(&wrong)),
        ("a prefix", offer(&token[..63])),
        ("the fixed name alone", "chisel-ui".to_string()),
        (
            "two, one right",
            format!("{}, chisel-ui-token.{wrong}", offer(token)),
        ),
        ("the bare token", format!("chisel-ui, {token}")),
    ] {
        let headers = with(&frontend_socket(&ui), "Sec-WebSocket-Protocol", &protocols);
        let result = websocket(&ui, &headers, None).await;
        assert_eq!(refused_upgrade(result), 403, "{what}");
    }
}

#[tokio::test]
async fn the_static_files_need_no_credential_and_the_api_always_does() {
    let ui = full().await;
    // Public build output with no state: the page must load before it can read its fragment.
    let browser = ui.browser();
    let page = http(ui.addr, "GET", "/", &browser, b"").await;
    assert_eq!(page.status, 200, "{}", page.all());
    assert_eq!(page.body.as_bytes(), PAGE);
    let head = http(ui.addr, "HEAD", "/", &browser, b"").await;
    assert_eq!(head.status, 200, "{}", head.all());
    let missing = http(ui.addr, "GET", "/nothing-here", &browser, b"").await;
    assert_eq!(missing.status, 404, "{}", missing.all());
    // Everything under /api needs the credential, whatever the method.
    for (method, target) in [
        ("GET", "/api"),
        ("HEAD", "/api"),
        ("GET", "/api/ws"),
        ("GET", "/api/anything"),
    ] {
        let answer = http(ui.addr, method, target, &browser, b"").await;
        assert_eq!(answer.status, 403, "{method} {target}: {}", answer.all());
    }
    // And the Host check still guards the static files, against DNS rebinding.
    let rebound = with(&browser, "Host", &format!("evil.example:{}", ui.port()));
    let answer = http(ui.addr, "GET", "/", &rebound, b"").await;
    assert_eq!(answer.status, 403, "{}", answer.all());
}

#[tokio::test]
async fn a_token_in_a_query_opens_nothing() {
    let ui = full().await;
    let token = ui.launch.bearer();
    // The old launch form, `/?token=`, is gone: it sets no cookie and sends nowhere.
    let browser = ui.browser();
    let old = http(ui.addr, "GET", &format!("/?token={token}"), &browser, b"").await;
    assert!(
        old.header("set-cookie").is_none(),
        "no cookie for the old form"
    );
    assert_ne!(old.status, 303, "no swap");
    let headers = json_headers(&without(&ui.own(), "Authorization"));
    let answer = http(
        ui.addr,
        "POST",
        &format!("/api?token={token}"),
        &headers,
        br#"{"v":1,"id":1,"cmd":"hello"}"#,
    )
    .await;
    assert_eq!(answer.status, 403, "a token in the query is no credential");
    // Nor does it rescue a wrong bearer: the query is not read at all.
    let wrong = with(
        &ui.own(),
        "Authorization",
        &format!("Bearer {}", "0".repeat(token.len())),
    );
    let answer = http(
        ui.addr,
        "POST",
        &format!("/api?token={token}"),
        &json_headers(&wrong),
        br#"{"v":1,"id":1,"cmd":"hello"}"#,
    )
    .await;
    assert_eq!(answer.status, 403, "a right query beside a wrong bearer");
}

#[tokio::test]
async fn no_spelling_of_the_api_path_changes_state_without_the_token() {
    let ui = full().await;
    let before = profiles(&ui.app).await;
    let headers = json_headers(&ui.page());
    let save = json!({"v": 1, "id": 1, "cmd": "profile.save", "profile": profile(&nowhere())});
    for target in [
        "/API",
        "//api",
        "/api/",
        "/%2Fapi",
        "/Api/ws",
        "/api/../api",
    ] {
        let answer = http(
            ui.addr,
            "POST",
            target,
            &headers,
            save.to_string().as_bytes(),
        )
        .await;
        assert!(
            matches!(answer.status, 403..=405),
            "{target}: {}",
            answer.all()
        );
        assert!(answer.body.is_empty(), "{target}: no answer from the app");
    }
    assert_eq!(profiles(&ui.app).await, before, "nothing was saved");
}

// --- Host and Origin ---

#[tokio::test]
async fn only_a_loopback_host_at_this_port_is_served() {
    let ui = full().await;
    let port = ui.port();
    for host in [
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
        format!("localhost:{port}"),
        format!("LocalHost:{port}"),
    ] {
        let answer = http(ui.addr, "GET", "/", &with(&ui.own(), "Host", &host), b"").await;
        assert_eq!(answer.status, 200, "{host}: {}", answer.all());
    }
    let other = if port == 1 { 2 } else { port - 1 };
    for host in [
        format!("evil.example:{port}"),
        format!("localhost.evil.example:{port}"),
        format!("127.0.0.1:{other}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        format!("127.0.0.2:{port}"),
        format!("0.0.0.0:{port}"),
        format!("192.168.1.10:{port}"),
        String::new(),
    ] {
        let answer = http(ui.addr, "GET", "/", &with(&ui.own(), "Host", &host), b"").await;
        assert_eq!(answer.status, 403, "{host:?}: {}", answer.all());
    }
    let no_host = http(ui.addr, "GET", "/", &without(&ui.own(), "Host"), b"").await;
    assert_ne!(no_host.status, 200, "{}", no_host.all());
    let twice = [
        ui.own(),
        vec![("Host".to_string(), "evil.example".to_string())],
    ]
    .concat();
    let answer = http(ui.addr, "GET", "/", &twice, b"").await;
    assert_ne!(answer.status, 200, "{}", answer.all());
    let absolute = http(
        ui.addr,
        "GET",
        &format!("http://evil.example:{port}/"),
        &ui.own(),
        b"",
    )
    .await;
    assert_eq!(absolute.status, 403, "{}", absolute.all());
    let rebound = websocket(
        &ui,
        &with(&ui.own(), "Host", &format!("evil.example:{port}")),
        None,
    )
    .await;
    assert_eq!(refused_upgrade(rebound), 403);
}

#[tokio::test]
async fn a_state_changing_request_needs_this_origin() {
    let ui = full().await;
    let port = ui.port();
    let other = if port == 1 { 2 } else { port - 1 };
    let body = br#"{"v":1,"id":1,"cmd":"link.disconnect"}"#;
    for origin in [
        None,
        Some("null".to_string()),
        Some("http://evil.example".to_string()),
        Some(format!("http://127.0.0.1:{other}")),
        Some(format!("https://127.0.0.1:{port}")),
        Some(format!("http://127.0.0.1:{port}/")),
        Some(format!("http://localhost:{port}")),
    ] {
        let headers = match &origin {
            Some(o) => with(&ui.own(), "Origin", o),
            None => without(&ui.own(), "Origin"),
        };
        let answer = http(ui.addr, "POST", "/api", &json_headers(&headers), body).await;
        assert_eq!(answer.status, 403, "{origin:?}: {}", answer.all());
    }
    let answer = http(ui.addr, "POST", "/api", &json_headers(&ui.own()), body).await;
    assert_eq!(answer.status, 200, "{}", answer.all());
    let localhost = with(
        &with(&ui.own(), "Host", &format!("localhost:{port}")),
        "Origin",
        &format!("http://localhost:{port}"),
    );
    let answer = http(ui.addr, "POST", "/api", &json_headers(&localhost), body).await;
    assert_eq!(
        answer.status,
        200,
        "the origin of the host asked: {}",
        answer.all()
    );
    for method in ["PUT", "DELETE", "PATCH"] {
        let answer = http(ui.addr, method, "/api", &without(&ui.own(), "Origin"), b"").await;
        assert_eq!(answer.status, 403, "{method}: {}", answer.all());
    }
}

#[tokio::test]
async fn the_websocket_needs_this_origin_and_refuses_none() {
    let ui = full().await;
    let port = ui.port();
    assert_eq!(
        refused_upgrade(websocket(&ui, &without(&ui.own(), "Origin"), None).await),
        403
    );
    for origin in [
        "http://evil.example",
        "null",
        &format!("http://127.0.0.1:{}", port + 1),
    ] {
        let result = websocket(&ui, &with(&ui.own(), "Origin", origin), None).await;
        assert_eq!(refused_upgrade(result), 403, "{origin}");
    }
    assert!(websocket(&ui, &ui.own(), None).await.is_ok());
}

#[tokio::test]
async fn a_post_that_is_not_json_is_refused() {
    let ui = full().await;
    let form = with(
        &ui.own(),
        "Content-Type",
        "application/x-www-form-urlencoded",
    );
    let answer = http(
        ui.addr,
        "POST",
        "/api",
        &form,
        br#"{"v":1,"id":1,"cmd":"hello"}"#,
    )
    .await;
    assert_eq!(answer.status, 415, "{}", answer.all());
}

#[tokio::test]
async fn every_answer_forbids_framing_caching_sniffing_and_referrers() {
    let ui = full().await;
    let served = http(ui.addr, "GET", "/", &ui.own(), b"").await;
    let refused = http(
        ui.addr,
        "GET",
        "/",
        &without(&ui.own(), "Authorization"),
        b"",
    )
    .await;
    for answer in [&served, &refused] {
        let csp = answer.header("content-security-policy").unwrap_or_default();
        for directive in [
            "default-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ] {
            assert!(csp.contains(directive), "{directive} in {csp:?}");
        }
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert_eq!(answer.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(answer.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(answer.header("cache-control"), Some("no-store"));
        assert_eq!(answer.header("x-frame-options"), Some("DENY"));
    }
}

// --- loopback only ---

#[tokio::test]
async fn binding_anything_but_loopback_is_refused() {
    for addr in [
        "0.0.0.0:0",
        "[::]:0",
        "192.168.1.10:0",
        "10.0.0.1:0",
        "8.8.8.8:0",
        "[::ffff:127.0.0.1]:0",
        "[fe80::1]:0",
    ] {
        let refused = Listener::bind(addr.parse().unwrap(), Options::default()).await;
        let error = refused.err().unwrap_or_else(|| panic!("{addr} was bound"));
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::InvalidInput,
            "{addr}: {error}"
        );
        assert!(error.to_string().contains("loopback"), "{error}");
    }
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), Options::default())
        .await
        .unwrap();
    assert!(listener.local_addr().ip().is_loopback());
    // Where the host has no IPv6 loopback, binding it fails, but never as a refusal.
    if let Err(e) = Listener::bind("[::1]:0".parse().unwrap(), Options::default()).await {
        assert_ne!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}");
    }
}

// --- read-only ---

#[tokio::test]
async fn read_only_refuses_every_command_that_changes_anything() {
    let ui = serve_app(Access::ReadOnly, Limits::default(), &[save_office()]).await;
    let before = profiles(&ui.app).await;
    let changes = [
        json!({"cmd": "profile.save", "profile": profile(&nowhere())}),
        json!({"cmd": "profile.delete", "profile": "office"}),
        json!({"cmd": "profile.import", "profile": "home", "name": "Home",
            "config": "{\"client\":{\"server\":\"https://chisel.example.com\"}}"}),
        json!({"cmd": "profile.pin", "profile": "office", "fingerprint": FP, "verified": true}),
        json!({"cmd": "secret.set", "profile": "office", "secret": {"kind": "auth"},
            "value": "pa55word", "keep": "session"}),
        json!({"cmd": "secret.forget", "profile": "office", "secret": {"kind": "auth"}}),
        json!({"cmd": "link.connect", "profile": "office"}),
        json!({"cmd": "link.disconnect"}),
        json!({"cmd": "rollout.pause", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "rollout.resume", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "halt.request", "fleet": "fl_7a3e", "release": 128, "action": "revert"}),
    ];
    for request in changes.iter() {
        let answer = api(&ui, request.clone()).await;
        assert_eq!(refused(&answer), "forbidden", "{request}: {answer}");
    }
    let mut socket = websocket(&ui, &ui.own(), None).await.unwrap();
    for request in changes.iter() {
        let answer = ask(&mut socket, request.clone()).await;
        assert_eq!(
            refused(&answer),
            "forbidden",
            "over the socket, {request}: {answer}"
        );
    }
    assert_eq!(before, profiles(&ui.app).await, "nothing changed");
    assert_eq!(ui.app.engine().connected_profile(), None);
    for request in [
        json!({"cmd": "hello"}),
        json!({"cmd": "status.get"}),
        json!({"cmd": "mappings.list"}),
        json!({"cmd": "sessions.list"}),
        json!({"cmd": "profiles.list"}),
        json!({"cmd": "profile.export", "profile": "office"}),
        json!({"cmd": "watch", "fleets": []}),
    ] {
        let answer = api(&ui, request.clone()).await;
        assert!(
            answer.get("ok").is_some(),
            "every view is served, {request}: {answer}"
        );
    }
}

// --- limits ---

#[tokio::test]
async fn a_body_over_the_limit_is_refused_unread() {
    let limits = Limits {
        max_request_bytes: 1024,
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut request =
        json!({"v": 1, "id": 1, "cmd": "profile.save", "profile": profile(&nowhere())}).to_string();
    request.push_str(&" ".repeat(2048));
    let answer = http(
        ui.addr,
        "POST",
        "/api",
        &json_headers(&ui.own()),
        request.as_bytes(),
    )
    .await;
    assert_eq!(answer.status, 413, "{}", answer.all());
    let list = api(&ui, json!({"cmd": "profiles.list"})).await;
    assert_eq!(
        list["ok"]["profiles"],
        json!([]),
        "nothing was saved: {list}"
    );
}

#[tokio::test]
async fn a_websocket_message_over_the_limit_closes_the_socket() {
    let limits = Limits {
        max_message_bytes: 1024,
        max_frame_bytes: 1024,
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut socket = websocket(&ui, &ui.own(), Some(1024)).await.unwrap();
    // One message in frames that are each within the limit, and together over it.
    let part = "x".repeat(600);
    socket
        .send(Message::Frame(Frame::message(
            part.clone(),
            OpCode::Data(Data::Text),
            false,
        )))
        .await
        .unwrap();
    socket
        .send(Message::Frame(Frame::message(
            part,
            OpCode::Data(Data::Continue),
            true,
        )))
        .await
        .unwrap();
    assert_eq!(closed_with(&mut socket).await, Some(CloseCode::Size));
}

#[tokio::test]
async fn a_websocket_frame_over_the_limit_closes_the_socket() {
    let limits = Limits {
        max_message_bytes: 64 * 1024,
        max_frame_bytes: 1024,
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut socket = websocket(&ui, &ui.own(), Some(64 * 1024)).await.unwrap();
    socket
        .send(Message::Text("y".repeat(2048).into()))
        .await
        .unwrap();
    assert_eq!(closed_with(&mut socket).await, Some(CloseCode::Size));
}

#[tokio::test]
async fn connections_over_the_limit_are_closed_at_once() {
    let limits = Limits {
        max_connections: 2,
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let held = [
        TcpStream::connect(ui.addr).await.unwrap(),
        TcpStream::connect(ui.addr).await.unwrap(),
    ];
    // Accepted in order: give the two a moment to take their places.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = TcpStream::connect(ui.addr).await.unwrap();
    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_secs(2), third.read(&mut byte))
        .await
        .expect("closed at once, not held");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    assert!(ui.logged().contains("connection"), "{}", ui.logged());
    drop(held);
    assert!(
        served_again(&ui).await,
        "a place again once the others closed"
    );
}

#[tokio::test]
async fn a_body_that_stops_coming_is_timed_out() {
    let limits = Limits {
        body_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut head = "POST /api HTTP/1.1\r\nContent-Length: 100\r\n".to_string();
    for (name, value) in json_headers(&ui.own()) {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n{\"v\":1,");
    let mut stream = TcpStream::connect(ui.addr).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    // The rest of the body never comes, and the socket stays open.
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut raw))
        .await
        .expect("the place is given back, not held")
        .ok();
    let answer = parse(&raw);
    assert_eq!(answer.status, 408, "{}", answer.all());
}

#[tokio::test]
async fn an_idle_websocket_is_closed() {
    let limits = Limits {
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut socket = websocket(&ui, &ui.own(), None).await.unwrap();
    // A client that neither sends nor answers the pings.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(closed_with(&mut socket).await, Some(CloseCode::Away));
}

#[tokio::test]
async fn a_websocket_that_answers_pings_stays_open() {
    let limits = Limits {
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let mut socket = websocket(&ui, &ui.own(), None).await.unwrap();
    let mut pings = 0;
    let until = tokio::time::Instant::now() + Duration::from_millis(1200);
    // Reading answers each ping with a pong, as a browser does.
    while let Ok(next) = tokio::time::timeout_at(until, socket.next()).await {
        match next {
            Some(Ok(Message::Ping(_))) => pings += 1,
            Some(Ok(Message::Close(frame))) => panic!("closed: {frame:?}"),
            other => panic!("{other:?}"),
        }
    }
    assert!(pings >= 2, "pinged {pings} times");
    let hello = ask(&mut socket, json!({"cmd": "hello"})).await;
    assert!(hello.get("ok").is_some(), "{hello}");
}

#[tokio::test]
async fn a_websocket_whose_client_stops_reading_is_closed_and_its_place_freed() {
    let limits = Limits {
        max_connections: 1,
        write_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    let (socket, _) = websocket_receiving(&ui, &ui.own(), None, Some(4096))
        .await
        .unwrap();
    let (mut requests, answers) = socket.split();
    // The client asks and asks and never reads an answer, so the listener's writes fill the
    // buffers and wait.
    let asking = tokio::spawn(async move {
        let hello = json!({"v": 1, "id": 1, "cmd": "hello"}).to_string();
        while requests
            .send(Message::Text(hello.clone().into()))
            .await
            .is_ok()
        {}
    });
    let freed = served_again(&ui).await;
    asking.abort();
    drop(answers);
    assert!(
        freed,
        "the stalled socket was closed and its place taken by the next connection"
    );
}

#[tokio::test]
async fn a_get_or_head_body_left_unread_is_never_read_as_the_next_request() {
    let ui = full().await;
    let host = ui.host();
    // The body is a whole request of its own, holding the token, one the listener answers
    // `405`: were the body left on the connection and read as the next request, that answer
    // would show.
    let mut smuggled = "DELETE / HTTP/1.1\r\n".to_string();
    for (name, value) in ui.own() {
        smuggled.push_str(&format!("{name}: {value}\r\n"));
    }
    smuggled.push_str("\r\n");
    let chunked = format!("{:x}\r\n{smuggled}\r\n0\r\n\r\n", smuggled.len());
    let length = format!("Content-Length: {}", smuggled.len());
    let cases = [
        ("GET", "/", 200, length.as_str(), smuggled.as_str()),
        ("HEAD", "/", 200, length.as_str(), smuggled.as_str()),
        (
            "GET",
            "/",
            200,
            "Transfer-Encoding: chunked",
            chunked.as_str(),
        ),
        ("GET", "/api", 403, length.as_str(), smuggled.as_str()),
    ];
    for (method, target, first, framing, body) in cases {
        // Keep-alive, and a request of its own after the body.
        let raw = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\n{framing}\r\n\r\n{body}\
             GET /missing HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let mut stream = TcpStream::connect(ui.addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut answers = Vec::new();
        timeout(LONG, stream.read_to_end(&mut answers))
            .await
            .expect("the connection closes")
            .ok();
        let statuses: Vec<u16> = String::from_utf8_lossy(&answers)
            .split("HTTP/1.1 ")
            .skip(1)
            .filter_map(|answer| answer.get(..3)?.parse().ok())
            .collect();
        let case = format!("{method} {target} with {framing}: answered {statuses:?}");
        assert_eq!(statuses.first(), Some(&first), "{case}");
        assert!(
            !statuses.contains(&405),
            "the body was read as a request: {case}"
        );
        assert!(statuses.len() <= 2, "{case}");
    }
}

#[tokio::test]
async fn wrong_tokens_are_throttled_and_the_right_one_always_passes() {
    let limits = Limits {
        failed_tokens: 3,
        failed_token_refill: Duration::from_secs(60),
        ..Limits::default()
    };
    let ui = serve(Access::Full, limits).await;
    // A web page can offer any subprotocol on a socket it opens, but it is not this listener's
    // origin, so it is refused before its guess is tried, and drains nothing.
    let page = with(&frontend_socket(&ui), "Origin", "http://evil.example");
    for _ in 0..10 {
        let guess = with(&page, "Sec-WebSocket-Protocol", &offer(&"x".repeat(64)));
        assert_eq!(refused_upgrade(websocket(&ui, &guess, None).await), 403);
    }
    // A local process guessing, with the listener's own Host and Origin, does drain it.
    let wrong = with(
        &ui.own(),
        "Authorization",
        &format!("Bearer {}", "f".repeat(64)),
    );
    let body = br#"{"v":1,"id":1,"cmd":"hello"}"#;
    for _ in 0..3 {
        let guess = http(ui.addr, "POST", "/api", &json_headers(&wrong), body).await;
        assert_eq!(guess.status, 403, "{}", guess.all());
    }
    let throttled = http(ui.addr, "POST", "/api", &json_headers(&wrong), body).await;
    assert_eq!(throttled.status, 429, "{}", throttled.all());
    assert!(
        throttled.header("retry-after").is_some(),
        "{}",
        throttled.all()
    );
    let bare = json_headers(&without(&ui.own(), "Authorization"));
    assert_eq!(
        http(ui.addr, "POST", "/api", &bare, body).await.status,
        403,
        "no token is no guess, and is refused as ever"
    );

    // The bucket is empty, and the right token still passes, in each of its forms.
    let bearer = http(ui.addr, "POST", "/api", &json_headers(&ui.own()), body).await;
    assert_eq!(bearer.status, 200, "the bearer: {}", bearer.all());
    let mut socket = websocket(&ui, &frontend_socket(&ui), None)
        .await
        .expect("the subprotocol, with the bucket empty");
    let hello = ask(&mut socket, json!({"cmd": "hello"})).await;
    assert!(hello.get("ok").is_some(), "the socket: {hello}");
}

// --- secrets and the token stay put ---

#[tokio::test]
async fn no_command_reads_a_secret_back_over_the_transport() {
    let ui = full().await;
    let mut answers = String::new();
    let setup = [
        json!({"cmd": "profile.save", "profile": profile(&nowhere())}),
        json!({"cmd": "secret.set", "profile": "office", "secret": {"kind": "auth"},
            "value": "pa55word", "keep": "keychain"}),
        json!({"cmd": "secret.set", "profile": "office",
            "secret": {"kind": "header", "name": "X-Token"}, "value": "t0ken", "keep": "session"}),
    ];
    for request in setup {
        answers.push_str(&api(&ui, request).await.to_string());
    }
    let mut socket = websocket(&ui, &ui.own(), None).await.unwrap();
    let watching = ask(&mut socket, json!({"cmd": "watch", "fleets": []})).await;
    assert!(watching.get("ok").is_some(), "{watching}");
    answers.push_str(&watching.to_string());
    // Every command, with the secrets in place: the ones it answers and the ones it refuses.
    let every = [
        json!({"cmd": "hello"}),
        json!({"cmd": "status.get"}),
        json!({"cmd": "mappings.list"}),
        json!({"cmd": "sessions.list"}),
        json!({"cmd": "watch", "fleets": []}),
        json!({"cmd": "profiles.list"}),
        json!({"cmd": "profile.export", "profile": "office"}),
        json!({"cmd": "profile.pin", "profile": "office", "fingerprint": FP, "verified": true}),
        json!({"cmd": "link.connect", "profile": "office"}),
        json!({"cmd": "status.get"}),
        json!({"cmd": "link.disconnect"}),
        json!({"cmd": "vpn.get"}),
        json!({"cmd": "vpn.set", "profile": "office", "vpn": {"on": false, "mode": "streams",
            "include": [], "exclude": [], "offers": [], "socks": null}}),
        json!({"cmd": "profile.save", "profile": profile(&nowhere())}),
        json!({"cmd": "profile.import", "profile": "home", "name": "Home",
            "config": "{\"client\":{\"server\":\"https://chisel.example.com\"}}"}),
        json!({"cmd": "secret.set", "profile": "home", "secret": {"kind": "auth"},
            "value": "other", "keep": "session"}),
        json!({"cmd": "secret.forget", "profile": "office",
            "secret": {"kind": "header", "name": "X-Token"}}),
        json!({"cmd": "fleets.list"}),
        json!({"cmd": "nodes.list", "fleet": "fl_7a3e"}),
        json!({"cmd": "node.get", "fleet": "fl_7a3e", "node": "n1"}),
        json!({"cmd": "releases.list", "fleet": "fl_7a3e"}),
        json!({"cmd": "release.get", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "rollout.get", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "rollout.pause", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "rollout.resume", "fleet": "fl_7a3e", "release": 128}),
        json!({"cmd": "halt.request", "fleet": "fl_7a3e", "release": 128, "action": "revert"}),
        json!({"cmd": "profile.delete", "profile": "office"}),
    ];
    let sent: Vec<&str> = every.iter().map(|r| r["cmd"].as_str().unwrap()).collect();
    for command in COMMANDS {
        assert!(sent.contains(command), "{command} is asked here too");
    }
    for request in every {
        answers.push_str(&api(&ui, request.clone()).await.to_string());
        answers.push_str(&ask(&mut socket, request).await.to_string());
    }
    // And whatever events the socket was sent meanwhile.
    while let Ok(Some(Ok(message))) = timeout(Duration::from_millis(300), socket.next()).await {
        answers.push_str(&message.to_string());
    }
    assert!(
        answers.contains("\"saved\":true"),
        "the secret was saved: {answers}"
    );
    for secret in ["pa55word", "t0ken"] {
        assert!(!answers.contains(secret), "a saved secret was read back");
    }
}

#[tokio::test]
async fn the_token_never_shows_in_a_log_an_error_a_debug_or_an_answer() {
    let ui = full().await;
    let token = ui.launch.bearer().to_string();
    let mut seen = String::new();
    // Every refusal there is, each logged.
    let bad_host = with(&ui.own(), "Host", "evil.example");
    let bad_origin = with(&ui.own(), "Origin", "http://evil.example");
    let truncated = with(
        &ui.own(),
        "Authorization",
        &format!("Bearer {}", &token[..63]),
    );
    for headers in [
        bad_host,
        bad_origin,
        truncated,
        without(&ui.own(), "Authorization"),
    ] {
        seen.push_str(
            &http(ui.addr, "POST", "/api", &json_headers(&headers), b"{}")
                .await
                .all(),
        );
    }
    // The old launch form, a query nobody reads now, and a socket refused for a short token.
    let query = http(
        ui.addr,
        "GET",
        &format!("/?token={token}"),
        &ui.browser(),
        b"",
    )
    .await;
    seen.push_str(&query.all());
    let short = with(
        &frontend_socket(&ui),
        "Sec-WebSocket-Protocol",
        &offer(&token[..63]),
    );
    let refused = websocket_answered(&ui, &short, None).await;
    seen.push_str(&format!("{:?}", refused.map(|(_, answer)| answer)));
    let (_, opened) = websocket_answered(&ui, &frontend_socket(&ui), None)
        .await
        .expect("opened");
    seen.push_str(&format!("{opened:?}"));
    let mut socket = websocket(&ui, &ui.own(), None).await.unwrap();
    let watching = ask(&mut socket, json!({"cmd": "watch", "fleets": []})).await;
    assert!(watching.get("ok").is_some(), "{watching}");
    seen.push_str(&watching.to_string());
    seen.push_str(&ask(&mut socket, json!({"cmd": "hello"})).await.to_string());
    seen.push_str(
        &ask(&mut socket, json!({"cmd": "nonsense"}))
            .await
            .to_string(),
    );
    while let Ok(Some(Ok(message))) = timeout(Duration::from_millis(200), socket.next()).await {
        seen.push_str(&message.to_string());
    }
    let logged = ui.logged();
    assert!(
        logged.lines().count() >= 4,
        "every refusal is logged: {logged}"
    );
    seen.push_str(&logged);
    seen.push_str(&format!("{:?}", ui.launch));
    seen.push_str(&format!("{:?}", Options::default()));
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), Options::default())
        .await
        .unwrap();
    let other = listener.launch().bearer().to_string();
    seen.push_str(&format!("{listener:?}"));
    for (secret, what) in [(&token, "token"), (&other, "another listener's token")] {
        // Never the text seen in the message: it would hold the secret that leaked.
        assert!(!seen.contains(secret.as_str()), "the {what} leaked");
        assert!(!seen.contains(&secret[..16]), "part of the {what} leaked");
    }
    assert!(seen.contains("[redacted]"), "{seen}");
}
