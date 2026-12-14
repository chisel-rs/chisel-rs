//! The chisel-rs-app control API on the control plane's wire (crs-jnep.31; decision 0010 §4,
//! 0023 §6.3): requests over `POST /api/v1/control`, and requests, answers and the events of
//! watched fleets over the WebSocket at `/api/v1/control/events`. The golden fixtures of
//! `fixtures/control_api.json` cross the real transport, and both endpoints keep the REST routes'
//! session, Host and Origin guards.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use chisel_app::api::{
    ErrorCode, Event, Fleet, FleetsReply, HelloReply, Outcome, Reply as ApiReply, Response,
};
use chisel_control_plane::limits::{Limits, Rate};
use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const CONTROL: &str = "/api/v1/control";
const EVENTS: &str = "/api/v1/control/events";
/// The fleet the fixtures name; each test puts a real fleet's id in its place.
const FIXTURE_FLEET: &str = "fl_7a3e";

fn fixtures() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/control_api.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A fixture's JSON with the fixture fleet replaced by `fleet`.
fn with_fleet(json: &Value, fleet: &str) -> Value {
    serde_json::from_str(&json.to_string().replace(FIXTURE_FLEET, fleet)).unwrap()
}

/// Posts `body` to the control endpoint as JSON.
async fn control(h: &Harness, who: As<'_>, body: impl Into<String>) -> Reply {
    let request = Harness::request(Method::POST, CONTROL, who)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.into()))
        .unwrap();
    h.send(request).await
}

/// A JSON post to the control endpoint with this `Host`, `Origin` and credential header, as no
/// well-behaved client would send it.
fn post_as(
    host: &str,
    origin: Option<&str>,
    (name, value): (header::HeaderName, String),
    body: &'static str,
) -> axum::http::Request<Body> {
    let mut b = axum::http::Request::builder()
        .method(Method::POST)
        .uri(CONTROL)
        .header(header::HOST, host)
        .header(name, value)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(origin) = origin {
        b = b.header(header::ORIGIN, origin);
    }
    b.body(Body::from(body)).unwrap()
}

/// A request over the 64 KiB bound on a message.
fn oversized() -> String {
    format!(
        r#"{{"v":1,"id":2,"cmd":"hello","pad":"{}"}}"#,
        "x".repeat(70 * 1024)
    )
}

/// The control API response in a reply's body.
fn response(reply: &Reply) -> Response {
    serde_json::from_value(reply.body.clone())
        .unwrap_or_else(|e| panic!("not a control API response ({e}): {}", reply.body))
}

fn refusal(response: &Response) -> (ErrorCode, &str) {
    match &response.outcome {
        Outcome::Error(e) => (e.code, e.text.as_str()),
        Outcome::Ok(reply) => panic!("expected a refusal, got {reply:?}"),
    }
}

/// Alpha's fleet `edge`, created through the REST API.
async fn fleet(h: &Harness, token: &str, name: &str) -> String {
    let reply = h
        .post("/api/v1/fleets", As::Cli(token), json!({ "name": name }))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "create fleet: {}", reply.body);
    reply.body["id"].as_str().unwrap().to_string()
}

/// The commands the control plane answers today; the rest are refused as `not-available`.
const SERVED: [&str; 3] = ["hello", "watch", "fleets.list"];

#[tokio::test]
async fn every_fixture_request_is_answered_over_post() {
    let (h, token) = alpha().await;
    let edge = fleet(&h, &token, "edge").await;
    for request in fixtures()["requests"].as_array().unwrap() {
        let json = with_fleet(&request["json"], &edge);
        let cmd = json["cmd"].as_str().unwrap().to_string();
        let reply = control(&h, As::Cli(&token), json.to_string()).await;
        let answer = response(&reply);
        assert_eq!(
            answer.id,
            json["id"].as_u64().unwrap(),
            "{cmd}: the id is echoed"
        );
        assert_eq!(answer.v, 1, "{cmd}");
        match cmd.as_str() {
            "hello" => {
                assert_eq!(reply.status, StatusCode::OK);
                let expected = HelloReply {
                    versions: vec![1],
                    build: env!("CARGO_PKG_VERSION").into(),
                    commands: SERVED.iter().map(|c| c.to_string()).collect(),
                };
                assert_eq!(answer.outcome, Outcome::Ok(ApiReply::Hello(expected)));
            }
            "fleets.list" => {
                assert_eq!(reply.status, StatusCode::OK);
                let expected = FleetsReply {
                    fleets: vec![Fleet {
                        id: edge.clone(),
                        name: "edge".into(),
                        created: START,
                    }],
                };
                assert_eq!(answer.outcome, Outcome::Ok(ApiReply::FleetsList(expected)));
            }
            "watch" => {
                let (code, text) = refusal(&answer);
                assert_eq!(code, ErrorCode::NotAvailable, "watch over POST");
                assert!(text.contains(EVENTS), "watch says where: {text}");
            }
            "status.get" | "mappings.list" | "sessions.list" => {
                assert_eq!(reply.status, StatusCode::NOT_IMPLEMENTED, "{cmd}");
                let (code, text) = refusal(&answer);
                assert_eq!(code, ErrorCode::NotAvailable, "{cmd}");
                assert_eq!(text, "the control plane runs no engine", "{cmd}");
            }
            "profiles.list" | "profile.save" | "profile.delete" | "profile.import"
            | "profile.export" | "profile.pin" | "secret.set" | "secret.forget"
            | "link.connect" | "link.disconnect" | "vpn.get" | "vpn.set" => {
                // The app's commands (crs-jnep.30, crs-jnep.7): its profiles, secrets, links and
                // their VPN are its own.
                assert_eq!(reply.status, StatusCode::NOT_IMPLEMENTED, "{cmd}");
                let (code, text) = refusal(&answer);
                assert_eq!(code, ErrorCode::NotAvailable, "{cmd}");
                assert!(text.contains("the app does"), "{cmd}: {text}");
            }
            _ => {
                assert_eq!(reply.status, StatusCode::NOT_IMPLEMENTED, "{cmd}");
                let (code, text) = refusal(&answer);
                assert_eq!(code, ErrorCode::NotAvailable, "{cmd}");
                assert!(text.contains("not implemented"), "{cmd}: {text}");
            }
        }
    }
}

#[tokio::test]
async fn the_decoding_fixtures_are_answered_over_post_as_the_fixtures_say() {
    let (h, token) = alpha().await;
    for case in fixtures()["decoding"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let reply = control(&h, As::Cli(&token), input).await;
        let answer = response(&reply);
        if let Some(error) = case.get("error") {
            assert_eq!(answer.id, error["id"].as_u64().unwrap(), "{name}");
            let code: ErrorCode = serde_json::from_value(error["code"].clone()).unwrap();
            assert_eq!(refusal(&answer).0, code, "{name}");
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name}");
        } else {
            // Decoded, and answered: the fixture's fleet is none of alpha's.
            assert_eq!(answer.id, case["request"]["id"].as_u64().unwrap(), "{name}");
            assert_eq!(refusal(&answer).0, ErrorCode::NotFound, "{name}");
        }
    }
}

#[tokio::test]
async fn a_version_or_command_the_control_plane_does_not_speak_is_refused() {
    let (h, token) = alpha().await;
    let reply = control(&h, As::Cli(&token), r#"{"v":2,"id":9,"cmd":"hello"}"#).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let answer = response(&reply);
    assert_eq!(answer.id, 9);
    let (code, text) = refusal(&answer);
    assert_eq!(code, ErrorCode::UnsupportedVersion);
    assert!(text.contains("version 1"), "{text}");

    let reply = control(
        &h,
        As::Cli(&token),
        r#"{"v":1,"id":10,"cmd":"fleet.delete","fleet":"x"}"#,
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let answer = response(&reply);
    assert_eq!(answer.id, 10);
    assert_eq!(refusal(&answer).0, ErrorCode::UnknownCommand);
}

#[tokio::test]
async fn fleet_commands_reach_only_the_callers_own_fleets() {
    let (h, a) = alpha().await;
    let edge = fleet(&h, &a, "edge").await;
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    for fleet in [
        edge.as_str(),
        "not-an-id",
        "00000000000000000000000000000000",
    ] {
        let body = json!({"v": 1, "id": 3, "cmd": "nodes.list", "fleet": fleet});
        let reply = control(&h, As::Cli(&b), body.to_string()).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{fleet}");
        let answer = response(&reply);
        assert_eq!((answer.id, refusal(&answer).0), (3, ErrorCode::NotFound));
    }
    let list = control(&h, As::Cli(&b), r#"{"v":1,"id":4,"cmd":"fleets.list"}"#).await;
    assert_eq!(
        response(&list).outcome,
        Outcome::Ok(ApiReply::FleetsList(FleetsReply { fleets: vec![] }))
    );
}

#[tokio::test]
async fn the_post_endpoint_has_the_rest_routes_guards() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    let hello = r#"{"v":1,"id":1,"cmd":"hello"}"#;

    // Signed in as a CLI, with no Origin; as a browser, from the service's origin.
    assert_eq!(
        control(&h, As::Cli(&cli), hello).await.status,
        StatusCode::OK
    );
    let reply = control(&h, As::Browser(&browser), hello).await;
    assert_eq!(reply.status, StatusCode::OK);

    // Not signed in: refused in the control API's shape, with the request's id.
    let reply = control(&h, As::Nobody, hello).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let answer = response(&reply);
    assert_eq!(
        (answer.id, refusal(&answer).0),
        (1, ErrorCode::SignInRequired)
    );

    // Another Host (DNS rebinding).
    let bearer = (header::AUTHORIZATION, format!("Bearer {cli}"));
    let reply = h.send(post_as("evil.test", None, bearer, hello)).await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::BAD_REQUEST, "bad-host")
    );

    // The browser's cookie from another origin, or with no Origin (CSRF).
    for origin in [Some("https://evil.test"), None] {
        let cookie = (header::COOKIE, format!("__Host-chisel-session={browser}"));
        let reply = h.send(post_as(HOST, origin, cookie, hello)).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "bad-origin"),
            "{origin:?}"
        );
    }

    // A body a cross-site form could send: not JSON's content type.
    let request = Harness::request(Method::POST, CONTROL, As::Browser(&browser))
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(hello))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(refusal(&response(&reply)).0, ErrorCode::BadRequest);

    // A request over the size bound.
    let reply = control(&h, As::Cli(&cli), oversized()).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(refusal(&response(&reply)).0, ErrorCode::BadRequest);
}

// The WebSocket, over a real listener.

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Serves the harness's service on a loopback port.
async fn serve(h: &Harness) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = h.service.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

/// Opens the events socket with `Host` `host`, the given `Origin`, signed in as `who` (a
/// browser's cookie goes without an Origin unless `origin` gives one).
async fn open_with(
    addr: SocketAddr,
    host: &str,
    origin: Option<&str>,
    who: As<'_>,
) -> Result<Socket, StatusCode> {
    let mut request = format!("ws://{addr}{EVENTS}")
        .into_client_request()
        .unwrap();
    let headers = request.headers_mut();
    headers.insert(header::HOST, host.parse().unwrap());
    if let Some(origin) = origin {
        headers.insert(header::ORIGIN, origin.parse().unwrap());
    }
    match who {
        As::Nobody => {}
        As::Cli(token) => {
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
        }
        As::Browser(token) => {
            headers.insert(
                header::COOKIE,
                format!("__Host-chisel-session={token}").parse().unwrap(),
            );
        }
    }
    match tokio_tungstenite::connect_async(request).await {
        Ok((socket, _)) => Ok(socket),
        Err(tungstenite::Error::Http(response)) => Err(response.status()),
        Err(e) => panic!("the upgrade failed: {e}"),
    }
}

/// Opens the events socket as a browser does: the service's Host and Origin.
async fn open(addr: SocketAddr, who: As<'_>) -> Socket {
    open_with(addr, HOST, Some(ORIGIN), who)
        .await
        .expect("the upgrade")
}

/// The next text message, as JSON, or `None` if none comes within `wait`.
async fn next(socket: &mut Socket, wait: Duration) -> Option<Value> {
    loop {
        match tokio::time::timeout(wait, socket.next()).await.ok()?? {
            Ok(Message::Text(text)) => return Some(serde_json::from_str(&text).unwrap()),
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Ok(other) => panic!("expected text, got {other:?}"),
            Err(e) => panic!("the socket failed: {e}"),
        }
    }
}

/// Sends a request and reads its answer.
async fn ask(socket: &mut Socket, request: Value) -> Value {
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    next(socket, Duration::from_secs(5))
        .await
        .expect("an answer")
}

/// Whether the service closes the socket within `wait`.
async fn closes(socket: &mut Socket, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, socket.next()).await {
            Err(_) => return false,
            Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// The close code of an accepted socket the service closes at once: its very first frame must
/// be the close, with nothing (no answer, no event) before it.
async fn closed_at_once(socket: &mut Socket) -> u16 {
    match tokio::time::timeout(Duration::from_secs(3), socket.next()).await {
        Ok(Some(Ok(Message::Close(Some(frame))))) => frame.code.into(),
        other => panic!("expected a close frame first, got {other:?}"),
    }
}

/// The close code the service sends within `wait`, skipping any answers and events before it.
async fn close_code(socket: &mut Socket, wait: Duration) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, socket.next()).await {
            Ok(Some(Ok(Message::Close(Some(frame))))) => return Some(frame.code.into()),
            Ok(Some(Ok(Message::Close(None)) | Err(_)) | None) | Err(_) => return None,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

/// The application close code for a session over its socket limit (B-519), or a socket that kept
/// sending past its refusals (B-522).
const CLOSE_TOO_MANY: u16 = 4029;

#[tokio::test]
async fn the_websocket_carries_requests_and_the_events_of_watched_fleets() {
    let (h, token) = alpha().await;
    let edge = fleet(&h, &token, "edge").await;
    let core = fleet(&h, &token, "core").await;
    let browser = h.browser_login(&token).await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Browser(&browser)).await;
    let fixtures = fixtures();

    let hello = ask(&mut socket, json!({"v": 1, "id": 1, "cmd": "hello"})).await;
    assert_eq!(hello["ok"]["commands"], json!(SERVED), "{hello}");

    // The fixture's watch, and its fixture answer, exactly.
    let watch = &fixtures["requests"].as_array().unwrap()[4];
    assert_eq!(watch["name"], "watch");
    let answer = ask(&mut socket, with_fleet(&watch["json"], &edge)).await;
    let expected = fixtures["responses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "watch")
        .unwrap();
    assert_eq!(answer, expected["json"]);

    // Each fleet event fixture, for the watched fleet, arrives as the fixture says; an event of
    // a fleet the socket does not watch never does.
    let fleet_events: Vec<Value> = fixtures["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["json"].clone())
        .filter(|e| e.get("fleet").is_some())
        .collect();
    assert_eq!(fleet_events.len(), 3, "node.report, rollout and release");
    for event in &fleet_events {
        let elsewhere: Event = serde_json::from_value(with_fleet(event, &core)).unwrap();
        h.service.publish(elsewhere.event);
        let here = with_fleet(event, &edge);
        let ours: Event = serde_json::from_value(here.clone()).unwrap();
        h.service.publish(ours.event);
        let got = next(&mut socket, Duration::from_secs(5)).await;
        assert_eq!(got.as_ref(), Some(&here));
    }
    assert_eq!(next(&mut socket, Duration::from_millis(300)).await, None);

    // One watch per socket.
    let again = ask(
        &mut socket,
        json!({"v": 1, "id": 6, "cmd": "watch", "fleets": []}),
    )
    .await;
    assert_eq!(again["error"]["code"], "conflict", "{again}");
    // A refused version keeps its id here too.
    let old = ask(&mut socket, json!({"v": 2, "id": 7, "cmd": "hello"})).await;
    assert_eq!(
        (old["id"].as_u64(), old["error"]["code"].as_str()),
        (Some(7), Some("unsupported-version"))
    );
}

#[tokio::test]
async fn another_tenants_fleet_cannot_be_watched() {
    let (h, a) = alpha().await;
    let edge = fleet(&h, &a, "edge").await;
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&b)).await;
    let answer = ask(
        &mut socket,
        json!({"v": 1, "id": 5, "cmd": "watch", "fleets": [edge]}),
    )
    .await;
    assert_eq!(answer["error"]["code"], "not-found", "{answer}");
}

#[tokio::test]
async fn the_websocket_upgrade_checks_host_origin_and_sign_in() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    let addr = serve(&h).await;

    // A page on another origin, with the browser's cookie: refused before the upgrade.
    let cross = open_with(addr, HOST, Some("https://evil.test"), As::Browser(&browser)).await;
    assert_eq!(cross.err(), Some(StatusCode::FORBIDDEN));
    // A browser's cookie with no Origin.
    let bare = open_with(addr, HOST, None, As::Browser(&browser)).await;
    assert_eq!(bare.err(), Some(StatusCode::FORBIDDEN));
    // A bearer token from another origin.
    let cross = open_with(addr, HOST, Some("https://evil.test"), As::Cli(&cli)).await;
    assert_eq!(cross.err(), Some(StatusCode::FORBIDDEN));
    // Another Host (DNS rebinding).
    let rebound = open_with(addr, "evil.test", Some(ORIGIN), As::Browser(&browser)).await;
    assert_eq!(rebound.err(), Some(StatusCode::BAD_REQUEST));
    // Not signed in, from another origin: still refused before the upgrade, for Origin.
    let cross = open_with(addr, HOST, Some("https://evil.test"), As::Nobody).await;
    assert_eq!(cross.err(), Some(StatusCode::FORBIDDEN));
    // Not signed in, or with a session that is not live, from the service's origin: accepted,
    // then closed with policy (1008), so a browser can tell it from a lost connection.
    let mut nobody = open_with(addr, HOST, Some(ORIGIN), As::Nobody)
        .await
        .expect("accepted, then closed");
    assert_eq!(closed_at_once(&mut nobody).await, 1008);
    let mut stale = open_with(addr, HOST, Some(ORIGIN), As::Browser("not-a-session"))
        .await
        .expect("accepted, then closed");
    assert_eq!(closed_at_once(&mut stale).await, 1008);
    // A plain GET, not an upgrade, keeps its HTTP answer.
    let plain = h.call(Method::GET, EVENTS, As::Nobody, None).await;
    assert_eq!(plain.status, StatusCode::UNAUTHORIZED, "{}", plain.body);

    // A CLI, with no Origin, and a browser from the service's origin.
    assert!(open_with(addr, HOST, None, As::Cli(&cli)).await.is_ok());
    assert!(
        open(addr, As::Browser(&browser))
            .await
            .close(None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_session_holds_at_most_four_websockets() {
    let (h, cli) = alpha().await;
    let edge = fleet(&h, &cli, "edge").await;
    let other = h.login("alpha", "ann", &key(1)).await;
    let addr = serve(&h).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut socket = open(addr, As::Cli(&cli)).await;
        let answer = ask(
            &mut socket,
            json!({"v": 1, "id": 1, "cmd": "watch", "fleets": [edge]}),
        )
        .await;
        assert_eq!(answer["ok"]["cmd"], "watch", "{answer}");
        held.push(socket);
    }
    // The fifth is accepted, then closed with the application code for the limit; the tenant's
    // events published meanwhile never reach it, and it takes no place.
    let release = fixtures()["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["json"]["event"] == "release")
        .map(|e| with_fleet(&e["json"], &edge))
        .unwrap();
    for _ in 0..3 {
        let mut fifth = open_with(addr, HOST, Some(ORIGIN), As::Cli(&cli))
            .await
            .expect("accepted, then closed");
        let published: Event = serde_json::from_value(release.clone()).unwrap();
        h.service.publish(published.event);
        assert_eq!(closed_at_once(&mut fifth).await, CLOSE_TOO_MANY);
    }
    // Another session of the same operator has its own four.
    let mut theirs = open(addr, As::Cli(&other)).await;
    let hello = ask(&mut theirs, json!({"v": 1, "id": 1, "cmd": "hello"})).await;
    assert_eq!(hello["ok"]["cmd"], "hello");

    // Closing one frees exactly one place.
    held.pop().unwrap().close(None).await.unwrap();
    let mut reopened = None;
    for _ in 0..50 {
        let mut socket = open(addr, As::Cli(&cli)).await;
        let probe = json!({"v": 1, "id": 2, "cmd": "hello"});
        socket
            .send(Message::Text(probe.to_string().into()))
            .await
            .unwrap();
        if next_or_close(&mut socket).await.is_some() {
            reopened = Some(socket);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reopened.is_some(), "a closed socket frees its place");
    let mut sixth = open(addr, As::Cli(&cli)).await;
    assert_eq!(closed_at_once(&mut sixth).await, CLOSE_TOO_MANY);
}

/// The next text message, or `None` if the service closes the socket first.
async fn next_or_close(socket: &mut Socket) -> Option<Value> {
    match tokio::time::timeout(Duration::from_secs(3), socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => Some(serde_json::from_str(&text).unwrap()),
        Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => None,
        other => panic!("expected an answer or a close, got {other:?}"),
    }
}

#[tokio::test]
async fn signing_out_closes_the_sessions_websockets() {
    let (h, cli) = alpha().await;
    let other = h.login("alpha", "ann", &key(1)).await;
    let addr = serve(&h).await;
    let mut ours = open(addr, As::Cli(&cli)).await;
    let mut theirs = open(addr, As::Cli(&other)).await;
    let reply = h
        .call(Method::POST, "/api/v1/logout", As::Cli(&cli), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(
        close_code(&mut ours, Duration::from_secs(3)).await,
        Some(1008)
    );
    // Another session's socket stays open.
    let hello = ask(&mut theirs, json!({"v": 1, "id": 1, "cmd": "hello"})).await;
    assert_eq!(hello["ok"]["cmd"], "hello");
}

#[tokio::test]
async fn an_expired_session_loses_its_websocket() {
    let (h, cli) = alpha().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    // A CLI session lasts 12 hours.
    h.clock.advance(12 * 3600 + 1);
    assert_eq!(
        close_code(&mut socket, Duration::from_secs(8)).await,
        Some(1008)
    );
}

#[tokio::test]
async fn a_message_over_the_size_bound_closes_the_websocket() {
    let (h, cli) = alpha().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    let _ = socket.send(Message::Text(oversized().into())).await;
    // Message too big (1009), not a bare drop a browser reads as a lost connection.
    assert_eq!(
        close_code(&mut socket, Duration::from_secs(3)).await,
        Some(1009)
    );
}

#[tokio::test]
async fn only_a_change_that_ends_a_session_wakes_the_sockets() {
    let (h, cli) = alpha().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    // Past the socket's first check; its next is 5 s away.
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The socket's session expires; a later one of the same operator does not.
    h.clock.advance(11 * 3600);
    let other = h.login("alpha", "ann", &key(1)).await;
    h.clock.advance(3600 + 1);

    // Requests that end no session, signed in or not, leave the socket asleep.
    h.post(
        "/api/v1/login/challenge",
        As::Nobody,
        json!({"tenant": "alpha", "operator": "ann"}),
    )
    .await;
    h.start_browser().await;
    let hello = control(&h, As::Cli(&other), r#"{"v":1,"id":1,"cmd":"hello"}"#).await;
    assert_eq!(hello.status, StatusCode::OK);
    assert!(
        !closes(&mut socket, Duration::from_millis(800)).await,
        "a request that ends no session woke the socket"
    );

    // A sign-out wakes it, and it finds its own session gone.
    let reply = h
        .call(Method::POST, "/api/v1/logout", As::Cli(&other), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(closes(&mut socket, Duration::from_millis(1500)).await);
}

#[tokio::test]
async fn a_burst_of_one_tenants_events_does_not_close_another_tenants_socket() {
    let (h, a) = alpha().await;
    let edge = fleet(&h, &a, "edge").await;
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    let core = fleet(&h, &b, "core").await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&b)).await;
    let answer = ask(
        &mut socket,
        json!({"v": 1, "id": 1, "cmd": "watch", "fleets": [core]}),
    )
    .await;
    assert_eq!(answer["ok"]["cmd"], "watch", "{answer}");

    let report = fixtures()["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["json"]["event"] == "node.report")
        .unwrap()["json"]
        .clone();
    // Alpha's burst, far past what one socket may fall behind by, with no pause for beta's
    // socket to read.
    let alphas: Event = serde_json::from_value(with_fleet(&report, &edge)).unwrap();
    for _ in 0..3000 {
        h.service.publish(alphas.event.clone());
    }
    let betas = with_fleet(&report, &core);
    let event: Event = serde_json::from_value(betas.clone()).unwrap();
    h.service.publish(event.event);
    assert_eq!(next(&mut socket, Duration::from_secs(5)).await, Some(betas));
}

// Messages on an open socket count against the tenant's `tenant-api` bucket (crs-zjw4, B-522).

/// The refused messages in a row after which the service closes a socket (B-522).
const MAX_REFUSALS: usize = 32;

/// Tenant `alpha`, signed in through the CLI, with a `tenant-api` bucket of three requests at
/// once, refilled at six a minute (one every ten seconds).
async fn alpha_with_three_requests() -> (Harness, String) {
    let h = Harness::with_limits(Limits {
        tenant_api: Rate::new(3, 6),
        ..Limits::default()
    });
    h.setup("alpha", "ann", &key(1)).await;
    let token = h.login("alpha", "ann", &key(1)).await;
    (h, token)
}

/// Sends one text message.
async fn say(socket: &mut Socket, text: impl Into<String>) {
    socket
        .send(Message::Text(text.into().into()))
        .await
        .unwrap();
}

/// Asserts `answer` refuses request `id` as `rate-limited`, to be retried in `retry_after` s.
fn assert_socket_limited(answer: &Value, id: u64, retry_after: u64) {
    assert_eq!(answer["v"], 1, "{answer}");
    assert_eq!(answer["id"], id, "{answer}");
    assert_eq!(answer["error"]["code"], "rate-limited", "{answer}");
    assert_eq!(answer["error"]["retry_after"], retry_after, "{answer}");
    let typed: Response = serde_json::from_value(answer.clone()).expect("a typed response");
    assert_eq!(refusal(&typed).0, ErrorCode::RateLimited);
}

#[tokio::test]
async fn a_socket_flood_is_refused_once_the_tenants_bucket_is_empty() {
    let (h, cli) = alpha_with_three_requests().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    for id in 1..=3 {
        let answer = ask(&mut socket, json!({"v": 1, "id": id, "cmd": "hello"})).await;
        assert_eq!(answer["ok"]["cmd"], "hello", "{answer}");
    }
    // The refusal carries the request's id and when to retry, and the socket stays open.
    for id in 4..=6 {
        let answer = ask(&mut socket, json!({"v": 1, "id": id, "cmd": "hello"})).await;
        assert_socket_limited(&answer, id, 10);
    }
    // Counted before it is read: a message that is no request, or binary, is refused for the
    // rate, not for its form.
    say(&mut socket, "hello").await;
    assert_socket_limited(
        &next(&mut socket, Duration::from_secs(5)).await.unwrap(),
        0,
        10,
    );
    socket
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    assert_socket_limited(
        &next(&mut socket, Duration::from_secs(5)).await.unwrap(),
        0,
        10,
    );
    // Once the bucket refills, the same socket is answered again.
    h.clock.advance(10);
    let answer = ask(&mut socket, json!({"v": 1, "id": 7, "cmd": "hello"})).await;
    assert_eq!(answer["ok"]["cmd"], "hello", "{answer}");
}

#[tokio::test]
async fn rest_requests_and_socket_messages_share_the_tenants_bucket() {
    let (h, cli) = alpha_with_three_requests().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    // Two REST requests and one message spend the burst...
    for _ in 0..2 {
        assert_eq!(
            h.get("/api/v1/me", As::Cli(&cli)).await.status,
            StatusCode::OK
        );
    }
    let answer = ask(&mut socket, json!({"v": 1, "id": 1, "cmd": "hello"})).await;
    assert_eq!(answer["ok"]["cmd"], "hello", "{answer}");
    // ...so the socket is refused, and so are REST and POST.
    let answer = ask(&mut socket, json!({"v": 1, "id": 2, "cmd": "hello"})).await;
    assert_socket_limited(&answer, 2, 10);
    let me = h.get("/api/v1/me", As::Cli(&cli)).await;
    assert_eq!(me.status, StatusCode::TOO_MANY_REQUESTS, "{}", me.body);
    let post = control(&h, As::Cli(&cli), r#"{"v":1,"id":3,"cmd":"hello"}"#).await;
    assert_eq!(post.status, StatusCode::TOO_MANY_REQUESTS, "{}", post.body);

    // And a socket's messages spend what REST would have had: another session of the tenant, on
    // another socket, too.
    h.clock.advance(10);
    let other = h.login("alpha", "ann", &key(1)).await;
    let mut theirs = open(addr, As::Cli(&other)).await;
    let answer = ask(&mut theirs, json!({"v": 1, "id": 1, "cmd": "hello"})).await;
    assert_eq!(answer["ok"]["cmd"], "hello", "{answer}");
    let me = h.get("/api/v1/me", As::Cli(&cli)).await;
    assert_eq!(me.status, StatusCode::TOO_MANY_REQUESTS, "{}", me.body);
}

#[tokio::test]
async fn a_socket_survives_refusals_then_closes_past_the_abuse_bound() {
    let (h, cli) = alpha_with_three_requests().await;
    let addr = serve(&h).await;
    let mut socket = open(addr, As::Cli(&cli)).await;
    for id in 1..=3 {
        ask(&mut socket, json!({"v": 1, "id": id, "cmd": "hello"})).await;
    }
    // Up to the bound, every refused message is answered and the socket stays open.
    for id in 0..MAX_REFUSALS as u64 {
        let answer = ask(&mut socket, json!({"v": 1, "id": 100 + id, "cmd": "hello"})).await;
        assert_socket_limited(&answer, 100 + id, 10);
    }
    // A message that is answered starts the count again.
    h.clock.advance(10);
    let answer = ask(&mut socket, json!({"v": 1, "id": 200, "cmd": "hello"})).await;
    assert_eq!(answer["ok"]["cmd"], "hello", "{answer}");
    for id in 0..MAX_REFUSALS as u64 {
        let answer = ask(&mut socket, json!({"v": 1, "id": 300 + id, "cmd": "hello"})).await;
        assert_socket_limited(&answer, 300 + id, 10);
    }
    // One more refused message in a row closes the socket with 4029, unanswered.
    say(
        &mut socket,
        json!({"v": 1, "id": 400, "cmd": "hello"}).to_string(),
    )
    .await;
    assert_eq!(
        closed_at_once(&mut socket).await,
        CLOSE_TOO_MANY,
        "the abuse bound closes with 4029"
    );
}
