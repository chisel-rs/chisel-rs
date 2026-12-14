//! The chisel-rs-app control API on the control plane's wire (decision 0010 §4, 0023 §6.3;
//! crs-jnep.31): the same typed, versioned messages the GUI's frontend speaks to every endpoint.
//!
//! - `POST /api/v1/control` takes one [`Request`] and answers its [`Response`].
//! - `GET /api/v1/control/events` upgrades to a WebSocket that takes requests as text messages
//!   and answers each, and after `watch` also sends the [`Event`]s of the fleets it watches.
//!
//! Both sit behind the REST routes' guards (`Host` on every request, `Origin` on the POST by the
//! service's middleware) and need a live session, a CLI's bearer token or a browser's cookie.
//! The upgrade is a GET, which the middleware lets through without `Origin`, so it checks
//! `Origin` itself: a page on another origin cannot open a socket with the browser's cookie.
//! A message is at most [`MAX_MESSAGE`] bytes, a session holds at most [`MAX_SOCKETS`] sockets,
//! and a socket closes once its session ends. Every message counts against its tenant's
//! `tenant-api` rate, the one REST and the POST count against, before it is read; a refused one
//! is answered `rate-limited`, and a socket that keeps sending past [`MAX_REFUSALS`] is closed.
//!
//! The control plane runs no engine, so the engine's commands are `not-available`. Nodes,
//! releases and rollouts come with slices C2 to C4; until then their commands, for a fleet of the
//! caller's own tenant, are `not-available` and say so. Nothing is ever answered with made-up
//! data.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response as HttpResponse};
use chisel_app::api::{
    ApiError, Command, ErrorCode, Event, EventKind, Fleet, FleetsReply, HelloReply, Outcome, Reply,
    Request, Response, VERSIONS, decode_request, request_id,
};
use tokio::sync::broadcast;

use crate::api::{self, Credential};
use crate::data::{self, Session, TenantScope};
use crate::guards;
use crate::ids::{FleetId, SessionId, TenantId};
use crate::limits::{Kind, Limited, Subject};
use crate::roles::Permission;
use crate::service::{Inner, locked};

/// The largest request, over POST or as one WebSocket message.
pub(crate) const MAX_MESSAGE: usize = 64 * 1024;
/// The most event sockets one session holds at once.
pub(crate) const MAX_SOCKETS: usize = 4;
/// The events a socket may fall behind by before it is closed (it reconnects and reads again).
pub(crate) const EVENT_BACKLOG: usize = 1024;
/// How often an open socket checks that its session has not expired or gone idle. A revocation
/// is noticed at once: every state change that succeeds wakes the sockets ([`Inner::changes`]).
const RECHECK: Duration = Duration::from_secs(5);
/// The application close code (4000-4999) for a socket over its session's [`MAX_SOCKETS`], or one
/// that kept sending past [`MAX_REFUSALS`]: 4000 plus HTTP's 429, so a browser, which sees no
/// status for a refused upgrade, can tell it.
const CLOSE_TOO_MANY: u16 = 4029;
/// The `rate-limited` refusals in a row a socket is answered; one more closes it with
/// [`CLOSE_TOO_MANY`]. A client that waits as told is answered before it gets here.
const MAX_REFUSALS: u32 = 32;
/// How long a socket that the service closes waits for the peer's close before it drops the
/// connection, so a message still in flight cannot reset it before the peer reads the close.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// Where the events are.
const EVENTS_PATH: &str = "/api/v1/control/events";

/// The commands the control plane answers; a shell offers only these (0010 §4).
const SERVED: [&str; 3] = ["hello", "watch", "fleets.list"];

/// An event of one fleet, written once for every socket that watches it.
#[derive(Debug)]
pub(crate) struct Published {
    fleet: FleetId,
    json: String,
}

impl Published {
    /// A fleet's event, or `None` for an engine's event or a fleet that is no id.
    pub fn new(event: EventKind) -> Option<Published> {
        let fleet = match &event {
            EventKind::NodeReport(e) => &e.fleet,
            EventKind::Rollout(e) => &e.fleet,
            EventKind::Release(e) => &e.fleet,
            _ => return None,
        };
        let fleet = FleetId::parse(fleet)?;
        let json = serde_json::to_string(&Event::new(event)).ok()?;
        Some(Published { fleet, json })
    }
}

fn refuse(code: ErrorCode, text: impl Into<String>) -> ApiError {
    ApiError::new(code, text)
}

fn not_found() -> ApiError {
    refuse(ErrorCode::NotFound, "not found")
}

impl From<data::Error> for ApiError {
    fn from(e: data::Error) -> ApiError {
        match e {
            data::Error::NotFound => not_found(),
            data::Error::Conflict(why) => refuse(ErrorCode::Conflict, why),
            data::Error::Invalid(why) => refuse(ErrorCode::BadRequest, why),
            data::Error::Storage(why) => {
                eprintln!("control plane: storage: {why}");
                refuse(ErrorCode::Internal, "internal error")
            }
        }
    }
}

/// The HTTP status a response goes with.
fn status(response: &Response) -> StatusCode {
    let Outcome::Error(error) = &response.outcome else {
        return StatusCode::OK;
    };
    match error.code {
        ErrorCode::BadRequest | ErrorCode::UnsupportedVersion | ErrorCode::UnknownCommand => {
            StatusCode::BAD_REQUEST
        }
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::NotAvailable => StatusCode::NOT_IMPLEMENTED,
        ErrorCode::Forbidden => StatusCode::FORBIDDEN,
        ErrorCode::SignInRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::Conflict => StatusCode::CONFLICT,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        // An engine host's (the app's), which needs secrets; the control plane never sends it.
        ErrorCode::SecretRequired => StatusCode::PRECONDITION_REQUIRED,
    }
}

fn answer(response: Response) -> HttpResponse {
    answer_with(status(&response), response)
}

fn answer_with(status: StatusCode, response: Response) -> HttpResponse {
    (status, Json(response)).into_response()
}

/// Whether the request says its body is JSON. A form on another site can post only
/// `text/plain`, `multipart/form-data` or `application/x-www-form-urlencoded` without a
/// preflight, so this is a second guard behind `Origin`.
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

/// `POST /api/v1/control`: one request, one response.
pub(crate) async fn post(
    State(inner): State<Arc<Inner>>,
    client: api::Client,
    headers: HeaderMap,
    body: Body,
) -> HttpResponse {
    if !is_json(&headers) {
        let refusal = refuse(ErrorCode::BadRequest, "a request is application/json");
        return answer_with(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Response::error(0, refusal),
        );
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_MESSAGE).await else {
        let refusal = refuse(
            ErrorCode::BadRequest,
            format!("a request is at most {MAX_MESSAGE} bytes"),
        );
        return answer_with(StatusCode::PAYLOAD_TOO_LARGE, Response::error(0, refusal));
    };
    let signed_in =
        Credential::signed_in(Credential::of(&headers).as_ref(), &inner, client.group());
    match signed_in {
        Err(refusal) if refusal.is_rate_limited() => refusal.into_response(),
        signed_in => answer(serve(&inner, signed_in.ok(), &bytes, None).0),
    }
}

/// Answers one request, over POST (no `channel` for events) or on a socket, for the caller's
/// live session (`None` when it has none), and says whether the caller is still signed in.
fn serve(
    inner: &Arc<Inner>,
    signed_in: Option<(TenantScope, Session)>,
    body: &[u8],
    channel: Option<&mut Option<Watching>>,
) -> (Response, bool) {
    let request: Request = match decode_request(body) {
        Ok(request) => request,
        Err(refusal) => return (*refusal, true),
    };
    let Some((scope, session)) = signed_in else {
        let refusal = refuse(ErrorCode::SignInRequired, "sign in first");
        return (Response::error(request.id, refusal), false);
    };
    let outcome = if !session.operator.role.allows(Permission::Read) {
        Err(refuse(ErrorCode::Forbidden, "this role may not read"))
    } else {
        match (request.command, channel) {
            (Command::Watch { fleets }, Some(watching)) => watch(inner, scope, &fleets, watching),
            (command, _) => dispatch(inner, scope, command),
        }
    };
    (respond(request.id, outcome), true)
}

fn respond(id: u64, outcome: Result<Reply, ApiError>) -> Response {
    match outcome {
        Ok(reply) => Response::ok(id, reply),
        Err(error) => Response::error(id, error),
    }
}

/// A fleet of the caller's tenant, by its id; any other is `not-found`, like one that does not
/// exist.
fn own_fleet(inner: &Inner, scope: TenantScope, fleet: &str) -> Result<FleetId, ApiError> {
    let id = FleetId::parse(fleet).ok_or_else(not_found)?;
    inner.store.fleet(scope, id)?;
    Ok(id)
}

/// A fleet command the control plane cannot answer yet: checked against the caller's fleets
/// first, so it never says whether another tenant's fleet exists.
fn not_yet(inner: &Inner, scope: TenantScope, fleet: &str, what: &str) -> Result<Reply, ApiError> {
    own_fleet(inner, scope, fleet)?;
    Err(refuse(
        ErrorCode::NotAvailable,
        format!("not implemented yet: {what}"),
    ))
}

/// Answers a command; `watch` only here, where there is no socket to send events on.
fn dispatch(inner: &Inner, scope: TenantScope, command: Command) -> Result<Reply, ApiError> {
    const NODES: &str = "nodes and their reports come with slice C2";
    const RELEASES: &str = "releases come with slice C3";
    const HALTS: &str = "halt requests come with slice C3";
    const ROLLOUTS: &str = "rollouts come with slice C4";
    match command {
        Command::Hello => Ok(Reply::Hello(HelloReply {
            versions: VERSIONS.to_vec(),
            build: env!("CARGO_PKG_VERSION").into(),
            commands: SERVED.iter().map(|c| c.to_string()).collect(),
        })),
        Command::StatusGet | Command::MappingsList | Command::SessionsList => Err(refuse(
            ErrorCode::NotAvailable,
            "the control plane runs no engine",
        )),
        Command::Watch { .. } => Err(refuse(
            ErrorCode::NotAvailable,
            format!("watch on the WebSocket at {EVENTS_PATH}"),
        )),
        Command::ProfilesList
        | Command::ProfileSave { .. }
        | Command::ProfileDelete { .. }
        | Command::ProfileImport { .. }
        | Command::ProfileExport { .. }
        | Command::ProfilePin { .. }
        | Command::SecretSet { .. }
        | Command::SecretForget { .. }
        | Command::LinkConnect { .. }
        | Command::LinkDisconnect
        | Command::VpnGet
        | Command::VpnSet { .. } => Err(refuse(
            ErrorCode::NotAvailable,
            "the control plane holds no profiles, secrets or links: the app does",
        )),
        Command::FleetsList => {
            let fleets = inner
                .store
                .fleets(scope)?
                .into_iter()
                .map(|f| Fleet {
                    id: f.id.to_string(),
                    name: f.name,
                    created: f.created,
                })
                .collect();
            Ok(Reply::FleetsList(FleetsReply { fleets }))
        }
        Command::NodesList { fleet } | Command::NodeGet { fleet, .. } => {
            not_yet(inner, scope, &fleet, NODES)
        }
        Command::ReleasesList { fleet } | Command::ReleaseGet { fleet, .. } => {
            not_yet(inner, scope, &fleet, RELEASES)
        }
        Command::HaltRequest { fleet, .. } => not_yet(inner, scope, &fleet, HALTS),
        Command::RolloutGet { fleet, .. }
        | Command::RolloutPause { fleet, .. }
        | Command::RolloutResume { fleet, .. } => not_yet(inner, scope, &fleet, ROLLOUTS),
    }
}

/// A session's place among its sockets, given back when the socket ends.
struct Slot {
    inner: Arc<Inner>,
    session: SessionId,
}

impl Slot {
    /// A place for one more socket of `session`, or `None` when it holds [`MAX_SOCKETS`].
    fn claim(inner: &Arc<Inner>, session: SessionId) -> Option<Slot> {
        let mut sockets = locked(&inner.sockets);
        let count = sockets.entry(session).or_default();
        if *count >= MAX_SOCKETS {
            return None;
        }
        *count += 1;
        Some(Slot {
            inner: inner.clone(),
            session,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut sockets = locked(&self.inner.sockets);
        if let Some(count) = sockets.get_mut(&self.session) {
            *count -= 1;
            if *count == 0 {
                sockets.remove(&self.session);
            }
        }
    }
}

/// `GET /api/v1/control/events`: the upgrade. `Host` (the service's middleware) and `Origin`
/// are refused with an HTTP error before it, so a page on another origin never gets a socket.
/// A browser sees no status for a refused upgrade, so the refusals after those are an accepted
/// socket closed at once with a code it can read: a session that is not live with policy
/// (1008), one over its socket bound with [`CLOSE_TOO_MANY`] ([`Closing`]). Such a socket
/// takes no place and is sent nothing but its close.
pub(crate) async fn events(
    State(inner): State<Arc<Inner>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> HttpResponse {
    if guards::check_origin(&headers, &inner.config.origin).is_err() {
        return api::ApiError::bad_origin().into_response();
    }
    let signed_in = Credential::of(&headers)
        .ok_or_else(api::ApiError::sign_in_required)
        .and_then(|credential| Ok((credential.session(&inner)?, credential)));
    // A tenant's upgrades are limited before any socket is opened for them.
    if let Ok(((scope, _), _)) = &signed_in
        && let Err(refusal) = inner.take(Kind::TenantEvents, Subject::Tenant(scope.tenant()))
    {
        return refusal.into_response();
    }
    let signed_in =
        signed_in.map(|((scope, session), credential)| (scope.tenant(), session, credential));
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade
            .max_message_size(MAX_MESSAGE)
            .max_frame_size(MAX_MESSAGE),
        // Not an upgrade: a plain HTTP answer, the session's refusal first.
        Err(rejection) => {
            return match signed_in {
                Err(e) => e.into_response(),
                Ok(_) => rejection.into_response(),
            };
        }
    };
    let Ok((tenant, session, credential)) = signed_in else {
        return upgrade.on_upgrade(|socket| close(socket, Closing::SignIn));
    };
    let Some(slot) = Slot::claim(&inner, session.id) else {
        return upgrade.on_upgrade(|socket| close(socket, Closing::TooManySockets));
    };
    upgrade.on_upgrade(move |socket| run(inner, socket, tenant, credential, slot))
}

/// What a socket watches, once it has asked.
struct Watching {
    fleets: HashSet<FleetId>,
    events: Subscription,
}

/// A socket's place on its tenant's event channel. The channel is made by the first socket of
/// the tenant that watches and dropped with the last.
struct Subscription {
    inner: Arc<Inner>,
    tenant: TenantId,
    events: Option<broadcast::Receiver<Arc<Published>>>,
}

impl Subscription {
    fn new(inner: &Arc<Inner>, tenant: TenantId) -> Subscription {
        let mut channels = locked(&inner.events);
        let events = channels
            .entry(tenant)
            .or_insert_with(|| broadcast::channel(EVENT_BACKLOG).0)
            .subscribe();
        Subscription {
            inner: inner.clone(),
            tenant,
            events: Some(events),
        }
    }

    async fn recv(&mut self) -> Result<Arc<Published>, broadcast::error::RecvError> {
        match &mut self.events {
            Some(events) => events.recv().await,
            None => Err(broadcast::error::RecvError::Closed),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut channels = locked(&self.inner.events);
        self.events = None;
        if channels
            .get(&self.tenant)
            .is_some_and(|c| c.receiver_count() == 0)
        {
            channels.remove(&self.tenant);
        }
    }
}

/// Sends a fleet's event on its tenant's channel, if any socket of that tenant watches.
pub(crate) fn publish(inner: &Inner, published: Published) {
    if locked(&inner.events).is_empty() {
        return;
    }
    let tenant = match inner.store.fleet_tenant(published.fleet) {
        Ok(Some(tenant)) => tenant,
        Ok(None) => return,
        Err(e) => {
            eprintln!("control plane: storage: {e}");
            return;
        }
    };
    let channel = locked(&inner.events).get(&tenant).cloned();
    if let Some(channel) = channel {
        // A subscriber that left since is no error.
        let _ = channel.send(Arc::new(published));
    }
}

/// The next event of any fleet, or never when the socket watches nothing.
async fn next_event(
    watching: &mut Option<Watching>,
) -> Result<Arc<Published>, broadcast::error::RecvError> {
    match watching {
        Some(w) => w.events.recv().await,
        None => std::future::pending().await,
    }
}

/// Why the service closes a socket: every close code it sends, and the reason with it (B-519).
#[derive(Clone, Copy, Debug)]
enum Closing {
    /// The upgrade came with no live session.
    SignIn,
    /// The session already holds [`MAX_SOCKETS`].
    TooManySockets,
    /// A message over [`MAX_MESSAGE`].
    TooBig,
    /// The session was signed out, revoked, expired or went idle.
    SessionEnded,
    /// The socket fell [`EVENT_BACKLOG`] events behind.
    FellBehind,
    /// The socket sent more than [`MAX_REFUSALS`] messages in a row that were `rate-limited`.
    KeptSending,
}

impl Closing {
    fn frame(self) -> CloseFrame {
        let (code, reason) = match self {
            Closing::SignIn => (close_code::POLICY, "sign in first".to_string()),
            Closing::TooManySockets => (
                CLOSE_TOO_MANY,
                format!("a session holds at most {MAX_SOCKETS} sockets"),
            ),
            Closing::TooBig => (
                close_code::SIZE,
                format!("a message is at most {MAX_MESSAGE} bytes"),
            ),
            Closing::SessionEnded => (close_code::POLICY, "the session ended".to_string()),
            Closing::FellBehind => (
                close_code::AGAIN,
                "the socket fell behind; open it again".to_string(),
            ),
            Closing::KeptSending => (
                CLOSE_TOO_MANY,
                format!("more than {MAX_REFUSALS} rate-limited requests in a row"),
            ),
        };
        CloseFrame {
            code,
            reason: reason.into(),
        }
    }
}

/// Closes a socket, saying why, and waits up to [`CLOSE_WAIT`] for the peer's close.
async fn close(mut socket: WebSocket, why: Closing) {
    if socket
        .send(Message::Close(Some(why.frame())))
        .await
        .is_err()
    {
        return;
    }
    let _ = tokio::time::timeout(CLOSE_WAIT, async {
        while let Some(Ok(_)) = socket.recv().await {}
    })
    .await;
}

/// Whether a socket's error is a message or frame over the bound.
fn too_big(error: &axum::Error) -> bool {
    std::error::Error::source(error)
        .and_then(|e| e.downcast_ref::<tungstenite::Error>())
        .is_some_and(|e| matches!(e, tungstenite::Error::Capacity(_)))
}

/// Serves one socket of `tenant` until it closes, its session ends, it falls behind, or it keeps
/// sending past [`MAX_REFUSALS`].
async fn run(
    inner: Arc<Inner>,
    mut socket: WebSocket,
    tenant: TenantId,
    credential: Credential,
    _slot: Slot,
) {
    let mut changes = inner.changes.subscribe();
    let mut recheck = tokio::time::interval(RECHECK);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watching: Option<Watching> = None;
    let mut quota = Quota { tenant, refused: 0 };
    let live = |inner: &Inner| {
        inner
            .store
            .session_live(&credential.token_hash, inner.now())
            .unwrap_or(false)
    };
    loop {
        tokio::select! {
            message = socket.recv() => {
                let text = match message {
                    Some(Ok(Message::Text(text))) => Some(text),
                    Some(Ok(Message::Binary(_))) => None,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Err(e)) if too_big(&e) => {
                        return close(socket, Closing::TooBig).await;
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                };
                let text = text.as_ref().map(|t| t.as_bytes());
                let answer = quota
                    .refuse(&inner, text)
                    .unwrap_or_else(|| answer_message(&inner, &credential, text, &mut watching));
                if let Some(response) = answer.response
                    && send(&mut socket, &response).await.is_err()
                {
                    return;
                }
                if let Some(why) = answer.then {
                    return close(socket, why).await;
                }
            }
            event = next_event(&mut watching) => match event {
                Ok(published) => {
                    let watched = watching.as_ref().is_some_and(|w| w.fleets.contains(&published.fleet));
                    if watched && socket.send(Message::Text(published.json.clone().into())).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    return close(socket, Closing::FellBehind).await;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            () = woken(&mut changes, &mut recheck) => {
                if !live(&inner) {
                    return close(socket, Closing::SessionEnded).await;
                }
            }
        }
    }
}

/// What a socket does about one message: sends a response, then closes, either or both.
struct Answer {
    response: Option<Response>,
    then: Option<Closing>,
}

impl Answer {
    fn send(response: Response) -> Answer {
        Answer {
            response: Some(response),
            then: None,
        }
    }
}

/// Answers a message that its tenant's rate allowed: a text message is a request, of the
/// socket's session as it is now; a binary one is refused.
fn answer_message(
    inner: &Arc<Inner>,
    credential: &Credential,
    text: Option<&[u8]>,
    watching: &mut Option<Watching>,
) -> Answer {
    let Some(text) = text else {
        let refusal = refuse(ErrorCode::BadRequest, "a request is a text message");
        return Answer::send(Response::error(0, refusal));
    };
    let (response, signed_in) = serve(inner, credential.session(inner).ok(), text, Some(watching));
    Answer {
        response: Some(response),
        then: (!signed_in).then_some(Closing::SessionEnded),
    }
}

/// A socket's place in its tenant's request rate, and its refusals in a row.
struct Quota {
    tenant: TenantId,
    refused: u32,
}

impl Quota {
    /// Takes one request from the tenant's `tenant-api` bucket for a message, before the message
    /// is read, so a request moved from REST to the socket costs the same; `None` when it may be
    /// answered. A refusal answers `rate-limited` with the request's id (`text` is `None` for a
    /// binary message) or, past [`MAX_REFUSALS`] in a row, closes the socket.
    fn refuse(&mut self, inner: &Inner, text: Option<&[u8]>) -> Option<Answer> {
        let Err(Limited { retry_after }) =
            inner.limit(Kind::TenantApi, Subject::Tenant(self.tenant))
        else {
            self.refused = 0;
            return None;
        };
        self.refused += 1;
        if self.refused > MAX_REFUSALS {
            return Some(Answer {
                response: None,
                then: Some(Closing::KeptSending),
            });
        }
        let id = text.map_or(0, request_id);
        Some(Answer::send(Response::error(
            id,
            ApiError::rate_limited(retry_after),
        )))
    }
}

/// When a socket should check its session: after a state change, or at the next recheck.
async fn woken(
    changes: &mut tokio::sync::watch::Receiver<u64>,
    recheck: &mut tokio::time::Interval,
) {
    tokio::select! {
        _ = changes.changed() => {}
        _ = recheck.tick() => {}
    }
}

async fn send(socket: &mut WebSocket, response: &Response) -> Result<(), axum::Error> {
    let json = serde_json::to_string(response).map_err(axum::Error::new)?;
    socket.send(Message::Text(json.into())).await
}

/// `watch`: from now on, this socket gets the events of these fleets of the caller's tenant.
fn watch(
    inner: &Arc<Inner>,
    scope: TenantScope,
    fleets: &[String],
    watching: &mut Option<Watching>,
) -> Result<Reply, ApiError> {
    if watching.is_some() {
        return Err(refuse(
            ErrorCode::Conflict,
            "this socket is already watching",
        ));
    }
    let fleets = fleets
        .iter()
        .map(|fleet| own_fleet(inner, scope, fleet))
        .collect::<Result<HashSet<_>, _>>()?;
    *watching = Some(Watching {
        fleets,
        events: Subscription::new(inner, scope.tenant()),
    });
    Ok(Reply::Watch)
}
