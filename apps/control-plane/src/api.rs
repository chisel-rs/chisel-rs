//! The control API (decision 0023 §1, 0010 §4): sign-in, the browser's sign-in by code,
//! step-up, members and roles, CAs, fleets and the audit, under `/api/v1`.
//!
//! A refusal is `{"error":{"code","text"}}`, as on the client's control socket (0011 §8). An id
//! of another tenant, or one that does not parse, is `not-found`, like one that does not exist.

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::audit;
use crate::data::{
    self, AuditEvent, Lifetime, NewOperator, NewSession, Session, SessionKind, TenantScope,
};
use crate::export::{self, Bounds, Failed};
use crate::frontend;
use crate::guards::{self, PENDING_COOKIE, SESSION_COOKIE};
use crate::ids::{CaId, FleetId, OperatorId, hex, random_bytes, secret, sha256_hex};
use crate::limits::{Address, Group, Kind, Subject};
use crate::login;
use crate::pending::{BROWSER_TTL, Challenge, Purpose};
use crate::roles::{Permission, Role};
use crate::service::{Charge, Inner};

/// A CLI session lasts this long (0023 §4 item 1).
const CLI_LIFETIME: u64 = 12 * 3600;
/// A browser session ends after this long without a request (§4 item 4)...
const BROWSER_IDLE: u64 = 12 * 3600;
/// ...and after this long however active.
const BROWSER_LIFETIME: u64 = 7 * 24 * 3600;
/// Changing members, roles or sign-in policy needs a proof of key this recent (§4 item 5).
const STEP_UP: u64 = 15 * 60;
/// The longest user agent kept for the audit and the CLI's prompt.
const MAX_USER_AGENT: usize = 200;
/// The audit rows an export reads at a time, so it holds the database only briefly.
const EXPORT_PAGE: usize = 1000;

type Shared = State<Arc<Inner>>;

/// A refusal.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    code: &'static str,
    text: String,
    /// `Retry-After`, in seconds.
    retry_after: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, text: impl Into<String>) -> ApiError {
        ApiError {
            status,
            code,
            text: text.into(),
            retry_after: None,
        }
    }

    pub(crate) fn rate_limited(retry_after: u64) -> ApiError {
        ApiError {
            retry_after: Some(retry_after),
            ..ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                format!("too many requests: try again in {retry_after} s"),
            )
        }
    }

    fn bad_request(text: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, "bad-request", text)
    }

    fn not_found() -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, "not-found", "not found")
    }

    /// A failure of the service's own, logged with `why` and never shown to the client.
    fn internal(why: impl std::fmt::Display) -> ApiError {
        eprintln!("control plane: {why}");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }

    pub(crate) fn sign_in_required() -> ApiError {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "sign-in-required",
            "sign in first",
        )
    }

    fn sign_in_refused() -> ApiError {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "sign-in-refused",
            "sign-in refused",
        )
    }

    fn forbidden(text: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", text)
    }

    fn step_up_required(how: &str) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "step-up-required", how)
    }

    pub(crate) fn bad_host() -> ApiError {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad-host",
            "this is not the service's host",
        )
    }

    pub(crate) fn bad_origin() -> ApiError {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "bad-origin",
            "the request is not from the service's origin",
        )
    }
}

impl ApiError {
    pub(crate) fn is_rate_limited(&self) -> bool {
        self.retry_after.is_some()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({"error": {"code": self.code, "text": self.text}});
        if let Some(seconds) = self.retry_after {
            body["error"]["retry_after"] = seconds.into();
        }
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

impl From<data::Error> for ApiError {
    fn from(e: data::Error) -> ApiError {
        match e {
            data::Error::NotFound => ApiError::not_found(),
            data::Error::Conflict(why) => ApiError::new(StatusCode::CONFLICT, "conflict", why),
            data::Error::Invalid(why) => ApiError::bad_request(why),
            data::Error::Storage(why) => ApiError::internal(format_args!("storage: {why}")),
        }
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

/// A JSON body whose refusal is `bad-request`. Request bodies deny unknown fields, so nothing
/// such as a `password` is ever quietly accepted.
pub(crate) struct Body<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Body(value)),
            Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too-large",
                "the request body is too large",
            )),
            Err(e) => Err(ApiError::bad_request(e.body_text())),
        }
    }
}

/// Where a request came from, for the audit and the CLI's approval prompt.
pub(crate) struct Client {
    address: String,
    /// The addresses its limits count against.
    group: Group,
    user_agent: String,
}

/// An audit `source`: the address and the client.
fn source(address: &str, user_agent: &str) -> String {
    format!("{address} {user_agent}").trim().to_string()
}

impl Client {
    /// The addresses its limits count against.
    pub fn group(&self) -> Group {
        self.group
    }

    fn source(&self) -> String {
        source(&self.address, &self.user_agent)
    }
}

impl FromRequestParts<Arc<Inner>> for Client {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, inner: &Arc<Inner>) -> Result<Self, ApiError> {
        let client = inner.client_of(parts);
        let address = client
            .as_ref()
            .map_or_else(String::new, ToString::to_string);
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_USER_AGENT)
            .collect();
        Ok(Client {
            address,
            group: Address::group(client.as_ref()),
            user_agent,
        })
    }
}

/// A signed-in request: its tenant scope and its session. A CLI presents a bearer token and a
/// browser its cookie; neither is accepted the other way.
pub(crate) struct Authed {
    scope: TenantScope,
    session: Session,
    client: Client,
}

/// How a request presents its session: the hash of its token, and its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Credential {
    pub token_hash: String,
    pub kind: SessionKind,
}

impl Credential {
    /// The credential a request carries: a CLI's bearer token, else a browser's cookie.
    pub fn of(headers: &HeaderMap) -> Option<Credential> {
        let (token, kind) = match guards::bearer(headers) {
            Some(token) => (token, SessionKind::Cli),
            None => (
                guards::cookie(headers, SESSION_COOKIE)?,
                SessionKind::Browser,
            ),
        };
        Some(Credential {
            token_hash: sha256_hex(token.as_bytes()),
            kind,
        })
    }

    /// Its live session, if it has one of its own kind; a use, which keeps a browser session
    /// from going idle.
    pub fn session(&self, inner: &Inner) -> Result<(TenantScope, Session), ApiError> {
        match inner.store.session(&self.token_hash, inner.now())? {
            Some((scope, session)) if session.kind == self.kind => Ok((scope, session)),
            _ => Err(ApiError::sign_in_required()),
        }
    }

    /// The live session of a request's credential (or of none, which finds none), as a request
    /// from `group` and of the session's tenant. A credential that finds no session counts against
    /// its address, before the lookup, so a spray of made-up tokens costs no query once refused;
    /// one that finds its session gives that back, then counts against its tenant's rate.
    pub fn signed_in(
        credential: Option<&Credential>,
        inner: &Inner,
        group: Group,
    ) -> Result<(TenantScope, Session), ApiError> {
        let miss = inner.charge(vec![(Kind::Credentials, Subject::Address(group))])?;
        let credential = credential.ok_or_else(ApiError::sign_in_required)?;
        let (scope, session) = credential.session(inner)?;
        miss.refund();
        inner.take(Kind::TenantApi, Subject::Tenant(scope.tenant()))?;
        Ok((scope, session))
    }
}

impl FromRequestParts<Arc<Inner>> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, inner: &Arc<Inner>) -> Result<Self, ApiError> {
        let client = Client::from_request_parts(parts, inner).await?;
        let credential = Credential::of(&parts.headers);
        let (scope, session) = Credential::signed_in(credential.as_ref(), inner, client.group)?;
        Ok(Authed {
            scope,
            session,
            client,
        })
    }
}

impl Authed {
    fn require(&self, permission: Permission) -> Result<(), ApiError> {
        if self.session.operator.role.allows(permission) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "a {} may not do this",
                self.session.operator.role.as_str()
            )))
        }
    }

    /// The permission, and a proof of key in the last [`STEP_UP`] seconds.
    fn require_fresh(&self, permission: Permission, now: u64) -> Result<(), ApiError> {
        self.require(permission)?;
        if !self.is_fresh(now) {
            return Err(ApiError::step_up_required(match self.session.kind {
                SessionKind::Cli => "sign in again with `chisel control login`",
                SessionKind::Browser => "approve a step-up from the CLI",
            }));
        }
        Ok(())
    }

    /// Whether the operator proved their key in the last [`STEP_UP`] seconds.
    fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.session.auth_time) < STEP_UP
    }

    fn event(&self, action: &str, object: impl Into<String>) -> AuditEvent {
        let kind = match self.session.kind {
            SessionKind::Cli => "cli",
            SessionKind::Browser => "browser",
        };
        AuditEvent {
            actor: format!(
                "{} {kind} session {}",
                self.session.operator.name, self.session.id
            ),
            action: action.into(),
            object: object.into(),
            source: self.client.source(),
            result: "ok".into(),
        }
    }

    fn audit(
        &self,
        inner: &Inner,
        action: &str,
        object: impl Into<String>,
    ) -> Result<(), ApiError> {
        Ok(inner
            .store
            .audit(self.scope, self.event(action, object), inner.now())?)
    }
}

/// A name of a tenant, operator or fleet: 1 to 64 of `A-Z a-z 0-9 . _ -`, starting with a letter
/// or digit. It goes into certificate principals (`<tenant>/<operator>`) and onto screens, so
/// nothing else is allowed.
fn check_name(what: &str, name: &str) -> Result<(), ApiError> {
    let ok = (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "{what}: 1 to 64 of A-Z a-z 0-9 . _ -"
        )))
    }
}

fn parse_role(name: &str) -> Result<Role, ApiError> {
    Role::parse(name).ok_or_else(|| ApiError::bad_request(format!("no role {name:?}")))
}

fn parse_id<T>(text: &str, parse: fn(&str) -> Option<T>) -> Result<T, ApiError> {
    parse(text).ok_or_else(ApiError::not_found)
}

fn with_cookies(body: Value, status: StatusCode, cookies: &[String]) -> Response {
    let mut response = (status, Json(body)).into_response();
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

pub(crate) async fn info() -> Json<Value> {
    Json(json!({"api": "chisel-control", "version": 1}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Setup {
    token: String,
    tenant: String,
    operator: String,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    ca: Option<String>,
}

/// Bootstrap (0023 §3): the set-up token names a tenant and registers its first owner's key or
/// CA, and is used up.
pub(crate) async fn setup(State(inner): Shared, client: Client, Body(s): Body<Setup>) -> ApiResult {
    check_name("tenant", &s.tenant)?;
    check_name("operator", &s.operator)?;
    if s.public_key.is_none() && s.ca.is_none() {
        return Err(ApiError::bad_request(
            "give the owner's public_key, or a ca, or both",
        ));
    }
    let owner = NewOperator {
        name: s.operator.clone(),
        role: Role::TenantOwner,
        keys: s.public_key.into_iter().collect(),
    };
    let event = AuditEvent {
        actor: s.operator.clone(),
        action: "setup".into(),
        object: s.tenant.clone(),
        source: client.source(),
        result: "ok".into(),
    };
    let created = inner.with_setup_token(&s.token, || {
        inner
            .store
            .create_tenant(&s.tenant, owner, s.ca.as_deref(), inner.now(), event)
    });
    let Some(created) = created else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "setup-refused",
            "set-up refused",
        ));
    };
    let (tenant, operator) = created?;
    Ok(Json(json!({"tenant": tenant, "operator": operator})))
}

/// The buckets of a challenge or sign-in naming `tenant` from `group`: the share of its network,
/// then the tenant's, so a flood from a few networks reaches the tenant's bucket only as far as
/// their own shares allow.
fn tenant_sign_in(tenant: &str, group: Group) -> Vec<(Kind, Subject)> {
    vec![
        (
            Kind::TenantNetwork,
            Subject::TenantNetwork(tenant.to_string(), group.network()),
        ),
        (Kind::TenantSignIn, Subject::TenantName(tenant.to_string())),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChallengeRequest {
    tenant: String,
    operator: String,
}

/// A challenge to sign. It is issued for any name, so it says nothing about who exists.
pub(crate) async fn challenge(
    State(inner): Shared,
    client: Client,
    Body(r): Body<ChallengeRequest>,
) -> ApiResult {
    check_name("tenant", &r.tenant)?;
    check_name("operator", &r.operator)?;
    inner.take_all(&tenant_sign_in(&r.tenant, client.group))?;
    let now = inner.now();
    let nonce = hex(&random_bytes::<32>());
    let text = login::challenge_text(&inner.config.origin, &r.tenant, &r.operator, &nonce, now);
    let challenge = Challenge {
        tenant: r.tenant,
        operator: r.operator,
        text: text.clone(),
        issued: now,
        source: client.group,
        order: 0,
    };
    let id = inner.pending().add_challenge(challenge, now);
    Ok(Json(
        json!({"id": id, "challenge": text, "namespace": login::namespace(&inner.config.domain)}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    id: String,
    signature: String,
    #[serde(default)]
    certificate: Option<String>,
}

/// The signed challenge, traded for a CLI session token (stored only as its hash).
pub(crate) async fn login(
    State(inner): Shared,
    client: Client,
    Body(a): Body<Answer>,
) -> ApiResult {
    let now = inner.now();
    // The tenant's limit comes before the challenge is used up or any signature checked.
    if let Some(tenant) = inner.pending().challenge_tenant(&a.id) {
        inner.take_all(&tenant_sign_in(&tenant, client.group))?;
    }
    let Some(challenge) = inner.pending().take_challenge(&a.id, now) else {
        return Err(ApiError::sign_in_refused());
    };
    let Some(record) = inner
        .store
        .login_record(&challenge.tenant, &challenge.operator)?
    else {
        return Err(ApiError::sign_in_refused());
    };
    let checked = login::check(
        &record,
        &challenge.tenant,
        &inner.config.domain,
        &challenge.text,
        &a.signature,
        a.certificate.as_deref(),
        now,
    );
    let mut event = AuditEvent {
        actor: challenge.operator.clone(),
        action: "sign-in".into(),
        object: String::new(),
        source: client.source(),
        result: "ok".into(),
    };
    let credential = match checked {
        Ok(credential) => credential,
        Err(refusal) => {
            event.result = format!("refused: {}", refusal.code());
            inner.store.audit_refusal(&record, event, now)?;
            return Err(ApiError::sign_in_refused());
        }
    };
    event.actor = format!("{} {}", challenge.operator, credential.description);
    let token = secret();
    let lifetime = Lifetime {
        expires: now + CLI_LIFETIME,
        idle: None,
    };
    let hash = sha256_hex(token.as_bytes());
    inner.store.create_session(
        &record,
        NewSession {
            kind: SessionKind::Cli,
            token_hash: &hash,
            lifetime,
            auth_time: now,
            certified: credential.certified.as_ref(),
        },
        now,
        event,
    )?;
    Ok(Json(json!({"token": token, "expires": lifetime.expires})))
}

/// Signs this session out.
pub(crate) async fn logout(State(inner): Shared, auth: Authed) -> Result<Response, ApiError> {
    inner.store.revoke_session(auth.scope, auth.session.id)?;
    inner.sessions_ended();
    auth.audit(&inner, "sign-out", auth.session.id.to_string())?;
    Ok(with_cookies(
        json!({"ok": true}),
        StatusCode::OK,
        &[guards::clear_cookie(SESSION_COOKIE)],
    ))
}

/// Signs every session of this operator out.
pub(crate) async fn logout_all(State(inner): Shared, auth: Authed) -> Result<Response, ApiError> {
    inner
        .store
        .revoke_sessions_of(auth.scope, auth.session.operator.id)?;
    inner.sessions_ended();
    auth.audit(&inner, "sign-out.all", auth.session.operator.id.to_string())?;
    Ok(with_cookies(
        json!({"ok": true}),
        StatusCode::OK,
        &[guards::clear_cookie(SESSION_COOKIE)],
    ))
}

/// A browser asks to be signed in: it gets a code to show and a cookie to come back with.
pub(crate) async fn browser_start(State(inner): Shared, client: Client) -> Response {
    let now = inner.now();
    let (secret, code) = inner.pending().add_browser(
        (client.address, client.group),
        client.user_agent,
        Purpose::SignIn,
        now,
    );
    let cookie = guards::set_cookie(PENDING_COOKIE, &secret, BROWSER_TTL);
    with_cookies(
        json!({"code": code, "expires": now + BROWSER_TTL}),
        StatusCode::OK,
        &[cookie],
    )
}

/// The browser comes back: once a CLI approved it, it gets its session cookie, once.
pub(crate) async fn browser_complete(
    State(inner): Shared,
    client: Client,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // A pending cookie that finds nothing counts against the address, like any credential.
    let miss = inner.charge(vec![(Kind::Credentials, Subject::Address(client.group))])?;
    let secret = guards::cookie(&headers, PENDING_COOKIE).ok_or_else(ApiError::sign_in_required)?;
    let now = inner.now();
    let mut pending = inner.pending();
    let request = pending
        .by_secret(secret, now)
        .filter(|r| r.purpose == Purpose::SignIn)
        .ok_or_else(ApiError::sign_in_required)?;
    miss.refund();
    let Some(token) = request.token.clone() else {
        return Ok((StatusCode::ACCEPTED, Json(json!({"pending": true}))).into_response());
    };
    pending.remove_browser(&sha256_hex(secret.as_bytes()));
    let cookies = [
        guards::set_cookie(SESSION_COOKIE, &token, BROWSER_LIFETIME),
        guards::clear_cookie(PENDING_COOKIE),
    ];
    Ok(with_cookies(json!({"ok": true}), StatusCode::OK, &cookies))
}

/// Whether `auth` may see or approve a request: any sign-in, but only its own step-up.
fn may_approve(auth: &Authed, purpose: Purpose) -> bool {
    match purpose {
        Purpose::SignIn => true,
        Purpose::StepUp {
            scope, operator, ..
        } => scope == auth.scope && operator == auth.session.operator.id,
    }
}

/// The limits on looking a code up, by address and by tenant, taken before the lookup and
/// refunded when it finds its code: codes are 40 bits that live ten minutes, so guessing must
/// stay slow (threat model T-CP-20).
fn charge_code_lookup<'a>(inner: &'a Inner, auth: &Authed) -> Result<Charge<'a>, ApiError> {
    inner.charge(vec![
        (Kind::Codes, Subject::Address(auth.client.group)),
        (Kind::TenantCodes, Subject::Tenant(auth.scope.tenant())),
    ])
}

/// What the CLI shows before its operator approves: which browser asked.
pub(crate) async fn browser_request(
    State(inner): Shared,
    auth: Authed,
    Path(code): Path<String>,
) -> ApiResult {
    let now = inner.now();
    let miss = charge_code_lookup(&inner, &auth)?;
    let mut pending = inner.pending();
    let (_, request) = pending
        .by_code(&code, now)
        .ok_or_else(ApiError::not_found)?;
    if !may_approve(&auth, request.purpose) {
        return Err(ApiError::not_found());
    }
    miss.refund();
    let purpose = if request.purpose == Purpose::SignIn {
        "sign-in"
    } else {
        "step-up"
    };
    Ok(Json(json!({
        "code": request.code,
        "purpose": purpose,
        "address": request.address,
        "user_agent": request.user_agent,
        "created": request.created,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approve {
    code: String,
}

/// The CLI's operator approves a browser's sign-in, or their own browser session's step-up.
pub(crate) async fn browser_approve(
    State(inner): Shared,
    auth: Authed,
    Body(a): Body<Approve>,
) -> ApiResult {
    if auth.session.kind != SessionKind::Cli {
        return Err(ApiError::forbidden("only the CLI approves a browser"));
    }
    let now = inner.now();
    let miss = charge_code_lookup(&inner, &auth)?;
    // Checking that the request is unapproved and claiming it happen under one lock, so two
    // approvals racing for one code cannot both make a session.
    let (key, purpose, source) = {
        let mut pending = inner.pending();
        let (key, request) = pending
            .by_code(&a.code, now)
            .ok_or_else(ApiError::not_found)?;
        if !may_approve(&auth, request.purpose) {
            return Err(ApiError::not_found());
        }
        miss.refund();
        if request.approving || request.token.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "already approved",
            ));
        }
        request.approving = true;
        let source = source(&request.address, &request.user_agent);
        (key.clone(), request.purpose, source)
    };
    let approved = approve(&inner, &auth, purpose, &source, now);
    let mut pending = inner.pending();
    match approved {
        Ok(Some(token)) => {
            if let Some(request) = pending.by_key(&key) {
                request.token = Some(token);
            }
        }
        Ok(None) => pending.remove_browser(&key),
        Err(e) => {
            if let Some(request) = pending.by_key(&key) {
                request.approving = false;
            }
            return Err(e);
        }
    }
    Ok(Json(json!({"ok": true})))
}

/// Carries out a claimed approval: the new browser session's token for a sign-in, `None` for a
/// step-up.
fn approve(
    inner: &Inner,
    auth: &Authed,
    purpose: Purpose,
    source: &str,
    now: u64,
) -> Result<Option<String>, ApiError> {
    match purpose {
        Purpose::SignIn => {
            let token = secret();
            let lifetime = Lifetime {
                expires: now + BROWSER_LIFETIME,
                idle: Some(BROWSER_IDLE),
            };
            let operator = auth.session.operator.id;
            let hash = sha256_hex(token.as_bytes());
            let session = inner.store.create_scoped_session(
                auth.scope,
                operator,
                NewSession {
                    kind: SessionKind::Browser,
                    token_hash: &hash,
                    lifetime,
                    // No fresher than the CLI session that approved it.
                    auth_time: auth.session.auth_time,
                    certified: auth.session.certified.as_ref(),
                },
                now,
            )?;
            let mut event = auth.event("browser.sign-in", session.to_string());
            event.source = format!("{} for {source}", event.source);
            inner.store.audit(auth.scope, event, now)?;
            Ok(Some(token))
        }
        Purpose::StepUp { session, .. } => {
            if !auth.is_fresh(now) {
                return Err(ApiError::step_up_required(
                    "sign in again with `chisel control login`, then approve",
                ));
            }
            inner.store.set_auth_time(auth.scope, session, now)?;
            auth.audit(inner, "step-up", session.to_string())?;
            Ok(None)
        }
    }
}

/// A browser session asks for a step-up: a code for its operator's CLI to approve.
pub(crate) async fn step_up(State(inner): Shared, auth: Authed) -> ApiResult {
    if auth.session.kind != SessionKind::Browser {
        return Err(ApiError::bad_request("a CLI steps up by signing in again"));
    }
    let now = inner.now();
    let purpose = Purpose::StepUp {
        scope: auth.scope,
        session: auth.session.id,
        operator: auth.session.operator.id,
    };
    let Client {
        address,
        group,
        user_agent,
    } = auth.client;
    let (_, code) = inner
        .pending()
        .add_browser((address, group), user_agent, purpose, now);
    Ok(Json(json!({"code": code, "expires": now + BROWSER_TTL})))
}

pub(crate) async fn me(State(inner): Shared, auth: Authed) -> ApiResult {
    let tenant = inner.store.tenant_name(auth.scope)?;
    let s = &auth.session;
    Ok(Json(json!({
        "tenant": tenant,
        "operator": s.operator,
        "session": {"id": s.id, "kind": s.kind, "created": s.created, "auth_time": s.auth_time},
    })))
}

pub(crate) async fn members(State(inner): Shared, auth: Authed) -> ApiResult {
    auth.require(Permission::Read)?;
    Ok(Json(json!({"members": inner.store.members(auth.scope)?})))
}

pub(crate) async fn member(
    State(inner): Shared,
    auth: Authed,
    Path(id): Path<String>,
) -> ApiResult {
    auth.require(Permission::Read)?;
    let id = parse_id(&id, OperatorId::parse)?;
    Ok(Json(json!(inner.store.operator(auth.scope, id)?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddMember {
    name: String,
    role: String,
    #[serde(default)]
    keys: Vec<String>,
}

pub(crate) async fn add_member(
    State(inner): Shared,
    auth: Authed,
    Body(m): Body<AddMember>,
) -> ApiResult {
    let now = inner.now();
    auth.require_fresh(Permission::ManageMembers, now)?;
    check_name("name", &m.name)?;
    let operator = NewOperator {
        name: m.name,
        role: parse_role(&m.role)?,
        keys: m.keys,
    };
    let id = inner.store.add_member(auth.scope, operator, now)?;
    auth.audit(&inner, "member.add", id.to_string())?;
    Ok(Json(json!({"id": id})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetRole {
    role: String,
}

pub(crate) async fn set_role(
    State(inner): Shared,
    auth: Authed,
    Path(id): Path<String>,
    Body(r): Body<SetRole>,
) -> ApiResult {
    auth.require_fresh(Permission::ManageMembers, inner.now())?;
    let id = parse_id(&id, OperatorId::parse)?;
    let role = parse_role(&r.role)?;
    inner.store.set_role(auth.scope, id, role)?;
    auth.audit(&inner, "member.role", format!("{id} {}", role.as_str()))?;
    Ok(Json(json!({"ok": true})))
}

pub(crate) async fn remove_member(
    State(inner): Shared,
    auth: Authed,
    Path(id): Path<String>,
) -> ApiResult {
    auth.require_fresh(Permission::ManageMembers, inner.now())?;
    let id = parse_id(&id, OperatorId::parse)?;
    inner.store.remove_member(auth.scope, id)?;
    inner.sessions_ended();
    auth.audit(&inner, "member.remove", id.to_string())?;
    Ok(Json(json!({"ok": true})))
}

pub(crate) async fn cas(State(inner): Shared, auth: Authed) -> ApiResult {
    auth.require(Permission::Read)?;
    Ok(Json(json!({"cas": inner.store.cas(auth.scope)?})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddCa {
    public_key: String,
}

pub(crate) async fn add_ca(State(inner): Shared, auth: Authed, Body(c): Body<AddCa>) -> ApiResult {
    let now = inner.now();
    auth.require_fresh(Permission::ManageMembers, now)?;
    let id = inner.store.add_ca(auth.scope, &c.public_key, now)?;
    auth.audit(&inner, "ca.add", id.to_string())?;
    Ok(Json(json!({"id": id})))
}

pub(crate) async fn remove_ca(
    State(inner): Shared,
    auth: Authed,
    Path(id): Path<String>,
) -> ApiResult {
    auth.require_fresh(Permission::ManageMembers, inner.now())?;
    let id = parse_id(&id, CaId::parse)?;
    inner.store.remove_ca(auth.scope, id)?;
    inner.sessions_ended();
    auth.audit(&inner, "ca.remove", id.to_string())?;
    Ok(Json(json!({"ok": true})))
}

pub(crate) async fn revoked_key_ids(State(inner): Shared, auth: Authed) -> ApiResult {
    auth.require(Permission::Read)?;
    Ok(Json(
        json!({"key_ids": inner.store.revoked_key_ids(auth.scope)?}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeKeyId {
    key_id: String,
}

pub(crate) async fn revoke_key_id(
    State(inner): Shared,
    auth: Authed,
    Body(r): Body<RevokeKeyId>,
) -> ApiResult {
    let now = inner.now();
    auth.require_fresh(Permission::ManageMembers, now)?;
    if r.key_id.is_empty() || r.key_id.len() > 256 {
        return Err(ApiError::bad_request("key_id: 1 to 256 bytes"));
    }
    inner.store.revoke_key_id(auth.scope, &r.key_id, now)?;
    inner.sessions_ended();
    auth.audit(&inner, "key-id.revoke", r.key_id)?;
    Ok(Json(json!({"ok": true})))
}

pub(crate) async fn fleets(State(inner): Shared, auth: Authed) -> ApiResult {
    auth.require(Permission::Read)?;
    Ok(Json(json!({"fleets": inner.store.fleets(auth.scope)?})))
}

pub(crate) async fn fleet(State(inner): Shared, auth: Authed, Path(id): Path<String>) -> ApiResult {
    auth.require(Permission::Read)?;
    let id = parse_id(&id, FleetId::parse)?;
    Ok(Json(json!(inner.store.fleet(auth.scope, id)?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateFleet {
    name: String,
}

pub(crate) async fn create_fleet(
    State(inner): Shared,
    auth: Authed,
    Body(f): Body<CreateFleet>,
) -> ApiResult {
    auth.require(Permission::ManageFleets)?;
    check_name("name", &f.name)?;
    let id = inner.store.create_fleet(auth.scope, &f.name, inner.now())?;
    auth.audit(&inner, "fleet.create", id.to_string())?;
    Ok(Json(json!({"id": id})))
}

/// The tenant's audit chain (0023 §9), for its owners and auditors.
pub(crate) async fn audit(State(inner): Shared, auth: Authed) -> ApiResult {
    auth.require(Permission::ReadAudit)?;
    let rows = inner.store.audit_log(auth.scope)?;
    let (seq, hash) = audit::head(&rows);
    Ok(Json(
        json!({"rows": rows, "head": {"seq": seq, "hash": hash}}),
    ))
}

/// The tenant's export (0023 §3), for its owner: a download of [`export::Document`], audited
/// with its size and never its content. It is charged to a small bucket of its own besides the
/// tenant's request rate, takes one of the service's few export places, and is given up past its
/// size cap or its timeout.
pub(crate) async fn export(State(inner): Shared, auth: Authed) -> Result<Response, ApiError> {
    auth.require_fresh(Permission::Export, inner.now())?;
    let tenant = auth.scope.tenant();
    // A place first: a busy service turns the export away without spending the tenant's bucket.
    let place = inner.start_export()?;
    inner.take(Kind::TenantExport, Subject::Tenant(tenant))?;
    let limits = &inner.config.limits;
    let bounds = Bounds {
        max_bytes: limits.max_export,
        deadline: Instant::now() + limits.export_time(),
        page: EXPORT_PAGE,
    };
    let now = inner.now();
    let job = {
        let inner = inner.clone();
        let scope = auth.scope;
        // The place goes with the build and comes back with its result, so it is held from the
        // build's start to the send's end even when the client hangs up while the build runs.
        tokio::task::spawn_blocking(move || {
            let written = export::write(inner.store.as_ref(), scope, now, &bounds);
            (written, place)
        })
    };
    let (written, place) = job
        .await
        .map_err(|e| ApiError::internal(format_args!("export: {e}")))?;
    let refusal = match written {
        Ok(bytes) => return export_reply(&inner, &auth, bytes, place),
        Err(Failed::Data(e)) => return Err(e.into()),
        Err(Failed::TooLarge) => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too-large",
            "the export is larger than this service allows",
        ),
        Err(Failed::Timeout) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "timeout",
            "the export took longer than this service allows",
        ),
    };
    let mut event = auth.event("tenant.export", tenant.to_string());
    event.result = format!("refused: {}", refusal.code);
    inner.store.audit(auth.scope, event, inner.now())?;
    Err(refusal)
}

/// A made export: audited with its size, and sent as a private download.
fn export_reply(
    inner: &Inner,
    auth: &Authed,
    bytes: Vec<u8>,
    place: tokio::sync::OwnedSemaphorePermit,
) -> Result<Response, ApiError> {
    let tenant = auth.scope.tenant();
    auth.audit(
        inner,
        "tenant.export",
        format!("{tenant} {} bytes", bytes.len()),
    )?;
    let name: String = tenant
        .to_string()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let disposition = format!("attachment; filename=\"chisel-export-{name}.json\"");
    let length = bytes.len();
    let within = inner.config.limits.export_time();
    let mut response = export::send(bytes, place, within).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Anything else: the frontend for a browser's GET, `not-found` for the API.
pub(crate) async fn fallback(State(inner): Shared, method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") || !matches!(method, Method::GET | Method::HEAD)
    {
        return ApiError::not_found().into_response();
    }
    let relative = path.trim_start_matches('/');
    let found = match &inner.config.frontend {
        Some(dir) => frontend::asset(Some(dir), relative),
        None => Some((
            frontend::PLACEHOLDER.as_bytes().to_vec(),
            "text/html; charset=utf-8",
        )),
    };
    match found {
        Some((bytes, content_type)) => {
            ([(header::CONTENT_TYPE, content_type)], bytes).into_response()
        }
        None => ApiError::not_found().into_response(),
    }
}
