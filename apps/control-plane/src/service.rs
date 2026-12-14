//! The service: its configuration, its storage and its router.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::api::{self, ApiError};
use crate::clock::Clock;
use crate::control::{self, Published};
use crate::data::{Sqlite, Storage};
use crate::guards;
use crate::ids::{SessionId, TenantId, secret, sha256_hex};
use crate::limits::{self, Address, Kind, Limited, Limiter, Limits, Subject};
use crate::pending::Pending;

/// How a service runs.
#[derive(Clone, Debug)]
pub struct Config {
    /// The origin browsers and CLIs use, `https://host[:port]`: the `Origin` and `Host` checks
    /// compare against it.
    pub origin: String,
    /// The domain of the sign-in namespace `chisel-control-login@<domain>`.
    pub domain: String,
    /// The SQLite file; `None` for an in-memory database (tests).
    pub database: Option<PathBuf>,
    /// The frontend build; `None` for the placeholder page.
    pub frontend: Option<PathBuf>,
    pub clock: Clock,
    /// The rate, size and waiting-room limits (crs-jnep.26).
    pub limits: Limits,
}

/// Why the service could not start.
#[derive(Debug)]
pub enum Error {
    /// The configuration is wrong.
    Config(String),
    /// The database failed.
    Storage(crate::data::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(why) => write!(f, "config: {why}"),
            Error::Storage(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The guard of `mutex`, even if a thread panicked holding it: every lock here guards a map or
/// a token that a panic leaves whole.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// The seconds a client waits when every export place is taken.
const EXPORT_RETRY: u64 = 10;

/// What every request shares.
pub(crate) struct Inner {
    pub config: Config,
    /// The `Host` every request must name: the origin's authority.
    pub host: String,
    pub store: Box<dyn Storage>,
    pub pending: Mutex<Pending>,
    /// The hash of the live set-up token, if one was issued and not yet used.
    pub setup: Mutex<Option<String>>,
    /// Each tenant's events, for its sockets that watch; a tenant's channel lives while one of
    /// its sockets watches, so one tenant's burst never puts another's sockets behind.
    pub events: Mutex<HashMap<TenantId, tokio::sync::broadcast::Sender<Arc<Published>>>>,
    /// Moves on when sessions may have ended (a sign-out, a member removed, a CA removed or a
    /// key id revoked), so open sockets check that theirs is still live.
    pub changes: tokio::sync::watch::Sender<u64>,
    /// The open event sockets of each session.
    pub sockets: Mutex<HashMap<SessionId, usize>>,
    /// The rate limits' buckets.
    pub limiter: Mutex<Limiter>,
    /// The exports that may run at once, across every tenant.
    pub exports: Arc<tokio::sync::Semaphore>,
}

impl Inner {
    pub fn now(&self) -> u64 {
        self.config.clock.now()
    }

    /// Wakes the open sockets to check their sessions: called after a change that may have
    /// ended some, and after nothing else, so no other request costs the sockets a query.
    pub fn sessions_ended(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn pending(&self) -> MutexGuard<'_, Pending> {
        locked(&self.pending)
    }

    /// The client a request is from: its socket's peer, or what a trusted proxy says.
    pub fn client_address(&self, extensions: &Extensions, headers: &HeaderMap) -> Option<Address> {
        let peer = extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        limits::client_address(peer, headers, &self.config.limits.trusted_proxies)
    }

    /// The client of a request's head.
    pub fn client_of(&self, parts: &Parts) -> Option<Address> {
        self.client_address(&parts.extensions, &parts.headers)
    }

    /// One request from `subject`'s bucket of `kind`, or `rate-limited`.
    pub fn take(&self, kind: Kind, subject: Subject) -> Result<(), ApiError> {
        self.limit(kind, subject)
            .map_err(|Limited { retry_after }| ApiError::rate_limited(retry_after))
    }

    /// One request from `subject`'s bucket of `kind`, or when there will be one.
    pub fn limit(&self, kind: Kind, subject: Subject) -> Result<(), Limited> {
        locked(&self.limiter).take(kind, subject, self.now())
    }

    /// Takes one request from each bucket, in order: all of them or, at the first refusal, none,
    /// so a bucket later in the list is spent only by requests the earlier ones let through.
    pub fn take_all(&self, buckets: &[(Kind, Subject)]) -> Result<(), ApiError> {
        let mut limiter = locked(&self.limiter);
        let now = self.now();
        for (taken, (kind, subject)) in buckets.iter().enumerate() {
            if let Err(Limited { retry_after }) = limiter.take(*kind, subject.clone(), now) {
                for (kind, subject) in &buckets[..taken] {
                    limiter.give_back(*kind, subject.clone(), now);
                }
                return Err(ApiError::rate_limited(retry_after));
            }
        }
        Ok(())
    }

    /// [`Inner::take_all`], before a lookup whose misses alone should count:
    /// [`Charge::refund`] gives the requests back on a hit.
    pub fn charge(&self, buckets: Vec<(Kind, Subject)>) -> Result<Charge<'_>, ApiError> {
        self.take_all(&buckets)?;
        Ok(Charge {
            inner: self,
            buckets,
        })
    }

    /// A place for one export, held while it runs, or `rate-limited` while the service runs as
    /// many as it allows: exports are the heaviest reads, so a few tenants exporting at once
    /// cannot take every worker from the others.
    pub fn start_export(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
        self.exports
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::rate_limited(EXPORT_RETRY))
    }

    /// Runs `set_up` if `token` is the set-up token, and uses the token up only if it succeeds;
    /// `None` when `token` is not it. The token is held for the whole call, so two set-ups
    /// never both run.
    pub fn with_setup_token<T, E>(
        &self,
        token: &str,
        set_up: impl FnOnce() -> Result<T, E>,
    ) -> Option<Result<T, E>> {
        let mut setup = locked(&self.setup);
        if setup.as_deref() != Some(sha256_hex(token.as_bytes()).as_str()) {
            return None;
        }
        let done = set_up();
        if done.is_ok() {
            *setup = None;
        }
        Some(done)
    }
}

/// Requests taken from buckets that count only misses.
#[must_use = "a charge is kept for a miss and refunded for a hit"]
pub(crate) struct Charge<'a> {
    inner: &'a Inner,
    buckets: Vec<(Kind, Subject)>,
}

impl Charge<'_> {
    /// The lookup hit: it does not count.
    pub fn refund(self) {
        let mut limiter = locked(&self.inner.limiter);
        let now = self.inner.now();
        for (kind, subject) in self.buckets {
            limiter.give_back(kind, subject, now);
        }
    }
}

/// A control plane.
#[derive(Clone)]
pub struct Service {
    inner: Arc<Inner>,
}

/// The authority of an origin `scheme://host[:port]`, which must be `https`, or `http` on a
/// loopback name; it has no path, query or credentials.
fn origin_host(origin: &str) -> Result<String, Error> {
    let bad = |why: &str| Error::Config(format!("origin {origin:?}: {why}"));
    let (scheme, host) = origin
        .split_once("://")
        .ok_or_else(|| bad("not scheme://host"))?;
    if host.is_empty() || host.contains(['/', '?', '#', '@']) {
        return Err(bad("only scheme://host[:port], with nothing after it"));
    }
    let name = host.rsplit_once(':').map_or(host, |(n, _)| n);
    let loopback = matches!(name, "localhost" | "127.0.0.1" | "[::1]");
    match scheme {
        "https" => Ok(host.to_ascii_lowercase()),
        "http" if loopback => Ok(host.to_ascii_lowercase()),
        _ => Err(bad(
            "browsers keep the session cookie only over https (or http on localhost)",
        )),
    }
}

impl Service {
    /// Opens the database and makes the service.
    pub fn open(config: Config) -> Result<Service, Error> {
        let host = origin_host(&config.origin)?;
        if config.domain.is_empty() || config.domain.contains(char::is_whitespace) {
            return Err(Error::Config(format!("domain {:?}", config.domain)));
        }
        let store = Sqlite::open(config.database.as_deref()).map_err(Error::Storage)?;
        config.limits.check().map_err(Error::Config)?;
        let pending = Pending::new(config.limits.pending, config.limits.pending_per_address);
        let limiter = Mutex::new(Limiter::new(config.limits.clone()));
        let exports = Arc::new(tokio::sync::Semaphore::new(config.limits.exports));
        let inner = Inner {
            config,
            host,
            store: Box::new(store),
            pending: Mutex::new(pending),
            setup: Mutex::default(),
            events: Mutex::default(),
            changes: tokio::sync::watch::channel(0).0,
            sockets: Mutex::default(),
            limiter,
            exports,
        };
        Ok(Service {
            inner: Arc::new(inner),
        })
    }

    /// Whether no tenant exists yet, so set-up is needed.
    pub fn needs_setup(&self) -> Result<bool, Error> {
        Ok(self.inner.store.tenant_count().map_err(Error::Storage)? == 0)
    }

    /// A fresh one-time set-up token (256 bits), replacing any earlier one: whoever presents
    /// it names a new tenant and registers its first owner (0023 §3, bootstrap).
    pub fn issue_setup_token(&self) -> String {
        let token = secret();
        *locked(&self.inner.setup) = Some(sha256_hex(token.as_bytes()));
        token
    }

    /// Delivers a fleet's event (`node.report`, `rollout` or `release`) to the sockets watching
    /// that fleet; an event of no fleet, or of no fleet's id, goes nowhere.
    pub fn publish(&self, event: chisel_app::api::EventKind) {
        if let Some(published) = Published::new(event) {
            control::publish(&self.inner, published);
        }
    }

    /// The HTTP routes: the control API under `/api/v1`, and the frontend.
    pub fn router(&self) -> Router {
        let inner = self.inner.clone();
        let sign_in = middleware::from_fn_with_state((inner.clone(), Kind::SignIn), by_address);
        let events = middleware::from_fn_with_state((inner.clone(), Kind::Events), by_address);
        Router::new()
            .route("/api/v1", get(api::info))
            .route(
                "/api/v1/setup",
                post(api::setup).route_layer(sign_in.clone()),
            )
            .route(
                "/api/v1/login/challenge",
                post(api::challenge).route_layer(sign_in.clone()),
            )
            .route(
                "/api/v1/login",
                post(api::login).route_layer(sign_in.clone()),
            )
            .route("/api/v1/logout", post(api::logout))
            .route("/api/v1/logout/all", post(api::logout_all))
            .route(
                "/api/v1/browser/start",
                post(api::browser_start).route_layer(sign_in),
            )
            .route("/api/v1/browser/complete", post(api::browser_complete))
            .route("/api/v1/browser/requests/{code}", get(api::browser_request))
            .route("/api/v1/browser/approve", post(api::browser_approve))
            .route("/api/v1/stepup", post(api::step_up))
            .route("/api/v1/me", get(api::me))
            .route("/api/v1/members", get(api::members).post(api::add_member))
            .route(
                "/api/v1/members/{id}",
                get(api::member)
                    .patch(api::set_role)
                    .delete(api::remove_member),
            )
            .route("/api/v1/cas", get(api::cas).post(api::add_ca))
            .route("/api/v1/cas/{id}", axum::routing::delete(api::remove_ca))
            .route(
                "/api/v1/revoked-key-ids",
                get(api::revoked_key_ids).post(api::revoke_key_id),
            )
            .route("/api/v1/fleets", get(api::fleets).post(api::create_fleet))
            .route("/api/v1/fleets/{id}", get(api::fleet))
            .route("/api/v1/audit", get(api::audit))
            .route("/api/v1/export", get(api::export))
            .route("/api/v1/control", post(control::post))
            .route(
                "/api/v1/control/events",
                get(control::events).route_layer(events),
            )
            .fallback(api::fallback)
            .layer(DefaultBodyLimit::max(inner.config.limits.max_body))
            .layer(middleware::from_fn_with_state(inner.clone(), guard))
            .with_state(inner)
    }
}

/// The limit of `kind` on the request's client address, before anything else is read or done.
async fn by_address(
    State((inner, kind)): State<(Arc<Inner>, Kind)>,
    request: Request,
    next: Next,
) -> Response {
    let client = inner.client_address(request.extensions(), request.headers());
    match inner.take(kind, Subject::Address(Address::group(client.as_ref()))) {
        Ok(()) => next.run(request).await,
        Err(refusal) => refusal.into_response(),
    }
}

/// The guards every request passes, and the headers every response carries.
async fn guard(State(inner): State<Arc<Inner>>, request: Request, next: Next) -> Response {
    let checked = guards::check(
        request.method(),
        request.headers(),
        &inner.host,
        &inner.config.origin,
    );
    let api = request.uri().path().starts_with("/api/");
    let mut response = match checked {
        Ok(()) => next.run(request).await,
        Err(guards::Refused::Host) => ApiError::bad_host().into_response(),
        Err(guards::Refused::Origin) => ApiError::bad_origin().into_response(),
    };
    let headers = response.headers_mut();
    guards::add_security_headers(headers);
    if api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_run_a_few_at_a_time_service_wide() {
        let service = Service::open(Config {
            origin: "https://control.test".into(),
            domain: "chisel.test".into(),
            database: None,
            frontend: None,
            clock: Clock::manual(0),
            limits: Limits {
                exports: 1,
                ..Limits::default()
            },
        })
        .unwrap();
        let first = service.inner.start_export().unwrap();
        let busy = service.inner.start_export().unwrap_err();
        assert!(busy.is_rate_limited(), "{busy:?}");
        drop(first);
        assert!(service.inner.start_export().is_ok());
    }

    /// A client that hangs up while its export is being made: the build goes on to its end, so
    /// it keeps its place until then, and the service still runs no more than `exports` at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_export_whose_client_hangs_up_mid_build_keeps_its_place_until_the_build_ends() {
        use std::time::Duration;

        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        use crate::data::{AuditEvent, Lifetime, NewOperator, NewSession, SessionKind};
        use crate::export::gate;
        use crate::limits::Rate;
        use crate::roles::Role;

        const NOW: u64 = 1_800_000_000;
        let loose = Rate::new(1000, 1000);
        let service = Service::open(Config {
            origin: "https://control.test".into(),
            domain: "chisel.test".into(),
            database: None,
            frontend: None,
            clock: Clock::manual(NOW),
            limits: Limits {
                exports: 2,
                tenant_export: loose,
                ..Limits::default()
            },
        })
        .unwrap();
        let store = &service.inner.store;
        let key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[1; 32]));
        let owner = NewOperator {
            name: "ann".into(),
            role: Role::TenantOwner,
            keys: vec![key.public_key().to_openssh().unwrap()],
        };
        let (tenant, _) = store
            .create_tenant("alpha", owner, None, NOW, AuditEvent::default())
            .unwrap();
        let record = store.login_record("alpha", "ann").unwrap().unwrap();
        let token = secret();
        let session = NewSession {
            kind: SessionKind::Cli,
            token_hash: &sha256_hex(token.as_bytes()),
            lifetime: Lifetime {
                expires: NOW + 3600,
                idle: None,
            },
            auth_time: NOW,
            certified: None,
        };
        store
            .create_session(&record, session, NOW, AuditEvent::default())
            .unwrap();
        let router = service.router();
        let export = || {
            let request = Request::get("/api/v1/export")
                .header("host", "control.test")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            router.clone().oneshot(request)
        };

        let gate = gate::close(tenant);
        let hung_up = [tokio::spawn(export()), tokio::spawn(export())];
        for _ in 0..500 {
            if gate.waiting() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(gate.waiting(), 2, "two builds under way");
        for client in hung_up {
            client.abort();
            assert!(client.await.unwrap_err().is_cancelled());
        }

        let third = tokio::time::timeout(Duration::from_secs(2), export()).await;
        gate.open();
        let third = third.expect("answered at once, not left building").unwrap();
        assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            third.headers()["retry-after"],
            "10",
            "turned away for a place"
        );

        // Once the orphaned builds end, their places are free again.
        let mut status = StatusCode::TOO_MANY_REQUESTS;
        for _ in 0..500 {
            status = export().await.unwrap().status();
            if status == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(status, StatusCode::OK);
    }
}
