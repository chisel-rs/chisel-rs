//! A service on an in-memory database and a manual clock, driven through its router with no
//! network, and the CLI's half of sign-in.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chisel_control_plane::clock::Clock;
use chisel_control_plane::limits::Limits;
use chisel_control_plane::{Config, Service, login};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{Certificate, PrivateKey};
use tower::ServiceExt;

/// A fresh directory under the system's temporary one, removed when dropped, so a failing test
/// leaves nothing behind either.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!(
            "chisel-cp-{label}-{}",
            chisel_control_plane::ids::secret()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const ORIGIN: &str = "https://control.test";
pub const HOST: &str = "control.test";
pub const DOMAIN: &str = "chisel.test";
pub const START: u64 = 1_800_000_000;

/// A deterministic Ed25519 key.
pub fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

/// Its public key, in OpenSSH form.
pub fn public(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// A user certificate for `subject`, signed by `ca`; with no principals, one valid for any.
pub fn certificate(
    ca: &PrivateKey,
    subject: &PrivateKey,
    principals: &[&str],
    key_id: &str,
    valid: (u64, u64),
) -> Certificate {
    let mut b = Builder::new(
        [7u8; 16],
        subject.public_key().key_data().clone(),
        valid.0,
        valid.1,
    )
    .unwrap();
    b.cert_type(CertType::User).unwrap().key_id(key_id).unwrap();
    for p in principals {
        b.valid_principal(*p).unwrap();
    }
    if principals.is_empty() {
        // What OpenSSH reads as valid for any principal.
        b.all_principals_valid().unwrap();
    }
    b.sign(ca).unwrap()
}

/// A reply: status, headers and the JSON body (or the text, as a JSON string), and the body's
/// bytes as they came.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub raw: Vec<u8>,
}

impl Reply {
    /// Every `Set-Cookie` value.
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    /// The value the reply sets for cookie `name`.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.set_cookies().into_iter().find_map(|c| {
            let first = c.split(';').next()?;
            let (n, v) = first.split_once('=')?;
            (n == name && !v.is_empty()).then(|| v.to_string())
        })
    }

    /// The error code of a refusal.
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }
}

pub struct Harness {
    pub service: Service,
    pub clock: Clock,
    router: Router,
}

/// How a request authenticates.
#[derive(Clone, Copy)]
pub enum As<'a> {
    Nobody,
    /// A CLI's bearer token.
    Cli(&'a str),
    /// A browser's session cookie (sent with the right `Origin`).
    Browser(&'a str),
}

impl Harness {
    pub fn new() -> Harness {
        Harness::with(None, None)
    }

    pub fn with(
        database: Option<std::path::PathBuf>,
        frontend: Option<std::path::PathBuf>,
    ) -> Harness {
        Harness::build(database, frontend, Limits::default())
    }

    /// A service with these limits.
    pub fn with_limits(limits: Limits) -> Harness {
        Harness::build(None, None, limits)
    }

    fn build(
        database: Option<std::path::PathBuf>,
        frontend: Option<std::path::PathBuf>,
        limits: Limits,
    ) -> Harness {
        let clock = Clock::manual(START);
        let service = Service::open(Config {
            origin: ORIGIN.into(),
            domain: DOMAIN.into(),
            database,
            frontend,
            clock: clock.clone(),
            limits,
        })
        .unwrap();
        let router = service.router();
        Harness {
            service,
            clock,
            router,
        }
    }

    /// Sends a request as it is, from no peer address.
    pub async fn send(&self, request: Request<Body>) -> Reply {
        self.send_from(None, request).await
    }

    /// Sends a request and gives back the response with its body unread, for a test that reads
    /// it slowly or not at all.
    pub async fn response(&self, request: Request<Body>) -> axum::response::Response {
        self.router.clone().oneshot(request).await.unwrap()
    }

    /// Sends a request as if from `peer`, the socket's address the service sees.
    pub async fn send_from(&self, peer: Option<IpAddr>, mut request: Request<Body>) -> Reply {
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer, 40_000)));
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Reply {
            status,
            headers,
            body,
            raw: bytes.to_vec(),
        }
    }

    /// A request with the service's `Host`, authenticated as `who`.
    pub fn request(method: Method, path: &str, who: As<'_>) -> axum::http::request::Builder {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST);
        match who {
            As::Nobody => {}
            As::Cli(token) => b = b.header(header::AUTHORIZATION, format!("Bearer {token}")),
            As::Browser(token) => {
                b = b
                    .header(header::COOKIE, format!("__Host-chisel-session={token}"))
                    .header(header::ORIGIN, ORIGIN);
            }
        }
        b
    }

    /// A JSON call to the API.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        who: As<'_>,
        body: Option<Value>,
    ) -> Reply {
        let b = Harness::request(method, path, who);
        let request = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        };
        self.send(request.unwrap()).await
    }

    pub async fn get(&self, path: &str, who: As<'_>) -> Reply {
        self.call(Method::GET, path, who, None).await
    }

    pub async fn post(&self, path: &str, who: As<'_>, body: Value) -> Reply {
        self.call(Method::POST, path, who, Some(body)).await
    }

    /// A JSON `POST` from `peer`.
    pub async fn post_from(
        &self,
        peer: Option<IpAddr>,
        path: &str,
        who: As<'_>,
        body: Value,
    ) -> Reply {
        let request = Harness::request(Method::POST, path, who)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send_from(peer, request).await
    }

    /// Sets up a tenant with its first owner, by a fresh set-up token.
    pub async fn setup(&self, tenant: &str, owner: &str, key: &PrivateKey) -> Reply {
        let token = self.service.issue_setup_token();
        let body =
            json!({"token": token, "tenant": tenant, "operator": owner, "public_key": public(key)});
        let reply = self.post("/api/v1/setup", As::Nobody, body).await;
        assert_eq!(reply.status, StatusCode::OK, "setup: {}", reply.body);
        reply
    }

    /// A challenge for `operator` of `tenant`: its id and text.
    pub async fn challenge(&self, tenant: &str, operator: &str) -> (String, String) {
        let body = json!({"tenant": tenant, "operator": operator});
        let reply = self.post("/api/v1/login/challenge", As::Nobody, body).await;
        assert_eq!(reply.status, StatusCode::OK, "challenge: {}", reply.body);
        let id = reply.body["id"].as_str().unwrap().to_string();
        (id, reply.body["challenge"].as_str().unwrap().to_string())
    }

    /// Answers a challenge.
    pub async fn answer(
        &self,
        id: &str,
        signature: &str,
        certificate: Option<&Certificate>,
    ) -> Reply {
        let mut body = json!({"id": id, "signature": signature});
        if let Some(c) = certificate {
            body["certificate"] = json!(c.to_openssh().unwrap());
        }
        self.post("/api/v1/login", As::Nobody, body).await
    }

    /// Signs in through the CLI's flow; the reply carries the token.
    pub async fn try_login(
        &self,
        tenant: &str,
        operator: &str,
        key: &PrivateKey,
        certificate: Option<&Certificate>,
    ) -> Reply {
        let (id, text) = self.challenge(tenant, operator).await;
        let signature = login::sign(key, DOMAIN, &text).unwrap();
        self.answer(&id, &signature, certificate).await
    }

    /// Signs in, and returns the CLI's session token.
    pub async fn login(&self, tenant: &str, operator: &str, key: &PrivateKey) -> String {
        let reply = self.try_login(tenant, operator, key, None).await;
        assert_eq!(reply.status, StatusCode::OK, "login: {}", reply.body);
        reply.body["token"].as_str().unwrap().to_string()
    }

    /// Adds a member by key as the owner `token`, and returns their id.
    pub async fn add_member(
        &self,
        token: &str,
        name: &str,
        role: &str,
        key: &PrivateKey,
    ) -> String {
        let body = json!({"name": name, "role": role, "keys": [public(key)]});
        let reply = self.post("/api/v1/members", As::Cli(token), body).await;
        assert_eq!(reply.status, StatusCode::OK, "add member: {}", reply.body);
        reply.body["id"].as_str().unwrap().to_string()
    }

    /// A browser (user agent `test-browser/1`) asks to be signed in.
    pub async fn start_browser(&self) -> Reply {
        self.start_browser_from(None).await
    }

    /// A browser at `peer` asks to be signed in.
    pub async fn start_browser_from(&self, peer: Option<IpAddr>) -> Reply {
        self.send_from(
            peer,
            Harness::request(Method::POST, "/api/v1/browser/start", As::Nobody)
                .header(header::ORIGIN, ORIGIN)
                .header(header::USER_AGENT, "test-browser/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    /// Signs a browser in through the CLI's approval, and returns its session cookie.
    pub async fn browser_login(&self, cli_token: &str) -> String {
        let start = self.start_browser().await;
        assert_eq!(
            start.status,
            StatusCode::OK,
            "browser start: {}",
            start.body
        );
        let code = start.body["code"].as_str().unwrap().to_string();
        let pending = start.cookie("__Host-chisel-pending").unwrap();
        let approve = self
            .post(
                "/api/v1/browser/approve",
                As::Cli(cli_token),
                json!({"code": code}),
            )
            .await;
        assert_eq!(approve.status, StatusCode::OK, "approve: {}", approve.body);
        let done = self.complete(&pending).await;
        assert_eq!(done.status, StatusCode::OK, "complete: {}", done.body);
        done.cookie("__Host-chisel-session").unwrap()
    }

    /// The browser asks whether its sign-in was approved.
    pub async fn complete(&self, pending: &str) -> Reply {
        self.send(
            Harness::request(Method::POST, "/api/v1/browser/complete", As::Nobody)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, format!("__Host-chisel-pending={pending}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }
}

/// Tenant `alpha` with owner `ann` (key 1), signed in through the CLI.
pub async fn alpha() -> (Harness, String) {
    let h = Harness::new();
    h.setup("alpha", "ann", &key(1)).await;
    let token = h.login("alpha", "ann", &key(1)).await;
    (h, token)
}
