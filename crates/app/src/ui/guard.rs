//! Who may reach the endpoint: the Host, the Origin and the token of every request, decided
//! before anything else reads it.

use std::sync::Mutex;
use std::time::Duration;

use hyper::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use hyper::http::{HeaderMap, Method, Uri};
use zeroize::Zeroizing;

use super::throttle::Throttle;
use super::token::Token;

/// The launch URL's query parameter.
pub(crate) const LAUNCH_PARAM: &str = "token";

/// What becomes of a request.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// It is the frontend's: serve it.
    Pass,
    /// The launch URL, used for the first time: answer with this `Set-Cookie` and send the
    /// browser to `/`, so the token leaves its address bar.
    Swap(Zeroizing<String>),
    /// Refused with a bare `403`; why is for the log only.
    Forbidden(Why),
    /// Refused with `429` for so long: too many failed tokens.
    Throttled(Duration),
}

/// Why a request was refused, for the log: never the token, nor what was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    Host,
    Origin,
    NoToken,
    WrongToken,
    /// A token in a URL that is not the launch URL's first use.
    TokenInUrl,
}

impl Why {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Why::Host => "its Host is not this listener at a loopback name",
            Why::Origin => "its Origin is not this listener's",
            Why::NoToken => "it carries no token",
            Why::WrongToken => "its token is wrong",
            Why::TokenInUrl => "it carries a token in its URL that is no longer the launch URL's",
        }
    }
}

/// A listener's guard: its port, its token, the session cookie once minted, and the throttle.
#[derive(Debug)]
pub(crate) struct Guard {
    port: u16,
    token: Token,
    session: Mutex<Option<Token>>,
    throttle: Throttle,
}

impl Guard {
    pub(crate) fn new(port: u16, token: Token, throttle: Throttle) -> Guard {
        Guard {
            port,
            token,
            session: Mutex::new(None),
            throttle,
        }
    }

    /// The session cookie's name: one per port, so listeners on two ports keep theirs apart.
    pub(crate) fn cookie_name(&self) -> String {
        format!("chisel_ui_{}", self.port)
    }

    /// Decides a request by its method, target and headers. `upgrade` says it asks for the
    /// WebSocket.
    pub(crate) fn check(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        upgrade: bool,
    ) -> Verdict {
        // Only a request for this listener, by a loopback name: an absolute target names a host
        // of its own, which is not checked against the Host header, so it is refused outright.
        let Some(host) = self.host(headers).filter(|_| uri.authority().is_none()) else {
            return Verdict::Forbidden(Why::Host);
        };
        let safe = (method == Method::GET || method == Method::HEAD) && !upgrade;
        if !safe && !origin_is(headers, &host) {
            return Verdict::Forbidden(Why::Origin);
        }
        if let Some(presented) = launch_token(uri) {
            if !safe {
                return Verdict::Forbidden(Why::TokenInUrl);
            }
            return self.swap(&presented);
        }
        let bearer = bearer(headers);
        let cookies = self.cookies(headers);
        if bearer.is_none() && cookies.is_empty() {
            // No guess at all, so nothing for the throttle: a page elsewhere sends these
            // freely, with no cookie, and must not lock the user out.
            return Verdict::Forbidden(Why::NoToken);
        }
        // The right token always passes: it is compared first, in constant time, and only a
        // wrong one meets the throttle, so no page can lock the user out by guessing.
        let passed = match bearer {
            Some(bearer) => self.token.matches(bearer),
            // Any one of them: another server on this loopback name may plant a cookie of the
            // same name, which the browser then sends beside ours.
            None => {
                let session = self.session.lock().unwrap();
                session
                    .as_ref()
                    .is_some_and(|s| cookies.iter().fold(false, |any, c| any | s.matches(c)))
            }
        };
        if passed {
            Verdict::Pass
        } else {
            self.wrong()
        }
    }

    /// A wrong token: `429` while the bucket is empty, else it takes one and is refused.
    fn wrong(&self) -> Verdict {
        match self.throttle.wait() {
            Some(wait) => Verdict::Throttled(wait),
            None => {
                self.throttle.failed();
                Verdict::Forbidden(Why::WrongToken)
            }
        }
    }

    /// The launch URL: the token works there once, and mints the session cookie.
    fn swap(&self, presented: &str) -> Verdict {
        let mut session = self.session.lock().unwrap();
        if !self.token.matches(presented) {
            return self.wrong();
        }
        if session.is_some() {
            return Verdict::Forbidden(Why::TokenInUrl);
        }
        let minted = match Token::generate() {
            Ok(minted) => minted,
            // No randomness, no cookie: refused, as if the URL were spent.
            Err(_) => return Verdict::Forbidden(Why::TokenInUrl),
        };
        let cookie = Zeroizing::new(format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict",
            self.cookie_name(),
            minted.expose()
        ));
        *session = Some(minted);
        Verdict::Swap(cookie)
    }

    /// The request's Host, lower-cased, if it is this listener at a loopback name.
    fn host(&self, headers: &HeaderMap) -> Option<String> {
        let mut all = headers.get_all(HOST).iter();
        let (Some(host), None) = (all.next(), all.next()) else {
            return None;
        };
        let host = host.to_str().ok()?.to_ascii_lowercase();
        let port = self.port.to_string();
        let ours = ["127.0.0.1", "[::1]", "localhost"].iter().any(|name| {
            host.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix(':'))
                .is_some_and(|p| p == port)
                // A browser leaves out the default port.
                || (self.port == 80 && host == *name)
        });
        ours.then_some(host)
    }

    /// The values of every cookie of this listener's name.
    fn cookies<'a>(&self, headers: &'a HeaderMap) -> Vec<&'a str> {
        let name = self.cookie_name();
        headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .collect()
    }
}

/// Whether the request's one Origin is that of `host`, the Host it asked.
fn origin_is(headers: &HeaderMap, host: &str) -> bool {
    let mut all = headers.get_all(ORIGIN).iter();
    let (Some(origin), None) = (all.next(), all.next()) else {
        return false;
    };
    origin
        .to_str()
        .ok()
        .and_then(|o| o.strip_prefix("http://"))
        .is_some_and(|o| o.eq_ignore_ascii_case(host))
}

/// The bearer token of the one `Authorization` header, if it has one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(AUTHORIZATION).iter();
    match (all.next(), all.next()) {
        (Some(value), None) => Some(
            value
                .to_str()
                .ok()
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or(""),
        ),
        (None, _) => None,
        // Two of them: a guess either way, and never a pass.
        (Some(_), Some(_)) => Some(""),
    }
}

/// The token in the request's URL, if there is one.
fn launch_token(uri: &Uri) -> Option<Zeroizing<String>> {
    uri.query()?
        .split('&')
        .filter_map(|pair| pair.split_once('=').or(Some((pair, ""))))
        .find(|(name, _)| *name == LAUNCH_PARAM)
        .map(|(_, value)| Zeroizing::new(value.to_string()))
}
