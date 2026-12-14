//! Who may reach the endpoint: the Host, the Origin and the credential of every request, decided
//! before anything else reads it.

use std::time::Duration;

use hyper::http::header::{AUTHORIZATION, HOST, ORIGIN, SEC_WEBSOCKET_PROTOCOL};
use hyper::http::{HeaderMap, Method, Uri};

use super::throttle::Throttle;
use super::token::Token;

/// The launch URL's fragment parameter: the fragment never leaves the browser.
pub(crate) const LAUNCH_PARAM: &str = "token";

/// The WebSocket subprotocol the listener chooses: a fixed name, never the credential.
pub(crate) const PROTOCOL: &str = "chisel-ui";

/// The prefix of the subprotocol that carries the credential on the upgrade, where a browser's
/// page cannot set a header.
pub(crate) const CREDENTIAL_PROTOCOL: &str = "chisel-ui-token.";

/// The API's paths: everything at or under `/api` needs the credential.
pub(crate) const API: &str = "/api";

/// What becomes of a request.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// It is the frontend's, or a static file: serve it.
    Pass,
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
}

impl Why {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Why::Host => "its Host is not this listener at a loopback name",
            Why::Origin => "its Origin is not this listener's",
            Why::NoToken => "it carries no token",
            Why::WrongToken => "its token is wrong",
        }
    }
}

/// A listener's guard: its port, its token and the throttle.
#[derive(Debug)]
pub(crate) struct Guard {
    port: u16,
    token: Token,
    throttle: Throttle,
}

impl Guard {
    pub(crate) fn new(port: u16, token: Token, throttle: Throttle) -> Guard {
        Guard {
            port,
            token,
            throttle,
        }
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
        // The frontend's static files are public build output with no state, and the page must
        // load before it can read the credential from its fragment.
        if safe && !is_api(uri.path()) {
            return Verdict::Pass;
        }
        // Only what this listener's own page can send: a header, or on the upgrade a
        // subprotocol. Never a cookie: browsers send those to every port of a host.
        let presented = credentials(headers, upgrade);
        if presented.is_empty() {
            // No guess at all, so nothing for the throttle.
            return Verdict::Forbidden(Why::NoToken);
        }
        // The right token always passes: it is compared first, in constant time, and only a
        // wrong one meets the throttle, so no page can lock the user out by guessing. Each one
        // presented must be it.
        let passed = presented
            .iter()
            .fold(true, |all, p| all & self.token.matches(p));
        if passed { Verdict::Pass } else { self.wrong() }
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
}

/// Whether `path` is the API's, at or under `/api`.
pub(crate) fn is_api(path: &str) -> bool {
    path.strip_prefix(API)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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

/// The credentials a request presents: its bearer token and, on the upgrade, its credential
/// subprotocol. Two of a kind, or one that cannot be read, is presented as `""`: a guess, and
/// never a pass.
fn credentials(headers: &HeaderMap, upgrade: bool) -> Vec<&str> {
    let mut presented = Vec::new();
    let mut all = headers.get_all(AUTHORIZATION).iter();
    match (all.next(), all.next()) {
        (Some(value), None) => presented.push(
            value
                .to_str()
                .ok()
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or(""),
        ),
        (None, _) => {}
        (Some(_), Some(_)) => presented.push(""),
    }
    if upgrade {
        // An unreadable list is presented as an empty credential, a guess.
        let offered: Vec<&str> = protocols(headers)
            .map(|p| p.unwrap_or(CREDENTIAL_PROTOCOL))
            .filter_map(|p| p.strip_prefix(CREDENTIAL_PROTOCOL))
            .collect();
        match offered[..] {
            [] => {}
            [one] => presented.push(one),
            _ => presented.push(""),
        }
    }
    presented
}

/// Whether the upgrade offers [`PROTOCOL`], so the answer may choose it.
pub(crate) fn offers_protocol(headers: &HeaderMap) -> bool {
    protocols(headers).any(|p| p == Some(PROTOCOL))
}

/// The subprotocols an upgrade offers, trimmed, over all its `Sec-WebSocket-Protocol` lines;
/// `None` for a line that is not text.
fn protocols(headers: &HeaderMap) -> impl Iterator<Item = Option<&str>> {
    headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .flat_map(|line| match line.to_str() {
            Ok(text) => text.split(',').map(|p| Some(p.trim())).collect::<Vec<_>>(),
            Err(_) => vec![None],
        })
}
