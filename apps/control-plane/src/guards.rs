//! The browser guards (decision 0023 §4 item 4, carried over from 0010 §5): host-only `Secure`,
//! `HttpOnly`, `SameSite=Strict` cookies; `Host` and `Origin` checks; a strict Content Security
//! Policy with no inline script and no remote origin.

use axum::http::{HeaderMap, HeaderValue, Method, header};

/// The browser session cookie. The `__Host-` prefix makes a browser refuse it unless it is
/// `Secure`, has `Path=/` and no `Domain`: host-only.
pub const SESSION_COOKIE: &str = "__Host-chisel-session";
/// The cookie of a browser sign-in waiting for a CLI's approval.
pub const PENDING_COOKIE: &str = "__Host-chisel-pending";

/// The Content Security Policy of every response.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
frame-ancestors 'none'";

/// A `Set-Cookie` value for `name`, living `max_age` seconds.
pub fn set_cookie(name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict")
}

/// A `Set-Cookie` value that removes `name`.
pub fn clear_cookie(name: &str) -> String {
    set_cookie(name, "", 0)
}

/// The value of cookie `name` in the request.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// The bearer token of an `Authorization` header.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Why a request was refused before it reached a handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The `Host` is not the service's (DNS rebinding).
    Host,
    /// A state-changing request from another origin, or a browser's with no `Origin` (CSRF).
    Origin,
}

/// Checks `Host` on every request, and `Origin` on every state-changing one. A request with no
/// `Origin` passes only without the service's cookies: a CLI, whose bearer token no page can
/// make a browser send.
pub fn check(
    method: &Method,
    headers: &HeaderMap,
    host: &str,
    origin: &str,
) -> Result<(), Refused> {
    let given = headers.get(header::HOST).and_then(|h| h.to_str().ok());
    if !given.is_some_and(|h| h.eq_ignore_ascii_case(host)) {
        return Err(Refused::Host);
    }
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    check_origin(headers, origin)
}

/// Checks `Origin` as a state-changing request needs it: the service's, or none from a request
/// without the service's cookies. A WebSocket upgrade is a GET that browsers send from any page,
/// with `Origin`, so it is checked this way too (cross-site WebSocket hijacking).
pub fn check_origin(headers: &HeaderMap, origin: &str) -> Result<(), Refused> {
    match headers.get(header::ORIGIN) {
        Some(o) if o.as_bytes() == origin.as_bytes() => Ok(()),
        Some(_) => Err(Refused::Origin),
        // Browsers send `Origin` with every POST; a request without one is not a browser's
        // (a CLI), and is refused only if it carries a browser's credentials anyway.
        None if [SESSION_COOKIE, PENDING_COOKIE]
            .iter()
            .all(|c| cookie(headers, c).is_none()) =>
        {
            Ok(())
        }
        None => Err(Refused::Origin),
    }
}

/// Adds the security headers every response carries.
pub fn add_security_headers(headers: &mut HeaderMap) {
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}
