//! The node-served UI's transport (decision 0010 §5, §15.6, crs-9ukk): the app endpoint
//! ([`crate::app`]) served over HTTP and a WebSocket on loopback, for `chisel ui` to mount.
//!
//! Whoever reaches the endpoint can set secrets, connect links and pin keys, so every request
//! passes these guards before anything else reads it:
//!
//! - **Loopback only.** [`Listener::bind`] refuses any address but `127.0.0.1` and `[::1]`,
//!   with no option to override it: shared and remote use is the control plane's (§15.6).
//! - **Host** must be `127.0.0.1`, `[::1]` or `localhost` at the listener's port, so a page
//!   that rebinds its own name to loopback (DNS rebinding) is refused.
//! - **Origin** must be the origin of that Host on the WebSocket upgrade (where a missing one
//!   is refused too) and on every request but `GET` and `HEAD`, against cross-site requests.
//! - **A per-launch token,** 256 bits from the OS RNG, held in memory only and compared in
//!   constant time, on every request to `/api` and on the upgrade, in a form only this
//!   listener's own page can send: `Authorization: Bearer`, or on the upgrade (where a page
//!   cannot set a header) the subprotocol `chisel-ui-token.<token>` beside `chisel-ui`, the
//!   only one the answer chooses. No cookie: browsers send a cookie to every port of a host,
//!   so another loopback server would learn it and could replay it. The launch URL carries the
//!   token in its fragment (`/#token=…`), which never reaches a server; the page keeps it in
//!   its origin's `sessionStorage`, which is per port, and clears the fragment. The frontend's
//!   static files, public build output with no state, need no token.
//! - **One refusal,** a bare `403`, for a bad Host, Origin or token alike: it says nothing
//!   about why. Wrong tokens are throttled per listener (`429` once the bucket is empty); the
//!   right token is compared first and always passes, so no page can lock the user out.
//! - **Bounds** on the request body, the WebSocket frame and message, the time a request's head
//!   and body may take, a WebSocket's silence and the time its client may take to accept what
//!   it is sent, and the connections open at once ([`Limits`]), so no request or socket holds
//!   its place for good.
//! - **Read-only** ([`Access::ReadOnly`]) serves every view and refuses every command that
//!   changes anything (`forbidden`).
//!
//! The token never appears in a log line, an error, a `Debug` or an answer; [`Launch`] holds
//! it, for the shell to print once.

pub mod frontend;
mod guard;
mod listener;
mod media;
mod throttle;
mod token;

use std::sync::Arc;
use std::time::Duration;

pub use crate::app::Access;
pub use listener::{Launch, Listener};

/// What a listener is started with.
#[derive(Clone)]
pub struct Options {
    /// What its callers may do.
    pub access: Access,
    /// Its bounds.
    pub limits: Limits,
    /// The frontend's static files, by path; every other `GET` is `404`.
    pub assets: fn(&str) -> Option<Asset>,
    /// Where it reports refusals, one line each; never given a token.
    pub log: Option<Log>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            access: Access::Full,
            limits: Limits::default(),
            assets: |_| None,
            log: None,
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("access", &self.access)
            .field("limits", &self.limits)
            .field("log", &self.log.is_some())
            .finish_non_exhaustive()
    }
}

/// A sink for log lines.
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// One of the frontend's static files.
#[derive(Debug, Clone, Copy)]
pub struct Asset {
    pub content_type: &'static str,
    pub body: &'static [u8],
}

/// A listener's bounds.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The largest request body read, in bytes; a larger one is `413`, unread.
    pub max_request_bytes: usize,
    /// The largest WebSocket message, in bytes; a larger one closes the socket with 1009.
    pub max_message_bytes: usize,
    /// The largest WebSocket frame, in bytes; a larger one closes the socket with 1009.
    pub max_frame_bytes: usize,
    /// The connections open at once, WebSockets included; one more is closed at once.
    pub max_connections: usize,
    /// The wrong tokens a listener refuses with `403` before it answers them `429` for a while;
    /// the right token always passes.
    pub failed_tokens: u32,
    /// How often it takes one more failed token again.
    pub failed_token_refill: Duration,
    /// How long a connection may take to send a request's head.
    pub header_timeout: Duration,
    /// How long a request's body may take, once its head came; a slower one is `408`.
    pub body_timeout: Duration,
    /// How long a WebSocket may go without a word from its client; the listener pings it at half
    /// that, so a live client's pongs keep it open, and closes it with 1001 after.
    pub idle_timeout: Duration,
    /// How long the listener waits to hand a WebSocket message to a client that is not reading;
    /// past it the socket is closed, the message unsent, and its place freed.
    pub write_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        // A request carries at most a node config to import, itself bounded (§12).
        let request = crate::profile::MAX_FILE_BYTES + 64 * 1024;
        Limits {
            max_request_bytes: request,
            max_message_bytes: request,
            max_frame_bytes: request,
            max_connections: 32,
            failed_tokens: 10,
            failed_token_refill: Duration::from_secs(1),
            header_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(10),
        }
    }
}
