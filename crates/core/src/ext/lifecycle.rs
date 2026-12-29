//! Ending an extension's part in a session (decision 0016 §5, §8): cancellation, panic
//! containment, the circuit breaker and what `Server::extensions` reports. The role that runs
//! the extension drives these, so server and client share them.

use std::any::Any;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// What happens to a session that agreed an extension when it is disabled (0016 §8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum OnDisable {
    /// Close the SSH session: the default, safe for anything with a privileged resource.
    #[default]
    CloseSession,
    /// Keep the session; only the extension's requests and channels end.
    KeepSession,
}

/// How many panics within [`PANIC_WINDOW`] disable an extension (0016 §5).
const PANIC_LIMIT: usize = 3;
const PANIC_WINDOW: Duration = Duration::from_secs(600);

/// One extension's circuit breaker.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Breaker(Mutex<VecDeque<Instant>>);

impl Breaker {
    /// Count a panic at `at`; true once the extension has panicked too often.
    pub fn record(&self, at: Instant) -> bool {
        let mut panics = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        panics.push_back(at);
        panics.retain(|then| at.saturating_duration_since(*then) < PANIC_WINDOW);
        panics.len() >= PANIC_LIMIT
    }
}

/// `future`'s output, or the message of the panic it raised: a handler's panic stays in the
/// session that caused it. Needs `panic = "unwind"`.
#[doc(hidden)]
pub async fn contain<F: Future>(future: F) -> Result<F::Output, String> {
    let mut future = pin!(future);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(panic) => Poll::Ready(Err(message(&*panic))),
        },
    )
    .await
}

/// `call`'s result, or `"<method> panicked: <message>"`: for the extension methods that run
/// outside a session (`init`, `parse_section`, `validate_all`, `policy_changed`), whose panic
/// must fail that start or load, or be reported, rather than unwind through the caller.
pub(super) fn caught<T>(method: &str, call: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(call))
        .map_err(|panic| format!("{method} panicked: {}", message(&*panic)))
}

/// [`caught`] for a method that may refuse: its refusal and its panic are both an `Err`.
pub(super) fn refused<T>(
    method: &str,
    call: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    caught(method, call).and_then(|result| result)
}

/// A panic's message, cleaned and cut to a peer message's length, as the log shows it.
fn message(panic: &(dyn Any + Send)) -> String {
    let text = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message");
    super::clean(text, super::PEER_MESSAGE_MAX)
}

/// The two ways a context is cancelled: its session ends, or its extension is disabled.
#[derive(Debug, Clone)]
pub(super) struct Cancel(Arc<AssertUnwindSafe<[watch::Receiver<bool>; 2]>>);

impl Cancel {
    pub(super) fn new(session: watch::Receiver<bool>, disabled: watch::Receiver<bool>) -> Cancel {
        Cancel(Arc::new(AssertUnwindSafe([session, disabled])))
    }

    /// Resolves once either flag is set, or can no longer be: its owner is gone.
    pub(super) async fn wait(self) {
        let [mut session, mut disabled] = self.0.0.clone();
        tokio::select! {
            () = async { let _ = session.wait_for(|c| *c).await; } => {}
            () = async { let _ = disabled.wait_for(|c| *c).await; } => {}
        }
    }
}

/// A registered extension, as `Server::extensions` reports it (0016 §8).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExtensionInfo {
    name: String,
    versions: Vec<u32>,
    enabled: bool,
    disabled: Option<String>,
    sessions: usize,
}

impl ExtensionInfo {
    #[doc(hidden)]
    pub fn new(
        name: impl Into<String>,
        versions: &[u32],
        enabled: bool,
        disabled: Option<String>,
        sessions: usize,
    ) -> ExtensionInfo {
        ExtensionInfo {
            name: name.into(),
            versions: versions.to_vec(),
            enabled,
            disabled,
            sessions,
        }
    }

    /// The capability name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The versions it implements.
    pub fn versions(&self) -> &[u32] {
        &self.versions
    }

    /// New sessions may agree it: enabled at start and not disabled since.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Why it was disabled at run time, if it was.
    pub fn disabled(&self) -> Option<&str> {
        self.disabled.as_deref()
    }

    /// The sessions using it now.
    pub fn sessions(&self) -> usize {
        self.sessions
    }
}
