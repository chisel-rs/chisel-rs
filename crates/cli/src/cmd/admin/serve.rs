//! The fleet admin's control socket (decision 0015 §12, 0011 §8): the operations of [`Ops`] as
//! newline-delimited JSON, one request line in, its event lines and one reply line out, as
//! `chisel admin --json` prints them.
//!
//! Bounded: a request line is at most [`Bounds::MAX_LINE`] bytes (a longer one is refused and
//! the connection closed, since nothing after it can be trusted to start a line), a client
//! waits at most its request's timeout (`watch` excepted: it ends with its connection), a push,
//! rollback or adopt runs to its end and records what it did whatever becomes of its client, at most
//! [`Bounds::MAX_OPS`] operations run at once and one push, a request past either is `busy`,
//! and at most [`MAX_CONNECTIONS`] connections are served at once. Unknown fields are refused.
//! The socket itself is the mapping socket's: mode 0600 in a directory the user owns, and only
//! peers running as the socket's owner are answered.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

use chisel_core::fleet::push::PushOptions;

use super::ops::{Ops, Reply, Request};

/// The most connections served at once; more are closed unanswered.
pub const MAX_CONNECTIONS: usize = 16;

/// The longest a push's confirm window may be (0015 §8), added to its validity for its timeout.
const MAX_CONFIRM: Duration = Duration::from_secs(3600);

/// What the socket allows.
pub struct Bounds {
    max_line: usize,
    max_ops: usize,
    ops: Arc<Semaphore>,
    push: Arc<Semaphore>,
    timeout: Duration,
}

impl Bounds {
    /// The longest request line: a desired config for every node of a large fleet.
    pub const MAX_LINE: usize = 1 << 20;
    /// The most operations at once.
    pub const MAX_OPS: usize = 4;
    /// How long a request other than a push or a watch may run.
    pub const TIMEOUT: Duration = Duration::from_secs(120);

    /// Lines of at most `max_line` bytes, `max_ops` operations at once, each request but a push
    /// or a watch within `timeout`.
    pub fn new(max_line: usize, max_ops: usize, timeout: Duration) -> Bounds {
        Bounds {
            max_line,
            max_ops,
            ops: Arc::new(Semaphore::new(max_ops)),
            push: Arc::new(Semaphore::new(1)),
            timeout,
        }
    }

    /// How long `request` may run: a push for its validity and a confirm window past it, a
    /// watch for as long as its connection lasts.
    fn timeout_for(&self, request: &Request) -> Option<Duration> {
        match request {
            Request::Watch { .. } => None,
            Request::Push { valid_for, .. } => {
                // A `valid_for` that does not parse is refused by the push, at once.
                let valid = valid_for
                    .as_deref()
                    .and_then(|v| chisel_core::duration::parse_duration(v).ok())
                    .unwrap_or(PushOptions::new("").valid_for);
                Some(self.timeout.max(valid + MAX_CONFIRM))
            }
            _ => Some(self.timeout),
        }
    }
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds::new(Bounds::MAX_LINE, Bounds::MAX_OPS, Bounds::TIMEOUT)
    }
}

/// A line too long to read.
struct TooLong;

/// The next line of `from`, without its newline: `None` at the end, `Err` past `max` bytes.
async fn read_line<R: AsyncBufRead + Unpin>(
    from: &mut R,
    max: usize,
) -> std::io::Result<Option<Result<Vec<u8>, TooLong>>> {
    let mut line = Vec::new();
    let read = (&mut *from)
        .take(max as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    } else if line.len() > max {
        return Ok(Some(Err(TooLong)));
    }
    Ok(Some(Ok(line)))
}

async fn write_line<W: AsyncWrite + Unpin>(to: &mut W, line: &impl serde::Serialize) -> bool {
    let mut text = serde_json::to_string(line).unwrap_or_else(|_| "{}".into());
    text.push('\n');
    to.write_all(text.as_bytes()).await.is_ok()
}

/// One connection: each request line answered with its lines, until the peer hangs up.
pub async fn session<S>(conn: S, ops: Arc<Ops>, bounds: Arc<Bounds>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (read, mut write) = tokio::io::split(conn);
    let mut read = tokio::io::BufReader::new(read);
    loop {
        let line = match read_line(&mut read, bounds.max_line).await {
            Ok(Some(Ok(line))) => line,
            Ok(Some(Err(TooLong))) => {
                let text = format!("a request line over {} bytes", bounds.max_line);
                write_line(&mut write, &Reply::failed(None, "bad-request", &text)).await;
                return;
            }
            Ok(None) | Err(_) => return,
        };
        let answered = match admit(&line, &bounds) {
            Ok((request, permits)) => {
                answer(&mut read, &mut write, &ops, &bounds, request, permits).await
            }
            Err(refusal) => write_line(&mut write, &refusal).await,
        };
        if !answered {
            return;
        }
    }
}

/// What a running request holds: its operation slot and, for a push, the push lock.
struct Permits {
    _slot: OwnedSemaphorePermit,
    _push: Option<OwnedSemaphorePermit>,
}

/// The request on `line` and the permits it runs under, or the reply refusing it: a line that
/// is not a request is `bad-request`, one past the operation limit or a second push `busy`.
fn admit(line: &[u8], bounds: &Bounds) -> Result<(Request, Permits), Reply> {
    let request = serde_json::from_slice::<Request>(line)
        .map_err(|e| Reply::failed(None, "bad-request", &e.to_string()))?;
    let busy = |what: &str| Reply::failed(Some(request.cmd()), "busy", what);
    let slot = bounds
        .ops
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy(&format!("{} operations are running", bounds.max_ops)))?;
    let push = match request {
        Request::Push { .. } => Some(
            bounds
                .push
                .clone()
                .try_acquire_owned()
                .map_err(|_| busy("a push is running"))?,
        ),
        _ => None,
    };
    Ok((
        request,
        Permits {
            _slot: slot,
            _push: push,
        },
    ))
}

/// A request running on its own task, holding its permits. One that changes nodes (a push, a
/// rollback, an adopt) runs to its end and records what it did, whatever becomes of its client;
/// any other is stopped when its client stops waiting for it.
struct Running {
    task: JoinHandle<Reply>,
    keeps_going: bool,
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.keeps_going {
            self.task.abort();
        }
    }
}

/// Runs `request`, writing its event lines as they come and then its reply. `false` once the
/// peer is gone: a watch ends with its connection.
async fn answer<R, W>(
    read: &mut R,
    write: &mut W,
    ops: &Arc<Ops>,
    bounds: &Bounds,
    request: Request,
    permits: Permits,
) -> bool
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cmd = request.cmd();
    let limit = bounds.timeout_for(&request);
    let (tx, mut rx) = mpsc::channel::<Value>(256);
    let mut running = Running {
        keeps_going: request.changes_nodes(),
        task: tokio::spawn({
            let ops = ops.clone();
            async move {
                let _permits = permits;
                ops.run(request, &tx).await
            }
        }),
    };
    let deadline = async {
        match limit {
            Some(limit) => tokio::time::sleep(limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(deadline);
    // Only a watch, which has no end of its own, ends with its connection: any other request
    // is answered even to a peer that has shut down its side after sending it.
    let mut listening = limit.is_none();
    let reply = loop {
        tokio::select! {
            biased;
            Some(event) = rx.recv() => {
                if !write_line(write, &event).await {
                    return false;
                }
            }
            joined = &mut running.task => {
                break joined.unwrap_or_else(|e| {
                    Reply::failed(Some(cmd), "internal", &format!("the operation failed: {e}"))
                });
            }
            () = &mut deadline => {
                let mut text = format!("no reply within {:?}", limit.unwrap_or_default());
                if running.keeps_going {
                    text.push_str(": it goes on, and records what it does");
                }
                break Reply::failed(Some(cmd), "timeout", &text);
            }
            // The watch's peer hung up: stop it. A line sent ahead waits for its turn.
            filled = read.fill_buf(), if listening => match filled {
                Ok([]) | Err(_) => return false,
                Ok(_) => listening = false,
            },
        }
    };
    while let Ok(event) = rx.try_recv() {
        if !write_line(write, &event).await {
            return false;
        }
    }
    write_line(write, &reply).await
}
