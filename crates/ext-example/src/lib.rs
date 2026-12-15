//! The in-tree example extension (decision 0016 §10): it exercises the extension API and is the
//! first user the API's tests have. Needs the `ext` feature.
//!
//! It declares the capability `example` (versions 1 and 2) with two wire names:
//!
//! * the global request `example-echo` answers with the payload it was sent;
//! * the channel `example-stream` echoes every byte back until the peer closes.
//!
//! Its settings object (`extension_settings["example"]`) switches deliberate misbehaviour on
//! for tests: `{"decline": "reason"}` declines every session, `{"hang": true}` never answers a
//! request, `{"panic": true}` panics on a request or channel open whose payload is `panic`,
//! `{"panic_accept": true}` panics in `accept`, `{"keep_session": true}` keeps its sessions
//! when it is disabled, and `{"close_in_accept": true}` calls `close_session` from `accept`,
//! before the session agreed it, and keeps the result. Its own flag `--example-decline REASON`
//! sets `decline` over the settings file (amendment A13).
#![forbid(unsafe_code)]
#![cfg(feature = "ext")]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chisel_core::ext::{
    AuditEvent, AuditOutcome, BoxFuture, Capability, Decision, Error, ExtChannel, Extension, Flag,
    OnDisable, Refusal, RefusalCode, Reply, SessionCtx,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Register the example in `config`, without enabling it: name it in
/// `config.enabled_extensions` to run it.
pub fn register(config: &mut chisel_server::Config) {
    config.extensions.push(Arc::new(Example::new()));
}

/// [`register`] on a client: the same extension, for the other role.
pub fn register_client(config: &mut chisel_client::Config) {
    config.extensions.push(Arc::new(Example::new()));
}

/// The example extension: echoes.
#[derive(Default)]
pub struct Example {
    decline: Mutex<Option<String>>,
    hang: AtomicBool,
    panic: AtomicBool,
    panic_accept: AtomicBool,
    keep_session: AtomicBool,
    close_in_accept: AtomicBool,
    closed_in_accept: Mutex<Option<Result<(), RefusalCode>>>,
    closed: AtomicUsize,
    negotiated: Mutex<Vec<Value>>,
    session: Mutex<Option<SessionCtx>>,
    cancelled: Arc<AtomicUsize>,
}

impl Example {
    pub fn new() -> Example {
        Example::default()
    }

    /// How many sessions `session_closed` was called for.
    pub fn closed(&self) -> usize {
        self.closed.load(Ordering::Relaxed)
    }

    /// How many agreed sessions saw `cancelled()` complete.
    pub fn cancelled(&self) -> usize {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// The answer data `on_negotiated` was given, one for each agreed session of a dialer.
    pub fn negotiated(&self) -> Vec<Value> {
        self.negotiated.lock().unwrap().clone()
    }

    /// What `close_session` gave in `accept`, with `close_in_accept` set.
    pub fn closed_in_accept(&self) -> Option<Result<(), RefusalCode>> {
        *self.closed_in_accept.lock().unwrap()
    }

    /// The last session it was asked to accept or told it was agreed, to send from.
    pub fn session(&self) -> Option<SessionCtx> {
        self.session.lock().unwrap().clone()
    }

    /// Panic when asked to by the `panic` setting and payload.
    fn misbehave(&self, payload: &[u8]) {
        if payload == b"panic" && self.panic.load(Ordering::Relaxed) {
            panic!("the example was told to panic");
        }
    }
}

impl Extension for Example {
    fn capability(&self) -> Capability {
        Capability::new("example", &[1, 2]).with_wire_names(["example-echo", "example-stream"])
    }

    fn init(&self, settings: &Value) -> Result<(), Error> {
        *self.decline.lock().unwrap() = match &settings["decline"] {
            Value::Null => None,
            Value::String(reason) => Some(reason.clone()),
            _ => return Err(Error::Config("decline must be text".into())),
        };
        for (flag, name) in [
            (&self.hang, "hang"),
            (&self.panic, "panic"),
            (&self.panic_accept, "panic_accept"),
            (&self.keep_session, "keep_session"),
            (&self.close_in_accept, "close_in_accept"),
        ] {
            flag.store(settings[name].as_bool().unwrap_or(false), Ordering::Relaxed);
        }
        Ok(())
    }

    fn flags(&self) -> Vec<Flag> {
        vec![Flag::text(
            "decline",
            "Decline every session with this reason, as the settings' decline (for tests)",
        )]
    }

    fn accept<'a>(&'a self, ctx: &'a SessionCtx, offered: &'a [u32]) -> BoxFuture<'a, Decision> {
        Box::pin(async move {
            assert!(
                !self.panic_accept.load(Ordering::Relaxed),
                "the example was told to panic"
            );
            if let Some(reason) = self.decline.lock().unwrap().clone() {
                return Decision::decline(reason);
            }
            if self.close_in_accept.load(Ordering::Relaxed) {
                let closed = ctx.close_session("closed in accept").map_err(|r| r.code());
                *self.closed_in_accept.lock().unwrap() = Some(closed);
            }
            *self.session.lock().unwrap() = Some(ctx.clone());
            let who = ctx.principal().map_or("anonymous", |p| p.identity());
            let best = offered.iter().max().copied().unwrap_or(1);
            let (cancel, seen) = (ctx.cancelled(), self.cancelled.clone());
            tokio::spawn(async move {
                cancel.await;
                seen.fetch_add(1, Ordering::Relaxed);
            });
            Decision::accept(best).with_data(json!({ "Greeting": format!("hello {who}") }))
        })
    }

    fn offer(&self, _ctx: &SessionCtx) -> Option<Value> {
        Some(json!({ "From": "dialer" }))
    }

    fn on_negotiated<'a>(
        &'a self,
        ctx: &'a SessionCtx,
        data: Option<&'a Value>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let data = data.cloned().unwrap_or_default();
            self.negotiated.lock().unwrap().push(data);
            *self.session.lock().unwrap() = Some(ctx.clone());
            let (cancel, seen) = (ctx.cancelled(), self.cancelled.clone());
            tokio::spawn(async move {
                cancel.await;
                seen.fetch_add(1, Ordering::Relaxed);
            });
        })
    }

    fn on_disable(&self) -> OnDisable {
        if self.keep_session.load(Ordering::Relaxed) {
            OnDisable::KeepSession
        } else {
            OnDisable::CloseSession
        }
    }

    fn session_closed(&self, _ctx: &SessionCtx) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }

    fn on_request<'a>(
        &'a self,
        ctx: &'a SessionCtx,
        local: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<Reply, Refusal>> {
        Box::pin(async move {
            if local != "example-echo" {
                return Err(Refusal::new(RefusalCode::Invalid, "not a request"));
            }
            if self.hang.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            self.misbehave(payload);
            ctx.counter("echoes").add(1);
            ctx.audit(
                AuditEvent::new("echo", AuditOutcome::Ok)
                    .with_detail(format!("{} bytes", payload.len())),
            );
            Ok(Reply::new(payload.to_vec()))
        })
    }

    fn on_channel<'a>(
        &'a self,
        _ctx: &'a SessionCtx,
        local: &'a str,
        payload: &'a [u8],
        channel: ExtChannel,
    ) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            self.misbehave(payload);
            if local != "example-stream" {
                return Err(Refusal::new(RefusalCode::Invalid, "not a channel"));
            }
            let (mut read, mut write) = channel.split();
            let mut buf = [0u8; 4096];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(n) => {
                        if write.write_all(&buf[..n]).await.is_err() {
                            return Ok(());
                        }
                    }
                }
            }
        })
    }
}
