//! Embed chisel, a fast TCP/UDP tunnel over HTTP secured via SSH, wire-compatible with
//! [jpillora/chisel](https://github.com/jpillora/chisel).
//!
//! The API mirrors Go's `server` and `client` packages: [`server::Server`] is Go's
//! `server.Server` and [`client::Client`] is Go's `client.Client`, with Go's context
//! replaced by explicit methods and Go's `error` by typed [`server::Error`] and
//! [`client::Error`] enums. The `chisel` binary is built on this same API.
//!
//! | Go | Rust |
//! |---|---|
//! | `server.NewServer(c)` | [`Server::new(config)`](server::Server::new) |
//! | `s.Start(host, port)` / `s.Run(host, port)` | [`start`](server::Server::start) / [`run`](server::Server::run) |
//! | cancel `StartContext`'s context | [`shutdown`](server::Server::shutdown) (graceful) |
//! | `s.Close()` / `s.Wait()` | [`close`](server::Server::close) / [`wait`](server::Server::wait) |
//! | `s.GetFingerprint()` | [`fingerprint`](server::Server::fingerprint) |
//! | `s.AddUser` / `DeleteUser` / `ResetUsers` | [`add_user`](server::Server::add_user) / [`delete_user`](server::Server::delete_user) / [`reset_users`](server::Server::reset_users) |
//! | `client.NewClient(c)` | [`Client::new(config)`](client::Client::new) |
//! | `c.Start(ctx)` / `c.Run()` | [`start`](client::Client::start) / [`run`](client::Client::run) |
//! | `c.Ready(ctx)` | [`ready`](client::Client::ready), under `tokio::time::timeout` |
//! | `c.Close()` / `c.Wait()` | [`close`](client::Client::close) / [`wait`](client::Client::wait) |
//!
//! Beyond Go, for a GUI or a dashboard (decision 0010 §4): a client's
//! [`status`](client::Client::status) and [`status_changes`](client::Client::status_changes)
//! (connecting, connected with its latency, retrying, stopped with the error) and its
//! [`mappings`](client::Client::mappings), static and dynamic, with their open connections and
//! bytes each way; a server's [`status`](server::Server::status),
//! [`status_changes`](server::Server::status_changes), [`sessions`](server::Server::sessions)
//! and [`session_changes`](server::Server::session_changes).
//!
//! The handles run on the caller's tokio runtime. The library installs no signal handlers
//! and writes no pid file (the binary does), and reads none of the CLI's `$HOST`, `$PORT`,
//! `$AUTH` or `$CHISEL_KEY` fallbacks; it does read the `CHISEL_*` tuning variables, as
//! Go's library does. The configs are `#[non_exhaustive]`: start from `Config::default()`
//! and set fields, so new fields can arrive in 0.2.x.
//!
//! # Example
//!
//! A server with a user added at run time, and a client forwarding a local port through it:
//!
//! ```
//! use chisel_rs::{client, server};
//! use std::time::Duration;
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut config = server::Config::default();
//! config.key_seed = "a seed fixes the fingerprint".into();
//! let server = server::Server::new(config)?;
//! server.start("127.0.0.1", "0").await?; // port 0: any free port
//! server.add_user("me", "secret", &["^127\\.0\\.0\\.1:22$"])?;
//!
//! let mut config = client::Config::default();
//! config.server = format!("http://{}", server.local_addr().unwrap());
//! config.fingerprint = server.fingerprint().to_owned();
//! config.auth = "me:secret".into();
//! # let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
//! config.remotes = vec![format!("127.0.0.1:{port}:127.0.0.1:22")]; // local:remote
//! let client = client::Client::new(config)?;
//! client.start().await?;
//! assert!(tokio::time::timeout(Duration::from_secs(10), client.ready()).await?);
//!
//! client.close();
//! client.wait().await?;
//! server.shutdown();
//! server.wait().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Logging
//!
//! Each handle logs on its own, like Go's per-instance `cio.Logger`. By default a handle
//! writes Go's stamped `server: …` / `client: …` lines to stderr, debug lines only when its
//! `verbose` is set. Set `config.log` to a [`log::LogSink`] to take that handle's lines
//! instead, for example into the `log` facade:
//!
//! ```
//! use chisel_rs::log::{Level, LogSink, Record};
//!
//! let mut config = chisel_rs::server::Config::default();
//! config.verbose = true;
//! config.log = Some(LogSink::new(|record: &Record<'_>| match record.level {
//!     Level::Debug => eprintln!("[debug] {}", record.line()), // or log::debug!(...)
//!     _ => eprintln!("[info] {}", record.line()),            // or log::info!(...)
//! }));
//! ```
//!
//! # Features
//!
//! `server` and `client` gate the [`server`] and [`client`] modules; `cli` builds the `chisel` binary and
//! [`cli`], its command line as a library, and pulls in clap. All three are on by default. Two additive features are off by default: `vpn` (the
//! client's packet-device engine, [`client::vpn`]) and `ext` (the experimental extension API, `ext`).
//! The defaults compile the whole command line into the library too ([`cli`], with clap,
//! serde and tokio's runtime); an embedder that only needs a handle turns them off.
//! To embed one side only:
//!
//! ```toml
//! chisel-rs = { version = "0.2", default-features = false, features = ["client"] }
//! ```
//!
//! # Stability
//!
//! This crate's API follows semver: within 0.2.x, changes are additive. The `chisel-rs-*`
//! crates it is built from are internal and have no stable API.
#![deny(unsafe_code)]

// The command line's modules (feature `cli`) name this crate by its public name, as the
// binary did before they moved into the library.
#[cfg(feature = "cli")]
extern crate self as chisel_rs;

#[cfg(feature = "cli")]
mod argv;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "cli")]
mod cmd;
#[cfg(feature = "cli")]
mod help;

/// The build version, as `chisel --version` prints it.
pub const VERSION: &str = chisel_core::BUILD_VERSION;

/// Per-handle logging: a handle's records and where they go (Go's `cio.Logger`).
pub mod log {
    pub use chisel_core::log::{Level, LogSink, Record};
}

/// The extension API (decision 0016): the types out-of-tree extensions share with the core.
/// **Experimental**: until two extensions are built on it, a minor release may break it, with
/// a changelog entry and a bumped [`API_LEVEL`](ext::API_LEVEL). Needs the `ext` feature (off
/// by default).
#[cfg(feature = "ext")]
pub mod ext {
    pub use chisel_core::ext::{
        API_LEVEL, AuditEvent, AuditOutcome, AuthMethod, BoxFuture, Capability, Counter, Decision,
        Error, ExtChannel, Extension, ExtensionInfo, MAX_CHANNELS, MAX_PAYLOAD, OnDisable,
        PolicyView, Principal, Refusal, RefusalCode, Reply, Role, Section, SectionSpec, SessionCtx,
        SessionFacts,
    };

    /// The shared evaluator: rules, lists and the one function that decides a flow.
    pub mod policy {
        pub use chisel_core::ext::policy::{
            Consumer, Denial, Flow, Lists, Proto, Rule, evaluate, parse_lists,
        };
    }
}

// With the `ext` feature off the module does not exist; this fails to compile unless so.
#[cfg_attr(
    not(feature = "ext"),
    doc = "```compile_fail,E0432
use chisel_rs::ext::Principal;
```"
)]
mod ext_is_off_by_default {}

/// A chisel server: Go's `server` package. Needs the `server` feature (on by default).
#[cfg(feature = "server")]
pub mod server {
    pub use chisel_server::{
        Config, DeviceEnd, Dial, Error, NodeJoin, PacketDevice, Server, SessionChanges,
        SessionStats, Status, StatusChanges, TlsConfig, User, packet_device,
    };
}

/// A chisel client: Go's `client` package. Needs the `client` feature (on by default).
#[cfg(feature = "client")]
pub mod client {
    pub use chisel_client::{
        Client, Config, Error, Hop, HostKey, Mapping, MappingError, MappingLimits, MappingState,
        MappingStats, Negotiated, Status, StatusChanges, TlsConfig,
    };
    pub use chisel_core::extensions::{Extensions, IdentityData};

    /// The fleet admin's client of its nodes (decision 0015 §4, crs-rdqf.6.2), a chisel-rs
    /// extension: `describe`, `config.get`, `plan`, `apply`, `confirm` and `rollback` over a
    /// node's `admin@D` channel, pinned by the fleet file and bounded.
    pub mod fleet {
        pub use chisel_client::fleet::{FleetAdmin, load_key, read_answer};
    }

    /// VPN mode (decision 0007), a chisel-rs extension: a client's packet device, the
    /// routes it asks for and what the server grants.
    pub mod vpn {
        pub use chisel_client::vpn::{
            DeviceEnd, L3Mode, L3Preference, Offer, OfferError, OfferStatus, PacketDevice,
            RefusedOffer, Route, RouteError, TunPlan, TunPlanError, VpnConfig, VpnError, VpnSetup,
            VpnStream, VpnUpdates, packet_device, tun_plan,
        };
        /// A user-owned TUN as the packet device (Linux, crs-10g.4; needs the `vpn` feature).
        #[cfg(all(feature = "vpn", target_os = "linux"))]
        pub use chisel_client::vpn::{Tun, TunError, TunHelper, TunTasks};
    }
}
