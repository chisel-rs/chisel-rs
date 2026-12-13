//! Shared types for chisel-rs: the build version, the protocol config, remotes, users, keys,
//! TLS, durations, keepalive, logging, pid files and signals.
//!
//! This crate is an internal building block of [chisel-rs](https://crates.io/crates/chisel-rs),
//! published only because `chisel-rs` depends on it. It has no stable API: embed chisel
//! through `chisel_rs::server` and `chisel_rs::client` instead.
#![deny(unsafe_code)]

/// The node admin API (decision 0015).
#[doc(hidden)]
pub mod admin;
#[cfg(test)]
mod build_version;
/// Fleet admin (decision 0015): bundles, releases, limits, plans, the generation store, and the
/// admin's fleet file and topology model.
#[doc(hidden)]
pub mod fleet;
#[doc(hidden)]
pub mod fsperm;
mod go_regex;
#[doc(hidden)]
pub mod identities;
mod json;
#[doc(hidden)]
pub mod users;

/// Build version, as Go's `share.BuildVersion` (`share/version.go:16-36`): the
/// `CHISEL_BUILD_VERSION` stamp when compiling (release archives); otherwise the crate
/// version for a packaged crate (`cargo install chisel-rs`, like `go install pkg@version`);
/// otherwise `0.0.0-src` for a git checkout. build.rs decides, see src/build_version.rs.
#[doc(hidden)]
pub const BUILD_VERSION: &str = env!("CHISEL_RESOLVED_VERSION");

#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod control;
#[doc(hidden)]
pub mod discovery;
#[doc(hidden)]
pub mod duration;
#[doc(hidden)]
pub mod errno;
#[cfg(feature = "ext")]
pub mod ext;
pub mod extensions;
#[doc(hidden)]
pub mod join;
#[doc(hidden)]
pub mod keepalive;
#[doc(hidden)]
pub mod keys;
#[doc(hidden)]
pub mod latest;
#[doc(hidden)]
pub mod lifecycle;
pub mod log;
#[doc(hidden)]
pub mod mappings;
#[doc(hidden)]
pub mod offers;
#[doc(hidden)]
pub mod pid;
#[doc(hidden)]
pub mod policy;
#[doc(hidden)]
pub mod prefix;
#[doc(hidden)]
pub mod quic;
#[doc(hidden)]
pub mod redact;
#[doc(hidden)]
pub mod remote;
#[doc(hidden)]
pub mod signal;
#[doc(hidden)]
pub mod tls;
#[doc(hidden)]
pub mod vpn;
#[doc(hidden)]
pub mod watch;

/// Entry points for the `fuzz/` crate only (feature `fuzzing`); not an API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::control::request::parse_response as control_response;
    pub use crate::go_regex::translate as go_regex_translate;
}
