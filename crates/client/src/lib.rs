//! chisel client mode: the [`Client`] handle behind `chisel_rs::client`.
//!
//! This crate is an internal building block of [chisel-rs](https://crates.io/crates/chisel-rs),
//! published only because `chisel-rs` depends on it. It has no stable API: embed chisel
//! through `chisel_rs::server` and `chisel_rs::client` instead.
#![deny(unsafe_code)]

mod connect;
#[cfg(feature = "ext")]
mod ext;
pub mod fleet;
mod handle;
mod identity;
mod lanes;
mod log;
mod mappings;
mod negotiated;
mod proxy;
mod quic;
mod reload;
mod retry;
mod reverse;
mod server_url;
mod status;
mod tls;
pub mod vpn;

pub use chisel_core::extensions::{Extensions, IdentityData};
pub use handle::{Client, Config, Error, Hop, TlsConfig};
pub use mappings::{Mapping, MappingError, MappingLimits, MappingState, MappingStats};
pub use negotiated::Negotiated;
pub use status::{HostKey, Status, StatusChanges};
