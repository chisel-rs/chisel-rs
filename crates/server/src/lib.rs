//! chisel server mode: the [`Server`] handle behind `chisel_rs::server`.
//!
//! This crate is an internal building block of [chisel-rs](https://crates.io/crates/chisel-rs),
//! published only because `chisel-rs` depends on it. It has no stable API: embed chisel
//! through `chisel_rs::server` and `chisel_rs::client` instead.
#![forbid(unsafe_code)]

mod acme;
mod admin;
mod audit;
mod discovery_hub;
mod env;
#[cfg(feature = "ext")]
mod ext;
mod fleet_join;
mod handle;
mod handshake;
mod http;
mod icmp;
mod identities;
mod join;
mod l3;
mod lanes;
mod live_tls;
mod log;
mod mappings;
mod offer_flows;
mod offer_proxy;
mod quic;
mod reverse;
mod session;
mod sessions;
mod stamp;
mod status;
mod throttle;
mod to_client;
mod users;
mod vpn;

pub use chisel_tunnel::packet_device::{DeviceEnd, PacketDevice, packet_device};
pub use fleet_join::{Dial, NodeJoin};
pub use handle::{Config, Error, Server, TlsConfig, User};
pub use sessions::{SessionChanges, SessionStats};
pub use status::{Status, StatusChanges};

/// Entry points for the `fuzz/` crate only (feature `fuzzing`); not an API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::http::fuzz_read_head as read_head;
}
