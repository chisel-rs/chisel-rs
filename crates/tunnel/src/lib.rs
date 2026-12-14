//! Shared WebSocket plumbing for the chisel client and server.
//!
//! chisel runs SSH over a WebSocket: every write becomes one binary message and reads
//! are a plain byte stream (docs/protocol.md §2.5). [`WsStream`] is that adapter and
//! [`ws_upgrade`] is the client side of the upgrade.
//!
//! This crate is an internal building block of [chisel-rs](https://crates.io/crates/chisel-rs),
//! published only because `chisel-rs` depends on it. It has no stable API: embed chisel
//! through `chisel_rs::server` and `chisel_rs::client` instead.
#![deny(unsafe_code)]

#[doc(hidden)]
pub mod flow_lanes;
#[doc(hidden)]
pub mod http_connect;
#[doc(hidden)]
pub mod icmp;
#[doc(hidden)]
pub mod l3;
#[doc(hidden)]
pub mod listen;
#[doc(hidden)]
pub mod packet_device;
#[doc(hidden)]
pub mod packets;
mod prefixed;
#[doc(hidden)]
pub mod quic;
#[doc(hidden)]
pub mod quic_flows;
#[doc(hidden)]
pub mod socks;
#[doc(hidden)]
pub mod socks_relay;
#[doc(hidden)]
pub mod socks_udp;
#[doc(hidden)]
pub mod ssh;
#[doc(hidden)]
pub mod stats;
#[doc(hidden)]
pub mod tcp;
#[doc(hidden)]
pub mod udp;
#[doc(hidden)]
pub mod udp_flows;
mod ws;

#[doc(hidden)]
pub use prefixed::Prefixed;
#[doc(hidden)]
pub use socks::{DESTINATION as SOCKS_DESTINATION, serve as serve_socks};
#[doc(hidden)]
pub use socks_relay::{Log, OpenFailure, OpenKind, open_error_text, serve_udpsocks};
#[doc(hidden)]
pub use socks_udp::{
    UDP_DESTINATION as SOCKS_UDP_DESTINATION, limits as socks_udp_limits,
    relay_exit as relay_socks_udp, serve_exit as serve_socks_udp,
};
#[doc(hidden)]
pub use ws::{
    MAX_HEAD, PROTOCOL_VERSION, WsStream, ws_accept, ws_upgrade, ws_upgrade_tls,
    ws_upgrade_tls_with,
};
