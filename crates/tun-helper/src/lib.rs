//! The privileged helper that owns the VPN's TUN device (decision 0007 §8, crs-10g.5).
//!
//! A TUN needs `CAP_NET_ADMIN` to create and to route. This helper has that and nothing else
//! of chisel: **no network code** (it listens on a Unix socket only), a narrow command set
//! ([`protocol`]), and an allowed-users setting checked against the peer's uid
//! ([`server::peer_uid`]). The unprivileged client asks it for a TUN and gets the device's file
//! descriptor back over the socket ([`fdpass`]); the client then carries the packets itself.
//!
//! - [`protocol`]: the commands and replies, one line each.
//! - [`server`]: serving one connection, with its policy and a [`server::Backend`].
//! - [`linux`]: the backend that really creates TUNs and runs `ip`.
//! - [`nat`]: forwarding and masquerade, off unless `--allow-nat`.
//! - [`client`]: the unprivileged side: ask for a TUN, receive its descriptor.
//! - [`fdpass`]: `SCM_RIGHTS` over a Unix socket.
//! - [`statedir`]: the NAT state file, through its checked directory's descriptor.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]

pub mod client;
#[allow(unsafe_code)]
pub mod fdpass;
#[allow(unsafe_code)]
pub mod linux;
pub mod nat;
pub mod protocol;
#[allow(unsafe_code)]
pub mod server;
#[allow(unsafe_code)]
pub mod statedir;
