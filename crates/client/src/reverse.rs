//! The client side of a reverse (`R:`) tunnel connection (Go `handleSSHChannel`,
//! `tunnel_out_ssh.go`), whether the server opened it as an SSH channel or a QUIC stream.

use chisel_core::remote::l4_proto;
use chisel_tunnel::quic::Incoming;
use chisel_tunnel::udp::Limits;
use russh::Channel;
use russh::client::{ChannelOpenHandle, Msg};

use crate::connect::CONNS;
use crate::log::debug;
use chisel_core::log::Logger;
use chisel_tunnel::stats::Traffic;
use std::sync::Arc;

/// What this client does for the server: Go's `Config.Outbound` and `Config.Socks`.
#[derive(Clone)]
pub(crate) struct Exit {
    pub(crate) log: Logger,
    /// Only a client with `R:` remotes dials targets for the server.
    pub(crate) outbound: bool,
    /// Only an `R:...:socks` remote serves SOCKS.
    pub(crate) socks: bool,
    /// `$CHISEL_DIAL_TIMEOUT`: how long dialling a target may take.
    pub(crate) dial_timeout: std::time::Duration,
}

/// What a destination the server names stands for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Socks,
    SocksUdp,
    Udp(String),
    Tcp(String),
}

impl Exit {
    /// Whether to serve `dest`, and how; `Err` is the refusal's text.
    pub(crate) fn judge(&self, dest: &str) -> Result<Target, &'static str> {
        if !self.outbound {
            debug!(self.log, "tun: Denied outbound connection");
            return Err("Denied outbound connection");
        }
        // Go checks one capability for both socks forms (`tunnel_out_ssh.go:42-54`).
        let udp = dest == chisel_tunnel::SOCKS_UDP_DESTINATION;
        if udp || dest == chisel_tunnel::SOCKS_DESTINATION {
            if !self.socks {
                debug!(self.log, "tun: Denied socks request, please enable socks");
                return Err("SOCKS5 is not enabled");
            }
            return Ok(if udp { Target::SocksUdp } else { Target::Socks });
        }
        Ok(match l4_proto(dest) {
            (addr, proto) if proto == "udp" => Target::Udp(addr),
            (addr, _) => Target::Tcp(addr),
        })
    }
}

fn udp_limits() -> Limits {
    Limits::from_env(&|k| std::env::var(k).ok())
}

/// A stream or flow the server opened over QUIC: the same decision and the same work as for a
/// channel.
pub(crate) async fn serve_quic(exit: Exit, incoming: Incoming) {
    let log = &exit.log;
    let dest = incoming.dest.clone();
    match exit.judge(&dest) {
        Err(text) => incoming.refuse(text).await,
        Ok(Target::Socks) => {
            debug!(log, "tun: QUIC stream to {dest}");
            if let Ok(stream) = incoming.accept().await {
                let _ = chisel_tunnel::serve_socks(stream).await;
            }
        }
        Ok(Target::SocksUdp) => {
            debug!(log, "tun: QUIC flow to {dest}");
            // The flow's accept stands for the channel's `READY` marker.
            if let Ok(flow) = incoming.accept_flow().await {
                let limits = chisel_tunnel::socks_udp_limits();
                let _ = chisel_tunnel::relay_socks_udp(flow, limits).await;
            }
        }
        Ok(Target::Udp(addr)) => {
            debug!(log, "tun: QUIC flow to {dest}");
            if let Ok(flow) = incoming.accept_flow().await {
                let _ = chisel_tunnel::udp::handle(flow, &addr, udp_limits()).await;
            }
        }
        Ok(Target::Tcp(addr)) => {
            debug!(log, "tun: QUIC stream to {dest}");
            match chisel_tunnel::tcp::connect_within(&addr, exit.dial_timeout).await {
                Err(e) => {
                    debug!(log, "tun: Failed to dial {addr}: {e}");
                    incoming
                        .refuse(&chisel_tunnel::tcp::dial_error_text(&addr, &e))
                        .await;
                }
                Ok(mut conn) => {
                    let Ok(mut stream) = incoming.accept().await else {
                        return;
                    };
                    chisel_tunnel::stats::counted_pipe(&CONNS, &mut stream, &mut conn, None, |l| {
                        debug!(log, "tun: {l}");
                    })
                    .await;
                }
            }
        }
    }
}

/// Dial `target` before accepting the channel, so a dead target is a refused channel rather than
/// a connection that opens and drops (Go: `ConnectionFailed`); then pipe both ways, counted on
/// the mapping's `traffic` when it has one.
pub async fn serve(
    log: Logger,
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
    target: String,
    traffic: Option<Arc<Traffic>>,
    dial_timeout: std::time::Duration,
) {
    let (target, proto) = l4_proto(&target);
    if proto == "udp" {
        reply.accept().await;
        let _ = chisel_tunnel::udp::handle(channel.into_stream(), &target, udp_limits()).await;
        return;
    }
    match chisel_tunnel::tcp::connect_within(&target, dial_timeout).await {
        Ok(mut conn) => {
            reply.accept().await;
            let mut stream = channel.into_stream();
            chisel_tunnel::stats::counted_pipe(
                &CONNS,
                &mut stream,
                &mut conn,
                traffic.as_deref(),
                |l| debug!(log, "tun: {l}"),
            )
            .await;
        }
        Err(e) => {
            debug!(log, "tun: Failed to dial {target}: {e}");
            reply
                .reject(chisel_tunnel::tcp::connect_failed(&target, &e))
                .await;
        }
    }
}

/// A reverse `/udp` mapping's channel (decision 0011 §4): one peer's datagrams in the
/// `vpn-udp@D` framing, relayed through a socket connected to `target`, until either end
/// stops or the flow is idle for `CHISEL_UDP_DEADLINE`.
pub async fn serve_udp_flow(
    log: Logger,
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
    target: String,
) {
    let socket = match connected_udp(&target).await {
        Ok(socket) => socket,
        Err(e) => {
            debug!(log, "tun: Failed to reach {target}: {e}");
            reply
                .reject(chisel_tunnel::tcp::connect_failed(&target, &e))
                .await;
            return;
        }
    };
    reply.accept().await;
    chisel_tunnel::udp_flows::serve_connected(channel.into_stream(), socket, udp_limits()).await;
}

/// A UDP socket connected to the first address `target` resolves to.
async fn connected_udp(target: &str) -> std::io::Result<tokio::net::UdpSocket> {
    let addr = tokio::net::lookup_host(target)
        .await?
        .next()
        .ok_or_else(|| std::io::Error::other("no addresses"))?;
    chisel_tunnel::udp::connected(addr).await
}
