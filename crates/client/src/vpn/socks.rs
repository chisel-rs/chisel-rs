//! Userspace mode's SOCKS5 proxy (0007 §8, crs-10g.3). The SOCKS5 front is the one of
//! `udpsocks` remotes ([`socks_relay::serve`]): its `CONNECT`s and `UDP ASSOCIATE`s open their
//! channels here instead of on the server. A `CONNECT` becomes a `vpn-tcp@D` flow through
//! [`Vpn::connect`], and each destination of an association a `vpn-udp@D` flow, so apps reach
//! the VPN with no device and no privileges.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use chisel_core::vpn::encode_datagram;
use chisel_tunnel::socks::{self, Target};
use chisel_tunnel::socks_relay::{self, OpenFailure};
use chisel_tunnel::socks_udp::{self, READY, UDP_DESTINATION, parse_datagram};
use chisel_tunnel::udp::Limits;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, WriteHalf};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::Vpn;
use crate::log::{debug, info};

/// How much a channel to the in-process exit buffers each way.
const PIPE: usize = 64 * 1024;

/// Serve the proxy on `listener`, with `UDP ASSOCIATE` relays on a UDP socket beside it,
/// until the listener fails; dropping the future ends every connection.
pub(crate) async fn serve(listener: TcpListener, vpn: Arc<Vpn>) {
    let udp = match listener.local_addr() {
        Ok(addr) => match chisel_tunnel::listen::udp(&addr.to_string()).await {
            Ok(udp) => Some(udp),
            Err(e) => {
                info!(vpn.log, "VPN: SOCKS5 UDP unavailable on {addr}: {e}");
                None
            }
        },
        Err(_) => None,
    };
    let limits = socks_udp::limits();
    let log_to = vpn.clone();
    let log: socks_relay::Log = Arc::new(move |line: &str| debug!(log_to.log, "VPN: {line}"));
    let open = move |destination: &'static str| {
        let vpn = vpn.clone();
        async move { Ok::<_, OpenFailure>(exit(destination, vpn, limits)) }
    };
    if let Err(e) = socks_relay::serve(listener, udp, limits, log.clone(), open).await {
        log(&format!("SOCKS5 proxy: {e}"));
    }
}

/// The channel a SOCKS5 request opens: a pipe whose far end this proxy serves itself, as
/// the server's exit would serve a `socks` or `socks-udp-v1` channel.
fn exit(destination: &str, vpn: Arc<Vpn>, limits: Limits) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(PIPE);
    let udp = destination == UDP_DESTINATION;
    tokio::spawn(async move {
        let mut theirs = theirs;
        let served = if udp {
            associate(theirs, &vpn, limits).await
        } else {
            proxy(&mut theirs, &vpn).await
        };
        if let Err(e) = served {
            debug!(vpn.log, "VPN: SOCKS5: {e}");
        }
    });
    ours
}

async fn proxy<S>(conn: &mut S, vpn: &Vpn) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let opened = match socks::accept(conn).await? {
        Target::Ip(dst) => vpn.connect(dst).await,
        Target::Domain(name, port) => vpn.connect_to(&name, port).await,
    };
    let mut flow = match opened {
        Ok(flow) => flow,
        Err(e) => {
            socks::reply(conn, reply_code(&e), None).await?;
            return Err(e);
        }
    };
    socks::reply(conn, socks::SUCCESS, None).await?;
    chisel_tunnel::stats::copy_both(conn, &mut flow).await?;
    Ok(())
}

/// One `UDP ASSOCIATE` (the exit side of `socks-udp-v1`): each framed SOCKS5 datagram goes
/// to its destination over a `vpn-udp@D` flow, opened at the first and kept while it lives;
/// each reply comes back framed, with a header naming the destination. A name is
/// resolved at its first datagram ([`Vpn::resolve`]); datagrams to names that do not
/// resolve, outside the routes, or over the flow limit are dropped, as a router would.
async fn associate(stream: DuplexStream, vpn: &Vpn, limits: Limits) -> io::Result<()> {
    let mut stream = stream;
    stream.write_all(READY).await?;
    let (mut from_entry, to_entry) = tokio::io::split(stream);
    let to_entry = Arc::new(Mutex::new(to_entry));
    let mut flows: HashMap<SocketAddr, WriteHalf<FlowStream>> = HashMap::new();
    // Each name's address, resolved at its first datagram.
    let mut names: HashMap<String, std::net::IpAddr> = HashMap::new();
    // Dropping the set on return ends every flow's reply reader.
    let mut readers = JoinSet::new();
    loop {
        let frame = socks_udp::read_frame(&mut from_entry, limits.max_size).await?;
        let Ok((addr, payload)) = parse_datagram(&frame) else {
            continue;
        };
        let dst = match names.get(&addr.host) {
            Some(ip) => SocketAddr::new(*ip, addr.port),
            None => match vpn.resolve(&addr.host, addr.port).await {
                Ok(dst) => {
                    if dst.ip().to_string() != addr.host {
                        names.insert(addr.host.clone(), dst.ip());
                    }
                    dst
                }
                Err(e) => {
                    debug!(vpn.log, "VPN: SOCKS5 UDP to {}: {e}", addr.destination());
                    continue;
                }
            },
        };
        let mut framed = Vec::with_capacity(2 + payload.len());
        encode_datagram(payload, &mut framed);
        if let Some(flow) = flows.get_mut(&dst) {
            if flow.write_all(&framed).await.is_ok() {
                continue;
            }
            // The server closed the flow (idle past CHISEL_UDP_DEADLINE): open another.
            flows.remove(&dst);
        }
        if flows.len() >= limits.max_conns {
            continue;
        }
        let flow = match vpn.udp(dst).await {
            Ok(flow) => flow,
            Err(e) => {
                debug!(vpn.log, "VPN: SOCKS5 UDP to {dst}: {e}");
                continue;
            }
        };
        let (from_flow, mut to_flow) = tokio::io::split(flow);
        if to_flow.write_all(&framed).await.is_err() {
            continue;
        }
        flows.insert(dst, to_flow);
        readers.spawn(socks_udp::relay_replies(
            from_flow,
            dst,
            to_entry.clone(),
            limits.max_size,
        ));
    }
}

type FlowStream = super::UdpFlow;

/// The SOCKS5 reply that names why a flow did not open.
fn reply_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::NetworkUnreachable => socks::NETWORK_UNREACHABLE,
        io::ErrorKind::PermissionDenied => socks::NOT_ALLOWED,
        io::ErrorKind::ConnectionRefused => socks::CONNECTION_REFUSED,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut | io::ErrorKind::NotFound => {
            socks::HOST_UNREACHABLE
        }
        _ => socks::GENERAL_FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_flow_error_has_its_reply() {
        let code = |kind| reply_code(&io::Error::new(kind, "x"));
        assert_eq!(code(io::ErrorKind::NetworkUnreachable), 3);
        assert_eq!(code(io::ErrorKind::PermissionDenied), 2);
        assert_eq!(code(io::ErrorKind::ConnectionRefused), 5);
        assert_eq!(code(io::ErrorKind::HostUnreachable), 4);
        assert_eq!(code(io::ErrorKind::TimedOut), 4);
        assert_eq!(
            code(io::ErrorKind::NotFound),
            4,
            "a name that does not resolve"
        );
        assert_eq!(code(io::ErrorKind::NotConnected), 1);
    }
}
