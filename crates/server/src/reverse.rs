//! Reverse remotes (`R:`): the server listens, the client dials.

use chisel_core::remote::Remote;
use chisel_tunnel::udp::Limits;
use russh::Disconnect;
use std::sync::Arc;

use crate::log::{debug, info};
use crate::to_client::ToClient;
use chisel_core::log::Logger;
use chisel_tunnel::quic::{Duplex, Path, open_over};
use chisel_tunnel::stats::{Traffic, Unopened, pipe_remote};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// The session's attached QUIC path, if any (decision 0008 §5).
pub type QuicPath = watch::Receiver<Option<Path>>;

/// A stream to `dest` at the client: on the attached QUIC connection when there is one, else a
/// server-opened `chisel` channel.
async fn open(
    handle: &ToClient,
    quic: &QuicPath,
    dest: &str,
) -> Result<Box<dyn Duplex>, chisel_tunnel::OpenFailure> {
    handle
        .admit(&format!("stream to {dest}"))
        .map_err(chisel_tunnel::OpenFailure::from)?;
    let path = quic.borrow().clone();
    if let Some(opened) = open_over(path, dest).await {
        return opened.map_err(|text| chisel_tunnel::OpenFailure {
            kind: chisel_tunnel::OpenKind::Prohibited,
            text: Some(text),
        });
    }
    let chan = handle
        .channel_open_custom("chisel", dest.as_bytes())
        .await
        .map_err(chisel_tunnel::OpenFailure::from)?;
    Ok(Box::new(chan.into_stream()))
}

/// Listen for a reverse remote and tunnel each connection to the client over [`open`]'s
/// stream: a QUIC stream or a server-opened `chisel` channel whose extra data is the destination
/// (`tunnel_in_proxy.go:174`). Runs until the task is aborted; a bind failure
/// closes the session, as in Go (`server_handler.go:160-175`). `limits` are the server's
/// `CHISEL_UDP_*` settings, for a UDP remote. `prefix` is the line prefix of the session's
/// tunnel (`session#N: tun`). Its TCP connections count on the session's `traffic`.
pub async fn bind_reverse(
    log: Logger,
    handle: ToClient,
    remote: Remote,
    limits: Limits,
    prefix: String,
    quic: QuicPath,
    traffic: Arc<Traffic>,
) {
    if remote.local_proto == "udp" {
        bind_reverse_udp(log, handle, remote, limits, quic).await;
        return;
    }
    let listener = match chisel_tunnel::listen::tcp(&remote.local()).await {
        Ok(listener) => listener,
        Err(e) => {
            info!(
                log,
                "session: reverse listen on {} failed: {e}",
                remote.local()
            );
            let _ = handle
                .handle()
                .disconnect(Disconnect::ByApplication, e.to_string(), String::new())
                .await;
            return;
        }
    };
    let name = format!("{prefix}: proxy#{remote}");
    if remote.udpsocks {
        info!(log, "{name}: Listening");
        serve_udpsocks(log, handle, listener, name, quic).await;
        return;
    }
    info!(log, "{name}: Listening");
    let dest = remote.remote();
    let mut count = 0;
    // Dropped (aborting every tunnelled connection) when this task is aborted.
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = chisel_tunnel::tcp::accept(&listener) => {
                let Ok(conn) = accepted else { return };
                let handle = handle.clone();
                let quic = quic.clone();
                let dest = dest.clone();
                count += 1;
                let name = format!("{name}: conn#{count}");
                let log = log.clone();
                let traffic = traffic.clone();
                conns.spawn(async move {
                    let open = async {
                        open(&handle, &quic, &dest).await.map_err(|e| {
                            Unopened::Refused(e.text.unwrap_or_default())
                        })
                    };
                    pipe_remote(
                        conn,
                        open,
                        Some(&traffic),
                        |line| debug!(log, "{name}: {line}"),
                        |line| info!(log, "{name}: {line}"),
                    )
                    .await;
                });
            }
            Some(_) = conns.join_next() => {}
        }
    }
}

/// A reverse `udpsocks` remote: SOCKS5 on the TCP listener and `UDP ASSOCIATE` relayed on a UDP
/// socket bound to the same port; the client is the exit (Go `newSocksProxy`). A UDP bind failure
/// keeps TCP SOCKS available.
async fn serve_udpsocks(
    log: Logger,
    handle: ToClient,
    listener: TcpListener,
    name: String,
    quic: QuicPath,
) {
    let lines: chisel_tunnel::Log = Arc::new(move |line| info!(log, "{name}: {line}"));
    chisel_tunnel::serve_udpsocks(listener, lines, move |dest| {
        let (handle, quic) = (handle.clone(), quic.clone());
        async move { open(&handle, &quic, dest).await }
    })
    .await;
}

/// The UDP flavour: datagrams for the local socket go through one flow or `chisel` channel to the
/// client (`dest/udp`), which talks to the target. A bind failure closes the session like TCP.
async fn bind_reverse_udp(
    log: Logger,
    handle: ToClient,
    remote: Remote,
    limits: Limits,
    quic: QuicPath,
) {
    let socket = match chisel_tunnel::listen::udp(&remote.local()).await {
        Ok(s) => s,
        Err(e) => {
            info!(
                log,
                "session: reverse listen on {} failed: {e}",
                remote.local()
            );
            let _ = handle
                .handle()
                .disconnect(Disconnect::ByApplication, e.to_string(), String::new())
                .await;
            return;
        }
    };
    let dest = format!("{}/udp", remote.remote());
    let _ = chisel_tunnel::udp::listen(socket, limits, || async {
        open(&handle, &quic, &dest)
            .await
            .map_err(|e| std::io::Error::other(e.text.unwrap_or_default()))
    })
    .await;
}

#[cfg(test)]
mod tests {
    use chisel_core::remote::decode_remote;

    #[tokio::test]
    async fn binding_an_occupied_address_is_an_error() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let remote = decode_remote(&format!("R:127.0.0.1:{port}:127.0.0.1:1")).unwrap();
        assert!(chisel_tunnel::listen::tcp(&remote.local()).await.is_err());
    }
}
