//! Helpers shared by the client's integration tests.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::log::LogSink;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// How long a test waits for something that should happen at once.
pub const LONG: Duration = Duration::from_secs(10);

/// See [`chisel_test_keys::free_port`]; not every test binary uses it.
#[allow(unused_imports)]
pub use chisel_test_keys::free_port;

/// A port nothing listens on at `host` (`127.0.0.1`, `[::1]`).
pub fn free_port_at(host: &str) -> u16 {
    std::net::TcpListener::bind((host.trim_matches(['[', ']']), 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A TCP echo server; returns its port.
pub async fn echo() -> u16 {
    echo_at("127.0.0.1").await.port()
}

/// A TCP echo server on `host` (`127.0.0.1`, `[::1]`); its address.
pub async fn echo_at(host: &str) -> std::net::SocketAddr {
    let listener = TcpListener::bind(format!("{host}:0")).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Bytes sent to the local `port` come back, within [`LONG`], through a tunnel to [`echo`].
pub async fn round_trips(port: u16) -> bool {
    const SENT: &[u8] = b"through the tunnel";
    let Ok(mut conn) = TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    if conn.write_all(SENT).await.is_err() {
        return false;
    }
    let mut got = [0; SENT.len()];
    matches!(timeout(LONG, conn.read_exact(&mut got)).await, Ok(Ok(_))) && got == SENT
}

/// Log lines, collected by [`capture`].
pub type Lines = Arc<Mutex<Vec<String>>>;

/// The lines, even when a test panicked while holding them (an assert that prints its log
/// does): that test's own failure is the one to report, not a second panic in the harness.
fn lines_of(lines: &Lines) -> std::sync::MutexGuard<'_, Vec<String>> {
    lines
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A log sink that collects every line a handle logs.
pub fn capture() -> (LogSink, Lines) {
    let lines: Lines = Arc::default();
    let to = lines.clone();
    (LogSink::new(move |r| lines_of(&to).push(r.line())), lines)
}

/// Whether a line containing `text` has been logged.
pub fn said(lines: &Lines, text: &str) -> bool {
    lines_of(lines).iter().any(|l| l.contains(text))
}

/// What [`ping_pong`] sends: the 4 bytes a [`replier`] waits for.
pub const PING: &[u8] = b"ping";
/// What a [`replier`] answers: 6 bytes, so the two directions carry different counts.
pub const PONG: &[u8] = b"pong!!";

/// A TCP server on loopback that reads [`PING`], answers [`PONG`], then holds the connection
/// until the peer closes it; its address.
pub fn replier() -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut ping = [0u8; PING.len()];
                if conn.read_exact(&mut ping).is_ok() && conn.write_all(PONG).is_ok() {
                    let _ = conn.read(&mut [0u8; 1]);
                }
            });
        }
    });
    addr
}

/// Connect to `addr`, send [`PING`] and read [`PONG`]; the open connection. Blocking.
pub fn ping_pong(addr: &str) -> std::net::TcpStream {
    use std::io::{Read, Write};
    let mut conn = std::net::TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(LONG)).unwrap();
    conn.write_all(PING).unwrap();
    let mut pong = [0u8; PONG.len()];
    conn.read_exact(&mut pong).unwrap();
    assert_eq!(pong, PONG);
    conn
}

/// Poll `done` until it holds, for up to [`LONG`]; panics with `what` if it never does.
pub async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    timeout(LONG, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}
