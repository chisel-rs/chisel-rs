//! The `chisel server`, `chisel client` and `chisel mapping` subcommands, built on the public
//! API.

use tokio::sync::Notify;

pub mod admin;
mod chain;
pub mod client;
#[cfg(all(feature = "vpn", target_os = "linux"))]
mod client_tun;
pub mod config_file;
#[cfg(any(unix, windows))]
pub mod control;
pub mod control_plane;
pub mod ext;
pub mod follow;
mod headers;
#[cfg(all(test, feature = "vpn", target_os = "linux"))]
mod helper_testing;
#[cfg(all(feature = "vpn", target_os = "linux"))]
mod helper_tun;
pub mod invite;
pub mod join;
pub mod server;
pub mod setup;
pub mod ui;
mod warnings;

/// Set when the config file changed: the running command stops and is started again.
static RELOAD: Notify = Notify::const_new();

/// Asks the running `client` or `server` to stop, to be started with new settings.
pub fn reload() {
    RELOAD.notify_one();
}

/// A flag or env value that is set and non-empty: Go treats an empty one as unset. The
/// library does too, so plain copies into a config need no check; only fallbacks do.
fn non_empty(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

/// Decision 0005 §1: extension flags are valid only together with `--extended`. `used` lists
/// the extension flags given, as `--name`; the error names the first and `--extended`, and
/// `main.rs` reports it as a usage error, like an unknown flag.
pub fn require_extended(extended: bool, used: &[&str]) -> Result<(), String> {
    chisel_core::extensions::require_extended(extended, used, "--extended")
        .map_err(|m| format!("flag {m}"))
}

/// Run `main` on a multi-threaded runtime, as both subcommands do; errors become the line
/// `main.rs` prints.
fn block_on<E: std::fmt::Display>(main: impl Future<Output = Result<(), E>>) -> Result<(), String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(main)
        .map_err(|e| e.to_string())
}

/// Go's `cos.InterruptContext` around a started handle: wait for it to end on its own, or at
/// SIGINT/SIGTERM `stop` it and wait for that.
async fn wait_or_interrupt<E, W: Future<Output = Result<(), E>>>(
    interrupt: impl Future<Output = ()>,
    wait: impl Fn() -> W,
    stop: impl FnOnce(),
) -> Result<(), E> {
    tokio::select! {
        result = wait() => result,
        () = interrupt => {
            stop();
            wait().await
        }
        () = RELOAD.notified() => {
            stop();
            wait().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decision 0005 §1: an extension flag without `--extended` is a usage error naming both.
    /// No extension defines a flag yet, so these stand in for the first one's.
    #[test]
    fn extension_flags_need_extended() {
        assert_eq!(
            require_extended(false, &["--key"]),
            Err("flag --key requires --extended".to_string())
        );
        assert_eq!(
            require_extended(false, &["--vpn", "--key"]),
            Err("flag --vpn requires --extended".to_string())
        );
        assert_eq!(require_extended(true, &["--key"]), Ok(()));
        assert_eq!(require_extended(false, &[]), Ok(()));
    }
}
