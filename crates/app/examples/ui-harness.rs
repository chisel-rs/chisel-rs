//! A node UI listener for the frontend's end-to-end suite (crs-jnep.5): the node build embedded
//! in `chisel_app::ui::frontend` (build with `CHISEL_UI_DIST`), served by a real
//! `chisel_app::ui::Listener` over an app with a profile store of its own and secrets held in
//! memory. It is a test harness, not `chisel ui`.
//!
//! ```text
//! ui-harness --port <PORT> --launch-file <FILE> [--read-only]
//! ```
//!
//! It binds `127.0.0.1:<PORT>` and writes the launch URL, which holds the token, to `<FILE>`,
//! readable by this user only; it prints neither. It runs until it is stopped.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use chisel_app::app::App;
use chisel_app::engine::{Engine, EngineOptions};
use chisel_app::secrets::{MemoryStore, Secrets};
use chisel_app::ui::{Access, Listener, Options, frontend};

struct Args {
    port: u16,
    launch_file: PathBuf,
    access: Access,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut port, mut launch_file, mut access) = (None, None, Access::Full);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                let value = args.next().ok_or("--port needs a value")?;
                port = Some(value.parse().map_err(|_| format!("bad --port {value:?}"))?);
            }
            "--launch-file" => {
                launch_file = Some(PathBuf::from(
                    args.next().ok_or("--launch-file needs a value")?,
                ))
            }
            "--read-only" => access = Access::ReadOnly,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Args {
        port: port.ok_or("--port is required")?,
        launch_file: launch_file.ok_or("--launch-file is required")?,
        access,
    })
}

/// Writes `url` to `path`, readable by this user only.
fn write_private(path: &std::path::Path, url: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(url.as_bytes())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("ui-harness: {message}");
            return ExitCode::from(2);
        }
    };
    if !frontend::is_built() {
        eprintln!("ui-harness: built without a frontend: set CHISEL_UI_DIST to apps/gui/dist-node");
        return ExitCode::from(1);
    }
    let store = std::env::temp_dir().join(format!("chisel-ui-harness-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&store) {
        eprintln!("ui-harness: the profile store: {e}");
        return ExitCode::from(1);
    }
    let secrets = Secrets::with_keychain(Arc::new(MemoryStore::default()));
    let app = match App::open(
        store.join("profiles.json"),
        secrets,
        Engine::new(EngineOptions::default()),
    ) {
        Ok(app) => Arc::new(app),
        Err(e) => {
            eprintln!("ui-harness: the profile store: {e}");
            return ExitCode::from(1);
        }
    };
    let options = Options {
        access: args.access,
        assets: frontend::asset,
        log: Some(Arc::new(|line: &str| {
            eprintln!("ui-harness: {}", line.escape_debug())
        })),
        ..Options::default()
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, args.port));
    let listener = match Listener::bind(addr, options).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("ui-harness: binding {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = write_private(&args.launch_file, listener.launch().url()) {
        eprintln!("ui-harness: writing the launch file: {e}");
        return ExitCode::from(1);
    }
    eprintln!("ui-harness: serving on {addr}");
    listener.serve(app).await;
    ExitCode::SUCCESS
}
