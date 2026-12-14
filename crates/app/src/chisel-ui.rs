//! `chisel-ui`, which `chisel ui` runs (crs-jnep.5, decision 0010 §5): the node's web UI, the
//! frontend's node build embedded at build time (`CHISEL_UI_DIST`), served by
//! `chisel_app::ui::Listener` on `127.0.0.1` only, with no option to listen anywhere else.
//!
//! It prints the launch URL once, on stdout, for the user who ran it: the token is in its
//! fragment and nowhere else (not in a log line, an error or a refusal line, which go to
//! stderr, escaped). `--read-only` serves every view and refuses every change. A build without
//! its frontend refuses to start rather than serve an empty page.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use chisel_app::app::App;
use chisel_app::engine::{Engine, EngineOptions};
use chisel_app::secrets::Secrets;
use chisel_app::ui::{Access, Listener, Options, frontend};
use chisel_core::BUILD_VERSION;

const USAGE: &str = "\
Usage: chisel ui [--port PORT] [--read-only] [--profiles FILE]

  Serves chisel's web UI to a browser on this machine, on 127.0.0.1 only,
  and prints the launch URL to open. The URL holds this run's key: do not
  share it. Stop it with Ctrl-C.

  --port PORT       The port on 127.0.0.1 (default: any free port).
  --read-only       Serve every view and refuse every change.
  --profiles FILE   Where profiles are kept (default:
                    ~/.config/chisel/profiles.json).
  --version         Print the version.
  --help            Print this help.

  It never listens beyond loopback: reach a headless machine's UI over a
  chisel mapping or SSH forwarding to its loopback port.
";

/// What a command line asks for.
#[derive(Debug, PartialEq)]
enum Request {
    Help,
    Version,
    Serve(Serve),
}

#[derive(Debug, PartialEq)]
struct Serve {
    port: u16,
    access: Access,
    profiles: Option<PathBuf>,
}

/// Reads a command line; an error is a usage error, with the value shown escaped.
fn parse(args: &[String]) -> Result<Request, String> {
    let mut serve = Serve {
        port: 0,
        access: Access::Full,
        profiles: None,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .ok_or_else(|| format!("flag {flag} needs a value"))
        };
        match arg.as_str() {
            "--help" | "-h" | "-help" => return Ok(Request::Help),
            "--version" | "-v" | "-version" => return Ok(Request::Version),
            "--port" | "-port" => {
                let port = value("--port")?;
                serve.port = port
                    .parse()
                    .map_err(|_| format!("bad --port {port:?}: a port number, 0 to 65535"))?;
            }
            "--read-only" | "-read-only" => serve.access = Access::ReadOnly,
            "--profiles" | "-profiles" => {
                let file = value("--profiles")?;
                if file.is_empty() || file.chars().any(char::is_control) {
                    return Err(format!("bad --profiles {file:?}"));
                }
                serve.profiles = Some(PathBuf::from(file));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Request::Serve(serve))
}

/// `$XDG_CONFIG_HOME/chisel/profiles.json`, else under `%APPDATA%`, else `~/.config`: where the
/// chisel CLI keeps its config file.
fn default_profiles(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let set = |name: &str| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = set("XDG_CONFIG_HOME")
        .or_else(|| set("APPDATA"))
        .or_else(|| set("HOME").map(|home| home.join(".config")))?;
    Some(dir.join("chisel").join("profiles.json"))
}

/// Makes the profile file's directory, owner-only where it is new.
fn make_parent(file: &std::path::Path) -> std::io::Result<()> {
    let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect()
    {
        Ok(args) => args,
        Err(bad) => {
            eprintln!("chisel ui: argument {bad:?} is not UTF-8\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match parse(&args) {
        Ok(Request::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Request::Version) => {
            println!("{BUILD_VERSION}");
            ExitCode::SUCCESS
        }
        Ok(Request::Serve(serve)) => match serve_ui(serve) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("chisel ui: {message}");
                ExitCode::from(1)
            }
        },
        Err(message) => {
            eprintln!("chisel ui: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn serve_ui(serve: Serve) -> Result<(), String> {
    if !frontend::is_built() {
        return Err(
            "this chisel-ui was built without its frontend (CHISEL_UI_DIST): \
                    use the one in the release archive"
                .into(),
        );
    }
    let profiles = match serve.profiles {
        Some(file) => file,
        None => default_profiles(&|k| std::env::var(k).ok())
            .ok_or("no home directory: name the profile file with --profiles")?,
    };
    make_parent(&profiles).map_err(|e| format!("the profile directory of {profiles:?}: {e}"))?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| format!("the runtime: {e}"))?;
    runtime.block_on(async move {
        let app = App::open(
            profiles.clone(),
            Secrets::from_os(),
            Engine::new(EngineOptions::default()),
        )
        .map_err(|e| format!("the profiles in {profiles:?}: {e}"))?;
        let read_only = serve.access == Access::ReadOnly;
        let options = Options {
            access: serve.access,
            assets: frontend::asset,
            log: Some(Arc::new(|line: &str| {
                eprintln!("chisel ui: {}", line.escape_debug())
            })),
            ..Options::default()
        };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, serve.port));
        let listener = Listener::bind(addr, options)
            .await
            .map_err(|e| format!("listening on {addr}: {e}"))?;
        let mode = if read_only { " (read-only)" } else { "" };
        println!(
            "chisel ui{mode}: open this URL in your browser on this machine. It holds this \
             run's key: do not share it.\n{}",
            listener.launch().url()
        );
        tokio::select! {
            () = listener.serve(Arc::new(app)) => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_defaults_are_any_free_port_full_access_and_the_config_dir() {
        assert_eq!(
            parse(&[]),
            Ok(Request::Serve(Serve {
                port: 0,
                access: Access::Full,
                profiles: None
            }))
        );
        let env = |k: &str| (k == "HOME").then(|| "/home/u".to_string());
        assert_eq!(
            default_profiles(&env),
            Some(PathBuf::from("/home/u/.config/chisel/profiles.json"))
        );
        let xdg = |k: &str| (k == "XDG_CONFIG_HOME").then(|| "/x".to_string());
        assert_eq!(
            default_profiles(&xdg),
            Some(PathBuf::from("/x/chisel/profiles.json"))
        );
        assert_eq!(default_profiles(&|_| None), None);
    }

    #[test]
    fn flags_take_go_and_gnu_spellings() {
        assert_eq!(
            parse(&args(&[
                "-port",
                "8080",
                "--read-only",
                "--profiles",
                "p.json"
            ])),
            Ok(Request::Serve(Serve {
                port: 8080,
                access: Access::ReadOnly,
                profiles: Some(PathBuf::from("p.json"))
            }))
        );
    }

    #[test]
    fn a_flag_without_its_value_or_with_a_bad_one_is_refused() {
        for bad in [
            &["--port"][..],
            &["--port", "65536"],
            &["--port", "-1"],
            &["--profiles"],
            &["--profiles", ""],
            &["--profiles", "a\nb"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
