//! `chisel-control-plane`: runs the control plane (decision 0023).
//!
//! ```text
//! chisel-control-plane --origin https://control.example --domain example.org \
//!     --database control.sqlite [--listen 127.0.0.1:8443] [--frontend DIR] [--new-tenant] \
//!     [--limit NAME=BURST/PER_MINUTE]... [--trusted-proxy ADDR[/PREFIX]]... [--max-body BYTES] \
//!     [--pending N] [--pending-per-address N] [--limit-buckets N] [--max-export BYTES] \
//!     [--export-timeout SECONDS] [--exports N]
//! ```
//!
//! The limits' names and defaults are those of [`Limits`]; `--trusted-proxy` names a proxy whose
//! `X-Forwarded-For` is believed (none by default).
//!
//! It serves plain HTTP on `--listen`, for a TLS-terminating proxy in front of it at `--origin`
//! (in-binary TLS comes with the packaging slice, C5). At first start, and with `--new-tenant`,
//! it writes a one-time set-up URL to `<database>.setup-url`, readable only by its owner, and
//! prints that file's path: never the token, since stdout often ends up in a log.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chisel_control_plane::clock::Clock;
use chisel_control_plane::limits::{Kind, Limits};
use chisel_control_plane::{Config, Service};

const USAGE: &str = "usage: chisel-control-plane --origin URL --domain DOMAIN --database FILE \
[--listen ADDR] [--frontend DIR] [--new-tenant] [--limit NAME=BURST/PER_MINUTE]... \
[--trusted-proxy ADDR[/PREFIX]]... [--max-body BYTES] [--pending N] [--pending-per-address N] \
[--limit-buckets N] [--max-export BYTES] [--export-timeout SECONDS] [--exports N]
limits: sign-in, tenant-sign-in, tenant-network, codes, tenant-codes, events, tenant-events, tenant-api, \
tenant-export";

struct Args {
    config: Config,
    listen: SocketAddr,
    new_tenant: bool,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let (mut origin, mut domain, mut database, mut frontend) = (None, None, None, None);
    let mut listen: SocketAddr = "127.0.0.1:8443".parse().expect("a socket address");
    let mut new_tenant = false;
    let mut limits = Limits::default();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--origin" => origin = Some(value()?),
            "--domain" => domain = Some(value()?),
            "--database" => database = Some(PathBuf::from(value()?)),
            "--frontend" => frontend = Some(PathBuf::from(value()?)),
            "--listen" => listen = value()?.parse().map_err(|e| format!("--listen: {e}"))?,
            "--new-tenant" => new_tenant = true,
            "--limit" => {
                let text = value()?;
                let (name, rate) = text
                    .split_once('=')
                    .ok_or(format!("--limit {text:?}: want NAME=BURST/PER_MINUTE"))?;
                let kind = Kind::parse(name).ok_or(format!("--limit: no limit {name:?}"))?;
                *limits.rate_mut(kind) = rate.parse().map_err(|e| format!("--limit: {e}"))?;
            }
            "--trusted-proxy" => limits.trusted_proxies.push(
                value()?
                    .parse()
                    .map_err(|e| format!("--trusted-proxy: {e}"))?,
            ),
            "--max-body" => limits.max_body = count(&arg, &value()?)?,
            "--pending" => limits.pending = count(&arg, &value()?)?,
            "--pending-per-address" => limits.pending_per_address = count(&arg, &value()?)?,
            "--limit-buckets" => limits.buckets = count(&arg, &value()?)?,
            "--max-export" => limits.max_export = count(&arg, &value()?)?,
            "--export-timeout" => limits.export_timeout = count(&arg, &value()?)?,
            "--exports" => limits.exports = count(&arg, &value()?)?,
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
        }
    }
    let config = Config {
        origin: origin.ok_or("--origin is required")?,
        domain: domain.ok_or("--domain is required")?,
        database: Some(database.ok_or("--database is required")?),
        frontend,
        clock: Clock::system(),
        limits,
    };
    Ok(Args {
        config,
        listen,
        new_tenant,
    })
}

/// A count given to `flag`.
fn count<T: std::str::FromStr>(flag: &str, text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("{flag} {text:?}: want a whole number"))
}

/// Where the set-up URL of `database` is written.
fn setup_file(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".setup-url");
    PathBuf::from(name)
}

/// Writes `url` to a new file at `path` that only its owner can read. An earlier set-up file is
/// replaced; a link, or anything else that is not a plain file, is refused, never followed.
fn write_setup_file(path: &Path, url: &str) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("set-up file {}: {e}", path.display());
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => std::fs::remove_file(path).map_err(fail)?,
        Ok(_) => return Err(format!("set-up file {}: not a plain file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail(e)),
    }
    let mut options = std::fs::OpenOptions::new();
    // create_new is O_CREAT|O_EXCL: it fails on anything already there, a link included.
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(fail)?;
    writeln!(file, "{url}").map_err(fail)
}

async fn run(args: Args) -> Result<(), String> {
    let origin = args.config.origin.clone();
    let database = args
        .config
        .database
        .clone()
        .expect("--database is required");
    let service = Service::open(args.config).map_err(|e| e.to_string())?;
    if args.new_tenant || service.needs_setup().map_err(|e| e.to_string())? {
        let token = service.issue_setup_token();
        let path = setup_file(&database);
        write_setup_file(&path, &format!("{origin}/setup#token={token}"))?;
        println!("set-up (one use): open the URL in {}", path.display());
    }
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("listen {}: {e}", args.listen))?;
    println!("control plane: serving {origin} on http://{}", args.listen);
    let app = service
        .router()
        .into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = match parse(std::env::args().skip(1)) {
        Ok(args) => run(args).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("chisel-control-plane: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_control_plane::limits::{Kind, Rate};

    const BASE: [&str; 6] = [
        "--origin",
        "https://control.example",
        "--domain",
        "example.org",
        "--database",
        "control.sqlite",
    ];

    fn args(extra: &[&str]) -> Result<Args, String> {
        parse(BASE.iter().chain(extra).map(ToString::to_string))
    }

    #[test]
    fn the_limits_have_defaults_and_each_can_be_overridden() {
        assert_eq!(args(&[]).unwrap().config.limits, Limits::default());
        let limits = args(&[
            "--limit",
            "sign-in=5/2",
            "--limit",
            "tenant-api=100/50",
            "--limit",
            "tenant-network=7/3",
            "--trusted-proxy",
            "10.0.0.0/8",
            "--trusted-proxy",
            "::1",
            "--max-body",
            "1024",
            "--pending",
            "500",
            "--pending-per-address",
            "4",
            "--limit-buckets",
            "1000",
        ])
        .unwrap()
        .config
        .limits;
        assert_eq!(limits.rate(Kind::SignIn), Rate::new(5, 2));
        assert_eq!(limits.rate(Kind::TenantApi), Rate::new(100, 50));
        assert_eq!(limits.rate(Kind::TenantNetwork), Rate::new(7, 3));
        assert_eq!(limits.rate(Kind::Codes), Limits::default().codes);
        assert_eq!(
            limits.trusted_proxies,
            vec!["10.0.0.0/8".parse().unwrap(), "::1".parse().unwrap()]
        );
        assert_eq!(
            (
                limits.max_body,
                limits.pending,
                limits.pending_per_address,
                limits.buckets
            ),
            (1024, 500, 4, 1000)
        );
    }

    #[test]
    fn a_tenants_request_rate_leaves_room_for_several_dashboards() {
        assert_eq!(Limits::default().tenant_api, Rate::new(1200, 1800));
    }

    #[test]
    fn a_tenants_sign_in_backstop_far_outlasts_one_networks_share() {
        let limits = Limits::default();
        assert_eq!(limits.tenant_network, Rate::new(30, 20));
        assert_eq!(limits.tenant_sign_in, Rate::new(3000, 1800));
    }

    #[test]
    fn the_export_limits_can_be_overridden() {
        let limits = args(&[
            "--limit",
            "tenant-export=5/3",
            "--max-export",
            "2048",
            "--export-timeout",
            "9",
            "--exports",
            "4",
        ])
        .unwrap()
        .config
        .limits;
        assert_eq!(limits.rate(Kind::TenantExport), Rate::new(5, 3));
        assert_eq!(
            (limits.max_export, limits.export_timeout, limits.exports),
            (2048, 9, 4)
        );
        assert!(USAGE.contains("tenant-export"));
    }

    #[test]
    fn a_bad_limit_is_refused() {
        for bad in [
            &["--limit", "nothing=1/1"][..],
            &["--limit", "sign-in=0/1"],
            &["--limit", "sign-in"],
            &["--trusted-proxy", "10.0.0.0/40"],
            &["--trusted-proxy", "0.0.0.0/0"],
            &["--trusted-proxy", "::/0"],
            &["--max-body", "lots"],
            &["--max-export", "lots"],
            &["--export-timeout", "-1"],
        ] {
            assert!(args(bad).is_err(), "{bad:?} was taken");
        }
    }
}
