//! `chisel admin`: the fleet admin's CLI (decision 0015 §12, crs-rdqf.6.4), a chisel-rs
//! extension behind `--extended`.
//!
//! `describe`, `plan`, `push`, `rollback`, `adopt` and `watch` run on [`ops::Ops`], over the
//! fleet file's pinned nodes (the transport of `chisel_rs::client::fleet`) and the admin's key.
//! The same operations are served as newline-delimited JSON on a control socket (`chisel admin
//! serve --control <path>`, see `serve`), and `chisel admin --control <path> <op>` sends them
//! there: the CLI, `--json` and a GUI on the socket share one implementation and one line
//! format.
//!
//! Drift tracking (0015 §11) is on by default here, unlike the library, and `--no-drift` turns
//! it off. Exit codes: 0 every node did what was asked; 1 a usage error, or the admin's side
//! could not run it (a file, the key, the socket, a name the fleet file does not pin); 3 some
//! nodes did and some did not, or a push went in and could not be recorded; 4 no node did.

pub mod ops;
pub mod release;
pub mod render;
#[cfg(unix)]
pub mod serve;
pub mod token;

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::time::Duration;

use chisel_core::duration::parse_duration;
use chisel_core::fleet::limits::Limits;
use chisel_core::fleet::push::KeySigner;
use chisel_core::fleet::topology::Fleet;
use chisel_rs::client::fleet::{FleetAdmin, load_key};
use clap::{Args, Subcommand};
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use ops::{Desired, Ops, Reply, Request};
use release::Desk;

/// The largest desired file read.
const MAX_DESIRED: u64 = 16 << 20;

/// `chisel admin`: administer the nodes of a fleet file.
#[derive(Args, Debug)]
pub struct AdminArgs {
    /// chisel-rs extensions; `chisel admin` is one.
    #[arg(long, global = true)]
    pub extended: bool,
    /// The extension domain the nodes serve `admin@<domain>` on, and bundles are signed for.
    #[arg(long = "extension-domain", global = true)]
    pub extension_domain: Option<String>,
    /// The fleet file: the nodes, pinned by host key.
    #[arg(long, global = true)]
    pub fleet: Option<String>,
    /// The admin's key: it signs in to the nodes and signs their bundles.
    #[arg(long, global = true)]
    pub key: Option<String>,
    /// Do not track drift (on by default here): nothing is recorded, nothing is guarded.
    #[arg(long = "no-drift", global = true)]
    pub no_drift: bool,
    /// Print the lines of the control socket's protocol instead of text.
    #[arg(long, global = true)]
    pub json: bool,
    /// How long one call to a node may take (default 30s).
    #[arg(long, global = true)]
    pub timeout: Option<String>,
    /// A limits file whose ceiling a node's claimed config must fit to be adopted.
    #[arg(long, global = true)]
    pub ceiling: Option<String>,
    /// The control socket: `serve` listens on it; any other operation is sent to it.
    #[arg(long, global = true)]
    pub control: Option<String>,
    /// The fleet model directory `release` compiles (decision 0021 §3).
    #[arg(long, global = true)]
    pub model: Option<String>,
    /// The release archive directory: one private file per release (decision 0021 §8).
    #[arg(long, global = true)]
    pub archive: Option<String>,
    #[command(subcommand)]
    pub op: AdminOp,
}

#[derive(Subcommand, Debug)]
pub enum AdminOp {
    /// Maps the fleet, or shows what one node says of itself.
    Describe { node: Option<String> },
    /// Plans each node's desired config: its drift, its diff, and the waves of a push.
    Plan {
        /// The desired file: each node's config, by its name in the fleet file.
        #[arg(long)]
        desired: String,
        /// How many nodes each wave takes: `1,3,rest`.
        #[arg(long)]
        waves: Option<String>,
    },
    /// Pushes each node's desired config, in waves.
    Push {
        #[arg(long)]
        desired: String,
        #[arg(long)]
        waves: Option<String>,
        /// A failure in a wave skips the later waves.
        #[arg(long = "stop-on-failure")]
        stop_on_failure: bool,
        /// The confirm window to ask each node for, in seconds.
        #[arg(long = "confirm-secs")]
        confirm_secs: Option<u64>,
        /// How long each bundle is valid, and so how long a node is retried (default 15m).
        #[arg(long = "valid-for")]
        valid_for: Option<String>,
        /// Nodes to push to even though they drifted, comma-separated.
        #[arg(long, value_delimiter = ',')]
        repush: Vec<String>,
    },
    /// Rolls a node back to its previous generation.
    Rollback { node: String },
    /// Shows what a node has in force against your desired config; with --yes, makes it the
    /// base of the next push.
    Adopt {
        node: String,
        #[arg(long)]
        desired: String,
        /// Record it: without this, nothing is.
        #[arg(long)]
        yes: bool,
    },
    /// Tells each node's state and drift, then what changes, until interrupted.
    Watch {
        /// How often the nodes are asked (default 10s, 1s to 1h).
        #[arg(long)]
        interval: Option<String>,
    },
    /// Builds, signs and proves releases of the fleet model (decision 0021): offline, with
    /// --model and --archive, and no fleet file or node.
    Release {
        #[command(subcommand)]
        op: ReleaseOp,
    },
    /// Serves these operations on the `--control` socket.
    Serve,
    /// Enrolment tokens for auto-join (decision 0015 §14.3), kept on the accepting node.
    Token {
        #[command(subcommand)]
        op: TokenOp,
    },
}

/// `chisel admin token`: the accepting node's token store.
#[derive(Subcommand, Debug)]
pub enum TokenOp {
    /// Makes a token for one node, signed by --key for the fleet of --fleet, and writes it to
    /// a private file: it is never printed.
    Create {
        /// The node name the token is bound to.
        #[arg(long = "node-name")]
        node: String,
        /// The role asked: reader (default) or operator; never owner.
        #[arg(long)]
        role: Option<String>,
        /// How long it lives (default 15m, at most 24h).
        #[arg(long)]
        ttl: Option<String>,
        /// The accepting node's token store (its --fleet-tokens).
        #[arg(long)]
        tokens: String,
        /// The accepting node's server URL.
        #[arg(long)]
        url: String,
        /// The accepting node's host key fingerprint, which the joining node pins.
        #[arg(long)]
        fingerprint: String,
        /// The file the token is written to, readable only by you.
        #[arg(long)]
        out: String,
    },
    /// Revokes a node's pending tokens, or one token by its id, in the --fleet file's fleet.
    Revoke {
        target: String,
        #[arg(long)]
        tokens: String,
    },
    /// Lists the tokens and joined nodes, without secrets or hashes.
    List {
        #[arg(long)]
        tokens: String,
    },
    /// Accepts a node of the --fleet file's fleet held by --fleet-join-confirm.
    Accept {
        node: String,
        #[arg(long)]
        tokens: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ReleaseOp {
    /// Shows the release a build would make: what changes, who must sign. Writes nothing.
    Plan {
        /// A key that will sign it, by fingerprint; repeat for each (default: --key's).
        #[arg(long = "signer")]
        signers: Vec<String>,
    },
    /// Builds the next release from the model into the archive, unsigned.
    Build {
        /// The most nodes it may change, removed ones included, as the plan showed them.
        #[arg(long = "max-changed")]
        max_changed: usize,
        #[arg(long = "signer")]
        signers: Vec<String>,
        /// How long the release is valid (default 7d).
        #[arg(long = "valid-for")]
        valid_for: Option<String>,
    },
    /// Recompiles the model and signs the release with --key only if the roots agree.
    Sign {
        release: u64,
        #[arg(long = "max-changed")]
        max_changed: usize,
    },
    /// Shows a release (default: the latest), and with --node what that node was told.
    Show {
        release: Option<u64>,
        #[arg(long)]
        node: Option<String>,
    },
    /// Proves what a node was told: its whole part, checked against the signed root.
    Prove {
        release: u64,
        #[arg(long)]
        node: String,
        /// Write the part here, to show a third party.
        #[arg(long)]
        out: Option<String>,
    },
    /// Lists the releases the archive keeps.
    List,
}

/// Decision 0005 §1: `chisel admin` is an extension, so it needs `--extended`, reported as a
/// usage error like an extension flag.
pub fn require_extended(args: &AdminArgs) -> Result<(), String> {
    chisel_core::extensions::require_extended(args.extended, &["command admin"], "--extended")
}

/// Runs `chisel admin`; the exit code.
pub fn run(args: AdminArgs) -> u8 {
    match run_or_fail(args) {
        Ok(code) => code,
        Err(message) => {
            chisel_core::log::print_stamped(&message);
            1
        }
    }
}

fn run_or_fail(args: AdminArgs) -> Result<u8, String> {
    if matches!(args.op, AdminOp::Serve) {
        return serve_on(&args);
    }
    if matches!(args.op, AdminOp::Token { .. }) {
        return token::run(&args, &mut std::io::stdout());
    }
    let request = request(&args.op)?;
    if let Some(socket) = &args.control {
        let reply = through(socket, request, args.json)?;
        return finish(&args, &reply);
    }
    if request.is_release() {
        let desk = desk(&args)?;
        let reply = runtime()?.block_on(release::answer(Some(&desk), &request));
        show_reply(&reply, args.json);
        return finish(&args, &reply);
    }
    let ops = ops(&args)?;
    runtime()?.block_on(async move {
        let (tx, mut rx) = mpsc::channel(256);
        let run = tokio::spawn(async move { ops.run(request, &tx).await });
        while let Some(event) = rx.recv().await {
            show_event(&event, args.json);
        }
        let reply = run.await.map_err(|e| format!("chisel admin: {e}"))?;
        show_reply(&reply, args.json);
        Ok(reply.exit_code())
    })
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// The request `op` makes, its desired file read.
fn request(op: &AdminOp) -> Result<Request, String> {
    Ok(match op {
        AdminOp::Describe { node } => Request::Describe { node: node.clone() },
        AdminOp::Plan { desired, waves } => Request::Plan {
            desired: read_desired(desired)?,
            waves: waves.clone(),
        },
        AdminOp::Push {
            desired,
            waves,
            stop_on_failure,
            confirm_secs,
            valid_for,
            repush,
        } => Request::Push {
            desired: read_desired(desired)?,
            waves: waves.clone(),
            stop_on_failure: *stop_on_failure,
            confirm_secs: *confirm_secs,
            valid_for: valid_for.clone(),
            repush: repush.clone(),
        },
        AdminOp::Rollback { node } => Request::Rollback { node: node.clone() },
        AdminOp::Adopt { node, desired, yes } => Request::Adopt {
            node: node.clone(),
            desired: read_desired(desired)?,
            confirm: *yes,
        },
        AdminOp::Watch { interval } => Request::Watch {
            interval: interval.clone(),
        },
        AdminOp::Release { op } => match op {
            ReleaseOp::Plan { signers } => Request::ReleasePlan {
                signers: signers.clone(),
            },
            ReleaseOp::Build {
                max_changed,
                signers,
                valid_for,
            } => Request::ReleaseBuild {
                max_changed: *max_changed,
                signers: signers.clone(),
                valid_for: valid_for.clone(),
            },
            ReleaseOp::Sign {
                release,
                max_changed,
            } => Request::ReleaseSign {
                release: *release,
                max_changed: *max_changed,
            },
            ReleaseOp::Show { release, node } => Request::ReleaseShow {
                release: *release,
                node: node.clone(),
            },
            ReleaseOp::Prove { release, node, .. } => Request::ReleaseProve {
                release: *release,
                node: node.clone(),
            },
            ReleaseOp::List => Request::ReleaseList {},
        },
        AdminOp::Serve => return Err("serve is not an operation to send".into()),
        AdminOp::Token { .. } => return Err("token is not an operation to send".into()),
    })
}

/// The exit code for `reply`, once a proved part asked for with `--out` is written.
fn finish(args: &AdminArgs, reply: &Reply) -> Result<u8, String> {
    if let AdminOp::Release {
        op: ReleaseOp::Prove {
            out: Some(path), ..
        },
    } = &args.op
        && reply.ok
    {
        let result = reply.result.clone().unwrap_or_default();
        let bytes = release::part_bytes(&result).map_err(|e| format!("--out {path}: {e}"))?;
        chisel_core::fsperm::write_private_file(std::path::Path::new(path), &bytes)
            .map_err(|e| format!("--out {path}: {e}"))?;
        if !args.json {
            println!("the part is in {path}");
        }
    }
    Ok(reply.exit_code())
}

/// The release desk on this machine: the model, the archive, and the key if one is given.
fn desk(args: &AdminArgs) -> Result<Desk, String> {
    let (Some(model), Some(archive)) = (&args.model, &args.archive) else {
        return Err("chisel admin release needs --model <dir> and --archive <dir>".into());
    };
    let mut desk = Desk::new(model, archive);
    if let Some(path) = &args.key {
        desk = desk.signer(Arc::new(KeySigner::new(load_key(path)?)));
    }
    if let Some(domain) = &args.extension_domain {
        desk = desk.domain(domain.clone());
    }
    Ok(desk)
}

/// The desired file: a JSON object of each node's config object, by name.
fn read_desired(path: &str) -> Result<Desired, String> {
    use std::io::Read;
    let fail = |e: &dyn std::fmt::Display| format!("desired file {path}: {e}");
    let mut text = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| fail(&e))?
        .take(MAX_DESIRED + 1)
        .read_to_end(&mut text)
        .map_err(|e| fail(&e))?;
    if text.len() as u64 > MAX_DESIRED {
        return Err(fail(&format!("longer than {MAX_DESIRED} bytes")));
    }
    let desired: BTreeMap<String, Map<String, Value>> =
        serde_json::from_slice(&text).map_err(|e| fail(&e))?;
    Ok(desired)
}

/// The operations on this machine: the fleet file, the key, the transport.
fn ops(args: &AdminArgs) -> Result<Ops, String> {
    let need = |v: &Option<String>, flag: &str| {
        v.clone().ok_or_else(|| {
            format!(
                "chisel admin needs {flag} (or --control, to ask a running `chisel admin serve`)"
            )
        })
    };
    let fleet_path = need(&args.fleet, "--fleet <file>")?;
    let domain = need(&args.extension_domain, "--extension-domain <domain>")?;
    let key = load_key(&need(&args.key, "--key <file>")?)?;
    let call_timeout = match &args.timeout {
        Some(t) => parse_duration(t).map_err(|e| format!("--timeout: {e}"))?,
        None => Duration::from_secs(30),
    };
    let transport = Arc::new(FleetAdmin::new(key.clone(), &domain)?.timeout(call_timeout));
    let mut fleet = Fleet::load(&fleet_path, transport.clone())
        .map_err(|e| format!("fleet file {fleet_path}: {e}"))?;
    if !args.no_drift {
        fleet = fleet.track_drift();
    }
    let mut ops = Ops::new(fleet, transport, Arc::new(KeySigner::new(key)), domain)
        .call_timeout(call_timeout);
    if let Some(path) = &args.ceiling {
        let text = std::fs::read_to_string(path).map_err(|e| format!("--ceiling {path}: {e}"))?;
        let limits = Limits::parse(&text).map_err(|e| format!("--ceiling {path}: {e}"))?;
        ops = ops.ceiling(limits.ceiling);
    }
    if args.model.is_some() || args.archive.is_some() {
        ops = ops.releases(desk(args)?);
    }
    Ok(ops)
}

/// Prints an event line: as it is with `--json`, else as text.
fn show_event(line: &Value, json: bool) {
    let shown = render::event(line);
    if json {
        println!("{}", ops::safe_value(line.clone()));
        warn(&shown.err);
    } else {
        print!("{}", shown.out);
        eprint!("{}", shown.err);
    }
}

fn show_reply(reply: &Reply, json: bool) {
    let shown = render::reply(reply);
    if json {
        let safe = ops::safe_value(serde_json::to_value(reply).unwrap_or_default());
        println!("{safe}");
        warn(&shown.err);
    } else {
        print!("{}", shown.out);
        eprint!("{}", shown.err);
    }
    let _ = std::io::stdout().flush();
}

/// With `--json`, stderr still gets the warnings: a push that went in unrecorded is loud.
fn warn(err: &str) {
    for line in err.lines().filter(|l| l.starts_with("WARNING")) {
        eprintln!("{line}");
    }
}

/// Sends `request` to a running `chisel admin serve`, prints its lines, and gives its reply.
#[cfg(any(unix, windows))]
fn through(socket: &str, request: Request, json: bool) -> Result<Reply, String> {
    let fail = |e: &dyn std::fmt::Display| format!("control socket {socket}: {e}");
    let mut conn = super::control::connect_owned(socket).map_err(|e| fail(&e))?;
    let mut line = serde_json::to_string(&request).map_err(|e| fail(&e))?;
    line.push('\n');
    conn.write_all(line.as_bytes()).map_err(|e| fail(&e))?;
    let mut lines = std::io::BufReader::new(conn).lines();
    loop {
        let line = lines
            .next()
            .ok_or_else(|| fail(&"closed before its reply"))?
            .map_err(|e| fail(&e))?;
        let value: Value = serde_json::from_str(&line).map_err(|e| fail(&e))?;
        if value.get("event").is_some() {
            show_event(&value, json);
            continue;
        }
        let reply: Reply = serde_json::from_value(value).map_err(|e| fail(&e))?;
        show_reply(&reply, json);
        return Ok(reply);
    }
}

#[cfg(not(any(unix, windows)))]
fn through(_: &str, _: Request, _: bool) -> Result<Reply, String> {
    Err("--control is not supported on this platform".into())
}

#[cfg(unix)]
fn serve_on(args: &AdminArgs) -> Result<u8, String> {
    let socket = args
        .control
        .clone()
        .ok_or("chisel admin serve needs --control <path>, the socket to serve on")?;
    let ops = Arc::new(ops(args)?);
    runtime()?.block_on(async move {
        let control = super::control::Control::bind(&socket)?;
        let bounds = Arc::new(serve::Bounds::default());
        let connections = Arc::new(tokio::sync::Semaphore::new(serve::MAX_CONNECTIONS));
        eprintln!("chisel admin: serving fleet admin on {socket}");
        let served = control.serve_with(move |conn| {
            let (ops, bounds) = (ops.clone(), bounds.clone());
            let slot = connections.clone().try_acquire_owned();
            async move {
                if let Ok(_slot) = slot {
                    serve::session(conn, ops, bounds).await;
                }
            }
        });
        tokio::select! {
            () = served => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        Ok(0)
    })
}

#[cfg(not(unix))]
fn serve_on(_: &AdminArgs) -> Result<u8, String> {
    Err("chisel admin serve is Unix only for now".into())
}

// The socket half of the tests is Unix only, as `serve` is.
#[cfg(all(test, unix))]
mod tests;
