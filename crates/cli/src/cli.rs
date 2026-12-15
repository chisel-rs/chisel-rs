//! The `chisel` command line, as a library: [`run`] is the stock `chisel` binary's `main`;
//! [`run_with`] is the same command line with the binary's own extensions registered
//! (decision 0016 §8; feature `ext`), for a binary built on it.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::cmd::client::ClientArgs;
use crate::cmd::ext::Registry as Extensions;
use crate::cmd::follow::{Refused, checked, expand, follow};
use crate::cmd::server::ServerArgs;
use crate::{argv, cmd, help};
use chisel_core::BUILD_VERSION;
use clap::{FromArgMatches, Parser, Subcommand};

/// The extensions a binary built on [`run_with`] registers; `--extension NAME` enables one.
#[cfg(feature = "ext")]
pub use crate::cmd::ext::Registry;

#[derive(Parser, Debug)]
#[command(name = "chisel", disable_version_flag = true)]
pub(crate) struct Cli {
    /// Display version (prints the bare build version, like the Go original).
    #[arg(long, short = 'v')]
    pub(crate) version: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    /// Runs chisel in server mode
    Server(Box<ServerArgs>),
    /// Runs chisel in client mode
    Client(Box<ClientArgs>),
    /// Sets this box up, asking what it needs and writing the config file
    Setup(cmd::setup::SetupArgs),
    /// Prints the `chisel join` line that lets a new box in (decision 0015 §16)
    Invite(cmd::invite::InviteArgs),
    /// Joins a server with the token of a `chisel invite`
    Join(cmd::join::JoinArgs),
    /// Sends an existing public key to a server, with an invite token
    #[command(subcommand)]
    Key(cmd::join::KeyCommand),
    /// Signs in to a control plane (decision 0023)
    #[command(subcommand)]
    Control(cmd::control_plane::ControlCommand),
    /// Changes a running client's dynamic mappings through its `--control` socket or pipe
    #[cfg(any(unix, windows))]
    Mapping(cmd::control::MappingArgs),
    /// Administers the nodes of a fleet file (decision 0015; needs --extended)
    Admin(Box<cmd::admin::AdminArgs>),
    /// Serves the web UI on loopback, through the chisel-ui beside this binary
    Ui(cmd::ui::UiArgs),
}

/// The stock `chisel`: every command, and no extension registered (decision 0016 §9).
pub fn run() -> ExitCode {
    main_with(&Extensions::default())
}

/// The `chisel` command line with `registry`'s extensions registered (decision 0016 §8):
/// `--extension NAME` on `server` and `client` enables one, with `--extended`, and
/// `--extension-settings FILE` gives their settings. A binary's whole `main`:
///
/// ```no_run
/// # use std::sync::Arc;
/// # use chisel_rs::ext::{Capability, Error, Extension};
/// # struct Mine;
/// # impl Extension for Mine {
/// #     fn capability(&self) -> Capability { Capability::new("mine", &[1]) }
/// #     fn init(&self, _: &serde_json::Value) -> Result<(), Error> { Ok(()) }
/// # }
/// fn main() -> std::process::ExitCode {
///     chisel_rs::cli::run_with(chisel_rs::cli::Registry::new().register(Arc::new(Mine)))
/// }
/// ```
#[cfg(feature = "ext")]
pub fn run_with(registry: Registry) -> ExitCode {
    main_with(&registry)
}

/// The binary's `main`, with the extensions `registry` holds.
fn main_with(registry: &Extensions) -> ExitCode {
    // `chisel ui` hands its command line to chisel-ui as typed, before anything parses it.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if raw.first().is_some_and(|command| command == "ui") {
        return cmd::ui::run(&raw[1..]);
    }
    // A binary that registers clashing flags is refused before anything else.
    #[cfg(feature = "ext")]
    if let Err(msg) = registry.check_flags() {
        chisel_core::log::print_stamped(&msg);
        return ExitCode::from(1);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(text) = help::for_args(&args, BUILD_VERSION, registry) {
        print!("{text}");
        return ExitCode::SUCCESS;
    }
    if let Some(message) = help::unknown_topic(&args) {
        eprint!(
            "{}",
            help::usage_error(&[], BUILD_VERSION, registry, Some(&message))
        );
        return ExitCode::from(1);
    }
    for warning in cmd::ext::secret_warnings(&args, registry) {
        chisel_core::log::print_stamped(&warning);
    }
    // A reload runs the command again, with the config file read afresh.
    loop {
        let expanded = match expand(&args, registry) {
            Ok(expanded) => expanded,
            Err(msg) => {
                chisel_core::log::print_stamped(&msg);
                return ExitCode::from(1);
            }
        };
        let cli = match checked(&expanded.args, registry) {
            Ok(cli) => cli,
            Err(Refused::Parse(e)) if !e.use_stderr() => e.exit(),
            Err(refused) => {
                let message = match refused {
                    Refused::Parse(e) => help::usage_message(&e, &args),
                    Refused::Flags(m) => Some(m),
                };
                eprint!(
                    "{}",
                    help::usage_error(&args, BUILD_VERSION, registry, message.as_deref())
                );
                return ExitCode::from(1);
            }
        };
        let changed = Arc::new(AtomicBool::new(false));
        if let Some(file) = expanded.file.clone() {
            follow(
                file,
                args.clone(),
                expanded.args,
                registry.clone(),
                changed.clone(),
            );
        }
        let cli = match cli {
            Cli {
                command: Some(Command::Admin(args)),
                ..
            } => return ExitCode::from(cmd::admin::run(*args)),
            cli => cli,
        };
        if let Err(msg) = dispatch(cli, registry) {
            // Go: `log.Fatal(err)`.
            chisel_core::log::print_stamped(&msg);
            return ExitCode::from(1);
        }
        if !changed.load(Ordering::Acquire) {
            return ExitCode::SUCCESS;
        }
    }
}

impl Command {
    /// The flags each command refuses together, as usage errors: an extension flag without
    /// `--extended` (decision 0005 §1) and the command's own rules (its `usage_errors`).
    pub(crate) fn check_extension_flags(&self) -> Result<(), String> {
        match self {
            Command::Server(a) => a.usage_errors(),
            Command::Client(a) => a.usage_errors(),
            Command::Setup(_)
            | Command::Invite(_)
            | Command::Join(_)
            | Command::Key(_)
            | Command::Control(_)
            | Command::Ui(_) => Ok(()),
            #[cfg(any(unix, windows))]
            Command::Mapping(_) => Ok(()),
            Command::Admin(a) => cmd::admin::require_extended(a),
        }
    }
}

/// Parse `args` (without `argv[0]`) after Go-style flag normalization, with `registry`'s
/// extensions' own flags on `server` and `client` (amendment A13).
pub(crate) fn parse(args: &[String], registry: &Extensions) -> Result<Cli, clap::Error> {
    let command = cmd::ext::command_with(registry);
    let argv = std::iter::once("chisel".to_string()).chain(argv::normalize_args(args, &command));
    let matches = command.try_get_matches_from(argv)?;
    let mut cli = Cli::from_arg_matches(&matches)?;
    if let Some((_, sub)) = matches.subcommand() {
        match &mut cli.command {
            Some(Command::Server(a)) => a.ext.own = cmd::ext::own_values(registry, sub),
            Some(Command::Client(a)) => a.ext.own = cmd::ext::own_values(registry, sub),
            _ => {}
        }
    }
    Ok(cli)
}

fn dispatch(cli: Cli, registry: &Extensions) -> Result<(), String> {
    if cli.version {
        println!("{BUILD_VERSION}");
        return Ok(());
    }
    match cli.command {
        Some(Command::Server(args)) => cmd::server::run(*args, registry),
        Some(Command::Client(args)) => cmd::client::run(*args, registry),
        Some(Command::Setup(args)) => cmd::setup::run(args),
        Some(Command::Invite(args)) => cmd::invite::run(args),
        Some(Command::Join(args)) => cmd::join::run(args),
        Some(Command::Key(command)) => cmd::join::run_key(command),
        Some(Command::Control(command)) => cmd::control_plane::run(command),
        #[cfg(any(unix, windows))]
        Some(Command::Mapping(args)) => cmd::control::run(args),
        Some(Command::Admin(_)) => Err("chisel admin runs on its own".into()),
        Some(Command::Ui(_)) => Err("chisel ui runs on its own".into()),
        None => Err("a command is required".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// What `chisel <args>` prints when `args` asks for help.
    fn help_text(args: &[&str]) -> Option<String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        help::for_args(&args, "v", &Extensions::default())
    }

    /// The command lines of every topic screen, `\\` continuations joined.
    fn examples() -> Vec<String> {
        let topics = help_text(&["help", "topics"]).expect("`chisel help topics` lists the topics");
        let mut found = Vec::new();
        for topic in topics.split_whitespace() {
            let text = help_text(&["help", topic]).expect("every listed topic has a screen");
            let joined = text.replace(" \\\n", " ");
            found.extend(
                joined
                    .lines()
                    .filter_map(|l| l.strip_prefix("    chisel "))
                    .map(str::to_string),
            );
        }
        found
    }

    /// crs-7s0m: an example that does not work is worse than none.
    #[test]
    fn every_help_example_is_a_valid_command_line() {
        for line in examples() {
            let args: Vec<String> = line.split_whitespace().map(str::to_string).collect();
            let cli = parse(&args, &Extensions::default())
                .unwrap_or_else(|e| panic!("chisel {line}: {e}"));
            let command = cli.command.expect("a subcommand");
            assert_eq!(command.check_extension_flags(), Ok(()), "chisel {line}");
        }
    }

    /// crs-7s0m: every flag Go does not have appears in some topic's example.
    #[test]
    fn every_extension_flag_has_an_example() {
        let words: Vec<String> = examples()
            .iter()
            .flat_map(|l| l.split_whitespace().map(str::to_string))
            .collect();
        let root = Cli::command();
        for name in ["server", "client", "mapping"] {
            let Some(sub) = root.find_subcommand(name) else {
                continue;
            };
            let go = help_text(&[name, "--help"]).unwrap_or_default();
            let go = go.split("chisel-rs extensions:").next().unwrap_or_default();
            for flag in sub.get_arguments().filter_map(|a| a.get_long()) {
                let flag = format!("--{flag}");
                if name != "mapping" && go.contains(&flag) {
                    continue;
                }
                assert!(
                    flag == "--help" || words.contains(&flag),
                    "{name} {flag} has no example in any help topic"
                );
            }
        }
    }

    /// crs-7s0m: a command's `--help` lists every flag it takes.
    #[test]
    fn every_flag_is_in_its_commands_help() {
        let root = Cli::command();
        for name in ["server", "client"] {
            let sub = root.find_subcommand(name).expect("subcommand");
            let help = help_text(&[name, "--help"]).expect("help");
            let listed: Vec<&str> = help
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .collect();
            for flag in sub.get_arguments().filter_map(|a| a.get_long()) {
                let flag = format!("--{flag}");
                assert!(
                    listed.contains(&flag.as_str()),
                    "{name} --help does not list {flag}"
                );
            }
        }
    }
}
