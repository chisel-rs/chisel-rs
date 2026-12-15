//! Running a command with its config file read in, and again when the file changes (decision
//! 0015 §17).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::config_file;
use super::ext::Registry;
use crate::argv;
use crate::cli::{Cli, Command, parse};

/// `args` with the config file's settings added (decision 0015 §17); `registry`'s
/// extensions' own flags may be set there too.
pub fn expand(args: &[String], registry: &Registry) -> Result<config_file::Expanded, String> {
    let command = super::ext::command_with(registry);
    let args = argv::normalize_args(args, &command);
    config_file::expand(&args, &command, &|k| std::env::var(k).ok())
}

/// Why a command line is not run.
pub enum Refused {
    Parse(clap::Error),
    Flags(String),
}

pub fn checked(args: &[String], registry: &Registry) -> Result<Cli, Refused> {
    let cli = parse(args, registry).map_err(Refused::Parse)?;
    cli.command
        .as_ref()
        .map_or(Ok(()), Command::check_extension_flags)
        .map_err(Refused::Flags)?;
    Ok(cli)
}

/// How often the config file is read again.
const FOLLOW_EVERY: Duration = Duration::from_millis(500);

/// Watches the config file: once it says something else that can be run, the running command
/// is told to stop and `changed` is set. A file that does not load is reported, once, and the
/// running settings stay.
pub fn follow(
    file: String,
    typed: Vec<String>,
    running: Vec<String>,
    registry: Registry,
    changed: Arc<AtomicBool>,
) {
    let mut seen = std::fs::read(&file).ok();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(FOLLOW_EVERY);
            let now = std::fs::read(&file).ok();
            if now == seen || now.is_none() {
                continue;
            }
            seen = now;
            let next =
                expand(&typed, &registry).and_then(|next| match checked(&next.args, &registry) {
                    Ok(_) => Ok(next.args),
                    Err(Refused::Parse(e)) => {
                        Err(e.to_string().lines().next().unwrap_or("").into())
                    }
                    Err(Refused::Flags(m)) => Err(m),
                });
            match next {
                Ok(next) if next == running => {}
                Ok(_) => {
                    chisel_core::log::print_stamped(&format!(
                        "config file {file} changed: restarting"
                    ));
                    changed.store(true, Ordering::Release);
                    super::reload();
                    return;
                }
                Err(e) => {
                    chisel_core::log::print_stamped(&format!("{e}: keeping the running settings"))
                }
            }
        }
    });
}
