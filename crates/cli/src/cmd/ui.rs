//! `chisel ui` (crs-jnep.5, decision 0010 §5): the node's web UI. The UI is its own binary,
//! `chisel-ui`, shipped in the same release archive: the `chisel` crate is published and the
//! app core the UI is built on is not (it depends on this crate), so the two cannot be one
//! binary yet. `chisel ui` stays the command users type, so merging them later changes nothing
//! for them.
//!
//! It runs only the `chisel-ui` beside this binary's canonical path: never one found through
//! PATH or beside a symlink to `chisel`, so a file planted there is never run. A missing file, or
//! one that is not an executable file, is refused with where it looked and where to get one. The
//! arguments go through unchanged, the standard streams are shared, and the exit code comes back.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus};

use clap::Args;

/// Where the release archives are, with `chisel-ui` beside `chisel` in each.
const RELEASES: &str = "https://github.com/chisel-rs/chisel-rs/releases";

/// `chisel ui`: parsed only so the help's examples can be checked; the command line is passed
/// to `chisel-ui` as typed, before any parsing.
#[derive(Args, Debug, Clone)]
pub struct UiArgs {
    /// `chisel-ui`'s own arguments, untouched.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
    pub args: Vec<String>,
}

/// Runs the `chisel-ui` beside this binary with `args`, and returns its exit code.
pub fn run(args: &[OsString]) -> ExitCode {
    let path = match sibling() {
        Ok(path) => path,
        Err(message) => {
            eprintln!("chisel ui: {message}");
            return ExitCode::from(1);
        }
    };
    match Command::new(&path).args(args).status() {
        Ok(status) => ExitCode::from(exit_code(status)),
        Err(e) => {
            eprintln!("chisel ui: running {path:?}: {e}");
            ExitCode::from(1)
        }
    }
}

/// The `chisel-ui` beside the canonical path of this binary, if it is an executable file.
fn sibling() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("cannot tell where this chisel is: {e}"))?;
    let path = beside(&exe);
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "the web UI is the chisel-ui binary, which belongs beside this chisel at {path:?} \
                 and is not there. It ships in the same release archive as chisel: {RELEASES}"
            ));
        }
        Err(e) => return Err(format!("{path:?}: {e}")),
    };
    if !meta.is_file() {
        return Err(format!("{path:?} is not a file"));
    }
    if !is_executable(&meta) {
        return Err(format!("{path:?} is not executable"));
    }
    Ok(path)
}

/// Where `chisel-ui` belongs: beside `exe`.
fn beside(exe: &Path) -> PathBuf {
    exe.with_file_name(format!("chisel-ui{}", std::env::consts::EXE_SUFFIX))
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &std::fs::Metadata) -> bool {
    true
}

/// The exit code to hand back: the child's, or on Unix 128 plus the signal that ended it.
fn exit_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return code as u8;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128u8.wrapping_add(signal as u8);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chisel_ui_belongs_beside_the_binary() {
        let exe =
            Path::new("/opt/chisel/bin").join(format!("chisel{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(
            beside(&exe),
            Path::new("/opt/chisel/bin").join(format!("chisel-ui{}", std::env::consts::EXE_SUFFIX))
        );
    }
}
