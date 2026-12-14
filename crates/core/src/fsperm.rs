//! Permission checks for the files that hold secrets or decide who may connect (threats
//! T-ID-4, T-MAP-5): keys, the identities file, the authfile and chain files. Unix only;
//! elsewhere every check passes, as there are no mode bits to read.

use std::borrow::Cow;
use std::fs::OpenOptions;
use std::path::Path;

/// `path` as a message shows it: as it is, or escaped (Rust's `{:?}`) when it holds a
/// character that does not print plainly, such as a control character, an escape sequence or
/// a bidi override, so a line naming it cannot be made to read as something else.
pub fn shown(path: &str) -> Cow<'_, str> {
    let plain = path
        .chars()
        .all(|c| matches!(c, '"' | '\'' | '\\') || c.escape_debug().nth(1).is_none());
    match plain {
        true => Cow::Borrowed(path),
        false => Cow::Owned(format!("{path:?}")),
    }
}

/// The permission bits of `path`, `None` when it cannot be read or has none (not Unix).
#[cfg(unix)]
fn mode(path: &str) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_: &str) -> Option<u32> {
    None
}

/// A warning when a private key file is accessible by group or others, as OpenSSH insists
/// it is not. A warning only: Go chisel reads such a key without a word.
pub fn key_file_warning(path: &str) -> Option<String> {
    let mode = mode(path).filter(|m| m & 0o077 != 0)?;
    let path = shown(path);
    Some(format!(
        "key file {path} is accessible by group or others (mode {mode:o}); anyone who can \
         read it can impersonate this server: chmod 600 {path}"
    ))
}

/// A warning when group or others can read `path`, a `what` such as `chain file`, with
/// `why` it matters.
pub fn secret_file_warning(path: &str, what: &str, why: &str) -> Option<String> {
    let mode = mode(path).filter(|m| m & 0o044 != 0)?;
    let path = shown(path);
    Some(format!(
        "{what} {path} is readable by group or others (mode {mode:o}); {why}"
    ))
}

/// A warning when everyone can write `path`, a `what` such as `identities file`, with
/// `whereby` what anyone could then change (`anyone could change who may connect`).
pub fn world_writable_warning(path: &str, what: &str, whereby: &str) -> Option<String> {
    let mode = mode(path).filter(|m| m & 0o002 != 0)?;
    let path = shown(path);
    Some(format!(
        "{what} {path} is writable by everyone (mode {mode:o}); {whereby}: chmod o-w {path}"
    ))
}

/// What anyone who can write a file of logins or identities could do.
pub const WHO_MAY_CONNECT: &str = "anyone could change who may connect";

/// Reads `path` as text if it is a regular file of at most `max` bytes. On Unix it is opened
/// without blocking, so a FIFO or a device, named by mistake or on purpose, is refused at once
/// instead of hanging the caller. Errors: `InvalidInput` when it is not a regular file,
/// `FileTooLarge` when it holds more than `max` bytes (it is refused, never cut).
pub fn read_regular_file(path: &str, max: usize) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind, Read};
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut text = String::new();
    file.take(max as u64 + 1).read_to_string(&mut text)?;
    if text.len() > max {
        return Err(Error::new(
            ErrorKind::FileTooLarge,
            format!("larger than {max} bytes"),
        ));
    }
    Ok(text)
}

/// The client's `--identity` key file must be private: unlike the server's, it is a
/// chisel-rs extension, so there is no Go behaviour to match and loose access is an error.
pub fn require_private_key(path: &str) -> Result<(), String> {
    let mode = mode(path);
    let path = shown(path);
    match mode.filter(|m| m & 0o077 != 0) {
        Some(mode) => Err(format!(
            "client key {path} is accessible by group or others (mode {mode:o}); restrict it: \
             chmod 600 {path}"
        )),
        None => Ok(()),
    }
}

/// Options that create a file private to its owner (`0600`) from the first byte, so there
/// is no window between creating it and restricting it. Everywhere but Unix, the default.
pub fn private_options() -> OpenOptions {
    #[cfg(unix)]
    {
        let mut options = OpenOptions::new();
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
    }
    #[cfg(not(unix))]
    OpenOptions::new()
}

/// Replaces `path` with `content` through a private file created new beside it (`<name>.new`)
/// and renamed over it: a reader sees the old file or the new one, and a link planted at
/// either name is replaced, never followed.
pub fn replace_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut next = path.as_os_str().to_owned();
    next.push(".new");
    let next = std::path::PathBuf::from(next);
    let _ = std::fs::remove_file(&next);
    let mut file = private_options().create_new(true).write(true).open(&next)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&next, path)
}

/// Makes `dir` and its missing parents private to their owner (`0700`). A directory that
/// exists already is left as it is.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir)
}

/// [`replace_private`], first making `path`'s directory ([`create_private_dir`]) when it is
/// missing.
pub fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        create_private_dir(dir)?;
    }
    replace_private(path, content)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A file called `name` with `mode`, in a directory of its own.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str, mode: u32) -> Temp {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "chisel-fsperm-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(name);
            std::fs::write(&path, "secret").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            Temp(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    /// A key is private to its owner, as for ssh: any group or other access warns.
    #[test]
    fn a_key_file_open_to_group_or_others_is_warned_about() {
        for mode in [0o600, 0o400, 0o700] {
            let f = Temp::new("key", mode);
            assert_eq!(key_file_warning(f.path()), None, "{mode:o}");
        }
        for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610] {
            let f = Temp::new("key", mode);
            let path = f.path();
            assert_eq!(
                key_file_warning(path),
                Some(format!(
                    "key file {path} is accessible by group or others (mode {mode:o}); anyone \
                     who can read it can impersonate this server: chmod 600 {path}"
                )),
                "{mode:o}"
            );
        }
        assert_eq!(key_file_warning("/nonexistent/chisel-key"), None);
    }

    /// Files that can hold passwords or policy: group or others reading them warns (B-187).
    #[test]
    fn a_secret_file_readable_by_others_is_warned_about() {
        for mode in [0o600, 0o640 & !0o040, 0o620, 0o602] {
            let f = Temp::new("chain.json", mode);
            assert_eq!(
                secret_file_warning(f.path(), "chain file", "it can hold passwords"),
                None,
                "{mode:o}"
            );
        }
        for mode in [0o640, 0o604, 0o644, 0o664] {
            let f = Temp::new("chain.json", mode);
            let path = f.path();
            assert_eq!(
                secret_file_warning(path, "chain file", "it can hold passwords"),
                Some(format!(
                    "chain file {path} is readable by group or others (mode {mode:o}); it can hold passwords"
                )),
                "{mode:o}"
            );
        }
    }

    /// Anyone able to write the identities file or authfile decides who may connect.
    #[test]
    fn a_policy_file_writable_by_everyone_is_warned_about() {
        for mode in [0o600, 0o644, 0o664, 0o640] {
            let f = Temp::new("identities.json", mode);
            assert_eq!(
                world_writable_warning(f.path(), "identities file", WHO_MAY_CONNECT),
                None,
                "{mode:o}"
            );
        }
        for mode in [0o666, 0o602, 0o622, 0o646] {
            let f = Temp::new("identities.json", mode);
            let path = f.path();
            assert_eq!(
                world_writable_warning(path, "identities file", WHO_MAY_CONNECT),
                Some(format!(
                    "identities file {path} is writable by everyone (mode {mode:o}); anyone could \
                     change who may connect: chmod o-w {path}"
                )),
                "{mode:o}"
            );
        }
    }

    /// A path is shown escaped when it holds a control or format character (a bidi override,
    /// say), so a warning cannot be made to read as something else; a plain one as it is
    /// (review of PR 481).
    #[test]
    fn a_path_with_a_control_or_format_character_is_shown_escaped() {
        let f = Temp::new("key\u{202e}txt.\u{1b}[0m", 0o644);
        let path = f.path();
        let shown = format!("{path:?}");
        for warning in [
            key_file_warning(path),
            secret_file_warning(path, "chain file", "it can hold passwords"),
            require_private_key(path).err(),
        ] {
            let warning = warning.expect("a warning");
            assert!(warning.contains(&shown), "{warning}");
            assert!(!warning.contains(['\u{202e}', '\u{1b}']), "{warning:?}");
        }
    }

    /// The client's `--identity` key is ours, not Go's: loose permissions are an error.
    #[test]
    fn a_client_key_open_to_group_or_others_is_refused() {
        let ok = Temp::new("id_ed25519", 0o600);
        assert_eq!(require_private_key(ok.path()), Ok(()));
        let loose = Temp::new("id_ed25519", 0o644);
        let path = loose.path();
        assert_eq!(
            require_private_key(path),
            Err(format!(
                "client key {path} is accessible by group or others (mode 644); restrict it: chmod 600 {path}"
            ))
        );
        assert_eq!(
            require_private_key("/nonexistent/key"),
            Ok(()),
            "the read reports a missing file"
        );
    }

    /// Files the code creates are private from the first byte, with no window between
    /// creating and restricting them.
    #[test]
    fn private_files_are_created_with_mode_0600() {
        let dir = std::env::temp_dir().join(format!("chisel-fsperm-create-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("file");
        let _ = std::fs::remove_file(&path);
        {
            use std::io::Write;
            let mut file = private_options()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(b"x").unwrap();
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
