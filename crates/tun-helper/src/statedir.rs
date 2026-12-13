//! The directory of the helper's NAT state file, opened once and checked: owned by the helper's
//! effective uid and writable by no one else. Every later open, write, rename and removal of the
//! file goes through that directory's descriptor (`openat`, `renameat`, `unlinkat`), so swapping
//! the directory or a component of its path afterwards changes nothing, and the file itself is
//! never followed through a link, never a FIFO or a device, and never read past [`MAX_STATE`].

use std::ffi::{CStr, CString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The most a state file may hold: a line per switched interface is far less.
pub const MAX_STATE: u64 = 64 * 1024;

/// The state file's directory, checked, and the file's name in it.
#[derive(Debug)]
pub struct StateDir {
    dir: File,
    path: PathBuf,
    name: CString,
    fresh: CString,
}

fn invalid(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// Whether `result` failed only because there was nothing there.
fn absent<T>(result: &io::Result<T>) -> bool {
    matches!(result, Err(e) if e.kind() == io::ErrorKind::NotFound)
}

impl StateDir {
    /// Open the directory of the state file `path`, creating it (0700) when `create`; `None` when
    /// it is not there and not to be created. A directory that is a link, is not owned by this
    /// effective uid, or that its group or others can write, is refused.
    pub fn open(path: &Path, create: bool) -> io::Result<Option<StateDir>> {
        let name = path
            .file_name()
            .ok_or_else(|| invalid(format!("{}: not a file name", path.display())))?;
        let dir_path = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(dir_path)
        };
        let dir = match open() {
            opened if absent(&opened) && create => {
                DirBuilder::new().mode(0o700).create(dir_path)?;
                open()?
            }
            opened if absent(&opened) => return Ok(None),
            opened => opened?,
        };
        let meta = dir.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is owned by uid {}, not by the helper's ({euid}): its owner could swap \
                     the state file",
                    dir_path.display(),
                    meta.uid()
                ),
            ));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is writable by others: the state file could be swapped under the helper",
                    dir_path.display()
                ),
            ));
        }
        let cname = |n: &[u8]| CString::new(n).map_err(|_| invalid("a NUL in the name".into()));
        let mut fresh = name.as_bytes().to_vec();
        fresh.extend_from_slice(b".new");
        Ok(Some(StateDir {
            dir,
            path: path.to_path_buf(),
            name: cname(name.as_bytes())?,
            fresh: cname(&fresh)?,
        }))
    }

    /// `name` opened in the directory with `flags` (never through a link), created with `mode`.
    fn open_at(&self, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the directory descriptor is open for as long as `self`, `name` is a
        // NUL-terminated string, and the mode is passed as the variadic argument openat reads
        // when O_CREAT is set.
        let fd = unsafe { libc::openat(self.dir.as_raw_fd(), name.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by openat and is owned by nothing else.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Remove `name` from the directory, if it is there (a link itself, never what it names).
    fn unlink_at(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: the directory descriptor is open for as long as `self`, and `name` is a
        // NUL-terminated string.
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
        Ok(())
    }

    /// The state file's text; `None` when there is none. Anything but a regular file of at most
    /// [`MAX_STATE`] bytes is refused (`O_NONBLOCK`: a FIFO cannot hang the open).
    pub fn read(&self) -> io::Result<Option<String>> {
        let opened = self.open_at(&self.name, libc::O_RDONLY | libc::O_NONBLOCK, 0);
        if absent(&opened) {
            return Ok(None);
        }
        let file = opened?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(invalid(format!(
                "{} is not a regular file",
                self.path.display()
            )));
        }
        if meta.len() > MAX_STATE {
            return Err(invalid(format!(
                "{} is too large for a state file ({} bytes, at most {MAX_STATE})",
                self.path.display(),
                meta.len()
            )));
        }
        let mut text = String::new();
        file.take(MAX_STATE).read_to_string(&mut text)?;
        Ok(Some(text))
    }

    /// Replace the state file with `text`: a fresh file, created new (0600), synced, renamed over,
    /// and the directory synced.
    pub fn write(&self, text: &str) -> io::Result<()> {
        self.unlink_at(&self.fresh)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        let mut file = self.open_at(&self.fresh, flags, 0o600)?;
        file.write_all(text.as_bytes())?;
        // On disk before it replaces the old one, and the rename on disk after: a power loss
        // leaves the old file or the new one, never an empty one.
        file.sync_all()?;
        let dir = self.dir.as_raw_fd();
        // SAFETY: the directory descriptor is open for as long as `self`, and both names are
        // NUL-terminated strings.
        let rc = unsafe { libc::renameat(dir, self.fresh.as_ptr(), dir, self.name.as_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        self.dir.sync_all()
    }

    /// Remove the state file, if it is there.
    pub fn remove(&self) -> io::Result<()> {
        self.unlink_at(&self.name)
    }
}
