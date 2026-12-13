//! Watching a file for changes: the one watcher of every file that reloads live (the server's
//! management files, the client's key and TLS material, the admin's fleet file and model).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Events closer together than this are collapsed into one reload (`users.go:126`).
pub const DEBOUNCE: Duration = Duration::from_millis(100);

/// What identifies a file's current content: its resolved path (a retargeted symlink changes
/// it), inode, size and modification time.
pub type FileStamp = (PathBuf, u64, u64, Option<SystemTime>);

/// The file's [`FileStamp`] now; `None` when it cannot be read.
pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let real = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&real).ok()?;
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let inode = 0;
    Some((real, inode, meta.len(), meta.modified().ok()))
}

/// Call `reload` whenever the file at `path` changes, until the future is dropped.
///
/// Go watches the parent directory with fsnotify and reconciles the resolved symlink
/// every second (`users.go:111-198`). Polling the resolved path's identity every
/// [`DEBOUNCE`] sees the same changes (in-place writes, rename-over, symlink swaps)
/// with no platform watcher, and a reload follows once the file has stopped changing.
///
/// The baseline is read here, when the watcher is made, not on the task's first poll: the
/// server makes it before logging `Listening`, so a change made after that is never taken
/// for the baseline (crs-ocy4).
pub fn watch_file(
    path: impl Into<PathBuf>,
    reload: impl Fn() + Send + 'static,
) -> impl Future<Output = ()> + Send + 'static {
    let path = path.into();
    let seen = file_stamp(&path);
    watch_file_since(path, seen, reload)
}

/// [`watch_file`] from a baseline taken earlier, such as when the file was read, so that a
/// change made in between is reloaded too.
pub fn watch_file_since(
    path: impl Into<PathBuf>,
    baseline: Option<FileStamp>,
    reload: impl Fn() + Send + 'static,
) -> impl Future<Output = ()> + Send + 'static {
    let path = path.into();
    watch_since(DEBOUNCE, move || file_stamp(&path), baseline, reload)
}

/// Call `reload` whenever `stamp` changes from `baseline`, looking every `every`, once it has
/// stopped changing for one look: the poll behind [`watch_file`].
pub fn watch_since<S: PartialEq + Send + 'static>(
    every: Duration,
    stamp: impl Fn() -> S + Send + 'static,
    baseline: S,
    reload: impl Fn() + Send + 'static,
) -> impl Future<Output = ()> + Send + 'static {
    watch_since_async(
        every,
        move || std::future::ready(stamp()),
        baseline,
        move || {
            reload();
            std::future::ready(())
        },
        |()| {},
    )
}

/// [`watch_since`] for a stamp and a reload that are futures, such as work moved off the
/// runtime with `spawn_blocking`: `then` gets each reload's result.
pub fn watch_since_async<S, T, Stamp, Reload>(
    every: Duration,
    mut stamp: impl FnMut() -> Stamp + Send + 'static,
    baseline: S,
    mut reload: impl FnMut() -> Reload + Send + 'static,
    mut then: impl FnMut(T) + Send + 'static,
) -> impl Future<Output = ()> + Send + 'static
where
    S: PartialEq + Send + 'static,
    Stamp: Future<Output = S> + Send,
    Reload: Future<Output = T> + Send,
{
    let mut seen = baseline;
    async move {
        let mut pending = false;
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = stamp().await;
            if now != seen {
                seen = now;
                pending = true;
            } else if std::mem::take(&mut pending) {
                then(reload().await);
            }
        }
    }
}
