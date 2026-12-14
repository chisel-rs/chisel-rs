//! The control socket on Unix (decision 0011 §8): mode 0600 in a directory the user owns, and
//! each peer's uid checked against the socket's owner.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{Client, session};

/// The listening control socket; the file is removed when this is dropped.
pub struct Control {
    listener: tokio::net::UnixListener,
    path: PathBuf,
}

impl Control {
    /// Binds the socket at `path`, mode 0600, in a directory the user owns. A stale socket
    /// that nobody answers on is replaced; a live one is an error.
    pub fn bind(path: &str) -> Result<Control, String> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fail = |e: &dyn std::fmt::Display| format!("control socket {path}: {e}");
        let path = PathBuf::from(path);
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return Err(fail(&"in use by another process"));
            }
            std::fs::remove_file(&path).map_err(|e| fail(&e))?;
        }
        let listener = tokio::net::UnixListener::bind(&path).map_err(|e| fail(&e))?;
        let control = Control { listener, path };
        let path = &control.path;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| fail(&e))?;
        let me = std::fs::metadata(path).map_err(|e| fail(&e))?.uid();
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let owner = std::fs::metadata(dir).map_err(|e| fail(&e))?.uid();
        if owner != me {
            return Err(fail(&"its directory must belong to this user"));
        }
        Ok(control)
    }

    /// Serves the mapping operations until the task is dropped. Only peers running as this
    /// user (the socket file's owner) are answered.
    pub async fn serve(self, client: Arc<Client>) {
        self.serve_with(move |conn| session(conn, Arc::clone(&client)))
            .await
    }

    /// Serves connections with `handle` until the task is dropped. Only peers running as this
    /// user (the socket file's owner) are handed over.
    pub async fn serve_with<F, Fut>(self, handle: F)
    where
        F: Fn(tokio::net::UnixStream) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(me) = std::fs::metadata(&self.path).map(|m| m.uid()) else {
            return;
        };
        loop {
            let Ok((conn, _)) = self.listener.accept().await else {
                continue;
            };
            if conn.peer_cred().map(|c| c.uid()).ok() != Some(me) {
                continue;
            }
            tokio::spawn(handle(conn));
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Connects to the socket at `path` only if this user serves it: its directory belongs to this
/// user and no other user can write to it (so nobody else could have put a socket there: not
/// everyone, nor a group other than the user's own, as a umask of 002 leaves it), and the
/// process that answers runs as this user. Nothing is sent on a refused socket.
pub(crate) fn connect_owned(path: &str) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::fs::MetadataExt;
    let pair = std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
    let (me, my_group) = peer(&pair.0)?;
    let dir = match Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let meta = std::fs::metadata(dir).map_err(|e| format!("its directory: {e}"))?;
    if meta.uid() != me {
        return Err("its directory belongs to another user".into());
    }
    let by_group = meta.mode() & 0o020 != 0 && meta.gid() != my_group;
    if meta.mode() & 0o002 != 0 || by_group {
        return Err("its directory can be written by other users".into());
    }
    let stream = std::os::unix::net::UnixStream::connect(path).map_err(|e| e.to_string())?;
    match peer(&stream)?.0 {
        uid if uid == me => Ok(stream),
        uid => Err(format!("it is served by another user (uid {uid})")),
    }
}

/// The uid and gid of the process at the other end of `stream`, through tokio's safe
/// `peer_cred`.
fn peer(stream: &std::os::unix::net::UnixStream) -> Result<(u32, u32), String> {
    let fail = |e: std::io::Error| format!("who serves it: {e}");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(fail)?;
    let _context = runtime.enter();
    // The clone shares the stream's non-blocking flag, which tokio needs: set back after.
    let clone = stream.try_clone().map_err(fail)?;
    clone.set_nonblocking(true).map_err(fail)?;
    let cred = tokio::net::UnixStream::from_std(clone)
        .and_then(|s| s.peer_cred())
        .map(|c| (c.uid(), c.gid()));
    stream.set_nonblocking(false).map_err(fail)?;
    cred.map_err(fail)
}
