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

    /// Serves connections until the task is dropped. Only peers running as this user (the
    /// socket file's owner) are answered.
    pub async fn serve(self, client: Arc<Client>) {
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
            tokio::spawn(session(conn, Arc::clone(&client)));
        }
    }
}

impl Control {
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
