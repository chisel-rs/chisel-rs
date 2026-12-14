//! What the app's integration tests share.

use std::path::{Path, PathBuf};

/// A directory of its own under the system's temporary directory, removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("chisel-app-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The profile file's place in it.
    pub fn file(&self) -> PathBuf {
        self.0.join("profiles.json")
    }

    /// Every file's bytes in it, as text: what a scan for a secret reads.
    pub fn all_text(&self) -> String {
        let mut text = String::new();
        for entry in std::fs::read_dir(&self.0).unwrap() {
            let path = entry.unwrap().path();
            text.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
        }
        text
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
