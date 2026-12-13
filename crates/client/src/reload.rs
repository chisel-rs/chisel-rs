//! Key and TLS material that is read again when its files change (crs-3j2z): the client only
//! uses it to connect, so it is checked at the start of each connection attempt. A new
//! attempt, a reconnect included, uses what the files hold then; one that does not load is
//! logged and the previous material stays.

use std::path::Path;
use std::sync::{Arc, Mutex};

use chisel_core::log::Logger;
use chisel_core::watch::{FileStamp, file_stamp};

use crate::log::info;

/// A file's content stamp, `None` when it cannot be read.
type Stamp = Option<FileStamp>;

fn stamp(path: &str) -> Stamp {
    file_stamp(Path::new(path))
}

type Loader<T> = Box<dyn Fn() -> Result<Arc<T>, String> + Send + Sync>;

/// A value built from files, built again when they change.
pub(crate) struct Reloaded<T> {
    what: &'static str,
    files: Vec<String>,
    load: Loader<T>,
    state: Mutex<(Arc<T>, Vec<Stamp>)>,
    log: Logger,
}

impl<T> Reloaded<T> {
    /// Build `what` from `files` with `load`; `Err` is the fatal start-up message.
    pub fn new(
        what: &'static str,
        files: Vec<String>,
        log: Logger,
        load: impl Fn() -> Result<Arc<T>, String> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let stamps = files.iter().map(|f| stamp(f)).collect();
        let value = load()?;
        Ok(Reloaded {
            what,
            files,
            load: Box::new(load),
            state: Mutex::new((value, stamps)),
            log,
        })
    }

    /// A value with no file behind it, which never changes.
    pub fn fixed(what: &'static str, value: Arc<T>, log: Logger) -> Self {
        Reloaded {
            what,
            files: Vec::new(),
            load: Box::new(|| Err("no file".into())),
            state: Mutex::new((value, Vec::new())),
            log,
        }
    }

    /// The value for the next connection attempt: built again first if a file changed since
    /// the last time. A file that does not load is logged once per change, and the previous
    /// value stays.
    pub fn current(&self) -> Arc<T> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now: Vec<Stamp> = self.files.iter().map(|f| stamp(f)).collect();
        if now != state.1 {
            match (self.load)() {
                Ok(value) => {
                    info!(self.log, "Reloaded the client {}", self.what);
                    state.0 = value;
                }
                Err(e) => info!(self.log, "Failed to reload the client {}: {e}", self.what),
            }
            state.1 = now;
        }
        state.0.clone()
    }
}

impl<T> std::fmt::Debug for Reloaded<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reloaded")
            .field("what", &self.what)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_core::log::LogSink;

    fn recording() -> (Logger, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let to = lines.clone();
        let sink = LogSink::new(move |r| to.lock().unwrap().push(r.line()));
        (Logger::new("client", false, Some(sink)), lines)
    }

    /// The file's text, as the loader reads it: `bad` does not load.
    fn text_of(path: &str) -> impl Fn() -> Result<Arc<String>, String> + Send + Sync + use<> {
        let path = path.to_owned();
        move || {
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            match text.as_str() {
                "bad file" => Err("it is bad".into()),
                _ => Ok(Arc::new(text)),
            }
        }
    }

    /// crs-3j2z: a changed file is read again by the next call, an unchanged one is not.
    #[test]
    fn a_changed_file_is_read_again_by_the_next_call() {
        let file = chisel_test_keys::TempFile::new("material", "one");
        let (log, lines) = recording();
        let live = Reloaded::new(
            "material",
            vec![file.path().into()],
            log,
            text_of(file.path()),
        )
        .unwrap();
        assert_eq!(*live.current(), "one");
        assert!(lines.lock().unwrap().is_empty(), "nothing changed");
        std::fs::write(file.path(), "second").unwrap();
        assert_eq!(*live.current(), "second");
        assert_eq!(lines.lock().unwrap().len(), 1, "the reload is logged");
    }

    /// crs-3j2z: a file that does not load keeps the previous value and is logged once per
    /// change, not on every attempt.
    #[test]
    fn a_bad_file_keeps_the_previous_value_and_is_logged_once() {
        let file = chisel_test_keys::TempFile::new("material", "one");
        let (log, lines) = recording();
        let live = Reloaded::new(
            "material",
            vec![file.path().into()],
            log,
            text_of(file.path()),
        )
        .unwrap();
        std::fs::write(file.path(), "bad file").unwrap();
        assert_eq!(*live.current(), "one");
        assert_eq!(*live.current(), "one");
        let said = lines.lock().unwrap().clone();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("Failed to reload the client material: it is bad"));
    }

    /// crs-3j2z: a bad file at start is the caller's error, not a value.
    #[test]
    fn a_bad_file_at_start_is_an_error() {
        let file = chisel_test_keys::TempFile::new("material", "bad file");
        let (log, _) = recording();
        let started = Reloaded::new(
            "material",
            vec![file.path().into()],
            log,
            text_of(file.path()),
        );
        assert_eq!(started.err().as_deref(), Some("it is bad"));
    }
}
