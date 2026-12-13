//! The server's user index: `--auth` plus `--authfile` (`server.go:60-77`, `users.go`).

use crate::log::{debug, info};
use chisel_core::log::Logger;
use chisel_core::users::{User, parse_auth, parse_authfile};
use chisel_core::watch::watch_file;
use std::sync::RwLock;

/// Who may connect. Empty means authentication is off and everybody may.
/// The authfile's users are swapped in place by [`Users::reload`].
#[derive(Debug)]
pub struct Users {
    /// The live index: authfile users, then the pinned ones.
    current: RwLock<Vec<User>>,
    /// The `--auth` user, which survives reloads (`users.go:75-79`).
    pinned: Vec<User>,
    authfile: Option<String>,
    log: Logger,
    /// Test seam: reload the authfile right after a successful [`Users::authenticate`], to
    /// model a reload landing between authentication and the end of the SSH handshake.
    #[cfg(test)]
    pub(crate) reload_after_authenticate: std::sync::atomic::AtomicBool,
}

impl Default for Users {
    /// Nobody, so everybody may connect; logs to stderr.
    fn default() -> Self {
        Users {
            current: RwLock::default(),
            pinned: Vec::new(),
            authfile: None,
            log: crate::log::stderr(),
            #[cfg(test)]
            reload_after_authenticate: Default::default(),
        }
    }
}

impl Users {
    /// Build the index from the [`pinned_users`] and `--authfile`; `Err` is the fatal
    /// startup message. Pinned users win name clashes with the authfile.
    pub fn load(pinned: Vec<User>, authfile: Option<&str>, log: Logger) -> Result<Users, String> {
        let authfile = authfile.filter(|p| !p.is_empty()).map(str::to_owned);
        let users = Users {
            pinned,
            authfile,
            log,
            ..Users::default()
        };
        if let Some(path) = &users.authfile {
            info!(users.log, "users: Loading configuration file {path}");
        }
        users.reload()?;
        Ok(users)
    }

    /// Re-read the authfile, replacing its users and keeping the pinned `--auth` user.
    /// On error the previous users stay (`users.go:213-247`).
    pub fn reload(&self) -> Result<(), String> {
        let mut users = match &self.authfile {
            Some(path) => read_authfile(path, &self.log)?,
            None => Vec::new(),
        };
        users.retain(|u| !self.pinned.iter().any(|p| p.name == u.name));
        users.extend(self.pinned.iter().cloned());
        *self.write() = users;
        Ok(())
    }

    /// Add `user`, replacing any user of the same name (Go `Users.AddUser`, `users.go:59-61`).
    pub fn upsert(&self, user: User) {
        let mut users = self.write();
        match users.iter_mut().find(|u| u.name == user.name) {
            Some(slot) => *slot = user,
            None => users.push(user),
        }
    }

    /// Remove the user named `name`, pinned or not (Go `Users.Del`, `users.go:52-56`).
    pub fn remove(&self, name: &str) {
        self.write().retain(|u| u.name != name);
    }

    /// Replace every user, the pinned ones included; the last of a name wins (Go
    /// `Users.Reset`, `users.go:65-73`). The next authfile reload restores the pinned users.
    pub fn replace(&self, users: Vec<User>) {
        let mut unique: Vec<User> = Vec::with_capacity(users.len());
        for user in users {
            unique.retain(|u| u.name != user.name);
            unique.push(user);
        }
        *self.write() = unique;
    }

    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// A copy of the user named `name`, if any.
    pub fn get(&self, name: &str) -> Option<User> {
        self.read().iter().find(|u| u.name == name).cloned()
    }

    /// `Some(user)` if the name exists and the password matches (`server.go:196-214`).
    pub fn authenticate(&self, name: &str, pass: &str) -> Option<User> {
        let found = self
            .get(name)
            .filter(|u| constant_time_eq(u.pass.as_bytes(), pass.as_bytes()));
        #[cfg(test)]
        if found.is_some()
            && self
                .reload_after_authenticate
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = self.reload();
        }
        found
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<User>> {
        self.current.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<User>> {
        self.current.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Reload the authfile whenever it changes, until the task is dropped. Returns at once
    /// without `--authfile`.
    pub fn watch(self: std::sync::Arc<Self>) -> impl Future<Output = ()> + Send + 'static {
        let watcher = self.authfile.clone().map(|path| {
            let users = self.clone();
            watch_file(path.clone(), move || match users.reload() {
                Ok(()) => debug!(
                    users.log,
                    "users: Users configuration successfully reloaded from: {path}"
                ),
                Err(e) => info!(
                    users.log,
                    "users: Failed to reload the users configuration: {e}"
                ),
            })
        });
        async move {
            if let Some(watcher) = watcher {
                watcher.await
            }
        }
    }
}

/// A non-empty pattern not anchored with `^…$`, which the loaders warn about.
pub(crate) fn unanchored(pattern: &str) -> bool {
    !pattern.is_empty() && !(pattern.starts_with('^') && pattern.ends_with('$'))
}

/// The `--auth` user, if set: allowed everywhere and pinned across reloads (`server.go:62-70`).
/// `Err` is Go's message for a string without a user.
pub fn pinned_users(auth: Option<&str>) -> Result<Vec<User>, String> {
    let Some(auth) = auth.filter(|a| !a.is_empty()) else {
        return Ok(Vec::new());
    };
    let (name, pass) = parse_auth(auth);
    if name.is_empty() {
        return Err("server: invalid auth string, expected <user>:<pass>".into());
    }
    Ok(vec![User::allow_all(&name, &pass)])
}

/// Read and parse the authfile, logging a notice for each unanchored pattern
/// (`users.go:213-247`).
fn read_authfile(path: &str, log: &Logger) -> Result<Vec<User>, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read auth file: {path}, error: {e}"))?;
    if let Some(warning) = chisel_core::fsperm::world_writable_warning(path, "auth file") {
        info!(log, "users: {warning}");
    }
    let users = parse_authfile(&content).map_err(|e| e.to_string())?;
    for user in &users {
        for pattern in user.addrs.iter().map(|a| a.source()) {
            if unanchored(pattern) {
                info!(
                    log,
                    "users: authfile: pattern {pattern:?} (user {}) is unanchored and \
                     may match unintended addresses; anchor it with ^ and $",
                    user.name
                );
            }
        }
    }
    Ok(users)
}

/// Go's `subtle.ConstantTimeCompare`: no early exit on the first differing byte.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_core::watch::DEBOUNCE;

    /// `--auth` and `--authfile` as the server passes them.
    fn load(auth: Option<&str>, authfile: Option<&str>) -> Result<Users, String> {
        Users::load(pinned_users(auth)?, authfile, crate::log::stderr())
    }

    fn authfile(content: &str) -> (tempdir::Guard, String) {
        let dir = tempdir::Guard::new();
        let path = dir.path().join("users.json");
        std::fs::write(&path, content).unwrap();
        let path = path.to_string_lossy().into_owned();
        (dir, path)
    }

    /// Overwrite the authfile made by [`authfile`].
    fn rewrite(dir: &tempdir::Guard, content: &str) {
        std::fs::write(dir.path().join("users.json"), content).unwrap();
    }

    /// A throwaway directory, removed on drop (no extra dev-dependency).
    mod tempdir {
        use std::path::{Path, PathBuf};
        pub struct Guard(PathBuf);

        impl Guard {
            pub fn new() -> Guard {
                static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let dir =
                    std::env::temp_dir().join(format!("chisel-users-{}-{n}", std::process::id()));
                std::fs::create_dir_all(&dir).unwrap();
                Guard(dir)
            }

            pub fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    /// T-ID-4: an authfile anyone can write is warned about, and still loads (as in Go,
    /// which has no check).
    #[cfg(unix)]
    #[test]
    fn a_world_writable_authfile_is_warned_about() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir::Guard::new();
        let path = dir.path().join("users.json");
        std::fs::write(&path, r#"{"alice:pw": [""]}"#).unwrap();
        let path = path.to_str().unwrap().to_owned();
        let load = |mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let sink = lines.clone();
            let log = Logger::new(
                "server",
                false,
                Some(chisel_core::log::LogSink::new(move |r| {
                    sink.lock().unwrap().push(r.line())
                })),
            );
            Users::load(vec![], Some(&path), log).unwrap();
            lines.lock().unwrap().clone()
        };
        assert!(
            !load(0o600).iter().any(|l| l.contains("authfile")),
            "quiet when private"
        );
        assert!(
            !load(0o644)
                .iter()
                .any(|l| l.contains("writable by everyone"))
        );
        let lines = load(0o666);
        let want = format!(
            "server: users: auth file {path} is writable by everyone (mode 666); anyone could change who may connect: chmod o-w {path}"
        );
        assert!(lines.contains(&want), "{lines:#?}");
    }

    #[test]
    fn no_auth_means_everybody_may_connect() {
        let users = load(None, None).unwrap();
        assert!(users.is_empty());
    }

    #[test]
    fn auth_flag_defines_one_user() {
        let users = load(Some("foo:bar"), None).unwrap();
        assert!(!users.is_empty());
        assert!(users.authenticate("foo", "bar").is_some());
        assert!(users.authenticate("foo", "wrong").is_none());
        assert!(users.authenticate("mallory", "bar").is_none());
        assert!(users.authenticate("", "").is_none());
        assert!(users.get("foo").unwrap().has_access("anything:1"));
    }

    #[test]
    fn auth_string_without_a_colon_is_fatal() {
        let err = load(Some("../bench/userfile"), None).unwrap_err();
        assert_eq!(err, "server: invalid auth string, expected <user>:<pass>");
    }

    #[test]
    fn authfile_users_carry_their_address_patterns() {
        let (_dir, path) = authfile(r#"{"alice:s3cret": ["^db:5432$"], "bob:pw": [""]}"#);
        let users = load(None, Some(&path)).unwrap();
        assert!(
            users
                .authenticate("alice", "s3cret")
                .unwrap()
                .has_access("db:5432")
        );
        assert!(!users.get("alice").unwrap().has_access("db:5433"));
        assert!(users.get("bob").unwrap().has_access("db:5433"));
    }

    #[test]
    fn missing_authfile_is_fatal_with_gos_message() {
        let err = load(None, Some("/nonexistent/users.json")).unwrap_err();
        assert!(
            err.starts_with("Failed to read auth file: /nonexistent/users.json, error: "),
            "{err}"
        );
    }

    #[test]
    fn bad_authfile_contents_use_the_core_error_text() {
        let (_dir, path) = authfile(r#"{"nopass": []}"#);
        assert_eq!(
            load(None, Some(&path)).unwrap_err(),
            "Invalid user:pass string"
        );
        let (_dir, path) = authfile("[");
        assert!(
            load(None, Some(&path))
                .unwrap_err()
                .starts_with("Invalid JSON: ")
        );
    }

    #[test]
    fn auth_flag_wins_a_name_clash_with_the_authfile() {
        let (_dir, path) = authfile(r#"{"foo:other": ["^only:1$"]}"#);
        let users = load(Some("foo:bar"), Some(&path)).unwrap();
        assert!(users.authenticate("foo", "bar").is_some());
        assert!(users.authenticate("foo", "other").is_none());
        assert!(users.get("foo").unwrap().has_access("anything:2"));
    }

    #[test]
    fn reload_picks_up_added_removed_and_changed_users() {
        let (dir, path) = authfile(r#"{"alice:old": [""], "bob:pw": [""]}"#);
        let users = load(None, Some(&path)).unwrap();
        rewrite(&dir, r#"{"alice:new": ["^x:1$"], "carol:pw": [""]}"#);
        users.reload().unwrap();
        assert!(users.authenticate("alice", "new").is_some());
        assert!(users.authenticate("alice", "old").is_none());
        assert!(users.get("bob").is_none());
        assert!(users.get("carol").is_some());
        assert!(!users.get("alice").unwrap().has_access("y:2"));
    }

    #[test]
    fn reload_keeps_the_pinned_auth_user() {
        let (dir, path) = authfile(r#"{"alice:pw": [""]}"#);
        let users = load(Some("pinned:pw"), Some(&path)).unwrap();
        rewrite(&dir, r#"{"bob:pw": [""]}"#);
        users.reload().unwrap();
        assert!(users.get("pinned").is_some());
        assert!(users.get("alice").is_none());
        assert!(users.get("bob").is_some());
    }

    #[test]
    fn upsert_adds_a_user_or_replaces_one_of_the_same_name() {
        let users = load(None, None).unwrap();
        users.upsert(User::allow_all("alice", "a"));
        assert!(users.authenticate("alice", "a").is_some());
        users.upsert(User::allow_all("alice", "b"));
        assert!(users.authenticate("alice", "a").is_none());
        assert!(users.authenticate("alice", "b").is_some());
    }

    #[test]
    fn remove_deletes_any_user_including_the_pinned_one() {
        let users = load(Some("pinned:pw"), None).unwrap();
        users.remove("pinned");
        assert!(users.is_empty());
        users.remove("nobody");
    }

    #[test]
    fn replace_swaps_every_user_and_the_last_of_a_name_wins() {
        // Go's Users.Reset (share/settings/users.go:65-73) drops pinned users too.
        let users = load(Some("pinned:pw"), None).unwrap();
        users.replace(vec![
            User::allow_all("bob", "1"),
            User::allow_all("bob", "2"),
        ]);
        assert!(users.get("pinned").is_none());
        assert!(users.authenticate("bob", "2").is_some());
        assert!(users.authenticate("bob", "1").is_none());
        users.replace(Vec::new());
        assert!(users.is_empty());
    }

    #[test]
    fn reload_drops_users_added_at_run_time_and_restores_the_pinned_one() {
        // Go's loadUserIndex resets to the file plus the pinned users (users.go:238-239).
        let (_dir, path) = authfile(r#"{"alice:pw": [""]}"#);
        let users = load(Some("pinned:pw"), Some(&path)).unwrap();
        users.replace(vec![User::allow_all("runtime", "pw")]);
        users.reload().unwrap();
        assert!(users.get("runtime").is_none());
        assert!(users.get("pinned").is_some());
        assert!(users.get("alice").is_some());
    }

    #[test]
    fn failed_reload_keeps_the_old_users() {
        let (dir, path) = authfile(r#"{"alice:pw": [""]}"#);
        let users = load(None, Some(&path)).unwrap();
        rewrite(&dir, r#"{"trunc"#);
        assert!(users.reload().unwrap_err().starts_with("Invalid JSON: "));
        assert!(users.get("alice").is_some());
    }

    /// The server makes the watcher, spawns it and logs `Listening`; from then on a client may
    /// rewrite the authfile, possibly before the task has first run (a loaded machine). That
    /// change must still be reloaded, so the baseline is taken when the watcher is made, not on
    /// its first poll (crs-ocy4). On a paused clock the debounce ticks pass at once.
    #[tokio::test(start_paused = true)]
    async fn change_made_before_the_watcher_first_runs_is_reloaded() {
        let (dir, path) = authfile(r#"{"alice:pw": [""]}"#);
        let users = std::sync::Arc::new(load(None, Some(&path)).unwrap());
        let watcher = users.clone().watch();
        rewrite(&dir, r#"{"bob:pw": [""], "carol:pw": [""]}"#);
        let task = tokio::spawn(watcher);
        tokio::time::sleep(DEBOUNCE * 5).await;
        task.abort();
        assert!(users.get("bob").is_some(), "the change was never reloaded");
    }
}
