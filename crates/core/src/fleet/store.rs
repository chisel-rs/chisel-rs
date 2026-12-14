//! The generation store of a node's pushed config (decision 0015 §8): each applied bundle is a
//! generation directory, `current` names the one in force, and every step that changes what a
//! restart loads is one `rename(2)`. Pure files: a server node and a client node keep it alike
//! (decision 0017).

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde_json::{Map, Value, json};

/// The confirmed generations kept, the one in force included (0015 §8's `K`).
pub const KEEP: usize = 5;

/// A node's generation store, in its own directory.
#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
    state: State,
}

/// What `current` says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The generation in force; 0: none, the node's own files alone.
    pub current: u64,
    /// The highest generation ever swapped in, rolled back or not: a bundle must be newer.
    pub high: u64,
    /// The generation in force waits for a confirm, and rolls back to `prev` without one.
    pub unconfirmed: Option<Unconfirmed>,
}

/// An apply's confirm window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unconfirmed {
    pub prev: u64,
    pub until: Timestamp,
    /// The identity whose session may confirm.
    pub by: String,
}

/// One generation: the pushed config it put in force, and how it came to be.
#[derive(Debug, Clone, PartialEq)]
pub struct Generation {
    pub seq: u64,
    /// The bundle's hash, or a rollback's own digest: the next bundle's `prev`.
    pub hash: String,
    pub kind: Kind,
    /// The identity that applied it.
    pub by: String,
    pub signers: Vec<String>,
    pub applied: Timestamp,
    /// The pushed config in force, in a bundle's shape.
    pub config: Map<String, Value>,
    /// The signed bundle document; `None` for a rollback.
    pub bundle: Option<String>,
}

/// How a generation came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Apply,
    Rollback,
}

/// An unconfirmed generation undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolledBack {
    pub from: u64,
    pub to: u64,
}

/// The release a node accepted last (decision 0021 §4), kept beside its generations: a newer
/// release must be above it, and an unchanged node proves the leaf it names. A rollback leaves
/// it, as it leaves `high`; `generation` says whether its view is still the one in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub fleet: String,
    pub release: u64,
    /// The release's Merkle root, and the node's leaf in it.
    pub root: String,
    pub leaf: String,
    /// The hash of the node's view in it, and the generation that view was put in force as:
    /// the record speaks for the node's config only while that generation is current.
    pub view: String,
    pub generation: u64,
}

/// A verified bundle held for the local operator (`apply: "local-approval"`, 0015 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub seq: u64,
    pub hash: String,
    /// The identity that sent it.
    pub by: String,
    pub bundle: String,
    pub confirm_secs: u64,
    /// The fleet of the pull it came from, if a pull brought it: its accept keeps the pull's
    /// rules (no confirm window, and the release must be for that fleet). None for a push.
    pub pull_fleet: Option<String>,
}

impl Store {
    /// Open the store in `dir`, making it if need be, and bring it to a consistent state: what
    /// a step cut short left behind is removed, and a generation still waiting for its confirm
    /// is rolled back (0015 §8: a window that has expired), which the answer reports.
    pub fn open(dir: impl AsRef<Path>) -> Result<(Store, Option<RolledBack>), String> {
        let dir = dir.as_ref().to_owned();
        let failed = |e: std::io::Error| format!("generation store {}: {e}", dir.display());
        private_dir().create(&dir).map_err(failed)?;
        check_private(&dir)?;
        for entry in std::fs::read_dir(&dir).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && name.ends_with(TMP) {
                remove(&entry.path()).map_err(failed)?;
            }
        }
        let state = match std::fs::read(dir.join(CURRENT)) {
            Ok(bytes) => State::parse(&bytes).map_err(|e| {
                format!(
                    "generation store {}: {CURRENT} does not parse: {e}",
                    dir.display()
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(failed(e)),
        };
        let mut store = Store { dir, state };
        let rolled_back = match store.state.unconfirmed {
            Some(_) => Some(store.roll_back()?),
            None => None,
        };
        // Built and never named, or undone by a rollback cut short.
        for seq in store.listed()? {
            if seq > store.state.current {
                store.discard(seq)?;
            }
        }
        Ok((store, rolled_back))
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Generation `seq`, if the store keeps it; never for 0. A kept generation's directory
    /// without its file is an error.
    pub fn get(&self, seq: u64) -> Result<Option<Generation>, String> {
        if seq == 0 || !self.path(seq).exists() {
            return Ok(None);
        }
        match std::fs::read(self.path(seq).join(GENERATION)) {
            Ok(bytes) => Generation::parse(&bytes)
                .map(Some)
                .map_err(|e| format!("generation {seq} does not parse: {e}")),
            Err(e) => Err(format!("generation {seq}: {}", self.failed(e))),
        }
    }

    /// The generation in force; `None` at 0. One that `current` names and the store does not
    /// have is an error, never no generation.
    pub fn current(&self) -> Result<Option<Generation>, String> {
        let seq = self.state.current;
        match self.get(seq)? {
            None if seq != 0 => Err(format!("generation {seq}, in force, is missing")),
            current => Ok(current),
        }
    }

    /// The generations kept, oldest first.
    pub fn generations(&self) -> Result<Vec<u64>, String> {
        let current = self.state.current;
        Ok(self
            .listed()?
            .into_iter()
            .filter(|seq| *seq <= current)
            .collect())
    }

    /// The generation a rollback returns to: the newest kept before the one in force, or 0 when
    /// none is; `None` at 0, where there is nothing to roll back.
    pub fn previous(&self) -> Result<Option<u64>, String> {
        let current = self.state.current;
        if current == 0 {
            return Ok(None);
        }
        let before = self.generations()?.into_iter().filter(|seq| *seq < current);
        Ok(Some(before.max().unwrap_or(0)))
    }

    /// 0015 §8 step 3: write `generation` as a directory of its own. Until [`Store::swap`]
    /// names it, a restart neither loads nor keeps it.
    pub fn build(&self, generation: &Generation) -> Result<(), String> {
        let seq = generation.seq;
        self.check_newer(seq)?;
        let failed = |e| self.failed(e);
        let tmp = self.dir.join(format!(".{}{TMP}", name(seq)));
        remove(&tmp).map_err(failed)?;
        private_dir().create(&tmp).map_err(failed)?;
        write_synced(&tmp.join(GENERATION), &generation.to_json()).map_err(failed)?;
        // The file's entry in its directory is on disk before the directory is named.
        sync_dir(&tmp).map_err(failed)?;
        let path = self.path(seq);
        remove(&path).map_err(failed)?;
        std::fs::rename(&tmp, &path).map_err(failed)?;
        sync_dir(&self.dir).map_err(failed)
    }

    /// 0015 §8 step 4, on disk: put the built generation `seq` in force, unconfirmed until
    /// `until`, for `by` to confirm.
    pub fn swap(&mut self, seq: u64, until: Timestamp, by: &str) -> Result<(), String> {
        self.check_newer(seq)?;
        if self.state.unconfirmed.is_some() {
            return Err("an apply is waiting for its confirm".into());
        }
        if !self.path(seq).join(GENERATION).is_file() {
            return Err(format!("generation {seq} is not built"));
        }
        self.write_state(State {
            current: seq,
            high: seq,
            unconfirmed: Some(Unconfirmed {
                prev: self.state.current,
                until,
                by: by.to_owned(),
            }),
        })
    }

    /// Keep the unconfirmed generation, and forget all but the last [`KEEP`]. Answers it.
    pub fn confirm(&mut self) -> Result<u64, String> {
        self.unconfirmed()?;
        self.write_state(State {
            unconfirmed: None,
            ..self.state.clone()
        })?;
        let kept = self.generations()?;
        for seq in kept.iter().take(kept.len().saturating_sub(KEEP)) {
            self.discard(*seq)?;
        }
        Ok(self.state.current)
    }

    /// [`Store::confirm`], if the window is still open at `now`.
    pub fn confirm_within(&mut self, now: Timestamp) -> Result<u64, String> {
        let until = self.unconfirmed()?.until;
        if now > until {
            return Err(format!("the confirm window closed at {until}"));
        }
        self.confirm()
    }

    /// Undo the unconfirmed generation: the previous one is in force again, and the undone
    /// one is forgotten.
    pub fn roll_back(&mut self) -> Result<RolledBack, String> {
        let prev = self.unconfirmed()?.prev;
        let from = self.state.current;
        self.write_state(State {
            current: prev,
            high: self.state.high,
            unconfirmed: None,
        })?;
        self.discard(from)?;
        Ok(RolledBack { from, to: prev })
    }

    /// Hold `pending` for the local operator, replacing what was held.
    pub fn hold(&self, pending: &Pending) -> Result<(), String> {
        self.write(PENDING, &pending.to_json())
    }

    /// What is held for the local operator.
    pub fn pending(&self) -> Result<Option<Pending>, String> {
        match std::fs::read(self.dir.join(PENDING)) {
            Ok(bytes) => Pending::parse(&bytes)
                .map(Some)
                .map_err(|e| format!("the held bundle does not parse: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(self.failed(e)),
        }
    }

    /// The release accepted last; `None` before any. A record that does not parse is an error.
    pub fn release(&self) -> Result<Option<Release>, String> {
        match std::fs::read(self.dir.join(RELEASE)) {
            Ok(bytes) => Release::parse(&bytes)
                .map(Some)
                .map_err(|e| format!("the accepted release does not parse: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(self.failed(e)),
        }
    }

    /// Record `release` as the one accepted last.
    pub fn set_release(&self, release: &Release) -> Result<(), String> {
        self.write(RELEASE, &release.to_json())
    }

    /// Put back what [`Store::release`] answered before: a record, or none.
    pub fn restore_release(&self, release: Option<&Release>) -> Result<(), String> {
        match release {
            Some(release) => self.set_release(release),
            None => remove(&self.dir.join(RELEASE)).map_err(|e| self.failed(e)),
        }
    }

    /// Forget what is held.
    pub fn forget_pending(&self) -> Result<(), String> {
        remove(&self.dir.join(PENDING)).map_err(|e| self.failed(e))
    }

    fn unconfirmed(&self) -> Result<&Unconfirmed, String> {
        self.state
            .unconfirmed
            .as_ref()
            .ok_or_else(|| "nothing waits for a confirm".to_owned())
    }

    fn check_newer(&self, seq: u64) -> Result<(), String> {
        if seq <= self.state.high {
            return Err(format!(
                "generation {seq} is not newer than {}",
                self.state.high
            ));
        }
        Ok(())
    }

    /// Replace `current` with `state` in one rename: the commit point of every step.
    fn write_state(&mut self, state: State) -> Result<(), String> {
        self.write(CURRENT, &state.to_json())?;
        self.state = state;
        Ok(())
    }

    /// Replace the file `name` with `value`, through a temporary file and a rename.
    fn write(&self, name: &str, value: &Value) -> Result<(), String> {
        let failed = |e| self.failed(e);
        let tmp = self.dir.join(format!(".{name}{TMP}"));
        write_synced(&tmp, value).map_err(failed)?;
        std::fs::rename(&tmp, self.dir.join(name)).map_err(failed)?;
        sync_dir(&self.dir).map_err(failed)
    }

    /// Every generation directory, oldest first.
    fn listed(&self) -> Result<Vec<u64>, String> {
        let mut seqs = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| self.failed(e))? {
            let entry = entry.map_err(|e| self.failed(e))?;
            let name = entry.file_name();
            if let Some(seq) = name.to_str().and_then(|n| n.strip_prefix("gen-")) {
                seqs.extend(seq.parse::<u64>().ok());
            }
        }
        seqs.sort_unstable();
        Ok(seqs)
    }

    /// Forget generation `seq`: renamed out of the store's names first, so a crash while it is
    /// removed leaves only what [`Store::open`] removes.
    fn discard(&self, seq: u64) -> Result<(), String> {
        let failed = |e| self.failed(e);
        let path = self.path(seq);
        if !path.exists() {
            return Ok(());
        }
        let old = self.dir.join(format!(".{}.old{TMP}", name(seq)));
        remove(&old).map_err(failed)?;
        std::fs::rename(&path, &old).map_err(failed)?;
        sync_dir(&self.dir).map_err(failed)?;
        remove(&old).map_err(failed)
    }

    fn path(&self, seq: u64) -> PathBuf {
        self.dir.join(name(seq))
    }

    fn failed(&self, e: std::io::Error) -> String {
        format!("generation store {}: {e}", self.dir.display())
    }
}

const CURRENT: &str = "current";
const PENDING: &str = "pending.json";
const RELEASE: &str = "release.json";
const GENERATION: &str = "generation.json";
/// The suffix of what a step writes before its rename; an open removes what it finds.
const TMP: &str = ".tmp";

fn name(seq: u64) -> String {
    format!("gen-{seq}")
}

/// A directory private to its owner (`0700`), and its missing parents.
fn private_dir() -> std::fs::DirBuilder {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

/// Refuse a store directory anyone but its owner can write, or that this user does not own:
/// whoever can write it can put config in force. A `0700` [`private_dir`] does not change a
/// directory that already exists.
fn check_private(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let refuse = |why: &str| format!("generation store {}: {why}", dir.display());
        let meta = std::fs::metadata(dir).map_err(|e| refuse(&e.to_string()))?;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(refuse("is writable by its group or others; chmod 700 it"));
        }
        // A file made here is this user's: the directory must be too.
        let probe = dir.join(format!(".owner{TMP}"));
        let mine = crate::fsperm::private_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&probe)
            .and_then(|file| file.metadata())
            .map_err(|e| refuse(&e.to_string()))?
            .uid();
        let _ = std::fs::remove_file(&probe);
        if meta.uid() != mine {
            return Err(refuse("is not owned by the user the node runs as"));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Write `value` to a new private file at `path`, on disk before this returns.
fn write_synced(path: &Path, value: &Value) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = crate::fsperm::private_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(value.to_string().as_bytes())?;
    file.sync_all()
}

/// Make a rename in `dir` durable: on Unix, sync the directory.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Remove the file or directory at `path`; one that is not there is not an error.
fn remove(path: &Path) -> std::io::Result<()> {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) => Err(e),
    };
    match removed {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Reading the store's JSON files back.
fn object(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    match serde_json::from_slice(bytes).map_err(|e| e.to_string())? {
        Value::Object(object) => Ok(object),
        _ => Err("not a JSON object".into()),
    }
}

fn number(object: &Map<String, Value>, field: &str) -> Result<u64, String> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("no number \"{field}\""))
}

fn text(object: &Map<String, Value>, field: &str) -> Result<String, String> {
    object
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("no string \"{field}\""))
}

fn time(object: &Map<String, Value>, field: &str) -> Result<Timestamp, String> {
    text(object, field)?
        .parse()
        .map_err(|e| format!("\"{field}\": {e}"))
}

impl State {
    fn to_json(&self) -> Value {
        let unconfirmed = self
            .unconfirmed
            .as_ref()
            .map(|u| json!({"prev": u.prev, "until": u.until.to_string(), "by": u.by}));
        json!({"current": self.current, "high": self.high, "unconfirmed": unconfirmed})
    }

    fn parse(bytes: &[u8]) -> Result<State, String> {
        let object = object(bytes)?;
        let unconfirmed = match object.get("unconfirmed") {
            None | Some(Value::Null) => None,
            Some(Value::Object(u)) => Some(Unconfirmed {
                prev: number(u, "prev")?,
                until: time(u, "until")?,
                by: text(u, "by")?,
            }),
            Some(_) => return Err("\"unconfirmed\" is not an object".into()),
        };
        Ok(State {
            current: number(&object, "current")?,
            high: number(&object, "high")?,
            unconfirmed,
        })
    }
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Apply => "apply",
            Kind::Rollback => "rollback",
        }
    }
}

impl Generation {
    fn to_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "hash": self.hash,
            "kind": self.kind.as_str(),
            "by": self.by,
            "signers": self.signers,
            "applied": self.applied.to_string(),
            "config": self.config,
            "bundle": self.bundle,
        })
    }

    fn parse(bytes: &[u8]) -> Result<Generation, String> {
        let object = object(bytes)?;
        let kind = match text(&object, "kind")?.as_str() {
            "apply" => Kind::Apply,
            "rollback" => Kind::Rollback,
            other => return Err(format!("unknown kind {other:?}")),
        };
        let signers = object.get("signers").and_then(Value::as_array);
        let signers = signers.into_iter().flatten();
        Ok(Generation {
            seq: number(&object, "seq")?,
            hash: text(&object, "hash")?,
            kind,
            by: text(&object, "by")?,
            signers: signers
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            applied: time(&object, "applied")?,
            config: match object.get("config") {
                Some(Value::Object(config)) => config.clone(),
                _ => return Err("\"config\" is not an object".into()),
            },
            bundle: object
                .get("bundle")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

impl Release {
    fn to_json(&self) -> Value {
        json!({
            "fleet": self.fleet,
            "release": self.release,
            "root": self.root,
            "leaf": self.leaf,
            "view": self.view,
            "generation": self.generation,
        })
    }

    fn parse(bytes: &[u8]) -> Result<Release, String> {
        let object = object(bytes)?;
        Ok(Release {
            fleet: text(&object, "fleet")?,
            release: number(&object, "release")?,
            root: text(&object, "root")?,
            leaf: text(&object, "leaf")?,
            view: text(&object, "view")?,
            generation: number(&object, "generation")?,
        })
    }
}

impl Pending {
    fn to_json(&self) -> Value {
        let mut held = json!({
            "seq": self.seq,
            "hash": self.hash,
            "by": self.by,
            "bundle": self.bundle,
            "confirm_secs": self.confirm_secs,
        });
        if let Some(fleet) = &self.pull_fleet {
            held["pull_fleet"] = fleet.as_str().into();
        }
        held
    }

    fn parse(bytes: &[u8]) -> Result<Pending, String> {
        let object = object(bytes)?;
        Ok(Pending {
            seq: number(&object, "seq")?,
            hash: text(&object, "hash")?,
            by: text(&object, "by")?,
            bundle: text(&object, "bundle")?,
            confirm_secs: number(&object, "confirm_secs")?,
            // A file written before pulls were held has no such key: it was a push.
            pull_fleet: match object.get("pull_fleet") {
                None => None,
                Some(_) => Some(text(&object, "pull_fleet")?),
            },
        })
    }
}

#[cfg(test)]
mod tests;
