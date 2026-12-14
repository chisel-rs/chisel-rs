//! Drift (decision 0015 §11): what the admin last put in force on each node, against what each
//! node says it has.
//!
//! With drift tracked ([`Fleet::track_drift`], off unless asked for), every push the admin's
//! tool puts in force is recorded in the **drift file** beside the fleet file: the node id it
//! went to, the hash of the bundle, and the hash of the node's own pushable config (its files)
//! as the node gave it then. [`Fleet::drift`] reads each node's `config.get` and shows it
//! **in-sync** (both hashes match), **drifted** (the bundle in force or the node's own config
//! changed behind the admin) or **unknown** (no record, a record for another key, a drift file
//! that does not load, a node that does not answer or answers malformed). A push over a node
//! that is not in sync is refused, unless nothing was ever pushed to it or the admin re-pushes it
//! by name ([`PushOptions::repush`](super::push::PushOptions::repush)); [`Fleet::adopt`] makes the
//! node's config the base instead. The admin never silently overwrites a local change.
//!
//! A node's hashes are its claim: they feed this view and the refusal, and authorise nothing (the
//! node still checks every bundle's signatures and chain itself, 0015 §5). The drift file is
//! untrusted input: it is read boundedly and strictly, a file that does not load makes every
//! node unknown (never in sync) and is never replaced, and it is written whole through a private
//! file renamed over it.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::MAX_TEXT;
use super::limits::Ceiling;
use super::plan::{Change, Current, plan};
use super::push::{Admin, Call, Failure, ask, stranger};
use super::release::Digest;
use super::topology::{Fleet, is_name, is_node_id};
use crate::admin::{Code, Refusal, SCOPES};
use crate::control::safe_text;
use crate::fsperm::replace_private;
use crate::watch::{FileStamp, file_stamp, watch_file_since};

/// What the admin last put in force on one node, or adopted from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Pushed {
    /// The node id (host-key fingerprint) it was pushed to: a record for another key does not
    /// apply to a node the fleet file pins anew.
    pub id: String,
    /// The hash of the bundle in force (the next bundle's `prev`); `None` when nothing was.
    #[serde(with = "digest_or_null")]
    pub bundle: Option<Digest>,
    /// The hash of the node's own pushable config (`config.get`'s `hash`), as the node gave it.
    #[serde(with = "digest")]
    pub local: Digest,
}

/// How a node stands against what the admin last pushed to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "drift", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Drift {
    /// The node has what the admin last pushed or adopted.
    InSync,
    /// It changed behind the admin: `bundle`, the bundle in force; `local`, its own config.
    Drifted { bundle: bool, local: bool },
    /// It cannot be told, and why.
    Unknown { reason: String },
}

/// One node's line of the drift view.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct NodeDrift {
    /// The admin's name for it.
    pub name: String,
    /// Its node id, from the fleet file.
    pub id: String,
    #[serde(flatten)]
    pub drift: Drift,
    /// What the drift file records for it.
    pub pushed: Option<Pushed>,
    /// The bundle hash the node says it has in force, when it gave a well-formed one.
    pub applied: Option<String>,
    /// The hash of its own config the node gives, when it gave a well-formed one.
    pub local: Option<String>,
}

/// What [`Fleet::adopt`] took from the node.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Adopted {
    /// What is now recorded for it.
    pub pushed: Pushed,
    /// The pushed config the node says it has in force (`config.get`'s `fleet`).
    pub config: Claimed,
}

/// A config a node claims to have in force: untrusted input. Adopt checks that a bundle could
/// carry it within the admin's ceiling, but nothing ties it to the bundle hash the node reports
/// (`config.get` does not return the signed bundle), so a tool shows it as a [`diff`](Claimed::diff)
/// against what the admin wants, never takes it as the next config unseen.
#[derive(Debug, Clone, PartialEq)]
pub struct Claimed(Map<String, Value>);

impl Claimed {
    /// What `desired` changes from the claim, path by path (`identities.ops.mappings.max`), in
    /// path order; a path one side leaves out is null there.
    pub fn diff(&self, desired: &Map<String, Value>) -> Vec<Change> {
        let mut changes = Vec::new();
        diff_into(&mut changes, "", &self.0, desired);
        changes
    }

    /// The claim as the node gave it, unverified: for a tool that shows it, not one that signs it.
    pub fn unverified(&self) -> &Map<String, Value> {
        &self.0
    }
}

/// The changes from `from` to `to` under `prefix`, objects compared field by field.
fn diff_into(
    out: &mut Vec<Change>,
    prefix: &str,
    from: &Map<String, Value>,
    to: &Map<String, Value>,
) {
    let keys: std::collections::BTreeSet<&String> = from.keys().chain(to.keys()).collect();
    for key in keys {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match (from.get(key), to.get(key)) {
            (Some(Value::Object(a)), Some(Value::Object(b))) => diff_into(out, &path, a, b),
            (a, b) if a != b => out.push(Change {
                path,
                from: a.cloned().unwrap_or(Value::Null),
                to: b.cloned().unwrap_or(Value::Null),
            }),
            _ => {}
        }
    }
}

/// Why `config`, claimed by a node whose own config is `local`, is not one a bundle could carry
/// within `ceiling`, if it is not: the planner's schema, grammar and ceiling checks, with every
/// scope.
fn unfit(local: &Value, config: &Map<String, Value>, ceiling: &Ceiling) -> Option<String> {
    let fleet = Map::new();
    let current = Current {
        local,
        fleet: &fleet,
        listen: None,
        login: "",
    };
    let scopes: Vec<String> = SCOPES.iter().map(|s| (*s).to_owned()).collect();
    let planned = match plan(&current, config, &scopes, ceiling) {
        Ok(planned) => planned,
        Err(error) => return Some(error),
    };
    let refused: Vec<String> = planned
        .refused
        .iter()
        .filter(|r| matches!(r.code, Code::Invalid | Code::Limit))
        .map(|r| format!("{}: {}", r.path, r.reason))
        .collect();
    (!refused.is_empty()).then(|| refused.join("; "))
}

/// What one node's `config.get` says, read strictly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Observed {
    pub(super) applied: Option<Digest>,
    pub(super) local: Option<Digest>,
}

impl Observed {
    /// The hashes of a `config.get` answer: `applied` must be a sha256 hash or null, `hash` a
    /// sha256 hash.
    fn read(answer: &Value) -> Result<Observed, String> {
        let applied =
            applied_hash(answer).map_err(|what| format!("a malformed config.get: {what}"))?;
        let local = answer
            .get("hash")
            .and_then(Value::as_str)
            .and_then(Digest::parse)
            .ok_or("a malformed config.get: hash is not a sha256 hash")?;
        Ok(Observed {
            applied,
            local: Some(local),
        })
    }
}

/// The bundle hash a `config.get` answer says is in force: a sha256 hash, or none when absent
/// or null; anything else is malformed, and why.
pub(super) fn applied_hash(answer: &Value) -> Result<Option<Digest>, &'static str> {
    match answer.get("applied") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(hash)) => Digest::parse(hash)
            .map(Some)
            .ok_or("applied is not a sha256 hash"),
        Some(_) => Err("applied is not a sha256 hash"),
    }
}

/// How node `id` stands, by its `record` (or why there is none) and what it says it has.
pub(super) fn judge(record: &Result<Option<Pushed>, String>, id: &str, seen: Observed) -> Drift {
    let unknown = |reason: &str| Drift::Unknown {
        reason: reason.to_owned(),
    };
    let pushed = match record {
        Err(error) => return unknown(error),
        Ok(None) => return unknown("no push to this node is recorded"),
        Ok(Some(pushed)) if pushed.id != id => {
            return unknown("the record is for another key: the node was pinned anew");
        }
        Ok(Some(pushed)) => pushed,
    };
    let Some(local) = seen.local else {
        return unknown("the node gave no hash of its own config");
    };
    let bundle = pushed.bundle != seen.applied;
    let local = pushed.local != local;
    if bundle || local {
        Drift::Drifted { bundle, local }
    } else {
        Drift::InSync
    }
}

/// Why a push to a node standing at `drift` would overwrite what the admin has not seen, if it
/// would. Nothing to overwrite when nothing is in force.
pub(super) fn refusal(drift: &Drift, applied: Option<Digest>) -> Option<Refusal> {
    let text = match drift {
        Drift::InSync => return None,
        Drift::Unknown { .. } if applied.is_none() => return None,
        Drift::Unknown { reason } => format!("drift unknown ({reason})"),
        Drift::Drifted { bundle, local } => {
            let what = match (bundle, local) {
                (true, true) => "its bundle and its own config changed",
                (true, false) => "its bundle changed",
                _ => "its own config changed",
            };
            format!("the node drifted since the last push: {what}")
        }
    };
    Some(Refusal::new(
        Code::Conflict,
        format!("{text}: adopt its config or re-push it"),
    ))
}

/// The admin's record of what it last pushed to each node, read again when it changes.
#[derive(Clone)]
pub struct DriftFile {
    path: PathBuf,
    /// The file's stamp when `load` read it: the watcher's baseline.
    loaded: Option<FileStamp>,
    /// The records by node name, or why the file does not load.
    state: Arc<RwLock<Result<BTreeMap<String, Pushed>, String>>>,
    /// One write at a time.
    writing: Arc<Mutex<()>>,
}

/// The drift file's form.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    /// 1.
    format: u32,
    #[serde(deserialize_with = "super::unique_names")]
    nodes: BTreeMap<String, Pushed>,
}

impl DriftFile {
    /// The largest drift file read; a longer one does not load.
    pub const MAX_BYTES: u64 = 1 << 20;

    /// The drift file of the fleet file at `fleet`: `<fleet file>.drift`.
    pub fn beside(fleet: &Path) -> PathBuf {
        let mut path = fleet.as_os_str().to_owned();
        path.push(".drift");
        PathBuf::from(path)
    }

    /// Reads the drift file at `path`; a missing one records nothing yet, and one that does not
    /// load makes every node unknown.
    pub fn load(path: impl Into<PathBuf>) -> DriftFile {
        let path = path.into();
        let loaded = file_stamp(&path);
        let state = read(&path);
        DriftFile {
            path,
            loaded,
            state: Arc::new(RwLock::new(state)),
            writing: Arc::default(),
        }
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the file again; one that does not load makes every node unknown until it does.
    pub fn reload(&self) -> Result<(), String> {
        let state = read(&self.path);
        let result = state.as_ref().map(|_| ()).map_err(Clone::clone);
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = state;
        result
    }

    /// Reloads the file whenever it changes from what `load` read, telling `on_reload` how it
    /// went, until the future is dropped.
    pub fn watch(
        &self,
        on_reload: impl Fn(Result<(), String>) + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        let file = self.clone();
        watch_file_since(self.path.clone(), self.loaded.clone(), move || {
            on_reload(file.reload())
        })
    }

    /// What is recorded for node `name`, or why the file does not load.
    pub fn get(&self, name: &str) -> Result<Option<Pushed>, String> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .as_ref()
            .map(|records| records.get(name).cloned())
            .map_err(Clone::clone)
    }

    /// Records `pushed` for node `name`, over what the file holds now. A file that does not load
    /// is left as it is, for the admin to look at, and nothing is recorded.
    pub fn record(&self, name: &str, pushed: Pushed) -> Result<(), String> {
        let _writing = self.writing.lock().unwrap_or_else(|e| e.into_inner());
        let now = read(&self.path);
        let mut nodes = match now {
            Ok(nodes) => nodes,
            Err(error) => {
                *self.state.write().unwrap_or_else(|e| e.into_inner()) = Err(error.clone());
                return Err(format!("{error}: fix it or remove it, then adopt"));
            }
        };
        nodes.insert(name.to_owned(), pushed);
        let document = Document { format: 1, nodes };
        let mut bytes = serde_json::to_vec_pretty(&document)
            .map_err(|e| format!("drift file {}: {e}", self.path.display()))?;
        bytes.push(b'\n');
        replace_private(&self.path, &bytes)
            .map_err(|e| format!("drift file {}: {e}", self.path.display()))?;
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = Ok(document.nodes);
        Ok(())
    }
}

/// The records of the drift file at `path`: none when it is missing.
fn read(path: &Path) -> Result<BTreeMap<String, Pushed>, String> {
    let failed = |e: String| format!("drift file {}: {}", path.display(), safe_text(&e, MAX_TEXT));
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(failed(e.to_string())),
    };
    let mut bytes = Vec::new();
    file.take(DriftFile::MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(e.to_string()))?;
    if bytes.len() as u64 > DriftFile::MAX_BYTES {
        return Err(failed(format!(
            "longer than {} bytes",
            DriftFile::MAX_BYTES
        )));
    }
    let document: Document = serde_json::from_slice(&bytes).map_err(|e| failed(e.to_string()))?;
    if document.format != 1 {
        return Err(failed(format!("format {} is not 1", document.format)));
    }
    for (name, pushed) in &document.nodes {
        if !is_name(name) {
            return Err(failed(format!("{name:?} is not a node name")));
        }
        if !is_node_id(&pushed.id) {
            return Err(failed(format!(
                "node {name}: {:?} is not a node id",
                pushed.id
            )));
        }
    }
    Ok(document.nodes)
}

/// A [`Digest`] as its one spelling, `sha256:<64 lowercase hex>`.
mod digest {
    use super::Digest;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(digest: &Digest, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(digest)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Digest, D::Error> {
        let text = String::deserialize(d)?;
        Digest::parse(&text)
            .ok_or_else(|| serde::de::Error::custom("not a sha256:<64 lowercase hex> hash"))
    }
}

/// An optional [`Digest`]: its spelling, or `null`, never left out.
mod digest_or_null {
    use super::Digest;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(digest: &Option<Digest>, s: S) -> Result<S::Ok, S::Error> {
        match digest {
            Some(digest) => s.collect_str(digest),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Digest>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| {
                Digest::parse(&text)
                    .ok_or_else(|| serde::de::Error::custom("not a sha256:<64 lowercase hex> hash"))
            })
            .transpose()
    }
}

impl Fleet {
    /// Each pinned node's drift (0015 §11), asking every node its `config.get` at once, each
    /// for at most `call_timeout`. An error while drift is not tracked.
    pub async fn drift(
        &self,
        admin: Arc<dyn Admin>,
        call_timeout: Duration,
    ) -> Result<Vec<NodeDrift>, String> {
        let drift = self.drift_file().ok_or_else(off)?;
        let file = self.file();
        let mut asks = tokio::task::JoinSet::new();
        for name in file.nodes.keys() {
            let Some(route) = file.route(name) else {
                continue;
            };
            let (admin, name) = (admin.clone(), name.clone());
            asks.spawn(async move {
                let answer = ask(&*admin, &route, Call::ConfigGet, call_timeout).await;
                (name, answer)
            });
        }
        let mut answers = BTreeMap::new();
        while let Some(done) = asks.join_next().await {
            if let Ok((name, answer)) = done {
                answers.insert(name, answer);
            }
        }
        let view = file.nodes.iter().map(|(name, entry)| {
            let record = drift.get(name);
            let seen = match answers.remove(name) {
                Some(Ok(answer)) => Observed::read(&answer),
                Some(Err(failure)) => Err(failure.to_string()),
                None => Err("the node was not asked".to_owned()),
            };
            let (drift, applied, local) = match seen {
                Ok(seen) => (
                    judge(&record, &entry.fingerprint, seen),
                    seen.applied.map(|d| d.to_string()),
                    seen.local.map(|d| d.to_string()),
                ),
                Err(reason) => (
                    Drift::Unknown {
                        reason: safe_text(&reason, MAX_TEXT),
                    },
                    None,
                    None,
                ),
            };
            NodeDrift {
                name: name.clone(),
                id: entry.fingerprint.clone(),
                drift,
                pushed: record.ok().flatten(),
                applied,
                local,
            }
        });
        Ok(view.collect())
    }

    /// Adopts node `name`'s config (0015 §11): what it has in force now is recorded as what
    /// the admin last pushed, so the node is in sync and the next plan builds on it. Its
    /// `config.get` is asked for at most `call_timeout`. The pushed config it claims must be one
    /// a bundle could carry within `ceiling` (the admin's ceiling for the node), or nothing is
    /// recorded; it comes back as a [`Claimed`].
    pub async fn adopt(
        &self,
        admin: Arc<dyn Admin>,
        name: &str,
        ceiling: &Ceiling,
        call_timeout: Duration,
    ) -> Result<Adopted, Failure> {
        let drift = self.drift_file().ok_or_else(|| Failure::Error(off()))?;
        let adopted = self.claim(admin, name, ceiling, call_timeout).await?;
        drift
            .record(name, adopted.pushed.clone())
            .map_err(Failure::Error)?;
        Ok(adopted)
    }

    /// What [`Fleet::adopt`] would record for node `name`, and the config it claims, checked as
    /// adopt checks them; nothing is recorded, so it can be shown before it is adopted.
    pub async fn claim(
        &self,
        admin: Arc<dyn Admin>,
        name: &str,
        ceiling: &Ceiling,
        call_timeout: Duration,
    ) -> Result<Adopted, Failure> {
        let route = self
            .file()
            .route(name)
            .ok_or_else(|| Failure::Refused(Refusal::new(Code::Invalid, stranger(name))))?;
        let answer = ask(&*admin, &route, Call::ConfigGet, call_timeout).await?;
        let seen = Observed::read(&answer).map_err(Failure::Error)?;
        let config = match answer.get("fleet") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(config)) => config.clone(),
            Some(_) => {
                return Err(Failure::Error(
                    "a malformed config.get: fleet is not an object".into(),
                ));
            }
        };
        let local = answer.get("config").unwrap_or(&Value::Null);
        if let Some(why) = unfit(local, &config, ceiling) {
            return Err(Failure::Error(safe_text(
                &format!("the node's pushed config is not one to adopt: {why}"),
                MAX_TEXT,
            )));
        }
        let pushed = Pushed {
            id: route.entry().fingerprint.clone(),
            bundle: seen.applied,
            local: seen.local.expect("read gives a local hash"),
        };
        Ok(Adopted {
            pushed,
            config: Claimed(config),
        })
    }
}

fn off() -> String {
    "drift is not tracked: see Fleet::track_drift".to_owned()
}
