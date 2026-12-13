//! Discovery and the topology model (decision 0015 §3): the admin's fleet file, which pins the
//! nodes the admin trusts, and the map built from what each of them reports in `describe`.
//!
//! The fleet file is the smallest form of the fleet model (decision 0021 §3): a model with nodes
//! and their routes, and nothing else yet. It lives on the admin's machine and is never pushed.
//! **Discovery fills in the map; it never adds trust:** a node is dialled only if the file pins
//! it, and a neighbour a node reports that the file does not pin is a [`Hint`], never a node.
//!
//! Role symmetry (decision 0017 §3.8): a node of the fleet is a server or a client alike. A node
//! with no address of its own (a client behind NAT) is reached `via` the node whose session it
//! holds (decision 0020), so `url` is optional when `via` is set.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::MAX_TEXT;
use super::drift::DriftFile;
use crate::control::safe_text;
use crate::prefix::Prefix;
use crate::watch::{FileStamp, file_stamp, watch_file_since};

/// The admin's fleet file (0015 §3): the fleet's name and the pinned nodes, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct FleetFile {
    /// The fleet's name, as bundles and releases carry it.
    pub fleet: String,
    /// The pinned nodes, by the admin's name for each; a name given twice is refused.
    #[serde(deserialize_with = "unique_nodes")]
    pub nodes: BTreeMap<String, NodeEntry>,
}

/// One pinned node: who it is, and how the admin reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct NodeEntry {
    /// The node's own server URL (`http`, `https`, `ws` or `wss`), if it can be dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The node's host-key fingerprint, `SHA256:<base64>`: the stable node id, and the pin.
    pub fingerprint: String,
    /// The name of the node whose tunnel reaches this one (a chain hop, a reverse offer, or the
    /// session a client node holds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

impl FleetFile {
    /// Reads a fleet file strictly: an unknown field, a bad name, fingerprint, url or route is an
    /// error, never ignored.
    pub fn parse(bytes: &[u8]) -> Result<FleetFile, String> {
        let file: FleetFile =
            serde_json::from_slice(bytes).map_err(|e| format!("fleet file: {e}"))?;
        file.check().map_err(|e| format!("fleet file: {e}"))?;
        Ok(file)
    }

    /// Reads the fleet file at `path`.
    pub fn load(path: &Path) -> Result<FleetFile, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("fleet file {}: {e}", path.display()))?;
        FleetFile::parse(&bytes)
    }

    /// How many `via` hops reach node `name`: 0 for a node dialled at its own url, or one the
    /// file does not pin.
    pub fn hops(&self, name: &str) -> usize {
        self.route(name).map_or(0, |route| route.hops.len() - 1)
    }

    /// The route to node `name`, taken from this file only: the nodes its `via` chain names,
    /// from the one dialled at its own url to `name` itself, each with its own pin. `None` for
    /// a node the file does not pin, so a route the file does not pin cannot be followed (and
    /// for a cycle, which a loaded file never has).
    pub fn route(&self, name: &str) -> Option<Route> {
        let mut hops = vec![(name.to_owned(), self.nodes.get(name)?.clone())];
        while let Some(via) = hops.last().and_then(|(_, e)| e.via.clone()) {
            if hops.len() > self.nodes.len() {
                return None;
            }
            let entry = self.nodes.get(&via)?.clone();
            hops.push((via, entry));
        }
        hops.reverse();
        Some(Route { hops })
    }

    fn check(&self) -> Result<(), String> {
        if !is_name(&self.fleet) {
            return Err(format!("fleet name {:?} {NAME_RULE}", self.fleet));
        }
        let mut seen = BTreeMap::new();
        for (name, entry) in &self.nodes {
            if !is_name(name) {
                return Err(format!("node name {name:?} {NAME_RULE}"));
            }
            if !is_node_id(&entry.fingerprint) {
                return Err(format!(
                    "node {name}: fingerprint {:?} is not SHA256:<43 base64 characters>",
                    entry.fingerprint
                ));
            }
            if let Some(other) = seen.insert(entry.fingerprint.as_str(), name) {
                return Err(format!(
                    "nodes {other} and {name} have the same fingerprint"
                ));
            }
            match (&entry.url, &entry.via) {
                (None, None) => return Err(format!("node {name} has neither url nor via")),
                (Some(url), _) if !is_url(url) => {
                    return Err(format!(
                        "node {name}: url {url:?} is not an http, https, ws or wss URL"
                    ));
                }
                _ => {}
            }
            if let Some(via) = &entry.via
                && (via == name || !self.nodes.contains_key(via))
            {
                return Err(format!(
                    "node {name}: via {via:?} is not another node of the file"
                ));
            }
        }
        for name in self.nodes.keys() {
            // Every via names a node of the file by now, so only a cycle has no route.
            if self.route(name).is_none() {
                return Err(format!("node {name}: its via route is a cycle"));
            }
        }
        Ok(())
    }
}

/// How the admin reaches one pinned node, as the fleet file says: only [`FleetFile::route`]
/// makes one, so every hop on it is a node the file pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// From the node dialled at its url to the target, by name, each with its entry.
    hops: Vec<(String, NodeEntry)>,
}

impl Route {
    /// The target's name.
    pub fn name(&self) -> &str {
        &self.target().0
    }

    /// The target's entry: its url and pin.
    pub fn entry(&self) -> &NodeEntry {
        &self.target().1
    }

    /// Every node on the way, the first dialled at its own url, each next one through the one
    /// before it, the target last.
    pub fn hops(&self) -> &[(String, NodeEntry)] {
        &self.hops
    }

    fn target(&self) -> &(String, NodeEntry) {
        self.hops.last().expect("a route has its target")
    }
}

/// The `nodes` map, refusing a name given twice (serde's own map keeps the last).
fn unique_nodes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, NodeEntry>, D::Error> {
    struct Unique;
    impl<'de> serde::de::Visitor<'de> for Unique {
        type Value = BTreeMap<String, NodeEntry>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of node names to nodes")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut nodes = BTreeMap::new();
            while let Some((name, entry)) = map.next_entry::<String, NodeEntry>()? {
                if nodes.contains_key(&name) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate node name {name:?}"
                    )));
                }
                nodes.insert(name, entry);
            }
            Ok(nodes)
        }
    }
    deserializer.deserialize_map(Unique)
}

const NAME_RULE: &str = "must be 1 to 64 letters, digits, '.', '_' or '-'";

pub(super) fn is_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// `SHA256:` and 43 base64 characters: the unpadded form OpenSSH prints for 32 bytes.
pub(super) fn is_node_id(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

fn is_url(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, rest)| {
        ["http", "https", "ws", "wss"].contains(&scheme) && !rest.is_empty()
    })
}

/// What the admin learned of one node.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Report {
    /// The node's `describe` answer (0015 §3), as it came.
    Described(Value),
    /// The node could not be asked, and why.
    Unreachable(String),
}

/// The map (0015 §3): nodes, networks, links, hints and overlap conflicts, as the GUI reads it.
#[derive(Debug, Clone, Default, Serialize)]
#[non_exhaustive]
pub struct Topology {
    /// The fleet's name.
    pub fleet: String,
    /// Every pinned node, in name order, reachable or not.
    pub nodes: Vec<Node>,
    /// The networks the nodes report, each with its owner.
    pub networks: Vec<Network>,
    /// The fleet file's routes (`via`), then the links between pinned nodes the nodes report.
    pub links: Vec<Link>,
    /// What the admin may want to act on; never dialled, never trusted.
    pub hints: Vec<Hint>,
    /// Networks of two nodes that share addresses, at most [`Topology::MAX_CONFLICTS`].
    pub conflicts: Vec<Conflict>,
    /// Whether there were more conflicts than [`Topology::MAX_CONFLICTS`].
    pub conflicts_truncated: bool,
}

/// A pinned node on the map.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Node {
    /// The node id: its pinned host-key fingerprint.
    pub id: String,
    /// The admin's name for it, from the fleet file.
    pub name: String,
    /// Its URL, from the fleet file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The node that reaches it, from the fleet file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Whether it answered.
    pub state: NodeState,
    /// The node's own label (`--admin-name`), as reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The node's version, as reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The extensions it serves, as reported.
    pub extensions: Vec<String>,
    /// Where it listens, as reported.
    pub listen: Vec<String>,
    /// The identity names it reports seeing (never keys).
    pub clients: Vec<String>,
}

/// Whether a node answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
#[non_exhaustive]
pub enum NodeState {
    /// It answered `describe` as the node the file pins.
    Up,
    /// It could not be asked.
    Unreachable {
        /// Why.
        error: String,
    },
    /// It answered as another node id; its report is ignored.
    Mismatch {
        /// The id it gave; empty when that was missing or not a node id.
        reported: String,
    },
    /// It has not been asked.
    Unknown,
}

/// A network a node reports: a VPN pool, an offered network.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Network {
    /// The id of the node that reports it.
    pub owner: String,
    /// `vpn-pool`, `offer`, or a kind a newer node reports.
    pub kind: String,
    /// Its prefix.
    pub cidr: Prefix,
    /// How many VPN clients hold an address in it, if reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clients: Option<u64>,
    /// The identity that offers it, if reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// A link between two pinned nodes.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Link {
    /// The node id it starts at: the `via` node, or the node that reports the link.
    pub from: String,
    /// The node id it ends at.
    pub to: String,
    /// `via` (the fleet file's route), or the reported kind: `chain`, `reverse-offer`, ...
    pub kind: String,
    /// The reported state, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Something on the map for the admin to look at (0015 §3); never dialled.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Hint {
    /// The id of the pinned node it is about.
    pub node: String,
    /// `unknown-node`, `mismatch` or `bad-report`.
    pub kind: String,
    /// The other node id it names, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    /// A sentence for a person.
    pub text: String,
}

/// Two networks of different nodes that share addresses (0015 §3).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Conflict {
    /// `same` (one prefix on both) or `overlap` (one covers the other).
    pub kind: String,
    /// The first network.
    pub a: End,
    /// The second network.
    pub b: End,
}

/// One side of a [`Conflict`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct End {
    /// The node id that reports it.
    pub owner: String,
    /// Its prefix.
    pub cidr: Prefix,
}

impl Topology {
    /// The most networks, links or clients taken from one node's report; the rest are dropped.
    pub const MAX_PER_NODE: usize = 4096;

    /// The most conflicts on the map; past it, `conflicts_truncated` is set.
    pub const MAX_CONFLICTS: usize = 4096;

    /// The map of `file` given what was learned of each node, by name. A pure function: a node
    /// the file does not pin is never on it, and a report from a name the file does not have is
    /// ignored.
    pub fn build(file: &FleetFile, reports: &BTreeMap<String, Report>) -> Topology {
        let mut topo = Topology {
            fleet: file.fleet.clone(),
            ..Topology::default()
        };
        for (name, entry) in &file.nodes {
            if let Some(via) = &entry.via {
                topo.links.push(Link {
                    from: file.nodes[via].fingerprint.clone(),
                    to: entry.fingerprint.clone(),
                    kind: "via".into(),
                    state: None,
                });
            }
            let node = Node {
                id: entry.fingerprint.clone(),
                name: name.clone(),
                url: entry.url.clone(),
                via: entry.via.clone(),
                state: NodeState::Unknown,
                label: None,
                version: None,
                extensions: Vec::new(),
                listen: Vec::new(),
                clients: Vec::new(),
            };
            topo.nodes.push(node);
        }
        let mut reported_links = Vec::new();
        for node in &mut topo.nodes {
            match reports.get(&node.name) {
                None => {}
                Some(Report::Unreachable(error)) => {
                    node.state = NodeState::Unreachable {
                        error: safe_text(error, MAX_TEXT),
                    };
                }
                Some(Report::Described(info)) => {
                    let id = info.get("node").and_then(Value::as_str).unwrap_or_default();
                    if id != node.id {
                        let reported = is_node_id(id).then(|| id.to_owned());
                        let gave = match &reported {
                            Some(id) => format!("node `{id}`"),
                            None => "a malformed node id".to_owned(),
                        };
                        node.state = NodeState::Mismatch {
                            reported: reported.clone().unwrap_or_default(),
                        };
                        topo.hints.push(Hint {
                            node: node.id.clone(),
                            kind: "mismatch".into(),
                            about: reported,
                            text: format!(
                                "`{}` answered as {gave}, not its pinned `{}`; its report is ignored",
                                node.name, node.id
                            ),
                        });
                        continue;
                    }
                    node.state = NodeState::Up;
                    let mut read = Reader::default();
                    read.node(node, info);
                    topo.networks.extend(read.networks(&node.id, info));
                    reported_links.extend(
                        read.links(info)
                            .into_iter()
                            .map(|l| (node.id.clone(), node.name.clone(), l)),
                    );
                    if read.dropped > 0 {
                        topo.hints.push(Hint {
                            node: node.id.clone(),
                            kind: "bad-report".into(),
                            about: None,
                            text: format!(
                                "`{}` reported {} entries that were dropped (malformed, or past {} of a kind)",
                                node.name,
                                read.dropped,
                                Topology::MAX_PER_NODE
                            ),
                        });
                    }
                }
            }
        }
        let pinned: BTreeSet<&str> = file
            .nodes
            .values()
            .map(|e| e.fingerprint.as_str())
            .collect();
        let mut links = BTreeSet::new();
        let mut strangers = BTreeSet::new();
        for (from, name, (to, kind, state)) in reported_links {
            if pinned.contains(to.as_str()) {
                if links.insert((from.clone(), to.clone(), kind.clone())) {
                    topo.links.push(Link {
                        from,
                        to,
                        kind,
                        state,
                    });
                }
            } else if strangers.insert((from.clone(), to.clone())) {
                topo.hints.push(Hint {
                    text: format!(
                        "`{name}` reports a {kind} to an unknown node `{to}`; add it to the fleet file?"
                    ),
                    node: from,
                    kind: "unknown-node".into(),
                    about: Some(to),
                });
            }
        }
        (topo.conflicts, topo.conflicts_truncated) = conflicts(&topo.networks);
        topo
    }
}

/// Reads one node's `describe` answer, leniently (a newer node may say more) and boundedly (a
/// node may say too much): what does not fit is dropped and counted.
#[derive(Default)]
struct Reader {
    dropped: usize,
}

impl Reader {
    fn text(&mut self, value: Option<&Value>) -> Option<String> {
        let text = value.and_then(text_of);
        if value.is_some() && text.is_none() {
            self.dropped += 1;
        }
        text
    }

    /// Each entry of the array under `key` that `read` takes, up to
    /// [`Topology::MAX_PER_NODE`]; an entry it refuses, and every entry past the cap, is
    /// dropped and counted without being read.
    fn each<T>(
        &mut self,
        info: &Value,
        key: &str,
        read: impl Fn(&mut Self, &Value) -> Option<T>,
    ) -> Vec<T> {
        let all = list(info, key);
        let mut out = Vec::new();
        for (i, entry) in all.iter().enumerate() {
            if out.len() == Topology::MAX_PER_NODE {
                self.dropped += all.len() - i;
                break;
            }
            match read(self, entry) {
                Some(value) => out.push(value),
                None => self.dropped += 1,
            }
        }
        out
    }

    fn node(&mut self, node: &mut Node, info: &Value) {
        node.label = self.text(info.get("name"));
        node.version = self.text(info.get("version"));
        node.extensions = self.each(info, "extensions", |_, v| text_of(v));
        node.listen = self.each(info, "listen", |_, v| text_of(v));
        node.clients = self.each(info, "clients", |_, v| text_of(v));
    }

    fn networks(&mut self, owner: &str, info: &Value) -> Vec<Network> {
        self.each(info, "networks", |read, entry| {
            let kind = entry
                .get("kind")
                .and_then(Value::as_str)
                .filter(|k| is_kind(k))?;
            let cidr = entry.get("cidr").and_then(Value::as_str)?;
            let cidr = Prefix::parse(cidr).ok()?;
            Some(Network {
                owner: owner.to_owned(),
                kind: kind.to_owned(),
                cidr,
                clients: entry.get("clients").and_then(Value::as_u64),
                by: read.text(entry.get("by")),
            })
        })
    }

    fn links(&mut self, info: &Value) -> Vec<(String, String, Option<String>)> {
        self.each(info, "links", |_, entry| {
            let to = entry
                .get("to")
                .and_then(Value::as_str)
                .filter(|t| is_node_id(t))?;
            let kind = entry
                .get("kind")
                .and_then(Value::as_str)
                .filter(|k| is_kind(k))?;
            let state = entry
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| is_kind(s));
            Some((to.to_owned(), kind.to_owned(), state.map(str::to_owned)))
        })
    }
}

/// A string from a report: not empty, at most [`MAX_TEXT`] bytes, with the characters that
/// drive a terminal or reorder text shown as `?`.
fn text_of(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_TEXT)
        .map(|s| safe_text(s, MAX_TEXT))
}

/// The array under `key`, or none.
fn list<'a>(info: &'a Value, key: &str) -> &'a [Value] {
    info.get(key)
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
}

/// A kind or state word: 1 to 32 lower-case letters, digits or '-'.
fn is_kind(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Every pair of prefixes of different owners that share addresses, in report order, each
/// owner's repeated prefix once, up to [`Topology::MAX_CONFLICTS`]; and whether there were more.
fn conflicts(networks: &[Network]) -> (Vec<Conflict>, bool) {
    let mut seen = BTreeSet::new();
    let unique: Vec<&Network> = networks
        .iter()
        .filter(|n| seen.insert((n.owner.as_str(), n.cidr)))
        .collect();
    let mut out = Vec::new();
    for (i, a) in unique.iter().enumerate() {
        for b in &unique[i + 1..] {
            if a.owner == b.owner || !a.cidr.overlaps(&b.cidr) {
                continue;
            }
            if out.len() == Topology::MAX_CONFLICTS {
                return (out, true);
            }
            let kind = if a.cidr == b.cidr { "same" } else { "overlap" };
            out.push(Conflict {
                kind: kind.into(),
                a: End {
                    owner: a.owner.clone(),
                    cidr: a.cidr,
                },
                b: End {
                    owner: b.owner.clone(),
                    cidr: b.cidr,
                },
            });
        }
    }
    (out, false)
}

/// What a [`Describe`] answers: the node's `describe` JSON, or why it could not be asked.
pub type DescribeFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;

/// Asks a pinned node to describe itself: the seam the admin's client fills (0015 §4,
/// crs-rdqf.6.2), over the route the fleet file gives (its URL, `via` a hop, or the session it
/// holds). It must check each hop's host key against its pin before it sends anything, and
/// bound what it reads before it parses it.
pub trait Describe: Send + Sync {
    /// Ask the node at the end of `route`.
    fn describe(&self, route: &Route) -> DescribeFuture;
}

/// The admin's view of a fleet (0015 §12): the fleet file, read again when it changes, the
/// describer that reaches its nodes, and, once tracked, the drift file beside it (0015 §11).
#[derive(Clone)]
pub struct Fleet {
    path: PathBuf,
    /// The file's stamp when `load` read it: the watcher's baseline.
    loaded: Option<FileStamp>,
    file: Arc<RwLock<Arc<FleetFile>>>,
    describer: Arc<dyn Describe>,
    /// What the admin last pushed to each node: `None` until [`Fleet::track_drift`].
    drift: Option<DriftFile>,
}

impl Fleet {
    /// Reads the fleet file at `path`.
    pub fn load(path: impl AsRef<Path>, describer: Arc<dyn Describe>) -> Result<Fleet, String> {
        let path = path.as_ref().to_path_buf();
        let loaded = file_stamp(&path);
        let file = FleetFile::load(&path)?;
        Ok(Fleet {
            path,
            loaded,
            file: Arc::new(RwLock::new(Arc::new(file))),
            describer,
            drift: None,
        })
    }

    /// The fleet file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Tracks drift (0015 §11): what the admin pushes to each node is recorded in the drift
    /// file beside the fleet file ([`DriftFile::beside`]), and a push over a node's config that
    /// the record does not match is refused unless the admin re-pushes it by name. Off unless
    /// asked for.
    pub fn track_drift(mut self) -> Fleet {
        self.drift = Some(DriftFile::load(DriftFile::beside(&self.path)));
        self
    }

    /// The drift file, once drift is tracked.
    pub fn drift_file(&self) -> Option<&DriftFile> {
        self.drift.as_ref()
    }

    /// Reads the drift file again: one that does not load leaves every node's drift unknown.
    /// Nothing to do while drift is not tracked.
    pub fn reload_drift(&self) -> Result<(), String> {
        self.drift.as_ref().map_or(Ok(()), DriftFile::reload)
    }

    /// The fleet file in force.
    pub fn file(&self) -> Arc<FleetFile> {
        self.file.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reads the fleet file again; one that does not load leaves the last one in force.
    pub fn reload(&self) -> Result<(), String> {
        let file = FleetFile::load(&self.path)?;
        *self.file.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(file);
        Ok(())
    }

    /// Reloads the fleet file, and the drift file when drift is tracked, whenever either
    /// changes from what was read, telling `on_reload` how it went, until the future is dropped.
    pub fn watch(
        &self,
        on_reload: impl Fn(Result<(), String>) + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        // Both watchers tell the one callback, one at a time.
        let on_reload = Arc::new(std::sync::Mutex::new(on_reload));
        let tell = move |reloaded| (on_reload.lock().unwrap_or_else(|e| e.into_inner()))(reloaded);
        let fleet = self.clone();
        let told = tell.clone();
        let file = watch_file_since(self.path.clone(), self.loaded.clone(), move || {
            told(fleet.reload())
        });
        let drift = self.drift.as_ref().map(|drift| drift.watch(tell));
        async move {
            match drift {
                Some(drift) => {
                    tokio::join!(file, drift);
                }
                None => file.await,
            }
        }
    }

    /// Asks every pinned node to describe itself, all at once, and builds the map. A node that
    /// a node reports and the file does not pin is never asked.
    pub async fn topology(&self) -> Topology {
        let file = self.file();
        let mut asks = tokio::task::JoinSet::new();
        for name in file.nodes.keys() {
            let Some(route) = file.route(name) else {
                continue;
            };
            let ask = self.describer.describe(&route);
            let name = name.clone();
            asks.spawn(async move { (name, ask.await) });
        }
        let mut reports = BTreeMap::new();
        while let Some(done) = asks.join_next().await {
            if let Ok((name, answer)) = done {
                let report = match answer {
                    Ok(info) => Report::Described(info),
                    Err(error) => Report::Unreachable(error),
                };
                reports.insert(name, report);
            }
        }
        Topology::build(&file, &reports)
    }
}
