//! The fleet model (decision 0021 §3 and §12): the admin's source of truth, a directory of text
//! files on the admin's machine, compiled into one minimal view per node by
//! [`compile`](super::compile::compile). Nodes never see it.
//!
//! ```text
//! fleet.json                {"fleet": NAME, "nodes"?: {NAME: {fingerprint, url?, via?}}}
//! nodes/NAME.json           {fingerprint, url?, via?, group?, labels?, override?}
//! groups/A/B.json           {share?: "members", policy?: {allow?, deny?},  (group "A/B")
//!                            signers?: [FINGERPRINT], approvals?: N}
//! networks/NAME.json        {cidr, owner: NODE}
//! relations/NAME.json       {kind: "link", from: [SEL], to: [SEL], remotes?: [REGEX]}
//!                           {kind: "reach", from: [SEL], networks: [NETWORK]}
//! rollout.json              {waves: "1,3,rest"}
//! SEL                       node:NAME | group:PATH | label:L[+L...]
//! ```
//!
//! **A fleet file alone is a model** (0015 §3): `fleet.json` with its nodes inline, given as a
//! file or as the only file of a directory. Its nodes are the same nodes as files under
//! `nodes/`, and the model's normal form, which [`Model::files`] writes and [`Model::hash`]
//! hashes, keeps every node in a file of its own: one object per file, one field per line,
//! sorted keys, so that merges stay line-sized (§12).
//!
//! **The files are untrusted input.** Every file is bounded in size and number ([`Bounds`]),
//! parsed strictly (an unknown field, a duplicate key or a non-integer number is refused),
//! and named by a relative path inside the root: `..`, `.`, absolute paths and symlinks are
//! refused, and entries whose name starts with `.` (a version-control directory) are skipped.
//! **The model holds no secret:** no file has a field for one, an override may carry only
//! pushable config (which never carries keys, 0015 §6), and a string holding a private key is
//! refused wherever it is. Every error naming a model value goes through
//! [`safe_text`](crate::control::safe_text).
//!
//! Role symmetry (decision 0017 §3.8): a node is a server or a client alike; a client behind
//! NAT has no `url` and is reached `via` another node, and is on either side of a relation.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::canonical;
use super::plan::check_schema;
use super::push::Waves;
use super::topology::{FleetFile, NAME_RULE, NodeEntry, is_name, is_node_id};
use crate::control::safe_text;
use crate::prefix::Prefix;
use crate::watch::{FileStamp, file_stamp, watch_since_async};

/// The most characters of one error shown to the operator.
pub const ERROR_MAX: usize = 1024;

/// What a model may be: each limit is checked before the work it would cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounds {
    /// Files in the model.
    pub max_files: usize,
    /// Bytes in one file.
    pub max_file_bytes: usize,
    /// Bytes in every file together.
    pub max_total_bytes: usize,
    /// Levels in a group path (`emea/paris/edge` has 3).
    pub max_group_depth: usize,
    /// Selectors on one side of a relation.
    pub max_selectors: usize,
    /// Labels in one `label:` selector.
    pub max_selector_labels: usize,
    /// Labels on one node.
    pub max_labels: usize,
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds {
            max_files: 200_000,
            max_file_bytes: 1 << 20,
            max_total_bytes: 512 << 20,
            max_group_depth: 8,
            max_selectors: 64,
            max_selector_labels: 8,
            max_labels: 32,
        }
    }
}

/// One node of the model: who it is, how the admin reaches it, where it sits, and its override.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// The node's host-key fingerprint, `SHA256:<base64>`: the node id.
    pub fingerprint: String,
    /// The node's own server URL, if it can be dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The node whose tunnel reaches this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Its group path, `emea/paris/edge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Its labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Pushable config merged over its compiled view (a JSON merge patch), kept visibly apart.
    #[serde(default, rename = "override", skip_serializing_if = "Option::is_none")]
    pub overrides: Option<Map<String, Value>>,
}

/// One group: the policy its members inherit, and whether they see each other.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    /// `members`: every member's view names every other member (widened disclosure, §3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
    /// The global policy (`allow`, `deny`) of every member whose nearest group with a policy
    /// this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Map<String, Value>>,
    /// The fingerprints of the keys that sign releases for its members (0021 §4, segments sign
    /// their own): a member may be signed for by the signers of any group it sits under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
    /// How many distinct signers a release that changes a member needs: the most any group it
    /// sits under asks for, and at least 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<u32>,
}

/// What a group shares with its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Share {
    /// The member list.
    Members,
}

/// One network: a prefix a node offers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Its prefix.
    pub cidr: String,
    /// The name of the node that offers it.
    pub owner: String,
}

/// A relation between selectors: who accepts whom, who may reach which network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Relation {
    /// Every node of `from` dials every node of `to`, which accepts it with `remotes`.
    Link {
        from: Vec<String>,
        to: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remotes: Vec<String>,
    },
    /// Every node of `from` may reach `networks` through the node that offers each.
    Reach {
        from: Vec<String>,
        networks: Vec<String>,
    },
}

impl Relation {
    /// Its selectors, `from` then `to`.
    pub fn selectors(&self) -> impl Iterator<Item = &String> {
        let (from, to): (&[String], &[String]) = match self {
            Relation::Link { from, to, .. } => (from, to),
            Relation::Reach { from, .. } => (from, &[]),
        };
        from.iter().chain(to)
    }
}

/// Which nodes a relation names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// One node, by name.
    Node(String),
    /// A group and every group under it.
    Group(String),
    /// Every node with all of these labels.
    Labels(Vec<String>),
}

impl Selector {
    /// Reads `node:NAME`, `group:PATH` or `label:L[+L...]`.
    pub fn parse(text: &str, bounds: &Bounds) -> Result<Selector, String> {
        let bad = || format!("selector '{text}' is not node:NAME, group:PATH or label:L[+L...]");
        let (kind, arg) = text.split_once(':').ok_or_else(bad)?;
        match kind {
            "node" if is_name(arg) => Ok(Selector::Node(arg.to_owned())),
            "group" => {
                check_group(arg, bounds).map_err(|e| format!("selector '{text}': {e}"))?;
                Ok(Selector::Group(arg.to_owned()))
            }
            "label" => {
                let labels: Vec<&str> = arg.split('+').collect();
                if labels.len() > bounds.max_selector_labels {
                    return Err(format!(
                        "selector '{text}' has {} labels; at most {} are allowed",
                        labels.len(),
                        bounds.max_selector_labels
                    ));
                }
                if !labels.iter().all(|l| is_name(l)) {
                    return Err(bad());
                }
                Ok(Selector::Labels(
                    labels.into_iter().map(str::to_owned).collect(),
                ))
            }
            _ => Err(bad()),
        }
    }
}

/// The admin's fleet model: what the files say, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub(crate) fleet: String,
    pub(crate) nodes: BTreeMap<String, Node>,
    pub(crate) groups: BTreeMap<String, Group>,
    pub(crate) networks: BTreeMap<String, Network>,
    pub(crate) relations: BTreeMap<String, Relation>,
    pub(crate) rollout: Option<String>,
    pub(crate) bounds: Bounds,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    fleet: String,
    #[serde(default)]
    nodes: BTreeMap<String, NodeEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutFile {
    waves: String,
}

impl Model {
    /// Reads the model at `path`: a model directory, or a fleet file alone.
    pub fn load(path: &Path) -> Result<Model, String> {
        Model::load_with(path, &Bounds::default())
    }

    /// [`Model::load`] within `bounds`.
    pub fn load_with(path: &Path, bounds: &Bounds) -> Result<Model, String> {
        let files = read_tree(path, bounds).map_err(|e| safe_text(&e, ERROR_MAX))?;
        Model::from_files(&files, bounds)
    }

    /// The model given as its files, by path relative to the root (`nodes/a.json`): how a
    /// service hands over a revision it holds without a directory.
    pub fn from_files(files: &BTreeMap<String, Vec<u8>>, bounds: &Bounds) -> Result<Model, String> {
        Model::read(files, bounds).map_err(|e| safe_text(&e, ERROR_MAX))
    }

    fn read(files: &BTreeMap<String, Vec<u8>>, bounds: &Bounds) -> Result<Model, String> {
        if files.len() > bounds.max_files {
            return Err(format!(
                "the model has {} files; at most {} are allowed",
                files.len(),
                bounds.max_files
            ));
        }
        let total: usize = files.values().map(Vec::len).sum();
        if total > bounds.max_total_bytes {
            return Err(format!(
                "the model has {total} bytes; at most {} are allowed",
                bounds.max_total_bytes
            ));
        }
        let mut head = None;
        let mut model = Model {
            fleet: String::new(),
            nodes: BTreeMap::new(),
            groups: BTreeMap::new(),
            networks: BTreeMap::new(),
            relations: BTreeMap::new(),
            rollout: None,
            bounds: bounds.clone(),
        };
        for (path, bytes) in files {
            let segments = check_path(path)?;
            if bytes.len() > bounds.max_file_bytes {
                return Err(format!(
                    "{path}: {} bytes; at most {} are allowed",
                    bytes.len(),
                    bounds.max_file_bytes
                ));
            }
            let value = canonical::parse(bytes).map_err(|e| format!("{path}: {e}"))?;
            no_private_key(&value).map_err(|e| format!("{path}: {e}"))?;
            match segments.as_slice() {
                ["fleet.json"] => head = Some(typed::<Head>(path, value)?),
                ["rollout.json"] => {
                    let file = typed::<RolloutFile>(path, value)?;
                    Waves::parse(&file.waves).map_err(|e| format!("{path}: waves: {e}"))?;
                    model.rollout = Some(file.waves);
                }
                ["nodes", file] => {
                    model.nodes.insert(stem(path, file)?, typed(path, value)?);
                }
                ["networks", file] => {
                    model
                        .networks
                        .insert(stem(path, file)?, typed(path, value)?);
                }
                ["relations", file] => {
                    model
                        .relations
                        .insert(stem(path, file)?, typed(path, value)?);
                }
                ["groups", dirs @ .., file] => {
                    let mut names: Vec<String> = dirs.iter().map(|d| (*d).to_owned()).collect();
                    names.push(stem(path, file)?);
                    let group = names.join("/");
                    check_group(&group, bounds).map_err(|e| format!("{path}: {e}"))?;
                    let settings: Group = typed(path, value)?;
                    // An empty group file says nothing a missing one does not.
                    if settings != Group::default() {
                        model.groups.insert(group, settings);
                    }
                }
                _ => return Err(format!("{path}: not a file of a fleet model")),
            }
        }
        let head = head.ok_or("the model has no fleet.json")?;
        model.fleet = head.fleet;
        for (name, entry) in head.nodes {
            if model.nodes.contains_key(&name) {
                return Err(format!(
                    "node {name} is given twice: in fleet.json and in nodes/{name}.json"
                ));
            }
            let node = Node {
                fingerprint: entry.fingerprint,
                url: entry.url,
                via: entry.via,
                group: None,
                labels: Vec::new(),
                overrides: None,
            };
            model.nodes.insert(name, node);
        }
        // Bounds hold on what the files say, before repeats are folded away.
        model.check(bounds)?;
        model.normalise();
        no_case_collisions(model.tree().keys())?;
        Ok(model)
    }

    /// The normal form's lists that are sets (labels, selectors, remotes, networks), sorted
    /// and without repeats, so their order in a file changes neither the hash nor a view.
    /// Policy lists keep their order: a refusal names its rule by position.
    fn normalise(&mut self) {
        fn set(list: &mut Vec<String>) {
            list.sort();
            list.dedup();
        }
        for node in self.nodes.values_mut() {
            node.labels.sort();
        }
        for group in self.groups.values_mut() {
            set(&mut group.signers);
        }
        for relation in self.relations.values_mut() {
            match relation {
                Relation::Link { from, to, remotes } => {
                    set(from);
                    set(to);
                    set(remotes);
                }
                Relation::Reach { from, networks } => {
                    set(from);
                    set(networks);
                }
            }
        }
    }

    fn check(&self, bounds: &Bounds) -> Result<(), String> {
        self.fleet_file().check()?;
        for (name, node) in &self.nodes {
            let path = format!("nodes/{name}.json");
            if let Some(group) = &node.group {
                check_group(group, bounds).map_err(|e| format!("{path}: {e}"))?;
            }
            if node.labels.len() > bounds.max_labels {
                return Err(format!(
                    "{path}: {} labels; at most {} are allowed",
                    node.labels.len(),
                    bounds.max_labels
                ));
            }
            let mut seen = BTreeSet::new();
            for label in &node.labels {
                if !is_name(label) {
                    return Err(format!("{path}: label '{label}' {NAME_RULE}"));
                }
                if !seen.insert(label) {
                    return Err(format!("{path}: label '{label}' is given twice"));
                }
            }
            if let Some(patch) = &node.overrides {
                check_schema(patch).map_err(|e| format!("{path}: override: {e}"))?;
            }
        }
        for (name, group) in &self.groups {
            let path = format!("groups/{name}.json");
            check_signers(group).map_err(|e| format!("{path}: {e}"))?;
            if let Some(policy) = &group.policy {
                check_schema(&Map::from_iter([("policy".into(), policy.clone().into())]))
                    .map_err(|e| format!("{path}: {e}"))?;
                crate::policy::parse_lists(&Value::Object(policy.clone()).to_string())
                    .map_err(|e| format!("{path}: policy: {e}"))?;
            }
        }
        for (name, network) in &self.networks {
            let path = format!("networks/{name}.json");
            Prefix::parse(&network.cidr)
                .map_err(|e| format!("{path}: cidr '{}': {e}", network.cidr))?;
            if !self.nodes.contains_key(&network.owner) {
                return Err(format!(
                    "{path}: owner '{}' is not a node of the model",
                    network.owner
                ));
            }
        }
        for (name, relation) in &self.relations {
            let path = format!("relations/{name}.json");
            let sides: Vec<(&str, &[String])> = match relation {
                Relation::Link { from, to, .. } => vec![("from", from), ("to", to)],
                Relation::Reach { from, networks } => {
                    for network in networks {
                        if !self.networks.contains_key(network) {
                            return Err(format!("{path}: network '{network}' is not in the model"));
                        }
                    }
                    vec![("from", from)]
                }
            };
            for (side, selectors) in sides {
                if selectors.is_empty() || selectors.len() > bounds.max_selectors {
                    return Err(format!(
                        "{path}: {side} has {} selectors; 1 to {} are allowed",
                        selectors.len(),
                        bounds.max_selectors
                    ));
                }
                for selector in selectors {
                    Selector::parse(selector, bounds).map_err(|e| format!("{path}: {e}"))?;
                }
            }
        }
        Ok(())
    }

    /// The fleet's name.
    pub fn fleet(&self) -> &str {
        &self.fleet
    }

    /// The nodes, by name.
    pub fn nodes(&self) -> &BTreeMap<String, Node> {
        &self.nodes
    }

    /// The groups that have a file, by path.
    pub fn groups(&self) -> &BTreeMap<String, Group> {
        &self.groups
    }

    /// The networks, by name.
    pub fn networks(&self) -> &BTreeMap<String, Network> {
        &self.networks
    }

    /// The relations, by name.
    pub fn relations(&self) -> &BTreeMap<String, Relation> {
        &self.relations
    }

    /// The rollout defaults' waves, `1,3,rest`, if the model sets them.
    pub fn rollout(&self) -> Option<&str> {
        self.rollout.as_deref()
    }

    /// The bounds the model was read within, which every later reading of it keeps.
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// The fleet file the model contains (0015 §3): every node with its pin and route, as the
    /// topology and push engines read it.
    pub fn fleet_file(&self) -> FleetFile {
        let nodes = self
            .nodes
            .iter()
            .map(|(name, node)| {
                let entry = NodeEntry {
                    url: node.url.clone(),
                    fingerprint: node.fingerprint.clone(),
                    via: node.via.clone(),
                };
                (name.clone(), entry)
            })
            .collect();
        FleetFile {
            fleet: self.fleet.clone(),
            nodes,
        }
    }

    /// The model's normal form: every file's value by its path, each node in a file of its own.
    pub fn tree(&self) -> BTreeMap<String, Value> {
        let mut tree = BTreeMap::new();
        tree.insert("fleet.json".to_owned(), json!({"fleet": self.fleet}));
        for (name, node) in &self.nodes {
            tree.insert(format!("nodes/{name}.json"), value(node));
        }
        for (name, group) in &self.groups {
            tree.insert(format!("groups/{name}.json"), value(group));
        }
        for (name, network) in &self.networks {
            tree.insert(format!("networks/{name}.json"), value(network));
        }
        for (name, relation) in &self.relations {
            tree.insert(format!("relations/{name}.json"), value(relation));
        }
        if let Some(waves) = &self.rollout {
            tree.insert("rollout.json".to_owned(), json!({"waves": waves}));
        }
        tree
    }

    /// The canonical tree hash of this revision (§12): `sha256:<hex>` of the canonical JSON of
    /// `{"format": 1, "tree": <normal form>}`, tied to no version-control tool.
    pub fn hash(&self) -> String {
        let tree: Map<String, Value> = self.tree().into_iter().collect();
        let bytes = canonical::encode(&json!({"format": 1, "tree": tree}))
            .expect("a model holds integers only");
        canonical::digest(&bytes)
    }

    /// The normal form as text, by path: one object per file, one field per line, sorted keys.
    pub fn files(&self) -> BTreeMap<String, String> {
        self.tree()
            .into_iter()
            .map(|(path, value)| {
                let mut text = String::new();
                render(&value, 0, &mut text);
                text.push('\n');
                (path, text)
            })
            .collect()
    }
}

/// A model value as JSON, in its normal form.
fn value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).expect("a model value serialises")
}

/// Pretty JSON with sorted keys, two spaces per level, one field or item per line.
fn render(value: &Value, indent: usize, out: &mut String) {
    let pad = |out: &mut String, n: usize| out.extend(std::iter::repeat_n(' ', n));
    match value {
        Value::Object(map) if !map.is_empty() => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by_key(|(k, _)| k.as_str());
            out.push_str("{\n");
            for (i, (key, item)) in entries.iter().enumerate() {
                pad(out, indent + 2);
                out.push_str(&Value::from(key.as_str()).to_string());
                out.push_str(": ");
                render(item, indent + 2, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            pad(out, indent);
            out.push('}');
        }
        Value::Array(items) if !items.is_empty() => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                pad(out, indent + 2);
                render(item, indent + 2, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            pad(out, indent);
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn typed<T: DeserializeOwned>(path: &str, value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|e| format!("{path}: {e}"))
}

/// Refuses two paths, or two directories on them, that differ only in case: a case-insensitive
/// file system (macOS, Windows) keeps one of them and silently loses the other.
fn no_case_collisions<'a>(paths: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for path in paths {
        let ends = path.match_indices('/').map(|(i, _)| i).chain([path.len()]);
        for end in ends {
            let prefix = &path[..end];
            let folded = prefix.to_ascii_lowercase();
            match seen.get(&folded) {
                Some(other) if *other != prefix => {
                    return Err(format!(
                        "{other} and {prefix} differ only in case, which a case-insensitive \
                         file system cannot keep apart"
                    ));
                }
                Some(_) => {}
                None => {
                    seen.insert(folded, prefix);
                }
            }
        }
    }
    Ok(())
}

/// The segments of a relative path inside the root, refusing anything that could leave it.
fn check_path(path: &str) -> Result<Vec<&str>, String> {
    let segments: Vec<&str> = path.split('/').collect();
    let bad = segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('\\'));
    if bad || !path.ends_with(".json") {
        return Err(format!(
            "path '{path}' is not a relative path to a .json file inside the model"
        ));
    }
    Ok(segments)
}

/// The name a file gives its object: `a.json` names `a`.
fn stem(path: &str, file: &str) -> Result<String, String> {
    let name = file.strip_suffix(".json").unwrap_or(file);
    if !is_name(name) {
        return Err(format!("{path}: '{name}' {NAME_RULE}"));
    }
    Ok(name.to_owned())
}

/// A group's signers are key fingerprints, at most as many as a header may carry, and its
/// `approvals` is 1 to that many.
fn check_signers(group: &Group) -> Result<(), String> {
    let most = super::bundle::MAX_SIGNATURES;
    if group.signers.len() > most {
        return Err(format!(
            "{} signers; at most {most} are allowed",
            group.signers.len()
        ));
    }
    if let Some(bad) = group.signers.iter().find(|s| !is_node_id(s)) {
        return Err(format!(
            "signer '{bad}' is not a key fingerprint, SHA256:<43 base64 characters>"
        ));
    }
    match group.approvals {
        Some(n) if n == 0 || n as usize > most => Err(format!("approvals {n} is not 1 to {most}")),
        _ => Ok(()),
    }
}

/// The groups a node in `group` sits under, deepest first: `a/b/c`, `a/b`, `a`.
pub fn ancestors(group: &str) -> impl Iterator<Item = &str> {
    let ends = group
        .match_indices('/')
        .map(|(i, _)| i)
        .chain([group.len()]);
    let ends: Vec<usize> = ends.collect();
    ends.into_iter().rev().map(move |end| &group[..end])
}

/// A group path: 1 to `max_group_depth` names joined by `/`.
fn check_group(path: &str, bounds: &Bounds) -> Result<(), String> {
    let names: Vec<&str> = path.split('/').collect();
    if names.len() > bounds.max_group_depth {
        return Err(format!(
            "group '{path}' is too deep: at most {} levels",
            bounds.max_group_depth
        ));
    }
    if let Some(bad) = names.iter().find(|n| !is_name(n)) {
        return Err(format!("group '{path}': '{bad}' {NAME_RULE}"));
    }
    Ok(())
}

/// Refuses a value holding a private key anywhere, without repeating it.
fn no_private_key(value: &Value) -> Result<(), String> {
    let found = match value {
        Value::String(s) => s.contains("PRIVATE KEY"),
        Value::Array(items) => return items.iter().try_for_each(no_private_key),
        Value::Object(map) => {
            if map.keys().any(|k| k.contains("PRIVATE KEY")) {
                true
            } else {
                return map.values().try_for_each(no_private_key);
            }
        }
        _ => false,
    };
    if found {
        return Err("holds a private key, and the model holds no secret".into());
    }
    Ok(())
}

/// Every file of the model at `path`, by relative path: a directory walked without following a
/// symlink, or a fleet file alone as `fleet.json`.
fn read_tree(path: &Path, bounds: &Bounds) -> Result<BTreeMap<String, Vec<u8>>, String> {
    // The root is the operator's own choice, so a link to it is resolved; nothing under it is.
    let root = std::fs::canonicalize(path).map_err(|e| format!("model {}: {e}", path.display()))?;
    let meta = std::fs::metadata(&root).map_err(|e| format!("model {}: {e}", path.display()))?;
    let mut files = BTreeMap::new();
    if meta.is_file() {
        files.insert(
            "fleet.json".to_owned(),
            read_file(&root, "fleet.json", bounds)?,
        );
        return Ok(files);
    }
    let mut total = 0;
    walk(&root, "", bounds, &mut files, &mut total)?;
    Ok(files)
}

fn walk(
    dir: &Path,
    rel: &str,
    bounds: &Bounds,
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut usize,
) -> Result<(), String> {
    // groups/ plus the deepest group path is the deepest a model goes.
    if rel.split('/').count() > bounds.max_group_depth + 1 {
        return Err(format!("{rel}: the model's directories are too deep"));
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(format!("{rel}: a file name that is not UTF-8"));
        };
        if !name.starts_with('.') {
            entries.push((name, entry.path()));
        }
    }
    entries.sort();
    for (name, at) in entries {
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let meta = std::fs::symlink_metadata(&at).map_err(|e| format!("{path}: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{path}: a symlink, which a model never follows"));
        }
        if meta.is_dir() {
            walk(&at, &path, bounds, files, total)?;
            continue;
        }
        if files.len() == bounds.max_files {
            return Err(format!(
                "the model has more than {} files",
                bounds.max_files
            ));
        }
        let bytes = read_file(&at, &path, bounds)?;
        *total += bytes.len();
        if *total > bounds.max_total_bytes {
            return Err(format!(
                "the model has more than {} bytes",
                bounds.max_total_bytes
            ));
        }
        files.insert(path, bytes);
    }
    Ok(())
}

/// Reads one regular file, at most one byte past the bound, so a huge file costs no more than
/// that. The open itself refuses a symlink and never blocks (a FIFO swapped in after the walk
/// looked), and what was opened must be a regular file with one link: a hard link would bring
/// in a file from outside the model.
fn read_file(at: &Path, path: &str, bounds: &Bounds) -> Result<Vec<u8>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK,
    );
    let file = options.open(at).map_err(|e| format!("{path}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
        return Err(format!(
            "{path}: a hard link, which a model does not follow"
        ));
    }
    let mut bytes = Vec::new();
    file.take(bounds.max_file_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{path}: {e}"))?;
    if bytes.len() > bounds.max_file_bytes {
        return Err(format!("{path}: more than {} bytes", bounds.max_file_bytes));
    }
    Ok(bytes)
}

/// What identifies a model's files now: each path with its stamp, without following symlinks
/// or reading content; hidden entries are left out as the loader leaves them out.
type TreeStamp = Option<Vec<(PathBuf, Option<FileStamp>)>>;

fn tree_stamp(path: &Path, bounds: &Bounds) -> TreeStamp {
    type Out = Vec<(PathBuf, Option<FileStamp>)>;
    // As deep as the loader goes (`walk`), and as many entries as it reads.
    let (limit, deepest) = (bounds.max_files, bounds.max_group_depth + 1);
    fn walk(dir: &Path, depth: usize, out: &mut Out, limit: usize, deepest: usize) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<PathBuf> = entries
            .flatten()
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .map(|e| e.path())
            .collect();
        entries.sort();
        for at in entries {
            if out.len() > limit {
                return;
            }
            let stamp = file_stamp(&at);
            let is_dir = std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir());
            out.push((at.clone(), stamp));
            if is_dir && depth + 1 < deepest {
                walk(&at, depth + 1, out, limit, deepest);
            }
        }
    }
    let meta = std::fs::metadata(path).ok()?;
    let mut out = vec![(path.to_path_buf(), file_stamp(path))];
    if meta.is_dir() {
        walk(path, 0, &mut out, limit, deepest);
    }
    Some(out)
}

/// How often a model directory is looked at for changes: a walk of every file, so slower than
/// a single file's poll.
pub const TREE_POLL: Duration = Duration::from_secs(1);

/// The admin's fleet workspace (0010 §12): the model at a path, read again when any of its
/// files changes; a model that does not load leaves the last one in force.
#[derive(Clone)]
pub struct Workspace {
    path: PathBuf,
    bounds: Bounds,
    loaded: TreeStamp,
    model: Arc<RwLock<Arc<Model>>>,
}

impl Workspace {
    /// Reads the model at `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<Workspace, String> {
        let path = path.as_ref().to_path_buf();
        let bounds = Bounds::default();
        let loaded = tree_stamp(&path, &bounds);
        let model = Model::load_with(&path, &bounds)?;
        Ok(Workspace {
            path,
            bounds,
            loaded,
            model: Arc::new(RwLock::new(Arc::new(model))),
        })
    }

    /// The model in force.
    pub fn model(&self) -> Arc<Model> {
        self.model.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reads the model again; one that does not load leaves the last one in force.
    pub fn reload(&self) -> Result<(), String> {
        let model = Model::load_with(&self.path, &self.bounds)?;
        *self.model.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(model);
        Ok(())
    }

    /// Reloads the model whenever its files change from what `load` read, telling `on_reload`
    /// how it went, until the future is dropped.
    pub fn watch(
        &self,
        on_reload: impl Fn(Result<(), String>) + Send + 'static,
    ) -> impl Future<Output = ()> + Send + 'static {
        // A walk of every file, and a reload of all of them, are blocking work: neither runs
        // on the runtime's own threads.
        let (path, bounds) = (self.path.clone(), self.bounds.clone());
        let stamp = move || {
            let (path, bounds) = (path.clone(), bounds.clone());
            async move {
                tokio::task::spawn_blocking(move || tree_stamp(&path, &bounds))
                    .await
                    .unwrap_or(None)
            }
        };
        let workspace = self.clone();
        let reload = move || {
            let workspace = workspace.clone();
            async move {
                tokio::task::spawn_blocking(move || workspace.reload())
                    .await
                    .unwrap_or_else(|e| Err(format!("reloading the model: {e}")))
            }
        };
        watch_since_async(TREE_POLL, stamp, self.loaded.clone(), reload, on_reload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir = std::env::temp_dir()
                .join(format!("chisel-model-unit-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the read returned instead of blocking")
    }

    /// The walk saw a regular file; if a symlink takes its place before the open, the open
    /// itself refuses to follow it (the review's TOCTOU gap).
    #[cfg(unix)]
    #[test]
    fn a_file_swapped_for_a_symlink_after_the_walk_is_not_followed() {
        let scratch = Scratch::new("swap");
        let outside = scratch.0.join("outside.json");
        std::fs::write(&outside, "{}").unwrap();
        let link = scratch.0.join("a.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let e = read_file(&link, "nodes/a.json", &Bounds::default()).expect_err("not followed");
        assert!(e.contains("nodes/a.json"), "{e}");
    }

    /// A FIFO swapped in after the walk neither blocks the open nor is read.
    #[cfg(unix)]
    #[test]
    fn a_fifo_opened_directly_is_refused_without_blocking() {
        let scratch = Scratch::new("fifo");
        let fifo = scratch.0.join("a.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let e = within(move || read_file(&fifo, "nodes/a.json", &Bounds::default()))
            .expect_err("a FIFO is refused");
        assert!(e.contains("not a regular file"), "{e}");
    }

    /// The watcher's walk goes no deeper than the loader's.
    #[test]
    fn the_tree_stamp_is_bounded_in_depth() {
        let scratch = Scratch::new("deep");
        let bounds = Bounds::default();
        let mut deep = scratch.0.clone();
        for i in 0..bounds.max_group_depth + 10 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let stamp = tree_stamp(&scratch.0, &bounds).expect("a stamp");
        let depth = |p: &Path| p.strip_prefix(&scratch.0).unwrap().components().count();
        let deepest = stamp.iter().map(|(p, _)| depth(p)).max().unwrap();
        assert!(
            deepest <= bounds.max_group_depth + 1,
            "walked {deepest} levels deep"
        );
    }
}
