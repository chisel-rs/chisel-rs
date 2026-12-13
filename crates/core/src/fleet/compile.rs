//! The fleet compiler (decision 0021 §3): a pure function from a [`Model`] to one pushable
//! config per node, deterministic to the byte. No clock, no environment, and no hash-map order
//! reaches the output: every map is a `BTreeMap` and every list is sorted.
//!
//! **The neighbour rule.** A node's view names another node only if a relation connects the
//! two, and names a network only if the node offers it to a peer that may reach it:
//!
//! - a `link` gives each node of `to` an identity entry for each node of `from`, with the
//!   relation's `remotes`;
//! - a `reach` gives the node offering each network an identity entry for each node of `from`,
//!   with the network in its `vpn.allow`;
//! - a group with `share: "members"` gives each of its members an entry for every other member
//!   (with no remotes of its own): widened disclosure, chosen in the model, bounded to the group;
//! - a node's global `policy` is that of its nearest group that sets one, and its `override`
//!   is merged over the result last.
//!
//! So a node never learns the group tree, its own group path or labels (0021 question 7), how
//! many nodes exist, or a relation it is not part of. Identity entries are named by the peer's
//! node name, which is how the node names the identity it holds for that peer's key.
//!
//! Role symmetry (decision 0017 §3.8): a view is the same pushable config for a server node
//! and a client node; nothing here asks which one a node is.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::canonical;
use super::index::{Granted, Index};
use super::model::{ERROR_MAX, Model, Selector, ancestors};
use super::plan::{check_schema, merge_patch};
use super::release::View;
use crate::control::safe_text;
use crate::prefix::Prefix;

/// What [`compile`] gives: the model revision it compiled, and every node's view by node id.
#[derive(Debug, Clone, PartialEq)]
pub struct Compiled {
    /// The model's canonical tree hash (§12).
    pub model: String,
    /// Each node's view, by node id.
    pub views: BTreeMap<String, View>,
}

impl Compiled {
    /// The canonical JSON of `{"model", "views": {<node id>: <view>}}`: the golden form.
    pub fn canonical(&self) -> Result<Vec<u8>, String> {
        let views: Map<String, Value> = self
            .views
            .iter()
            .map(|(id, view)| (id.clone(), view.to_value()))
            .collect();
        canonical::encode(&json!({"model": self.model, "views": views}))
    }
}

/// One peer's entry in a node's view, as the relations build it.
#[derive(Default)]
struct Entry {
    remotes: BTreeSet<String>,
    networks: BTreeSet<String>,
}

impl Entry {
    fn to_value(&self) -> Value {
        let mut entry = Map::new();
        entry.insert("remotes".into(), json!(self.remotes));
        if !self.networks.is_empty() {
            entry.insert("vpn".into(), json!({"allow": self.networks}));
        }
        entry.into()
    }
}

/// Compiles `model` into one view per node. An error names the file at fault: a selector that
/// covers no node, or an override that leaves a view no node would take.
pub fn compile(model: &Model) -> Result<Compiled, String> {
    compile_checked(model).map_err(|e| safe_text(&e, ERROR_MAX))
}

fn compile_checked(model: &Model) -> Result<Compiled, String> {
    let index = Index::new(model);
    for (name, relation) in model.relations() {
        for text in relation.selectors() {
            let selector = Selector::parse(text, model.bounds())?;
            if index.resolve(&selector).is_empty() {
                return Err(format!(
                    "relations/{name}.json: selector '{text}' covers no node"
                ));
            }
        }
    }
    let mut entries: BTreeMap<String, BTreeMap<String, Entry>> = BTreeMap::new();
    let mut failed = None;
    index.each_grant(model, |accepts, peer, what| {
        let entry = entries.entry(accepts).or_default().entry(peer).or_default();
        match what {
            Granted::Remotes(remotes) => entry.remotes.extend(remotes.iter().cloned()),
            // Written in the prefix's own form, so two spellings of one network are one entry.
            Granted::Network(cidr) => match Prefix::parse(cidr) {
                Ok(prefix) => {
                    entry.networks.insert(prefix.to_string());
                }
                Err(e) => failed = Some(format!("network '{cidr}': {e}")),
            },
            Granted::Member => {}
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    let mut views = BTreeMap::new();
    for (name, node) in model.nodes() {
        let mut config = Map::new();
        if let Some(peers) = entries.get(name) {
            let identities: Map<String, Value> = peers
                .iter()
                .map(|(peer, entry)| (peer.clone(), entry.to_value()))
                .collect();
            config.insert("identities".into(), identities.into());
        }
        if let Some(policy) = nearest_policy(model, node.group.as_deref()) {
            config.insert("policy".into(), policy.clone().into());
        }
        if let Some(patch) = &node.overrides {
            config = merge_patch(&config, &Value::Object(patch.clone()));
            // The neighbour rule holds for the whole view: an override may change what a
            // relation gives a peer, never name a node no relation connects.
            let connected = entries.get(name);
            let named = config.get("identities").and_then(Value::as_object);
            for peer in named.into_iter().flat_map(Map::keys) {
                if !connected.is_some_and(|peers| peers.contains_key(peer)) {
                    return Err(format!(
                        "nodes/{name}.json: the override names identity '{peer}', which no \
                         relation connects to this node"
                    ));
                }
            }
        }
        check_schema(&config)
            .map_err(|e| format!("nodes/{name}.json: the view is not pushable: {e}"))?;
        let view = View {
            fleet: model.fleet().to_owned(),
            target: node.fingerprint.clone(),
            config,
        };
        views.insert(node.fingerprint.clone(), view);
    }
    Ok(Compiled {
        model: model.hash(),
        views,
    })
}

/// The policy of the deepest group on `group`'s path that sets one.
fn nearest_policy<'m>(model: &'m Model, group: Option<&str>) -> Option<&'m Map<String, Value>> {
    ancestors(group?).find_map(|at| model.groups().get(at)?.policy.as_ref())
}
