//! The index of a fleet model (decision 0021 §12): selectors resolved, group membership and
//! labels looked up, and each node's neighbours, built once from a [`Model`]. A library, so the
//! app core (in memory, on the admin's machine) and a service (beside the repository it hosts)
//! run the same code; the files stay the source of truth and the index is disposable.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{Bounds, Model, Relation, Selector, Share, ancestors};

/// A model's lookups, by node name.
#[derive(Debug, Clone, Default)]
pub struct Index {
    nodes: BTreeSet<String>,
    by_id: BTreeMap<String, String>,
    /// Every group path any node sits under, with its members (subgroups' included).
    groups: BTreeMap<String, BTreeSet<String>>,
    labels: BTreeMap<String, BTreeSet<String>>,
    neighbours: BTreeMap<String, BTreeSet<String>>,
    /// The model's bounds, for reading a selector as the model was read.
    bounds: Bounds,
}

impl Index {
    /// Indexes `model`.
    pub fn new(model: &Model) -> Index {
        let mut index = Index {
            bounds: model.bounds().clone(),
            ..Index::default()
        };
        for (name, node) in model.nodes() {
            index.nodes.insert(name.clone());
            index.by_id.insert(node.fingerprint.clone(), name.clone());
            if let Some(group) = &node.group {
                for at in ancestors(group) {
                    let members = index.groups.entry(at.to_owned()).or_default();
                    members.insert(name.clone());
                }
            }
            for label in &node.labels {
                index
                    .labels
                    .entry(label.clone())
                    .or_default()
                    .insert(name.clone());
            }
        }
        let mut pairs = Vec::new();
        index.each_grant(model, |accepts, peer, _| pairs.push((accepts, peer)));
        for (a, b) in pairs {
            index
                .neighbours
                .entry(a.clone())
                .or_default()
                .insert(b.clone());
            index.neighbours.entry(b).or_default().insert(a);
        }
        index
    }

    /// The names of the nodes `selector` covers; none is not an error here.
    pub fn resolve(&self, selector: &Selector) -> BTreeSet<String> {
        let none = BTreeSet::new();
        match selector {
            Selector::Node(name) => self.nodes.get(name).into_iter().cloned().collect(),
            Selector::Group(path) => self.groups.get(path).unwrap_or(&none).clone(),
            Selector::Labels(labels) => {
                let mut sets = labels.iter().map(|l| self.labels.get(l).unwrap_or(&none));
                let first = sets.next().cloned().unwrap_or_default();
                sets.fold(first, |acc, set| acc.intersection(set).cloned().collect())
            }
        }
    }

    /// The names of the nodes the selector text covers.
    pub fn select(&self, text: &str) -> Result<BTreeSet<String>, String> {
        Ok(self.resolve(&Selector::parse(text, &self.bounds)?))
    }

    /// The union of what `selectors` cover; a selector that does not parse covers nothing (the
    /// model was checked when it loaded).
    pub fn side(&self, selectors: &[String]) -> BTreeSet<String> {
        selectors
            .iter()
            .filter_map(|s| self.select(s).ok())
            .flatten()
            .collect()
    }

    /// The members of group `path`, its subgroups' included.
    pub fn members(&self, path: &str) -> BTreeSet<String> {
        self.groups.get(path).cloned().unwrap_or_default()
    }

    /// The name of the node with id `id`.
    pub fn name_of(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(String::as_str)
    }

    /// The nodes a relation connects to `name`: the only nodes its view may name (§3).
    pub fn neighbours(&self, name: &str) -> BTreeSet<String> {
        self.neighbours.get(name).cloned().unwrap_or_default()
    }

    /// Calls `grant(accepts, peer, what)` for every pair the model connects: `accepts` is the
    /// node whose view names `peer`, for `what`. Each relation's pairs, then each shared
    /// group's.
    pub(crate) fn each_grant<'m>(
        &self,
        model: &'m Model,
        mut grant: impl FnMut(String, String, Granted<'m>),
    ) {
        for relation in model.relations().values() {
            match relation {
                Relation::Link { from, to, remotes } => {
                    let from = self.side(from);
                    for accepts in self.side(to) {
                        for peer in from.iter().filter(|p| **p != accepts) {
                            grant(accepts.clone(), peer.clone(), Granted::Remotes(remotes));
                        }
                    }
                }
                Relation::Reach { from, networks } => {
                    let from = self.side(from);
                    for network in networks.iter().filter_map(|n| model.networks().get(n)) {
                        for peer in from.iter().filter(|p| **p != network.owner) {
                            let what = Granted::Network(&network.cidr);
                            grant(network.owner.clone(), peer.clone(), what);
                        }
                    }
                }
            }
        }
        for (path, group) in model.groups() {
            if group.share == Some(Share::Members) {
                let members = self.members(path);
                for a in &members {
                    for b in members.iter().filter(|b| *b != a) {
                        grant(a.clone(), b.clone(), Granted::Member);
                    }
                }
            }
        }
    }
}

/// What a relation gives the peer it names in the accepting node's view.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Granted<'m> {
    /// A link: the remotes the peer may open.
    Remotes(&'m [String]),
    /// A reach: a network the accepting node offers.
    Network(&'m str),
    /// A shared group: the peer is a fellow member.
    Member,
}
