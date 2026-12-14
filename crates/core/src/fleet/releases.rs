//! Releases on the admin's side (decision 0021 §4 and §8): a release built from the model, its
//! header signed once whatever the fleet's size, each signature made only after the signer's
//! own recompile gives the header's root, and the archive that answers what a node was told.
//!
//! - [`build`] compiles the model and makes one leaf per node: an unchanged node keeps its salt
//!   and leaf from the base release, a changed one gets a fresh salt. It refuses a release that
//!   changes more nodes than the admin confirmed (`max_changed`), and one that changes a node
//!   none of the planned signers can sign for, by the `signers` and `approvals` its groups name.
//! - [`sign`] is the same for the proposer and every co-signer: it runs [`verify`], which
//!   recompiles the model the signer has and compares roots exactly, and only then asks the
//!   [`Signer`]. Nobody signs a root they did not compute; the record's salts are the only thing
//!   taken from it, and they change no view.
//! - The [`Archive`] keeps one file per release (`<n>.json`, private, canonical JSON): the header
//!   and its signatures, the planned signers, and for every node its salt, rollout entry, leaf
//!   and whether its view changed. It holds no view and no key; with the model revision it
//!   proves what a node was told ([`Record::prove`]) with that node's view alone. It is read
//!   from disk at every use, so an edit or a new release is seen at once, and read strictly: a
//!   record whose leaves do not hash up to its root, or whose signatures do not hold, is refused.
//!
//! Role symmetry (decision 0017): a release is built on the admin's machine for server and
//! client nodes alike; nothing here asks which one a node is.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};

use super::bundle::{self, MAX_SIGNATURES, Signature};
use super::canonical;
use super::compile::{Compiled, compile};
use super::model::{Model, ancestors};
use super::push::Signer;
use super::release::{self, Digest, Fields, Header, Own, Part, Rollout, View};
use super::topology::is_node_id;
use crate::control::safe_text;
use crate::fsperm;

/// The largest archive record read: room for a million nodes.
pub const MAX_RECORD_BYTES: usize = 256 << 20;
/// The most nodes one release may hold (the archive's bound; the model's is lower).
pub const MAX_NODES: usize = 1 << 20;
/// How long a release is valid unless the admin says otherwise: a node's default
/// `max_release_days`.
pub const DEFAULT_VALID_FOR: SignedDuration = SignedDuration::from_hours(7 * 24);
/// The longest a release may be made valid for.
pub const MAX_VALID_FOR: SignedDuration = SignedDuration::from_hours(366 * 24);
/// The most characters of model- or node-written text an error carries.
const TEXT_MAX: usize = 256;

const KIND: &str = "release-archive";

/// Why a release was not built, signed, read or proved. [`Error::code`] is stable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The request or the model is wrong: no signer planned, no node, a compile error.
    Invalid(String),
    /// More nodes change than the admin confirmed.
    TooWide { changed: usize, confirmed: usize },
    /// The release changes a node that the planned signers cannot sign for.
    Unsignable { node: String, why: String },
    /// The model at hand is not the revision the release was compiled from.
    ModelMismatch { ours: String, theirs: String },
    /// The recompile gives another root than the header's.
    RootMismatch { ours: Digest, theirs: Digest },
    /// The record disagrees with the recompile otherwise: its nodes, a leaf, a changed flag.
    Mismatch(String),
    /// A key the release did not plan for.
    NotPlanned(String),
    /// That key has signed already.
    AlreadySigned(String),
    /// The signer failed, or gave back something other than one more signature.
    Signer(String),
    /// The archive could not be read or written, or holds something it should not.
    Archive(String),
}

impl Error {
    /// The stable code: what `chisel admin release` and the control socket report.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Invalid(_) => "invalid",
            Error::TooWide { .. } => "too_wide",
            Error::Unsignable { .. } => "unsignable",
            Error::ModelMismatch { .. } => "model_mismatch",
            Error::RootMismatch { .. } => "root_mismatch",
            Error::Mismatch(_) => "mismatch",
            Error::NotPlanned(_) => "not_planned",
            Error::AlreadySigned(_) => "already_signed",
            Error::Signer(_) => "signer",
            Error::Archive(_) => "archive",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(why) | Error::Mismatch(why) | Error::Signer(why) => f.write_str(why),
            Error::Archive(why) => write!(f, "release archive: {why}"),
            Error::TooWide { changed, confirmed } => write!(
                f,
                "the release changes {changed} nodes, more than the {confirmed} confirmed: \
                 check the plan, then confirm with --max-changed {changed}"
            ),
            Error::Unsignable { node, why } => write!(f, "node {node}: {why}"),
            Error::ModelMismatch { ours, theirs } => write!(
                f,
                "the model here is {ours}, but the release was compiled from {theirs}: check \
                 out that revision"
            ),
            Error::RootMismatch { ours, theirs } => write!(
                f,
                "this recompile gives root {ours}, but the header says {theirs}: not signing"
            ),
            Error::NotPlanned(key) => write!(f, "{key} is not a signer this release planned"),
            Error::AlreadySigned(key) => write!(f, "{key} has signed this release already"),
        }
    }
}

impl std::error::Error for Error {}

fn archive_error(why: impl std::fmt::Display) -> Error {
    Error::Archive(why.to_string())
}

/// How a release is built.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    pub issued: Timestamp,
    /// `not_after` is `issued` plus this.
    pub valid_for: SignedDuration,
    /// The most nodes the admin confirmed may change (removed nodes count).
    pub max_changed: usize,
    /// The fingerprints of the keys that will sign it.
    pub signers: Vec<String>,
}

impl Options {
    /// Issued at `issued`, valid for [`DEFAULT_VALID_FOR`].
    pub fn new(issued: Timestamp, max_changed: usize, signers: Vec<String>) -> Options {
        Options {
            issued,
            valid_for: DEFAULT_VALID_FOR,
            max_changed,
            signers,
        }
    }

    /// Issued now, by this machine's clock.
    pub fn now(max_changed: usize, signers: Vec<String>) -> Options {
        Options::new(Timestamp::now(), max_changed, signers)
    }

    /// Valid for `valid_for` instead (`--valid-for`).
    pub fn valid_for(mut self, valid_for: std::time::Duration) -> Result<Options, Error> {
        self.valid_for = SignedDuration::try_from(valid_for)
            .map_err(|e| Error::Invalid(format!("valid for {valid_for:?}: {e}")))?;
        Ok(self)
    }
}

/// One node's entry in a release: what its leaf is made of, beside its view, and who signs
/// for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub salt: [u8; 32],
    pub rollout: Rollout,
    pub leaf: Digest,
    /// Whether its view changed since the base release (or it is new).
    pub changed: bool,
    /// Who signs for it from this release on, by the groups it sits under in the model.
    pub authority: Arc<Authority>,
    /// Who signed for it in the base release, when that is someone else: the change of hands
    /// needs them too.
    pub prior: Option<Arc<Authority>>,
}

impl Entry {
    /// Whether the release needs approvals for it: its view changed, or who signs for it did.
    fn moved(&self) -> bool {
        self.changed || self.prior.is_some()
    }
}

/// Who may sign for a node: the signers its groups name, and how many of them must.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Authority {
    /// Key fingerprints, sorted and distinct.
    pub signers: Vec<String>,
    pub approvals: u32,
}

/// One release as the archive keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The header and every signature it has so far.
    pub header: Header,
    /// The release it was built on, whose unchanged leaves it keeps.
    pub base: Option<u64>,
    /// The fingerprints of the keys planned to sign it, sorted.
    pub signers: Vec<String>,
    /// Every node's entry, by node id: the leaves' order.
    pub nodes: BTreeMap<String, Entry>,
    /// The ids of nodes in the base release that this one no longer has, sorted.
    pub removed: Vec<String>,
}

/// A changed node that does not yet have the signatures it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// Its name in the model.
    pub node: String,
    pub need: u32,
    pub have: u32,
}

/// What a recompile found a record to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub release: u64,
    /// The names of the nodes whose views changed or are new, sorted.
    pub changed: Vec<String>,
    /// The ids of the nodes removed since the base release.
    pub removed: Vec<String>,
    pub unchanged: usize,
    /// The distinct keys that have signed, sorted.
    pub signed: Vec<String>,
    /// The names of the nodes whose signers or approvals change, sorted: each needs the
    /// signers it had as well as the ones it gets.
    pub authority: Vec<String>,
    /// Changed nodes still short of signatures; none means every node will take it.
    pub waiting: Vec<Waiting>,
}

/// What a node was told in a release (§8), from the archive alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    pub release: u64,
    pub root: Digest,
    /// The model revision it was compiled from: its view is that revision's compile.
    pub model: String,
    pub leaf: Digest,
    pub salt: [u8; 32],
    pub rollout: Rollout,
    pub changed: bool,
    /// The keys that signed the header, sorted.
    pub signers: Vec<String>,
}

impl Authority {
    /// Who signs for node `name` in `model`: the union of the signers of every group it sits
    /// under, and the most approvals any of them asks (one if none does).
    fn of(model: &Model, name: &str) -> Authority {
        let mut signers = BTreeSet::new();
        let mut approvals = 1;
        let group = model.nodes().get(name).and_then(|n| n.group.as_deref());
        for at in group.into_iter().flat_map(ancestors) {
            if let Some(group) = model.groups().get(at) {
                signers.extend(group.signers.iter().cloned());
                approvals = approvals.max(group.approvals.unwrap_or(1));
            }
        }
        Authority {
            signers: signers.into_iter().collect(),
            approvals,
        }
    }

    /// How many of `keys` may sign for it.
    fn count(&self, keys: &[String]) -> u32 {
        let have = keys
            .iter()
            .filter(|k| self.signers.binary_search(k).is_ok())
            .count();
        u32::try_from(have).unwrap_or(u32::MAX)
    }

    /// Why `keys` are too few for it, if they are.
    fn short(&self, keys: &[String]) -> Option<String> {
        let have = self.count(keys);
        if have >= self.approvals {
            None
        } else if self.signers.is_empty() {
            Some("no group it sits under names a signer, so no release can change it".to_owned())
        } else if have == 0 {
            Some("none of the planned signers can sign for it".to_owned())
        } else {
            Some(format!(
                "it needs {} of its signers, and the release plans {have}",
                self.approvals
            ))
        }
    }
}

/// Every node's [`Authority`] in one model, made once per group.
struct Authorities<'m> {
    model: &'m Model,
    names: BTreeMap<&'m str, &'m str>,
    by_group: BTreeMap<Option<&'m str>, Arc<Authority>>,
}

impl<'m> Authorities<'m> {
    fn of(model: &'m Model) -> Authorities<'m> {
        Authorities {
            model,
            names: names(model),
            by_group: BTreeMap::new(),
        }
    }

    /// Who signs for node `id`.
    fn get(&mut self, id: &str) -> Arc<Authority> {
        let name = self.names.get(id).copied().unwrap_or(id);
        let node = self.model.nodes().get_key_value(name);
        let group = node.and_then(|(_, n)| n.group.as_deref());
        let model = self.model;
        self.by_group
            .entry(group)
            .or_insert_with(|| Arc::new(Authority::of(model, name)))
            .clone()
    }
}

/// Who signed for node `id` in `base`, when that is not `now`.
fn prior(base: Option<&Record>, id: &str, now: &Arc<Authority>) -> Option<Arc<Authority>> {
    base.and_then(|b| b.nodes.get(id))
        .map(|old| old.authority.clone())
        .filter(|old| old != now)
}

/// The model's node names by id.
fn names(model: &Model) -> BTreeMap<&str, &str> {
    model
        .nodes()
        .iter()
        .map(|(name, node)| (node.fingerprint.as_str(), name.as_str()))
        .collect()
}

/// A changed node's rollout entry: every node at once, from the moment it is issued. Signed
/// waves come later (0021 §6, slice D6).
fn rollout(header: &Header) -> Rollout {
    Rollout {
        wave: 0,
        not_before: header.issued,
    }
}

fn fresh_salt() -> Result<[u8; 32], Error> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| Error::Invalid(format!("system randomness: {e}")))?;
    Ok(salt)
}

fn leaf(entry_salt: &[u8; 32], view: &View, rollout: &Rollout) -> Result<Digest, Error> {
    release::leaf(entry_salt, view, rollout).map_err(|e| Error::Invalid(e.to_string()))
}

/// The root over the leaves, in node-id order.
fn root(leaves: &[Digest]) -> Result<Digest, Error> {
    release::root(leaves).ok_or_else(|| Error::Invalid("a release needs at least one node".into()))
}

/// The bytes every signature on `header` covers.
fn signed_bytes(header: &Header) -> Result<Vec<u8>, Error> {
    header
        .signed_bytes()
        .map_err(|e| Error::Invalid(e.to_string()))
}

/// Refused unless `model` is the revision `header` was compiled from.
fn same_model(header: &Header, model: &Model) -> Result<(), Error> {
    let ours = model.hash();
    if header.model != ours {
        return Err(Error::ModelMismatch {
            ours,
            theirs: header.model.clone(),
        });
    }
    Ok(())
}

/// The planned signers, checked and sorted.
fn planned(signers: &[String]) -> Result<Vec<String>, Error> {
    let set: BTreeSet<&String> = signers.iter().collect();
    if set.is_empty() {
        return Err(Error::Invalid(
            "a release needs at least one planned signer".into(),
        ));
    }
    if set.len() > MAX_SIGNATURES {
        return Err(Error::Invalid(format!(
            "{} planned signers; at most {MAX_SIGNATURES} are allowed",
            set.len()
        )));
    }
    if let Some(bad) = set.iter().find(|s| !is_node_id(s)) {
        return Err(Error::Invalid(format!(
            "signer '{}' is not a key fingerprint",
            safe_text(bad, TEXT_MAX)
        )));
    }
    Ok(set.into_iter().cloned().collect())
}

/// Builds release `release` of `model` on `base`, unsigned.
pub fn build(
    model: &Model,
    base: Option<&Record>,
    release: u64,
    options: &Options,
) -> Result<Record, Error> {
    if release == 0 {
        return Err(Error::Invalid("release numbers start at 1".into()));
    }
    if let Some(base) = base {
        if base.header.fleet != model.fleet() {
            return Err(Error::Invalid(
                "the base release is of another fleet".into(),
            ));
        }
        if release <= base.header.release {
            return Err(Error::Invalid(format!(
                "release {release} is not after its base, {}",
                base.header.release
            )));
        }
    }
    let signers = planned(&options.signers)?;
    if options.valid_for <= SignedDuration::ZERO || options.valid_for > MAX_VALID_FOR {
        return Err(Error::Invalid(format!(
            "a release is valid for more than nothing and at most {} days",
            MAX_VALID_FOR.as_hours() / 24
        )));
    }
    let not_after = options
        .issued
        .checked_add(options.valid_for)
        .map_err(|e| Error::Invalid(format!("not_after: {e}")))?;
    let compiled = compile(model).map_err(Error::Invalid)?;
    let mut header = Header {
        fleet: model.fleet().to_owned(),
        release,
        model: compiled.model.clone(),
        root: Digest([0; 32]),
        issued: options.issued,
        not_after,
        signatures: Vec::new(),
    };
    let fresh = rollout(&header);
    let mut authorities = Authorities::of(model);
    let mut nodes = BTreeMap::new();
    for (id, view) in &compiled.views {
        let kept = match base.and_then(|b| b.nodes.get(id)) {
            Some(old) if leaf(&old.salt, view, &old.rollout)?.same(&old.leaf) => Some(old),
            _ => None,
        };
        let authority = authorities.get(id);
        let prior = prior(base, id, &authority);
        let entry = match kept {
            Some(old) => Entry {
                changed: false,
                authority,
                prior,
                ..old.clone()
            },
            None => {
                let salt = fresh_salt()?;
                Entry {
                    leaf: leaf(&salt, view, &fresh)?,
                    salt,
                    rollout: fresh.clone(),
                    changed: true,
                    authority,
                    prior,
                }
            }
        };
        nodes.insert(id.clone(), entry);
    }
    let removed = removed(base, &compiled);
    let leaves: Vec<Digest> = nodes.values().map(|e| e.leaf).collect();
    header.root = root(&leaves)?;
    let record = Record {
        header,
        base: base.map(|b| b.header.release),
        signers,
        nodes,
        removed,
    };
    record.guard(model, options.max_changed)?;
    Ok(record)
}

/// The ids of `base`'s nodes that `compiled` no longer has.
fn removed(base: Option<&Record>, compiled: &Compiled) -> Vec<String> {
    let Some(base) = base else {
        return Vec::new();
    };
    base.nodes
        .keys()
        .filter(|id| !compiled.views.contains_key(*id))
        .cloned()
        .collect()
}

/// Recompiles `model` and checks `record` against it: the model revision, the base, every
/// leaf from this compile's views and the record's salts, the root exactly, the changed flags,
/// who signs for every node (this model's groups, and the base's when they differ), the width
/// the admin confirms and the planned signers' reach. The proposer's word is taken for nothing
/// but the salts.
pub fn verify(
    record: &Record,
    model: &Model,
    base: Option<&Record>,
    max_changed: usize,
) -> Result<Summary, Error> {
    let header = &record.header;
    same_model(header, model)?;
    if header.fleet != model.fleet() {
        return Err(Error::Mismatch("the release is of another fleet".into()));
    }
    if record.base != base.map(|b| b.header.release) {
        return Err(Error::Mismatch(format!(
            "the release was built on {}, not on the base given",
            record
                .base
                .map_or("no release".to_owned(), |n| format!("release {n}"))
        )));
    }
    let compiled = compile(model).map_err(Error::Invalid)?;
    if compiled.views.len() != record.nodes.len() || !compiled.views.keys().eq(record.nodes.keys())
    {
        return Err(Error::Mismatch(
            "the release holds other nodes than this compile".into(),
        ));
    }
    let mut leaves = Vec::with_capacity(record.nodes.len());
    for (view, entry) in compiled.views.values().zip(record.nodes.values()) {
        leaves.push(leaf(&entry.salt, view, &entry.rollout)?);
    }
    let ours = root(&leaves)?;
    if !ours.same(&header.root) {
        return Err(Error::RootMismatch {
            ours,
            theirs: header.root,
        });
    }
    let fresh = rollout(header);
    let mut authorities = Authorities::of(model);
    for ((id, entry), ours) in record.nodes.iter().zip(&leaves) {
        let shown = || safe_text(id, TEXT_MAX);
        let authority = authorities.get(id);
        if entry.prior != prior(base, id, &authority) || entry.authority != authority {
            return Err(Error::Mismatch(format!(
                "node {}: who signs for it is not what this compile and its base say",
                shown()
            )));
        }
        if !entry.leaf.same(ours) {
            return Err(Error::Mismatch(format!(
                "node {}: its stated leaf is not this compile's",
                shown()
            )));
        }
        let kept = base
            .and_then(|b| b.nodes.get(id))
            .is_some_and(|old| old.leaf.same(ours));
        if entry.changed == kept {
            return Err(Error::Mismatch(format!(
                "node {}: the release calls it {}, this compile {}",
                shown(),
                if entry.changed {
                    "changed"
                } else {
                    "unchanged"
                },
                if kept { "unchanged" } else { "changed" },
            )));
        }
        if entry.changed && entry.rollout != fresh {
            return Err(Error::Mismatch(format!(
                "node {}: a rollout entry other than this release's",
                shown()
            )));
        }
    }
    if record.removed != removed(base, &compiled) {
        return Err(Error::Mismatch(
            "the release removes other nodes than this compile".into(),
        ));
    }
    record.guard(model, max_changed)?;
    if let Some(key) = held(header)?
        .into_iter()
        .find(|k| !record.signers.contains(k))
    {
        return Err(Error::NotPlanned(key));
    }
    Ok(record.summary(model))
}

/// Signs `record` with `signer` in the namespace of `domain`, after [`verify`] holds on this
/// signer's own `model` and `base`: the proposer and every co-signer alike.
pub async fn sign(
    record: &mut Record,
    model: &Model,
    base: Option<&Record>,
    max_changed: usize,
    signer: &dyn Signer,
    domain: &str,
) -> Result<Summary, Error> {
    verify(record, model, base, max_changed)?;
    let namespace = release::namespace(domain);
    for signature in &record.header.signatures {
        if bundle::namespace_of(&signature.sig).map_err(|e| Error::Mismatch(e.to_string()))?
            != namespace
        {
            return Err(Error::Mismatch(format!(
                "the header is signed for another domain than {}",
                safe_text(domain, TEXT_MAX)
            )));
        }
    }
    let before = record.header.signatures.clone();
    let may_add = |key: &str| {
        if !record.signers.iter().any(|s| s == key) {
            return Err(Error::NotPlanned(safe_text(key, TEXT_MAX)));
        }
        if before.iter().any(|s| s.key == key) {
            return Err(Error::AlreadySigned(safe_text(key, TEXT_MAX)));
        }
        Ok(())
    };
    if let Some(key) = signer.fingerprint() {
        may_add(&key)?;
    }
    if before.len() >= MAX_SIGNATURES {
        return Err(Error::Invalid(format!(
            "the header has {MAX_SIGNATURES} signatures already"
        )));
    }
    let message = signed_bytes(&record.header)?;
    let signed = signer
        .sign_release(record.header.clone(), domain)
        .await
        .map_err(|e| Error::Signer(safe_text(&e, TEXT_MAX)))?;
    let same = signed.signed_bytes().ok().as_deref() == Some(message.as_slice());
    let added: Option<&Signature> = match signed.signatures.split_last() {
        Some((last, rest)) if same && rest == before.as_slice() => Some(last),
        _ => None,
    };
    let added = added.ok_or_else(|| {
        Error::Signer("the signer gave back something other than one more signature".into())
    })?;
    may_add(&added.key)?;
    bundle::signers(
        std::slice::from_ref(added),
        &namespace,
        &message,
        std::slice::from_ref(&added.key),
        1,
    )
    .map_err(|e| Error::Signer(format!("the new signature: {e}")))?;
    record.header.signatures.push(added.clone());
    held(&record.header)?;
    Ok(record.summary(model))
}

/// The approvals `entry` still lacks with `keys` signed, as (need, have): first of those who
/// sign for it now, then of those who did.
fn shortfall(entry: &Entry, keys: &[String]) -> Option<(u32, u32)> {
    [Some(&entry.authority), entry.prior.as_ref()]
        .into_iter()
        .flatten()
        .map(|a| (a.approvals, a.count(keys)))
        .find(|(need, have)| have < need)
}

/// The distinct keys whose signatures on `header` hold, each in its own release namespace,
/// all in one; sorted.
fn held(header: &Header) -> Result<Vec<String>, Error> {
    let Some(first) = header.signatures.first() else {
        return Ok(Vec::new());
    };
    let namespace = bundle::namespace_of(&first.sig).map_err(|e| Error::Mismatch(e.to_string()))?;
    if !namespace.starts_with(&release::namespace("")) {
        return Err(Error::Mismatch(
            "a signature on the header is not in a release namespace".into(),
        ));
    }
    let message = signed_bytes(header)?;
    let keys: Vec<String> = header.signatures.iter().map(|s| s.key.clone()).collect();
    let signers = bundle::signers(&header.signatures, &namespace, &message, &keys, 1)
        .map_err(|e| Error::Mismatch(format!("the header's signatures: {e}")))?;
    if signers.len() != header.signatures.len() {
        return Err(Error::Mismatch("a key signed the header twice".into()));
    }
    Ok(signers)
}

/// Third-party proof of what node `node` was told: `part`'s header signed by at least one of
/// `trusted` in the namespace of `domain`, and its own view (of `node`), salt and rollout entry hashing up
/// to the signed root through its proof alone. Gives the signers among `trusted`.
pub fn check_proof(
    part: &Part,
    domain: &str,
    trusted: &[String],
    node: &str,
) -> Result<Vec<String>, Error> {
    let header = &part.header;
    let message = signed_bytes(header)?;
    let signers = bundle::signers(
        &header.signatures,
        &release::namespace(domain),
        &message,
        trusted,
        1,
    )
    .map_err(|e| Error::Mismatch(format!("the header's signatures: {e}")))?;
    let own = part
        .own
        .as_ref()
        .ok_or_else(|| Error::Invalid("the part carries no view to prove".into()))?;
    if own.view.fleet != header.fleet {
        return Err(Error::Mismatch(
            "the view is of another fleet than its release".into(),
        ));
    }
    if own.view.target != node {
        return Err(Error::Mismatch(format!(
            "the view is another node's than {}",
            safe_text(node, TEXT_MAX)
        )));
    }
    let leaf = leaf(&own.salt, &own.view, &own.rollout)?;
    if !release::root_of(&leaf, &part.proof).same(&header.root) {
        return Err(Error::Mismatch(
            "the view does not hash up to the signed root".into(),
        ));
    }
    Ok(signers)
}

impl Record {
    /// Refused if more nodes change than `max_changed`, or a node the release moves (its view,
    /// or who signs for it) is out of the planned signers' reach: those who sign for it now,
    /// and those who did when it changes hands.
    fn guard(&self, model: &Model, max_changed: usize) -> Result<(), Error> {
        let changed = self.width();
        if changed > max_changed {
            return Err(Error::TooWide {
                changed,
                confirmed: max_changed,
            });
        }
        for (name, entry) in self.moved(model) {
            let why = entry.authority.short(&self.signers).or_else(|| {
                let prior = entry.prior.as_ref()?;
                let have = prior.count(&self.signers);
                (have < prior.approvals).then(|| {
                    format!(
                        "its signers change, which needs {} of the signers it had, and the \
                         release plans {have}",
                        prior.approvals
                    )
                })
            });
            if let Some(why) = why {
                return Err(Error::Unsignable {
                    node: safe_text(name, TEXT_MAX),
                    why,
                });
            }
        }
        Ok(())
    }

    /// The nodes the release moves, by their names in `model` (ids where it has none), in
    /// name order.
    fn moved<'r>(&'r self, model: &'r Model) -> Vec<(&'r str, &'r Entry)> {
        let names = names(model);
        let mut moved: Vec<(&str, &Entry)> = self
            .nodes
            .iter()
            .filter(|(_, e)| e.moved())
            .map(|(id, e)| (names.get(id.as_str()).copied().unwrap_or(id), e))
            .collect();
        moved.sort_by(|a, b| a.0.cmp(b.0));
        moved
    }

    /// What the release changes in `model` (the revision it was compiled from) and who has
    /// signed it; it does not check the signatures, which [`verify`] and [`Archive::read`] do.
    pub fn summary(&self, model: &Model) -> Summary {
        let signed = self.signed();
        let mut changed = Vec::new();
        let mut authority = Vec::new();
        let mut waiting = Vec::new();
        for (name, entry) in self.moved(model) {
            if let Some((need, have)) = shortfall(entry, &signed) {
                waiting.push(Waiting {
                    node: name.to_owned(),
                    need,
                    have,
                });
            }
            if entry.changed {
                changed.push(name.to_owned());
            }
            if entry.prior.is_some() {
                authority.push(name.to_owned());
            }
        }
        Summary {
            release: self.header.release,
            unchanged: self.nodes.len() - changed.len(),
            changed,
            removed: self.removed.clone(),
            authority,
            signed,
            waiting,
        }
    }

    /// Whether every node the release moves has the signatures it needs, and it has one at
    /// least: what makes it a base. From the record alone, its signatures checked.
    pub fn complete(&self) -> Result<bool, Error> {
        let signed = held(&self.header)?;
        Ok(!signed.is_empty()
            && self
                .nodes
                .values()
                .filter(|e| e.moved())
                .all(|e| shortfall(e, &signed).is_none()))
    }

    /// The keys that signed the header, sorted.
    pub fn signed(&self) -> Vec<String> {
        let keys: BTreeSet<&String> = self.header.signatures.iter().map(|s| &s.key).collect();
        keys.into_iter().cloned().collect()
    }

    /// The number of nodes it moves (their views, or who signs for them), removed nodes
    /// included: what `max_changed` confirms.
    pub fn width(&self) -> usize {
        self.nodes.values().filter(|e| e.moved()).count() + self.removed.len()
    }

    /// What node `id` was told in this release, from the record alone.
    pub fn told(&self, id: &str) -> Option<Told> {
        let entry = self.nodes.get(id)?;
        let signers = self.signed();
        Some(Told {
            release: self.header.release,
            root: self.header.root,
            model: self.header.model.clone(),
            leaf: entry.leaf,
            salt: entry.salt,
            rollout: entry.rollout.clone(),
            changed: entry.changed,
            signers,
        })
    }

    /// Node `id`'s whole part of this release: the header, its view in `model` (the revision
    /// the release was compiled from), its salt, its rollout entry and its inclusion proof. It
    /// names no other node's view; it is what the node is sent, and what proves to a third
    /// party what it was told.
    pub fn prove(&self, model: &Model, id: &str) -> Result<Part, Error> {
        same_model(&self.header, model)?;
        let position = self
            .nodes
            .keys()
            .position(|k| k == id)
            .ok_or_else(|| Error::Invalid("the node is not in this release".into()))?;
        let entry = &self.nodes[id];
        let compiled = compile(model).map_err(Error::Invalid)?;
        let view = compiled
            .views
            .get(id)
            .ok_or_else(|| Error::Mismatch("the model has no view of the node".into()))?;
        if !leaf(&entry.salt, view, &entry.rollout)?.same(&entry.leaf) {
            return Err(Error::Mismatch(
                "the node's view in this model is not the one in the release".into(),
            ));
        }
        let leaves: Vec<Digest> = self.nodes.values().map(|e| e.leaf).collect();
        let proof = release::proof(&leaves, position)
            .ok_or_else(|| Error::Invalid("the node is not in this release".into()))?;
        Ok(Part {
            header: self.header.clone(),
            own: Some(Own {
                view: view.clone(),
                salt: entry.salt,
                rollout: entry.rollout.clone(),
            }),
            proof,
        })
    }

    /// The record as the archive keeps it: canonical JSON.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        let mut fields = Map::new();
        fields.insert("format".into(), release::FORMAT.into());
        fields.insert("kind".into(), KIND.into());
        fields.insert("header".into(), self.header.to_value());
        if let Some(base) = self.base {
            fields.insert("base".into(), base.into());
        }
        fields.insert("signers".into(), self.signers.clone().into());
        // Who signs for each node, once per distinct authority: the nodes name its index.
        let table: BTreeSet<&Authority> = self
            .nodes
            .values()
            .flat_map(|e| std::iter::once(&*e.authority).chain(e.prior.as_deref()))
            .collect();
        let index = |a: &Authority| table.iter().position(|t| *t == a).map(Value::from);
        let authorities: Vec<Value> = table
            .iter()
            .map(|a| serde_json::json!({"signers": a.signers, "approvals": a.approvals}))
            .collect();
        fields.insert("authorities".into(), authorities.into());
        let nodes: Map<String, Value> = self
            .nodes
            .iter()
            .map(|(id, e)| {
                let mut entry = Map::new();
                entry.insert("salt".into(), release::hex(&e.salt).into());
                entry.insert("rollout".into(), e.rollout.to_value());
                entry.insert("leaf".into(), e.leaf.to_string().into());
                entry.insert("changed".into(), e.changed.into());
                entry.insert("authority".into(), index(&e.authority).into());
                if let Some(prior) = &e.prior {
                    entry.insert("prior".into(), index(prior).into());
                }
                (id.clone(), entry.into())
            })
            .collect();
        fields.insert("nodes".into(), nodes.into());
        fields.insert("removed".into(), self.removed.clone().into());
        canonical::encode(&fields.into()).map_err(Error::Invalid)
    }

    /// Reads a record strictly and within bounds; one whose leaves do not hash up to its root,
    /// or whose signatures do not hold, is refused.
    pub fn parse(document: &[u8]) -> Result<Record, Error> {
        if document.len() > MAX_RECORD_BYTES {
            return Err(archive_error(format!(
                "a record over {MAX_RECORD_BYTES} bytes"
            )));
        }
        let value = canonical::parse(document).map_err(archive_error)?;
        Record::from_value(value).map_err(|e| match e {
            Error::Archive(_) => e,
            other => archive_error(other),
        })
    }

    fn from_value(value: Value) -> Result<Record, Error> {
        let bad = |e: bundle::Error| archive_error(e);
        let mut fields = Fields::of("the record", value).map_err(bad)?;
        fields.format().map_err(bad)?;
        if fields.take("kind").map_err(bad)?.as_str() != Some(KIND) {
            return Err(archive_error(
                "the record's \"kind\" is not \"release-archive\"",
            ));
        }
        let header = Header::from_value(fields.take("header").map_err(bad)?).map_err(bad)?;
        let base = match fields.0.remove("base") {
            None => None,
            Some(n) => match n.as_u64() {
                Some(n) if n > 0 && n < header.release => Some(n),
                _ => return Err(archive_error("\"base\" is not a release before this one")),
            },
        };
        let signers = ids(
            "signers",
            fields.take("signers").map_err(bad)?,
            MAX_SIGNATURES,
        )?;
        if signers.is_empty() {
            return Err(archive_error("the record plans no signer"));
        }
        let removed = ids("removed", fields.take("removed").map_err(bad)?, MAX_NODES)?;
        let table = authorities_of(fields.take("authorities").map_err(bad)?)?;
        let mut used = vec![false; table.len()];
        let Value::Object(list) = fields.take("nodes").map_err(bad)? else {
            return Err(archive_error("\"nodes\" is not an object"));
        };
        if list.is_empty() || list.len() > MAX_NODES {
            return Err(archive_error(format!(
                "a record holds 1 to {MAX_NODES} nodes"
            )));
        }
        let mut nodes = BTreeMap::new();
        for (id, entry) in list {
            if !is_node_id(&id) {
                return Err(archive_error("a node id is not a key fingerprint"));
            }
            nodes.insert(id, entry_of(entry, &table, &mut used)?);
        }
        fields.done().map_err(bad)?;
        if used.contains(&false) {
            return Err(archive_error("an authority no node names"));
        }
        if removed.iter().any(|id| nodes.contains_key(id)) {
            return Err(archive_error("a node is both kept and removed"));
        }
        let leaves: Vec<Digest> = nodes.values().map(|e| e.leaf).collect();
        if !root(&leaves)?.same(&header.root) {
            return Err(archive_error("the leaves do not hash up to the root"));
        }
        let record = Record {
            header,
            base,
            signers,
            nodes,
            removed,
        };
        let signed = held(&record.header)?;
        if signed.iter().any(|k| !record.signers.contains(k)) {
            return Err(archive_error(
                "a signature by a key the record did not plan",
            ));
        }
        Ok(record)
    }
}

/// A sorted list of distinct key fingerprints, at most `most`.
fn ids(name: &str, value: Value, most: usize) -> Result<Vec<String>, Error> {
    let Value::Array(list) = value else {
        return Err(archive_error(format!("\"{name}\" is not an array")));
    };
    if list.len() > most {
        return Err(archive_error(format!("\"{name}\" holds more than {most}")));
    }
    let ids: Vec<String> = list
        .into_iter()
        .map(|v| match v {
            Value::String(s) if is_node_id(&s) => Ok(s),
            _ => Err(archive_error(format!(
                "\"{name}\" holds something other than a key fingerprint"
            ))),
        })
        .collect::<Result<_, _>>()?;
    if !ids.windows(2).all(|w| w[0] < w[1]) {
        return Err(archive_error(format!(
            "\"{name}\" is not sorted and distinct"
        )));
    }
    Ok(ids)
}

/// The record's table of authorities: sorted and distinct, each a sorted list of signers and
/// its approvals.
fn authorities_of(value: Value) -> Result<Vec<Arc<Authority>>, Error> {
    let bad = |e: bundle::Error| archive_error(e);
    let Value::Array(list) = value else {
        return Err(archive_error("\"authorities\" is not an array"));
    };
    if list.is_empty() || list.len() > MAX_NODES {
        return Err(archive_error(format!(
            "a record holds 1 to {MAX_NODES} authorities"
        )));
    }
    let mut table = Vec::with_capacity(list.len());
    for value in list {
        let mut fields = Fields::of("an authority", value).map_err(bad)?;
        let signers = ids(
            "signers",
            fields.take("signers").map_err(bad)?,
            MAX_SIGNATURES,
        )?;
        let approvals = fields
            .take("approvals")
            .map_err(bad)?
            .as_u64()
            .filter(|n| (1..=MAX_SIGNATURES as u64).contains(n))
            .ok_or_else(|| archive_error(format!("\"approvals\" is not 1 to {MAX_SIGNATURES}")))?;
        fields.done().map_err(bad)?;
        table.push(Arc::new(Authority {
            signers,
            approvals: u32::try_from(approvals).expect("at most MAX_SIGNATURES"),
        }));
    }
    if !table.windows(2).all(|w| w[0] < w[1]) {
        return Err(archive_error("\"authorities\" is not sorted and distinct"));
    }
    Ok(table)
}

fn entry_of(value: Value, table: &[Arc<Authority>], used: &mut [bool]) -> Result<Entry, Error> {
    let bad = |e: bundle::Error| archive_error(e);
    let mut fields = Fields::of("a node entry", value).map_err(bad)?;
    let salt = fields
        .take("salt")
        .map_err(bad)?
        .as_str()
        .and_then(release::hex32)
        .ok_or_else(|| archive_error("a salt is not 64 lowercase hex digits"))?;
    let rollout = Rollout::from_value(fields.take("rollout").map_err(bad)?).map_err(bad)?;
    let leaf = release::digest("leaf", fields.take("leaf").map_err(bad)?).map_err(bad)?;
    let changed = fields
        .take("changed")
        .map_err(bad)?
        .as_bool()
        .ok_or_else(|| archive_error("\"changed\" is not true or false"))?;
    let mut index = |value: Value| {
        let at = value
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n < table.len())
            .ok_or_else(|| archive_error("a node names an authority the record does not hold"))?;
        used[at] = true;
        Ok::<_, Error>(table[at].clone())
    };
    let authority = index(fields.take("authority").map_err(bad)?)?;
    let prior = fields.0.remove("prior").map(&mut index).transpose()?;
    fields.done().map_err(bad)?;
    if prior.as_ref() == Some(&authority) {
        return Err(archive_error("a node's prior authority is its authority"));
    }
    Ok(Entry {
        salt,
        rollout,
        leaf,
        changed,
        authority,
        prior,
    })
}

/// The archive held by one writer, until it drops.
#[derive(Debug)]
pub struct Lock {
    _file: std::fs::File,
}

/// The admin's release archive (§8): a directory of one private file per release.
#[derive(Debug, Clone)]
pub struct Archive {
    dir: PathBuf,
}

impl Archive {
    /// The archive in `dir`, made (`0700`) at the first write.
    pub fn open(dir: impl AsRef<Path>) -> Archive {
        Archive {
            dir: dir.as_ref().to_owned(),
        }
    }

    /// Where release `release` is kept.
    pub fn path(&self, release: u64) -> PathBuf {
        self.dir.join(format!("{release}.json"))
    }

    /// The releases kept, in order. A missing directory is an empty archive.
    pub fn list(&self) -> Result<Vec<u64>, Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(archive_error(e)),
        };
        let mut releases = Vec::new();
        for entry in entries {
            let name = entry.map_err(archive_error)?.file_name();
            let number = name
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| *n > 0);
            releases.extend(number);
        }
        releases.sort_unstable();
        Ok(releases)
    }

    /// Release `release`, read strictly; one filed under another number is refused.
    pub fn read(&self, release: u64) -> Result<Record, Error> {
        use std::io::Read as _;
        let path = self.path(release);
        let file = std::fs::File::open(&path)
            .map_err(|e| archive_error(format!("release {release}: {e}")))?;
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| archive_error(format!("release {release}: {e}")))?;
        let record =
            Record::parse(&bytes).map_err(|e| archive_error(format!("release {release}: {e}")))?;
        if record.header.release != release {
            return Err(archive_error(format!(
                "release {release}: the file holds release {}",
                record.header.release
            )));
        }
        Ok(record)
    }

    /// Keeps `record`: a new release, or more signatures on one kept. A kept release changes
    /// in nothing but its signatures, and loses none: a copy read before another signer wrote
    /// is refused, to be read again and signed there.
    pub fn write(&self, record: &Record) -> Result<(), Error> {
        let release = record.header.release;
        let path = self.path(release);
        if path.exists() {
            let kept = self.read(release)?;
            let same = signed_bytes(&kept.header)? == signed_bytes(&record.header)?
                && kept.base == record.base
                && kept.signers == record.signers
                && kept.removed == record.removed
                && kept.nodes == record.nodes;
            if !same {
                return Err(archive_error(format!(
                    "release {release} is kept already as another release: nothing but \
                     signatures may change"
                )));
            }
            let theirs = &record.header.signatures;
            if let Some(lost) = kept.header.signatures.iter().find(|s| !theirs.contains(s)) {
                return Err(archive_error(format!(
                    "release {release} has a signature by {} that this copy lacks: read it \
                     again and sign that",
                    safe_text(&lost.key, TEXT_MAX)
                )));
            }
        }
        let bytes = record.to_json()?;
        // Read back before it replaces anything: what is kept must read.
        Record::parse(&bytes)?;
        fsperm::write_private_file(&path, &bytes).map_err(archive_error)
    }

    /// The release a new one is built on: the latest [complete](Record::complete) one, every
    /// node it moves signed for as it needs. Drafts, and releases some node is still waiting
    /// on, are skipped and keep their numbers: what they changed shows as changed again.
    pub fn base(&self) -> Result<Option<Record>, Error> {
        for release in self.list()?.into_iter().rev() {
            let record = self.read(release)?;
            if record.complete()? {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// Waits for the archive to be ours alone, until the guard drops: one build or sign at a
    /// time, across processes. Makes the directory (`0700`) when it is missing.
    pub fn lock(&self) -> Result<Lock, Error> {
        let file = self.lock_file()?;
        file.lock().map_err(archive_error)?;
        Ok(Lock { _file: file })
    }

    /// [`Archive::lock`] if nobody holds it now; `None` if someone does.
    pub fn try_lock(&self) -> Result<Option<Lock>, Error> {
        let file = self.lock_file()?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Lock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(archive_error(e)),
        }
    }

    fn lock_file(&self) -> Result<std::fs::File, Error> {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .recursive(true)
            .create(&self.dir)
            .map_err(archive_error)?;
        fsperm::private_options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(".lock"))
            .map_err(archive_error)
    }

    /// The number the next release takes: past every one kept.
    pub fn next(&self) -> Result<u64, Error> {
        Ok(self.list()?.last().map_or(1, |n| n + 1))
    }

    /// The release `record` was built on, as kept.
    pub fn base_of(&self, record: &Record) -> Result<Option<Record>, Error> {
        record.base.map(|n| self.read(n)).transpose()
    }
}
