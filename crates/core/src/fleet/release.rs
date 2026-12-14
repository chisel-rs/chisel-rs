//! The fleet release (decision 0021 §4): one signed header over a Merkle root of per-node
//! leaves, and the part of it one node receives: the header, its view, its salt, its rollout
//! entry and its inclusion proof. Pure functions of their arguments: a server node and a client
//! node check a part alike (decision 0017).
//!
//! ```text
//! view    = {"config", "fleet", "format": 2, "target"}    canonical JSON
//! rollout = {"not_before", "wave"}                        canonical JSON
//! leaf    = SHA-256(0x00 ‖ salt ‖ SHA-256(view) ‖ rollout)
//! inner   = SHA-256(0x01 ‖ left ‖ right)
//! ```
//!
//! The tree has RFC 6962's shape over the leaves in node-id order; a proof is the sibling
//! hashes from the leaf up, each with its side. Nothing a part says is acted on before its
//! header's signatures hold, and every size is bounded before the work it would cost.

use jiff::{SignedDuration, Timestamp};
use russh::keys::PrivateKey;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::bundle::{self, Error, Signature};
use super::canonical;

/// The format of a release header and of a part.
pub const FORMAT: u64 = 2;
/// The longest proof: 2^32 leaves.
pub const MAX_PROOF: usize = 32;
/// The bounds of a node's `max_bundle_bytes` (0021 §3).
pub const MIN_PART_BYTES: usize = 4096;
pub const MAX_PART_BYTES: usize = 64 << 20;
/// How far ahead of the node's clock a header may say it was issued: clocks drift, and a header
/// from further ahead is refused as `NotYet` rather than held until its time comes.
pub const MAX_CLOCK_SKEW: SignedDuration = SignedDuration::from_mins(5);

const HEADER_KIND: &str = "release";
const PART_KIND: &str = "release-part";

/// The SSHSIG namespace of release headers under the extension `domain`: a release signature
/// is never a bundle's, nor the other way round.
pub fn namespace(domain: &str) -> String {
    format!("chisel-fleet-release@{domain}")
}

/// A SHA-256 digest, written `sha256:<64 lowercase hex>`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Read the one spelling of a digest; anything else is `None`.
    pub fn parse(text: &str) -> Option<Digest> {
        hex32(text.strip_prefix("sha256:")?).map(Digest)
    }

    fn of(parts: &[&[u8]]) -> Digest {
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part);
        }
        Digest(hash.finalize().into())
    }

    /// Equal, in time independent of where the two differ.
    pub(crate) fn same(&self, other: &Digest) -> bool {
        let diff = self
            .0
            .iter()
            .zip(other.0)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        std::hint::black_box(diff) == 0
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sha256:")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// 64 lowercase hex digits.
pub(crate) fn hex32(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes: Vec<u8> = digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One node's desired pushable config in a release: 0015 §5's bundle body, of format 2.
#[derive(Debug, Clone, PartialEq)]
pub struct View {
    pub fleet: String,
    /// The node id it is for.
    pub target: String,
    pub config: Map<String, Value>,
}

impl View {
    pub(crate) fn to_value(&self) -> Value {
        json!({"format": FORMAT, "fleet": self.fleet, "target": self.target, "config": self.config})
    }

    /// The canonical bytes the leaf covers.
    pub fn canonical(&self) -> Result<Vec<u8>, Error> {
        canonical::encode(&self.to_value()).map_err(Error::Invalid)
    }

    /// `sha256:<hex>` of [`View::canonical`]: the node's `config.hash` under a release.
    pub fn hash(&self) -> Result<String, Error> {
        Ok(canonical::digest(&self.canonical()?))
    }

    fn from_value(value: Value) -> Result<View, Error> {
        let mut fields = Fields::of("view", value)?;
        fields.format()?;
        let view = View {
            fleet: bundle::string("fleet", fields.take("fleet")?)?,
            target: bundle::string("target", fields.take("target")?)?,
            config: bundle::object("config", fields.take("config")?)?,
        };
        fields.done()?;
        Ok(view)
    }
}

/// A node's place in the rollout (0021 §6), signed into its leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollout {
    pub wave: u64,
    pub not_before: Timestamp,
}

impl Rollout {
    pub(crate) fn to_value(&self) -> Value {
        json!({"wave": self.wave, "not_before": self.not_before.to_string()})
    }

    pub(crate) fn from_value(value: Value) -> Result<Rollout, Error> {
        let mut fields = Fields::of("rollout", value)?;
        let rollout = Rollout {
            wave: fields
                .take("wave")?
                .as_u64()
                .ok_or_else(|| invalid("\"wave\" is not an integer"))?,
            not_before: bundle::time("not_before", fields.take("not_before")?)?,
        };
        fields.done()?;
        Ok(rollout)
    }
}

/// Which side of the path a proof's sibling is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

/// One step of an inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub side: Side,
    pub hash: Digest,
}

impl Step {
    fn to_value(&self) -> Value {
        let side = match self.side {
            Side::Left => "left",
            Side::Right => "right",
        };
        json!({"side": side, "hash": self.hash.to_string()})
    }

    fn from_value(value: Value) -> Result<Step, Error> {
        let mut fields = Fields::of("a proof step", value)?;
        let step = Step {
            side: match fields.take("side")?.as_str() {
                Some("left") => Side::Left,
                Some("right") => Side::Right,
                _ => return Err(invalid("a proof step's \"side\" is not left or right")),
            },
            hash: digest("hash", fields.take("hash")?)?,
        };
        fields.done()?;
        Ok(step)
    }
}

/// The leaf that binds a node's view and rollout entry under its salt.
pub fn leaf(salt: &[u8; 32], view: &View, rollout: &Rollout) -> Result<Digest, Error> {
    let view = Sha256::digest(view.canonical()?);
    let rollout = canonical::encode(&rollout.to_value()).map_err(Error::Invalid)?;
    Ok(Digest::of(&[&[0x00], salt, &view, &rollout]))
}

fn inner(left: &Digest, right: &Digest) -> Digest {
    Digest::of(&[&[0x01], &left.0, &right.0])
}

/// The root that `leaf` and `proof` hash up to.
pub fn root_of(leaf: &Digest, proof: &[Step]) -> Digest {
    proof.iter().fold(*leaf, |node, step| match step.side {
        Side::Left => inner(&step.hash, &node),
        Side::Right => inner(&node, &step.hash),
    })
}

/// Where RFC 6962 splits `count` leaves: at the largest power of two below the count.
fn split(count: usize) -> usize {
    count.next_power_of_two() / 2
}

/// The root over `leaves`, in their order, without building any proof; `None` for no leaves.
pub fn root(leaves: &[Digest]) -> Option<Digest> {
    match leaves {
        [] => None,
        [leaf] => Some(*leaf),
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            Some(inner(&root(left)?, &root(right)?))
        }
    }
}

/// The proof of the leaf at `index` alone, from the leaf up; `None` past the last leaf.
pub fn proof(leaves: &[Digest], index: usize) -> Option<Vec<Step>> {
    if index >= leaves.len() {
        return None;
    }
    if leaves.len() == 1 {
        return Some(Vec::new());
    }
    let at = split(leaves.len());
    let (left, right) = leaves.split_at(at);
    let (mut steps, step) = if index < at {
        let hash = root(right)?;
        (
            proof(left, index)?,
            Step {
                side: Side::Right,
                hash,
            },
        )
    } else {
        let hash = root(left)?;
        (
            proof(right, index - at)?,
            Step {
                side: Side::Left,
                hash,
            },
        )
    };
    steps.push(step);
    Some(steps)
}

/// The root over `leaves`, in their order, and each leaf's proof; `None` for no leaves.
pub fn tree(leaves: &[Digest]) -> Option<(Digest, Vec<Vec<Step>>)> {
    match leaves {
        [] => None,
        [leaf] => Some((*leaf, vec![Vec::new()])),
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            let (left, mut proofs) = tree(left)?;
            let (right, right_proofs) = tree(right)?;
            for proof in &mut proofs {
                proof.push(Step {
                    side: Side::Right,
                    hash: right,
                });
            }
            proofs.extend(right_proofs.into_iter().map(|mut proof| {
                proof.push(Step {
                    side: Side::Left,
                    hash: left,
                });
                proof
            }));
            Some((inner(&left, &right), proofs))
        }
    }
}

/// The signed header of a release: one version of the whole fleet's desired state.
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub fleet: String,
    /// Higher replaces lower, whatever lies between (0021 §4).
    pub release: u64,
    /// The hash of the model it was compiled from.
    pub model: String,
    pub root: Digest,
    pub issued: Timestamp,
    pub not_after: Timestamp,
    pub signatures: Vec<Signature>,
}

impl Header {
    fn body_fields(&self) -> Map<String, Value> {
        let mut fields = Map::new();
        let mut put = |name: &str, value: Value| fields.insert(name.into(), value);
        put("format", FORMAT.into());
        put("kind", HEADER_KIND.into());
        put("fleet", self.fleet.clone().into());
        put("release", self.release.into());
        put("model", self.model.clone().into());
        put("root", self.root.to_string().into());
        put("issued", self.issued.to_string().into());
        put("not_after", self.not_after.to_string().into());
        fields
    }

    /// The canonical bytes every signature covers: the header without `signatures`.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, Error> {
        canonical::encode(&self.body_fields().into()).map_err(Error::Invalid)
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut fields = self.body_fields();
        let signatures = self.signatures.iter();
        let signatures = signatures.map(|s| json!({"key": s.key, "sig": s.sig}));
        fields.insert("signatures".into(), signatures.collect());
        fields.into()
    }

    /// Read a header; checks its shape, not its signatures. No `signatures` is none.
    pub fn from_value(value: Value) -> Result<Header, Error> {
        let mut fields = Fields::of("the header", value)?;
        fields.format()?;
        if fields.take("kind")?.as_str() != Some(HEADER_KIND) {
            return Err(invalid("the header's \"kind\" is not \"release\""));
        }
        let header = Header {
            fleet: bundle::string("fleet", fields.take("fleet")?)?,
            release: match fields.take("release")?.as_u64() {
                Some(n) if n > 0 => n,
                _ => return Err(invalid("\"release\" is not a positive integer")),
            },
            model: bundle::string("model", fields.take("model")?)?,
            root: digest("root", fields.take("root")?)?,
            issued: bundle::time("issued", fields.take("issued")?)?,
            not_after: bundle::time("not_after", fields.take("not_after")?)?,
            signatures: match fields.0.remove("signatures") {
                None => Vec::new(),
                Some(Value::Array(list)) => list
                    .into_iter()
                    .map(bundle::signature)
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(invalid("\"signatures\" is not an array")),
            },
        };
        fields.done()?;
        if header.not_after <= header.issued {
            return Err(invalid("\"not_after\" is not after \"issued\""));
        }
        Ok(header)
    }

    /// Add `key`'s signature.
    pub fn sign(&mut self, key: &PrivateKey, domain: &str) -> Result<(), Error> {
        let signature = bundle::sign(key, &namespace(domain), &self.signed_bytes()?)?;
        self.signatures.push(signature);
        Ok(())
    }

    /// Add a signature made elsewhere over [`Header::signed_bytes`] (`ssh-keygen -Y sign`).
    pub fn add_signature(&mut self, armored: &str) -> Result<(), Error> {
        self.signatures.push(Signature::read(armored)?);
        Ok(())
    }
}

/// What only this node is sent: its view, its salt and its rollout entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Own {
    pub view: View,
    pub salt: [u8; 32],
    pub rollout: Rollout,
}

/// One node's part of a release. Without `own`, the node's view is unchanged since the release
/// it last accepted, and the proof is of the leaf it already holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    pub header: Header,
    pub own: Option<Own>,
    pub proof: Vec<Step>,
}

/// Which form a document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// A single bundle (0015 §5, format 1).
    Bundle,
    /// A release part (format 2).
    Release,
}

/// The form `document` names by its `format`; `None` for anything else. Bound its size first.
pub fn form(document: &[u8]) -> Option<Form> {
    match canonical::parse(document).ok()?.get("format")?.as_u64()? {
        bundle::FORMAT => Some(Form::Bundle),
        FORMAT => Some(Form::Release),
        _ => None,
    }
}

/// The release a node accepted last.
#[derive(Debug, Clone, Copy)]
pub struct Accepted<'a> {
    pub fleet: &'a str,
    pub release: u64,
    pub root: Digest,
    /// The node's leaf in it.
    pub leaf: Digest,
}

/// What a node holds a part against.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// The node's own id, its host-key fingerprint.
    pub node: &'a str,
    /// The extension domain.
    pub domain: &'a str,
    /// The fingerprints the admin's grant lists as `signers`.
    pub signers: &'a [String],
    /// Distinct signers needed: the higher of the grant's and the node limits'; at least 1.
    pub approvals: u32,
    pub accepted: Option<Accepted<'a>>,
    /// The node's `max_release_days`.
    pub max_release_days: u32,
    pub now: Timestamp,
}

/// What [`Part::verify`] established.
#[derive(Debug)]
#[non_exhaustive]
pub struct Verified<'a> {
    /// The distinct signers, sorted.
    pub signers: Vec<String>,
    pub release: u64,
    pub root: Digest,
    /// The node's leaf: computed from its part, or the one it held.
    pub leaf: Digest,
    pub change: Change<'a>,
}

/// What a verified part asks of the node.
#[derive(Debug)]
pub enum Change<'a> {
    /// The release the node accepted last: nothing to do.
    Current,
    /// A newer release whose view of this node is the one it holds: record it, apply nothing.
    Unchanged,
    /// A newer release with this view: plan and apply it.
    View(&'a View),
}

impl Part {
    /// Read a part of at most `max_bytes` (and [`MAX_PART_BYTES`]); checks its shape, not its
    /// signatures or proof.
    pub fn parse(document: &[u8], max_bytes: usize) -> Result<Part, Error> {
        let max = max_bytes.min(MAX_PART_BYTES);
        if document.len() > max {
            return Err(Error::Limit(format!("a release part over {max} bytes")));
        }
        let mut fields = Fields::of(
            "the part",
            canonical::parse(document).map_err(Error::Invalid)?,
        )?;
        fields.format()?;
        if fields.take("kind")?.as_str() != Some(PART_KIND) {
            return Err(invalid("the part's \"kind\" is not \"release-part\""));
        }
        let header = Header::from_value(fields.take("header")?)?;
        let proof = match fields.take("proof")? {
            Value::Array(list) if list.len() > MAX_PROOF => {
                return Err(Error::Limit(format!(
                    "a proof longer than {MAX_PROOF} steps"
                )));
            }
            Value::Array(list) => list
                .into_iter()
                .map(Step::from_value)
                .collect::<Result<_, _>>()?,
            _ => return Err(invalid("\"proof\" is not an array")),
        };
        let own = match (
            fields.0.remove("view"),
            fields.0.remove("salt"),
            fields.0.remove("rollout"),
        ) {
            (None, None, None) => None,
            (Some(view), Some(salt), Some(rollout)) => Some(Own {
                view: View::from_value(view)?,
                salt: salt
                    .as_str()
                    .and_then(hex32)
                    .ok_or_else(|| invalid("\"salt\" is not 64 lowercase hex digits"))?,
                rollout: Rollout::from_value(rollout)?,
            }),
            _ => {
                return Err(invalid(
                    "\"view\", \"salt\" and \"rollout\" come together or not at all",
                ));
            }
        };
        fields.done()?;
        Ok(Part { header, own, proof })
    }

    /// The whole document, in canonical form.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        let mut fields = Map::new();
        fields.insert("format".into(), FORMAT.into());
        fields.insert("kind".into(), PART_KIND.into());
        fields.insert("header".into(), self.header.to_value());
        let proof = self.proof.iter().map(Step::to_value).collect();
        fields.insert("proof".into(), Value::Array(proof));
        if let Some(own) = &self.own {
            fields.insert("view".into(), own.view.to_value());
            fields.insert("salt".into(), hex(&own.salt).into());
            fields.insert("rollout".into(), own.rollout.to_value());
        }
        canonical::encode(&fields.into()).map_err(Error::Invalid)
    }

    /// 0021 §4's checks, in order: the header's signatures; its fleet and release number
    /// against the last accepted; its expiry and lifetime; the proof; the view's target and
    /// fleet; the rollout entry's `not_before`. Nothing the part says is acted on before its
    /// signatures hold.
    pub fn verify<'a>(&'a self, expect: &Expect<'_>) -> Result<Verified<'a>, Error> {
        let header = &self.header;
        let signers = bundle::signers(
            &header.signatures,
            &namespace(expect.domain),
            &header.signed_bytes()?,
            expect.signers,
            expect.approvals,
        )?;
        let verified = |leaf, change| Verified {
            signers: signers.clone(),
            release: header.release,
            root: header.root,
            leaf,
            change,
        };
        if let Some(accepted) = expect.accepted {
            if accepted.fleet != header.fleet {
                return Err(invalid("the release is for another fleet"));
            }
            if header.release < accepted.release {
                return Err(Error::Stale(format!(
                    "release {} is older than the accepted {}",
                    header.release, accepted.release
                )));
            }
            if header.release == accepted.release {
                if !header.root.same(&accepted.root) {
                    return Err(Error::Conflict(format!(
                        "release {} has another root than the one accepted",
                        header.release
                    )));
                }
                // The node already took this release; whether its view is still in force is the
                // store's to say. A whole part is checked in full below, so a node that rolled
                // back, or died before the swap, can apply it again.
                if self.own.is_none() {
                    return Ok(verified(accepted.leaf, Change::Current));
                }
            }
        }
        if expect
            .now
            .checked_add(MAX_CLOCK_SKEW)
            .is_ok_and(|ahead| header.issued > ahead)
        {
            return Err(Error::NotYet(format!(
                "issued at {}, ahead of the node's clock",
                header.issued
            )));
        }
        if expect.now >= header.not_after {
            return Err(Error::Stale(format!("expired at {}", header.not_after)));
        }
        let days = SignedDuration::from_hours(i64::from(expect.max_release_days) * 24);
        // Past the end of time is no bound at all.
        let beyond = |from: Timestamp| {
            from.checked_add(days)
                .is_ok_and(|end| header.not_after > end)
        };
        if beyond(header.issued) || beyond(expect.now) {
            return Err(Error::Limit(format!(
                "the release lives longer than the node's max_release_days of {}",
                expect.max_release_days
            )));
        }
        let leaf = match &self.own {
            Some(own) => leaf(&own.salt, &own.view, &own.rollout)?,
            None => {
                expect
                    .accepted
                    .ok_or_else(|| {
                        invalid("the part has no view, and the node no earlier release")
                    })?
                    .leaf
            }
        };
        if !root_of(&leaf, &self.proof).same(&header.root) {
            return Err(invalid("the proof does not reach the release's root"));
        }
        let Some(own) = &self.own else {
            return Ok(verified(leaf, Change::Unchanged));
        };
        if own.view.target != expect.node {
            return Err(invalid("the part is for another node"));
        }
        if own.view.fleet != header.fleet {
            return Err(invalid("the view is for another fleet than its release"));
        }
        if expect.now < own.rollout.not_before {
            return Err(Error::NotYet(format!(
                "not before {}: send it again then",
                own.rollout.not_before
            )));
        }
        Ok(verified(leaf, Change::View(&own.view)))
    }
}

/// An object's fields, taken one by one; what is left over is refused.
pub(crate) struct Fields(pub(crate) Map<String, Value>, &'static str);

impl Fields {
    pub(crate) fn of(what: &'static str, value: Value) -> Result<Fields, Error> {
        match value {
            Value::Object(map) => Ok(Fields(map, what)),
            _ => Err(invalid(&format!("{what} is not an object"))),
        }
    }

    pub(crate) fn take(&mut self, name: &str) -> Result<Value, Error> {
        self.0
            .remove(name)
            .ok_or_else(|| invalid(&format!("{} has no \"{name}\"", self.1)))
    }

    pub(crate) fn format(&mut self) -> Result<(), Error> {
        if self.take("format")?.as_u64() != Some(FORMAT) {
            return Err(invalid(&format!("{} is not of format 2", self.1)));
        }
        Ok(())
    }

    pub(crate) fn done(self) -> Result<(), Error> {
        match self.0.keys().next() {
            Some(name) => Err(invalid(&format!(
                "{} has an unknown field {name:?}",
                self.1
            ))),
            None => Ok(()),
        }
    }
}

pub(crate) fn digest(name: &str, value: Value) -> Result<Digest, Error> {
    value
        .as_str()
        .and_then(Digest::parse)
        .ok_or_else(|| invalid(&format!("\"{name}\" is not a sha256: digest")))
}

fn invalid(why: &str) -> Error {
    bundle::invalid(why)
}
