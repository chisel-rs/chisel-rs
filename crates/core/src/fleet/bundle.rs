//! The signed config bundle (decision 0015 §5, §10): its format, SSHSIG signing and the checks
//! a node makes before it looks at the config. Pure functions of their arguments: a server node
//! and a client node use them alike (decision 0017).

use std::collections::BTreeSet;

use jiff::Timestamp;
use russh::keys::ssh_key::{LineEnding, SshSig};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use serde_json::{Map, Value, json};

use super::canonical;
use super::topology::is_node_id;
use crate::identities::fingerprint;

/// The only bundle format there is.
pub const FORMAT: u64 = 1;
/// The largest bundle document accepted (§4).
pub const MAX_BYTES: usize = 1 << 20;
/// The most signatures on one bundle: bounds the work an unauthenticated document can ask for.
pub const MAX_SIGNATURES: usize = 16;
/// The most entries `overrides` may hold (§5): bounds the per-node work one document asks for.
pub const MAX_OVERRIDES: usize = 1024;

/// The SSHSIG namespace of bundle signatures under the extension `domain` (§5).
pub fn namespace(domain: &str) -> String {
    format!("chisel-fleet-bundle@{domain}")
}

/// Why a bundle was refused; [`Error::code`] is the stable code of §4.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Malformed, for another node or fleet, or carrying a signature that does not verify.
    Invalid(String),
    /// Signed by a key the grant does not list.
    Denied(String),
    /// Fewer distinct signers than the node asks for.
    NeedApprovals { need: u32, have: u32 },
    /// Expired, or its `seq` is not newer than the applied one.
    Stale(String),
    /// Built on a different base than the node has applied.
    Conflict(String),
    /// Not yet valid by the node's clock: issued in the future, or before its `not_before`.
    NotYet(String),
    /// Too large, or too many signatures.
    Limit(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Invalid(_) => "Invalid",
            Error::Denied(_) => "Denied",
            Error::NeedApprovals { .. } => "NeedApprovals",
            Error::Stale(_) => "Stale",
            Error::Conflict(_) => "Conflict",
            Error::NotYet(_) => "NotYet",
            Error::Limit(_) => "Limit",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Error::NeedApprovals { need, have } => {
                write!(f, "{have} of {need} required signers")
            }
            Error::Invalid(why)
            | Error::Denied(why)
            | Error::Stale(why)
            | Error::Conflict(why)
            | Error::NotYet(why)
            | Error::Limit(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// One entry of `signatures`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signer's `SHA256:…` fingerprint.
    pub key: String,
    /// The armoured SSHSIG, as `ssh-keygen -Y sign` writes it.
    pub sig: String,
}

/// Everything the signatures cover.
#[derive(Debug, Clone, PartialEq)]
pub struct Body {
    pub fleet: String,
    /// A node id, `"fleet"` (with `overrides`) or `"*"` (a template, which no node accepts).
    pub target: String,
    pub seq: u64,
    /// The [`Bundle::hash`] of the bundle this one replaces; `None` for a node's first.
    pub prev: Option<String>,
    pub issued: Timestamp,
    pub not_after: Timestamp,
    pub config: Map<String, Value>,
    /// Per-node patches of `config`, by node id (§5).
    pub overrides: Option<Map<String, Value>>,
}

/// The bundle a node last applied.
#[derive(Debug, Clone, Copy)]
pub struct Applied<'a> {
    pub seq: u64,
    pub hash: &'a str,
}

/// What a node holds a bundle against.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// The node's own id, its host-key fingerprint.
    pub node: &'a str,
    /// The fleet the node belongs to, if it knows one.
    pub fleet: Option<&'a str>,
    /// The extension domain.
    pub domain: &'a str,
    /// The fingerprints the admin's grant lists as `signers`.
    pub signers: &'a [String],
    /// Distinct signers needed: the higher of the grant's and the node limits'; at least 1.
    pub approvals: u32,
    pub applied: Option<Applied<'a>>,
    pub now: Timestamp,
}

/// What [`Bundle::verify`] established.
#[derive(Debug)]
#[non_exhaustive]
pub struct Verified<'a> {
    /// The distinct signers, sorted.
    pub signers: Vec<String>,
    /// The bundle's [`Bundle::hash`]: the next bundle's `prev`.
    pub hash: String,
    /// This node's entry of `overrides`, which [`Verified::desired`] merges into `config`.
    pub node_override: Option<&'a Value>,
    /// The bundle's shared `config`.
    config: &'a Map<String, Value>,
}

impl Verified<'_> {
    /// The config this node plans and applies (§5): the bundle's `config` merged with the
    /// node's own entry of `overrides`, if it has one. Every check of §8 runs on this, so what a
    /// plan shows is what an apply checks, whichever role applies it (decision 0017).
    pub fn desired(&self) -> Map<String, Value> {
        super::plan::merge_patch(self.config, self.node_override.unwrap_or(&Value::Null))
    }
}

/// A bundle: the signed body and its signatures.
#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    pub body: Body,
    pub signatures: Vec<Signature>,
}

impl Bundle {
    /// An unsigned bundle of `body`.
    pub fn new(body: Body) -> Bundle {
        Bundle {
            body,
            signatures: Vec::new(),
        }
    }

    /// Read a bundle document; checks its shape, not its signatures.
    pub fn parse(document: &[u8]) -> Result<Bundle, Error> {
        if document.len() > MAX_BYTES {
            return Err(too_large());
        }
        let Value::Object(mut fields) = canonical::parse(document).map_err(Error::Invalid)? else {
            return Err(invalid("the bundle is not an object"));
        };
        let mut take = |name: &str| {
            fields
                .remove(name)
                .ok_or_else(|| invalid(&format!("no \"{name}\"")))
        };
        if take("format")?.as_u64() != Some(FORMAT) {
            return Err(invalid("an unknown \"format\""));
        }
        let body = Body {
            fleet: string("fleet", take("fleet")?)?,
            target: string("target", take("target")?)?,
            seq: match take("seq")?.as_u64() {
                Some(seq) if seq > 0 => seq,
                _ => return Err(invalid("\"seq\" is not a positive integer")),
            },
            prev: match take("prev")? {
                Value::Null => None,
                prev => Some(string("prev", prev)?),
            },
            issued: time("issued", take("issued")?)?,
            not_after: time("not_after", take("not_after")?)?,
            config: object("config", take("config")?)?,
            overrides: None,
        };
        let signatures = match take("signatures")? {
            Value::Array(list) => list
                .into_iter()
                .map(signature)
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(invalid("\"signatures\" is not an array")),
        };
        let overrides = fields.remove("overrides").map(overrides).transpose()?;
        if let Some(name) = fields.keys().next() {
            return Err(invalid(&format!("unknown field {name:?}")));
        }
        if body.not_after <= body.issued {
            return Err(invalid("\"not_after\" is not after \"issued\""));
        }
        Ok(Bundle {
            body: Body { overrides, ..body },
            signatures,
        })
    }

    /// The document without `signatures`.
    fn body_fields(&self) -> Map<String, Value> {
        let b = &self.body;
        let mut fields = Map::new();
        let mut put = |name: &str, value: Value| fields.insert(name.into(), value);
        put("format", FORMAT.into());
        put("fleet", b.fleet.clone().into());
        put("target", b.target.clone().into());
        put("seq", b.seq.into());
        put("prev", b.prev.clone().into());
        put("issued", b.issued.to_string().into());
        put("not_after", b.not_after.to_string().into());
        put("config", b.config.clone().into());
        if let Some(overrides) = &b.overrides {
            put("overrides", overrides.clone().into());
        }
        fields
    }

    /// The canonical bytes every signature covers: the document without `signatures`. Its
    /// `overrides` must pass the check a node makes at [`Bundle::parse`], so nothing signs a
    /// bundle every node would refuse.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, Error> {
        if let Some(overrides) = &self.body.overrides {
            check_overrides(overrides)?;
        }
        canonical::encode(&self.body_fields().into()).map_err(Error::Invalid)
    }

    /// `sha256:<hex>` of [`Bundle::signed_bytes`], so co-signing does not change it.
    pub fn hash(&self) -> Result<String, Error> {
        Ok(canonical::digest(&self.signed_bytes()?))
    }

    /// The whole document, in canonical form.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        let mut fields = self.body_fields();
        let signatures = self
            .signatures
            .iter()
            .map(|s| json!({"key": s.key, "sig": s.sig}))
            .collect();
        fields.insert("signatures".into(), Value::Array(signatures));
        canonical::encode(&fields.into()).map_err(Error::Invalid)
    }

    /// Add `key`'s signature.
    pub fn sign(&mut self, key: &PrivateKey, domain: &str) -> Result<(), Error> {
        let signature = sign(key, &namespace(domain), &self.signed_bytes()?)?;
        self.signatures.push(signature);
        Ok(())
    }

    /// Add a signature made elsewhere over [`Bundle::signed_bytes`] (`ssh-keygen -Y sign`, an
    /// agent, a hardware token).
    pub fn add_signature(&mut self, armored: &str) -> Result<(), Error> {
        self.signatures.push(Signature::read(armored)?);
        Ok(())
    }

    /// Check the signatures, signer count, target, fleet, expiry, `seq` and `prev`, in that
    /// order: nothing the document says is acted on before its signatures hold.
    pub fn verify<'a>(&'a self, expect: &Expect<'_>) -> Result<Verified<'a>, Error> {
        let message = self.signed_bytes()?;
        let signers = self.signers(&message, expect)?;
        self.body.check_applies(expect)?;
        Ok(Verified {
            signers,
            hash: canonical::digest(&message),
            node_override: self
                .body
                .overrides
                .as_ref()
                .and_then(|o| o.get(expect.node)),
            config: &self.body.config,
        })
    }

    /// Who signed `message`, distinct and sorted: every signature must be a listed signer's
    /// and hold, and there must be enough of them.
    fn signers(&self, message: &[u8], expect: &Expect<'_>) -> Result<Vec<String>, Error> {
        if message.len() > MAX_BYTES {
            return Err(too_large());
        }
        signers(
            &self.signatures,
            &namespace(expect.domain),
            message,
            expect.signers,
            expect.approvals,
        )
    }
}

/// Who signed `message` in `namespace`, distinct and sorted: at most [`MAX_SIGNATURES`]
/// signatures, every one a `listed` signer's that holds, and at least `approvals` (and 1) of
/// them. A release header is checked by the same rules as a bundle (decision 0021 §4).
pub(crate) fn signers(
    signatures: &[Signature],
    namespace: &str,
    message: &[u8],
    listed: &[String],
    approvals: u32,
) -> Result<Vec<String>, Error> {
    if signatures.len() > MAX_SIGNATURES {
        return Err(Error::Limit(format!(
            "more than {MAX_SIGNATURES} signatures"
        )));
    }
    let signers = signatures
        .iter()
        .map(|entry| entry.signer(namespace, message, listed))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let need = approvals.max(1);
    let have = u32::try_from(signers.len()).unwrap_or(u32::MAX);
    if have < need {
        return Err(Error::NeedApprovals { need, have });
    }
    Ok(signers.into_iter().collect())
}

/// `key`'s armoured SSHSIG over `message` in `namespace`.
pub(crate) fn sign(key: &PrivateKey, namespace: &str, message: &[u8]) -> Result<Signature, Error> {
    let armored = key
        .sign(namespace, HashAlg::Sha512, message)
        .and_then(|s| s.to_pem(LineEnding::LF))
        .map_err(|e| Error::Invalid(format!("cannot sign: {e}")))?;
    Signature::read(&armored)
}

impl Signature {
    /// The entry of an armoured SSHSIG made elsewhere, named by the key it carries.
    pub(crate) fn read(armored: &str) -> Result<Signature, Error> {
        let (_, key) = read_signature(armored)?;
        Ok(Signature {
            key: fingerprint(&key),
            sig: armored.to_owned(),
        })
    }

    /// The fingerprint of the key that made this signature over `message`, if it is `listed`
    /// and the signature holds.
    fn signer(&self, namespace: &str, message: &[u8], listed: &[String]) -> Result<String, Error> {
        let (signature, key) = read_signature(&self.sig)?;
        let print = fingerprint(&key);
        if print != self.key {
            return Err(invalid("a signature's \"key\" is not the key that made it"));
        }
        if !listed.contains(&print) {
            return Err(Error::Denied(format!("{print} is not a listed signer")));
        }
        key.verify(namespace, message, &signature)
            .map_err(|_| invalid(&format!("the signature of {print} does not verify")))?;
        if key.algorithm() == Algorithm::SkEd25519 && !user_present(&signature) {
            return Err(invalid(&format!(
                "the signature of {print} was made without user presence (no touch)"
            )));
        }
        Ok(print)
    }
}

impl Body {
    /// Whether this node is the one meant, and now the time: for it, its fleet, not expired,
    /// newer than what it applied and built on that.
    fn check_applies(&self, expect: &Expect<'_>) -> Result<(), Error> {
        let for_the_fleet = self.target == "fleet" && self.overrides.is_some();
        if self.target != expect.node && !for_the_fleet {
            return Err(invalid("the bundle is for another node"));
        }
        if expect.fleet.is_some_and(|fleet| fleet != self.fleet) {
            return Err(invalid("the bundle is for another fleet"));
        }
        if expect.now >= self.not_after {
            return Err(Error::Stale(format!("expired at {}", self.not_after)));
        }
        if let Some(applied) = expect.applied
            && self.seq <= applied.seq
        {
            return Err(Error::Stale(format!(
                "seq {} is not newer than the applied {}",
                self.seq, applied.seq
            )));
        }
        if self.prev.as_deref() != expect.applied.map(|a| a.hash) {
            return Err(Error::Conflict(
                "the node moved since the bundle was planned: plan again".into(),
            ));
        }
        Ok(())
    }
}

/// `overrides` (§5): at most [`MAX_OVERRIDES`] patch objects keyed by node ids. An entry the
/// node could not use is refused, not skipped, so no node applies the shared config in place of
/// what its signers meant. The refusal names no key: it is the sender's text.
fn overrides(value: Value) -> Result<Map<String, Value>, Error> {
    let overrides = object("overrides", value)?;
    check_overrides(&overrides)?;
    Ok(overrides)
}

/// What [`overrides`] holds `overrides` to, for a document read and for one about to be signed.
fn check_overrides(overrides: &Map<String, Value>) -> Result<(), Error> {
    if overrides.len() > MAX_OVERRIDES {
        return Err(Error::Limit(format!(
            "more than {MAX_OVERRIDES} \"overrides\""
        )));
    }
    for (node, patch) in overrides {
        if !is_node_id(node) {
            return Err(invalid("an \"overrides\" key is not a node id"));
        }
        if !patch.is_object() {
            return Err(invalid("an \"overrides\" entry is not an object"));
        }
    }
    Ok(())
}

fn too_large() -> Error {
    Error::Limit(format!("a bundle over {MAX_BYTES} bytes"))
}

pub(crate) fn invalid(why: &str) -> Error {
    Error::Invalid(why.into())
}

pub(crate) fn string(name: &str, value: Value) -> Result<String, Error> {
    match value {
        Value::String(s) => Ok(s),
        _ => Err(invalid(&format!("\"{name}\" is not a string"))),
    }
}

pub(crate) fn object(name: &str, value: Value) -> Result<Map<String, Value>, Error> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(invalid(&format!("\"{name}\" is not an object"))),
    }
}

/// A time in the one spelling that re-encodes to the same bytes: RFC 3339 in UTC, with `Z`.
pub(crate) fn time(name: &str, value: Value) -> Result<Timestamp, Error> {
    let text = string(name, value)?;
    text.parse::<Timestamp>()
        .ok()
        .filter(|t| t.to_string() == text)
        .ok_or_else(|| {
            invalid(&format!(
                "\"{name}\" is not a time like 2026-12-07T10:00:00Z"
            ))
        })
}

pub(crate) fn signature(value: Value) -> Result<Signature, Error> {
    let mut fields = object("signatures", value)?;
    let mut take = |name: &str| string(name, fields.remove(name).unwrap_or_default());
    let signature = Signature {
        key: take("key")?,
        sig: take("sig")?,
    };
    if !fields.is_empty() {
        return Err(invalid("a signature has an unknown field"));
    }
    Ok(signature)
}

/// An armoured SSHSIG and the key it names, of a type bundles take: ed25519, in software or
/// on a hardware token.
fn read_signature(armored: &str) -> Result<(SshSig, PublicKey), Error> {
    let signature: SshSig = armored
        .parse()
        .map_err(|_| invalid("a signature is not an SSH signature"))?;
    let key = PublicKey::from(signature.public_key().clone());
    match key.algorithm() {
        Algorithm::Ed25519 | Algorithm::SkEd25519 => Ok((signature, key)),
        other => Err(invalid(&format!(
            "bundles take ed25519 and sk-ssh-ed25519 signatures, not {other}"
        ))),
    }
}

/// The SSHSIG namespace an armoured signature was made in.
pub(crate) fn namespace_of(armored: &str) -> Result<String, Error> {
    let (signature, _) = read_signature(armored)?;
    Ok(signature.namespace().to_owned())
}

/// Whether an `sk-` signature, which ends in a flags byte and a 4-byte counter, has the
/// user-presence flag.
fn user_present(signature: &SshSig) -> bool {
    const USER_PRESENT: u8 = 0x01;
    let bytes = signature.signature_bytes();
    bytes
        .len()
        .checked_sub(5)
        .is_some_and(|i| bytes[i] & USER_PRESENT != 0)
}
