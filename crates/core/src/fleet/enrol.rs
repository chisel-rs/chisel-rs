//! Auto-join by enrolment token (decision 0015 §14): a node enrols itself in a fleet. Pure and
//! role-neutral, so a server node and a client node use it alike (decision 0017).
//!
//! - [`Token`]: what the admin mints with `chisel admin token create` and the node reads from a
//!   file or standard input. It names the accepting node to dial (its URL and pinned host key),
//!   the fleet, the node name and the role asked, and carries a 256-bit one-time secret. It is
//!   **signed by the fleet admin's key** (as decision 0023 §7.2's token is), so the node checks it
//!   against its own trust anchor before it dials, and the accepting node holds only the
//!   secret's hash, never the admin's key.
//! - [`Tokens`]: the accepting node's token store: each secret's SHA-256, its fleet, node name,
//!   role, expiry and state, and the nodes that joined. Consumption is atomic under the file's
//!   lock: of two joins with one token exactly one wins, and the other is refused as `used`.
//! - [`Joined`]: what a join writes on the node (`joined.fleet.json`): a grant for the anchor's
//!   key, re-read against the node's limits as they are now every time it is used, so a join
//!   never grants more than the node's own settings allow (§14.4, §14.8).

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use russh::keys::ssh_key::{LineEnding, SshSig};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::canonical;
use super::limits::Limits;
use super::topology::{NAME_RULE, is_name};
use crate::admin::AdminGrant;
use crate::control::hides_or_moves_text;
use crate::fsperm::{private_options, replace_private};
use crate::identities::fingerprint;
use crate::redact::find_constant_time;

pub use crate::join::{DEFAULT_TTL, MAX_TTL};

/// What every enrolment token starts with.
pub const TOKEN_PREFIX: &str = "chisel-fleet-1:";
/// The longest token the node reads.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// The largest joined file the node reads.
pub const MAX_JOINED_BYTES: usize = 64 * 1024;
/// The largest trust anchor file the node reads.
pub const MAX_ANCHOR_BYTES: usize = super::cert::MAX_CERTIFICATE_BYTES;
/// The joined grant's file, in the node's admin store (0015 §15).
pub const JOINED_FILE: &str = "joined.fleet.json";
/// The most tokens and nodes one store holds: bounds the work of every check.
pub const MAX_ENTRIES: usize = 4096;
/// The largest token store read.
pub const MAX_STORE_BYTES: usize = 4 << 20;
/// How long a used, revoked or expired token is kept, so that a replay is refused as what it
/// is rather than as unknown.
const KEEP_AFTER_EXPIRY: u64 = 24 * 60 * 60;
/// The longest string a token or a joined file holds.
const MAX_FIELD: usize = 2048;

/// The SSHSIG namespace of enrolment tokens under the extension `domain`.
pub fn namespace(domain: &str) -> String {
    format!("chisel-fleet-join@{domain}")
}

/// The most a join grants: never `owner`, in any version (§14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum JoinRole {
    Reader,
    Operator,
}

impl JoinRole {
    pub fn parse(text: &str) -> Result<JoinRole, String> {
        match text {
            "reader" => Ok(JoinRole::Reader),
            "operator" => Ok(JoinRole::Operator),
            "owner" => Err("a join never grants owner: reader or operator".into()),
            other => Err(format!("role {other:?} is not \"reader\" or \"operator\"")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            JoinRole::Reader => "reader",
            JoinRole::Operator => "operator",
        }
    }
}

impl TryFrom<String> for JoinRole {
    type Error = String;
    fn try_from(text: String) -> Result<JoinRole, String> {
        JoinRole::parse(&text)
    }
}

impl From<JoinRole> for String {
    fn from(role: JoinRole) -> String {
        role.as_str().to_owned()
    }
}

/// What a token says, apart from its secret and signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// The accepting node's server URL.
    pub url: String,
    /// Its host key fingerprint, pinned before anything is sent.
    pub fingerprint: String,
    /// Its extension domain: the request is `fleet-join@<domain>`.
    pub domain: String,
    pub fleet: String,
    /// The node name the token is bound to.
    pub node: String,
    /// The role the admin asks; the node grants at most its own `join_role`.
    pub role: JoinRole,
    /// Unix seconds.
    pub expires: u64,
}

/// An enrolment token (§14.3). Its `Debug` hides the secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub url: String,
    pub fingerprint: String,
    pub domain: String,
    pub fleet: String,
    pub node: String,
    pub role: JoinRole,
    pub expires: u64,
    secret: String,
    /// The admin's public key line: the node checks it is its anchor.
    pub signer: String,
    /// The armoured SSHSIG over every other field.
    sig: String,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("url", &self.url)
            .field("fleet", &self.fleet)
            .field("node", &self.node)
            .field("role", &self.role)
            .field("expires", &self.expires)
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl Token {
    /// A token for `claims` with `secret`, signed by the admin's `key`.
    pub fn mint(key: &PrivateKey, claims: Claims, secret: String) -> Result<Token, String> {
        let signer = key.public_key().to_openssh().map_err(|e| e.to_string())?;
        let mut token = Token {
            url: claims.url,
            fingerprint: claims.fingerprint,
            domain: claims.domain,
            fleet: claims.fleet,
            node: claims.node,
            role: claims.role,
            expires: claims.expires,
            secret,
            signer,
            sig: String::new(),
        };
        token.check()?;
        token.sig = key
            .sign(&namespace(&token.domain), HashAlg::Sha512, &token.signed()?)
            .and_then(|s| s.to_pem(LineEnding::LF))
            .map_err(|e| format!("cannot sign the token: {e}"))?;
        Ok(token)
    }

    /// The one-time secret: it travels only inside the authenticated session.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// What may be logged of the token: its secret's hash prefix (§14.7).
    pub fn id(&self) -> String {
        token_id(&digest(&self.secret))
    }

    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("a token is plain data");
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// Reads a token strictly: within [`MAX_TOKEN_BYTES`], every field by its rule.
    pub fn parse(text: &str) -> Result<Token, String> {
        let text = text.trim();
        if text.len() > MAX_TOKEN_BYTES {
            return Err(format!(
                "an enrolment token is at most {MAX_TOKEN_BYTES} bytes"
            ));
        }
        let body = text
            .strip_prefix(TOKEN_PREFIX)
            .ok_or_else(|| format!("not an enrolment token: it starts with {TOKEN_PREFIX:?}"))?;
        let damaged = |e: &dyn std::fmt::Display| format!("the enrolment token is damaged: {e}");
        let json = URL_SAFE_NO_PAD.decode(body).map_err(|e| damaged(&e))?;
        let token: Token = serde_json::from_slice(&json).map_err(|e| damaged(&e))?;
        token.check().map_err(|e| damaged(&e))?;
        Ok(token)
    }

    fn check(&self) -> Result<(), String> {
        for (field, value) in [
            ("url", &self.url),
            ("fingerprint", &self.fingerprint),
            ("domain", &self.domain),
            ("secret", &self.secret),
            ("signer", &self.signer),
        ] {
            plain(field, value)?;
        }
        for (field, value) in [("fleet", &self.fleet), ("node", &self.node)] {
            if !is_name(value) {
                return Err(format!("{field} {value:?} {NAME_RULE}"));
            }
        }
        Ok(())
    }

    /// The bytes the signature covers: the canonical JSON of every field but `sig`.
    fn signed(&self) -> Result<Vec<u8>, String> {
        let mut value = serde_json::to_value(self).map_err(|e| e.to_string())?;
        value.as_object_mut().map(|o| o.remove("sig"));
        canonical::encode(&value)
    }

    /// Whether the node may use this token: signed by its `anchor`, for its `fleet`, and not
    /// expired at `now` (Unix seconds). The error says why not.
    pub fn verify(&self, anchor: &PublicKey, fleet: &str, now: u64) -> Result<(), String> {
        let signer = PublicKey::from_openssh(&self.signer)
            .map_err(|_| "the token's signer is not a public key".to_owned())?;
        if fingerprint(&signer) != fingerprint(anchor) {
            return Err(format!(
                "the token is signed by {}, not the trust anchor {}",
                fingerprint(&signer),
                fingerprint(anchor)
            ));
        }
        let signature: SshSig = self
            .sig
            .parse()
            .map_err(|_| "the token's signature is not an SSH signature".to_owned())?;
        if signature.public_key() != anchor.key_data()
            || !matches!(
                anchor.algorithm(),
                Algorithm::Ed25519 | Algorithm::SkEd25519
            )
        {
            return Err("the token's signature is not the trust anchor's".into());
        }
        anchor
            .verify(&namespace(&self.domain), &self.signed()?, &signature)
            .map_err(|_| "the token's signature does not verify".to_owned())?;
        if self.fleet != fleet {
            return Err(format!(
                "the token is for fleet {:?}, not {fleet:?} (--fleet-join)",
                self.fleet
            ));
        }
        if self.expires <= now {
            return Err("the token has expired".into());
        }
        if self.expires - now > MAX_TTL.as_secs() {
            return Err("the token lives longer than 24 hours".into());
        }
        Ok(())
    }
}

/// A string from a peer or a file: bounded, and free of characters that hide or move text.
fn plain(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_FIELD {
        return Err(format!("{field} is empty or longer than {MAX_FIELD} bytes"));
    }
    if value.chars().any(hides_or_moves_text) {
        return Err(format!("{field} holds a control or format character"));
    }
    Ok(())
}

fn digest(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn token_id(digest: &[u8; 32]) -> String {
    format!("sha256:{}", &hex(digest)[..12])
}

/// The id of `secret` as the store and the audit name it: its SHA-256's prefix.
pub fn secret_id(secret: &str) -> String {
    token_id(&digest(secret))
}

/// The largest join request or answer read.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024;

/// The body of a node's `fleet-join@D` request with a fleet token: its fleet and name, and its
/// host key line, which the accepting side pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub fleet: String,
    pub node: String,
    pub key: String,
}

/// The accepting side's answer: the node joined, or waits for a person (`pending`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinAnswer {
    pub fleet: String,
    pub node: String,
    pub state: String,
    /// A certificate join's answer: the accepting side's own host certificate from the fleet
    /// CA (principal `<fleet>`), by which the node checks the key it reached (§14.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
}

impl JoinRequest {
    /// Reads a request strictly: names by the rule, the key a public key line free of
    /// hidden text, all within [`MAX_MESSAGE_BYTES`].
    pub fn parse(bytes: &[u8]) -> Result<(JoinRequest, PublicKey), String> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "a join request is at most {MAX_MESSAGE_BYTES} bytes"
            ));
        }
        let request: JoinRequest = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        for (field, value) in [("fleet", &request.fleet), ("node", &request.node)] {
            if !is_name(value) {
                return Err(format!("{field} {value:?} {NAME_RULE}"));
            }
        }
        plain("key", &request.key)?;
        let key = PublicKey::from_openssh(&request.key).map_err(|_| "key is not a public key")?;
        Ok((request, key))
    }
}

impl JoinAnswer {
    /// Reads an answer strictly.
    pub fn parse(bytes: &[u8]) -> Result<JoinAnswer, String> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(format!(
                "a join answer is at most {MAX_MESSAGE_BYTES} bytes"
            ));
        }
        let answer: JoinAnswer = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid answer from the accepting node: {e}"))?;
        if !["joined", "pending"].contains(&answer.state.as_str()) {
            return Err("invalid answer from the accepting node: unknown state".into());
        }
        if let Some(cert) = &answer.cert {
            plain("cert", cert)
                .map_err(|e| format!("invalid answer from the accepting node: {e}"))?;
        }
        Ok(answer)
    }
}

/// The node's trust anchor (`--fleet-trust`) for a token join: the admin's public key line,
/// read as [`super::cert::read_trust`] reads every anchor. A fleet CA signs no token.
pub fn read_anchor(text: &str) -> Result<PublicKey, String> {
    match super::cert::read_trust(text)? {
        super::cert::Trust::Key(key) => Ok(key),
        super::cert::Trust::Ca(_) => {
            Err("the trust anchor is a fleet CA, which signs no enrolment token".into())
        }
    }
}

/// Why the store refused a secret (audited by its [`Refused::code`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    Unknown,
    Used,
    Expired,
    Revoked,
    /// Presented for another fleet or node than it is bound to.
    Mismatch(String),
    /// `max_nodes` have joined.
    Full,
    /// The store could not be read or written.
    Store(String),
}

impl Refused {
    pub fn code(&self) -> &'static str {
        match self {
            Refused::Unknown => "unknown",
            Refused::Used => "used",
            Refused::Expired => "expired",
            Refused::Revoked => "revoked",
            Refused::Mismatch(_) => "mismatch",
            Refused::Full => "max-nodes",
            Refused::Store(_) => "store",
        }
    }
}

impl From<String> for Refused {
    fn from(e: String) -> Refused {
        Refused::Store(e)
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Unknown => f.write_str("unknown enrolment token"),
            Refused::Used => f.write_str("the enrolment token was already used"),
            Refused::Expired => f.write_str("the enrolment token has expired"),
            Refused::Revoked => f.write_str("the enrolment token was revoked"),
            Refused::Mismatch(what) => write!(f, "the enrolment token is not for {what}"),
            Refused::Full => f.write_str("the fleet has its most nodes (--fleet-max-nodes)"),
            Refused::Store(e) => write!(f, "token store: {e}"),
        }
    }
}

/// A token just made: its secret, shown once and stored nowhere, and its id.
#[derive(Clone)]
pub struct Made {
    pub secret: String,
    pub id: String,
    pub expires: u64,
}

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Made")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a pending token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub id: String,
    pub fleet: String,
    pub node: String,
    pub role: JoinRole,
}

/// What a joining node claims: its fleet and name, its host key's fingerprint and where it
/// came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub fleet: String,
    pub node: String,
    pub key: String,
    pub address: String,
}

/// The accepting side's limits on a join (§14.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// At most this many nodes joined.
    pub max_nodes: Option<usize>,
    /// Hold each new node as pending until a person accepts it.
    pub confirm: bool,
}

/// A consumed token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumed {
    pub id: String,
    pub role: JoinRole,
    pub pending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Pending,
    Used,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    sha256: String,
    fleet: String,
    node: String,
    role: JoinRole,
    /// Unix seconds.
    expires: u64,
    state: State,
}

/// A node that joined, as the accepting side records it: its host key is pinned here
/// (T-FLEET-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRecord {
    pub fleet: String,
    pub node: String,
    /// The node's host key fingerprint.
    pub key: String,
    pub address: String,
    /// Unix seconds.
    pub joined: u64,
    /// The token it joined with, or the certificate's id ([`super::cert::credential_id`]).
    pub token: String,
    /// Held until a person accepts it (`--fleet-join-confirm`).
    pub pending: bool,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    tokens: Vec<Entry>,
    nodes: Vec<NodeRecord>,
}

impl StoreFile {
    /// The index of the token whose hash is `secret`'s, comparing every entry in constant
    /// time.
    fn find(&self, secret: &str) -> Option<usize> {
        let hash = hex(&digest(secret));
        find_constant_time(self.tokens.iter().map(|t| t.sha256.as_str()), &hash)
    }

    /// The pending, unexpired token of `secret`.
    fn pending(&self, secret: &str, now: u64) -> Result<usize, Refused> {
        let i = self.find(secret).ok_or(Refused::Unknown)?;
        match self.tokens[i].state {
            State::Used => Err(Refused::Used),
            State::Revoked => Err(Refused::Revoked),
            State::Pending if self.tokens[i].expires <= now => Err(Refused::Expired),
            State::Pending => Ok(i),
        }
    }
}

/// Records the node of `claim`, joined with `credential`, if `rules` leave room: its own
/// record from an earlier join is replaced, so it takes no slot.
fn record_node(
    file: &mut StoreFile,
    claim: &Claim,
    rules: &Rules,
    credential: &str,
    now: u64,
) -> Result<(), Refused> {
    let joined = file
        .nodes
        .iter()
        .filter(|n| n.fleet == claim.fleet && n.node != claim.node)
        .count();
    if rules.max_nodes.is_some_and(|max| joined >= max) {
        return Err(Refused::Full);
    }
    file.nodes
        .retain(|n| !(n.fleet == claim.fleet && n.node == claim.node));
    file.nodes.push(NodeRecord {
        fleet: claim.fleet.clone(),
        node: claim.node.clone(),
        key: claim.key.clone(),
        address: claim.address.clone(),
        joined: now,
        token: credential.to_owned(),
        pending: rules.confirm,
    });
    Ok(())
}

/// The accepting node's token store (`--fleet-tokens`), written by `chisel admin token` and
/// read at every join, so it is live without a reload.
#[derive(Debug, Clone)]
pub struct Tokens {
    path: PathBuf,
}

impl Tokens {
    pub fn new(path: impl Into<PathBuf>) -> Tokens {
        Tokens { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The store as it is now; a missing file holds nothing.
    fn read(&self) -> Result<StoreFile, String> {
        let shown = self.path.display();
        let mut bytes = Vec::new();
        let read = std::fs::File::open(&self.path).and_then(|file| {
            std::io::Read::read_to_end(
                &mut std::io::Read::take(file, MAX_STORE_BYTES as u64 + 1),
                &mut bytes,
            )
        });
        match read {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StoreFile::default());
            }
            Err(e) => return Err(format!("{shown}: {e}")),
        }
        if bytes.len() > MAX_STORE_BYTES {
            return Err(format!(
                "token store {shown} is longer than {MAX_STORE_BYTES} bytes"
            ));
        }
        let file: StoreFile = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid token store {shown}: {e}"))?;
        if file.tokens.len() > MAX_ENTRIES || file.nodes.len() > MAX_ENTRIES {
            return Err(format!(
                "token store {shown} holds more than {MAX_ENTRIES} entries"
            ));
        }
        Ok(file)
    }

    /// Runs `change` holding the store's lock, so that `chisel admin token` and joins cannot
    /// undo each other and one token is consumed once, and writes the store back if it
    /// succeeds. Tokens long past their expiry are dropped.
    fn locked<T, E: From<String>>(
        &self,
        now: u64,
        change: impl FnOnce(&mut StoreFile) -> Result<T, E>,
    ) -> Result<T, E> {
        let error = |e: std::io::Error| format!("token store {}: {e}", self.path.display());
        let mut lock_path = self.path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock = private_options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)
            .map_err(error)?;
        lock.lock().map_err(error)?;
        let mut file = self.read()?;
        let out = change(&mut file)?;
        file.tokens
            .retain(|t| t.expires.saturating_add(KEEP_AFTER_EXPIRY) > now);
        if file.tokens.len() > MAX_ENTRIES || file.nodes.len() > MAX_ENTRIES {
            return Err(format!("the token store holds at most {MAX_ENTRIES} entries").into());
        }
        let json = serde_json::to_vec_pretty(&file).expect("plain data");
        replace_private(&self.path, &json).map_err(error)?;
        Ok(out)
    }

    /// A new token for node `node` of `fleet`, living `ttl` (at most 24 hours).
    pub fn create(
        &self,
        fleet: &str,
        node: &str,
        role: JoinRole,
        ttl: Duration,
        now: u64,
    ) -> Result<Made, String> {
        if ttl > MAX_TTL {
            return Err("an enrolment token lives at most 24 hours".into());
        }
        if ttl.is_zero() {
            return Err("an enrolment token must live longer than nothing".into());
        }
        for (field, value) in [("fleet", fleet), ("node name", node)] {
            if !is_name(value) {
                return Err(format!("{field} {value:?} {NAME_RULE}"));
            }
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("system randomness: {e}"))?;
        let secret = URL_SAFE_NO_PAD.encode(bytes);
        let hash = digest(&secret);
        let made = Made {
            id: token_id(&hash),
            expires: now + ttl.as_secs(),
            secret,
        };
        let entry = Entry {
            id: made.id.clone(),
            sha256: hex(&hash),
            fleet: fleet.to_owned(),
            node: node.to_owned(),
            role,
            expires: made.expires,
            state: State::Pending,
        };
        self.locked(now, |file| {
            file.tokens.push(entry);
            Ok::<_, String>(())
        })?;
        Ok(made)
    }

    /// Revokes the pending tokens of node `node` of `fleet`, or that fleet's token whose id is
    /// `node`; whether there was one.
    pub fn revoke(&self, fleet: &str, node: &str) -> Result<bool, String> {
        self.locked(0, |file| {
            let mut any = false;
            for entry in &mut file.tokens {
                if entry.state == State::Pending
                    && entry.fleet == fleet
                    && (entry.node == node || entry.id == node)
                {
                    entry.state = State::Revoked;
                    any = true;
                }
            }
            Ok(any)
        })
    }

    /// What the pending token of `secret` is for; it stays pending.
    pub fn check(&self, secret: &str, now: u64) -> Result<Offer, Refused> {
        let file = self.read().map_err(Refused::Store)?;
        let entry = &file.tokens[file.pending(secret, now)?];
        Ok(Offer {
            id: entry.id.clone(),
            fleet: entry.fleet.clone(),
            node: entry.node.clone(),
            role: entry.role,
        })
    }

    /// Consumes the token of `secret` for `claim`, atomically: the token must be pending,
    /// unexpired and bound to the claim's fleet and node, and the store must have room.
    pub fn consume(
        &self,
        secret: &str,
        now: u64,
        claim: &Claim,
        rules: &Rules,
    ) -> Result<Consumed, Refused> {
        self.locked(now, |file| {
            let i = file.pending(secret, now)?;
            let entry = &file.tokens[i];
            if entry.fleet != claim.fleet || entry.node != claim.node {
                return Err(Refused::Mismatch(format!(
                    "node {:?} of fleet {:?}",
                    claim.node, claim.fleet
                )));
            }
            let consumed = Consumed {
                id: entry.id.clone(),
                role: entry.role,
                pending: rules.confirm,
            };
            record_node(file, claim, rules, &consumed.id, now)?;
            file.tokens[i].state = State::Used;
            Ok(consumed)
        })
    }

    /// Records the node of `claim`, joined by a certificate whose id is `credential`, under the
    /// same rules as a token join: room under `max_nodes` (its own earlier record takes no
    /// slot), and pending with `confirm`. Whether it is pending.
    pub fn admit(
        &self,
        claim: &Claim,
        rules: &Rules,
        credential: &str,
        now: u64,
    ) -> Result<bool, Refused> {
        self.locked(now, |file| {
            record_node(file, claim, rules, credential, now)?;
            Ok(rules.confirm)
        })
    }

    /// The nodes that joined.
    pub fn nodes(&self) -> Result<Vec<NodeRecord>, String> {
        Ok(self.read()?.nodes)
    }

    /// The tokens, without their hashes: id, fleet, node, role, expiry and state.
    pub fn list(&self) -> Result<Vec<Value>, String> {
        Ok(self
            .read()?
            .tokens
            .iter()
            .map(|t| {
                json!({"id": t.id, "fleet": t.fleet, "node": t.node, "role": t.role,
                       "expires": t.expires, "state": t.state})
            })
            .collect())
    }

    /// Accepts the pending node `node` of `fleet`; whether there was one.
    pub fn accept(&self, fleet: &str, node: &str) -> Result<bool, String> {
        self.locked(0, |file| {
            let mut any = false;
            for record in file
                .nodes
                .iter_mut()
                .filter(|n| n.fleet == fleet && n.node == node && n.pending)
            {
                record.pending = false;
                any = true;
            }
            Ok(any)
        })
    }
}

/// The node's joined grant (§14.4): `joined.fleet.json` in its admin store, marked
/// `source: join`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Joined {
    /// Always `join`.
    pub source: String,
    pub fleet: String,
    /// This node's name in the fleet.
    pub node: String,
    /// The anchor's public key line: the grant's only key and signer.
    pub key: String,
    /// The role at the time of the join; [`Joined::grant`] lowers it to `join_role` now.
    pub role: JoinRole,
    pub scopes: Vec<String>,
    #[serde(with = "rfc3339")]
    pub not_after: Timestamp,
    #[serde(with = "rfc3339")]
    pub joined: Timestamp,
    /// The token's id, never its secret.
    pub token: String,
    /// The accepting node it joined through.
    pub endpoint: String,
    /// The anchor is a fleet CA (§14.3, credential 2): `key` is the CA, whose admin principal
    /// logs in by certificate, and the grant has no signers. Absent in a token join's file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ca: bool,
}

/// What a certificate join is made of (§14.3, credential 2): the node's fleet and name from its
/// certificate, the CA, the certificate's id and the accepting node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certified {
    pub fleet: String,
    pub node: String,
    /// The CA's public key line.
    pub ca: String,
    /// [`super::cert::credential_id`]: serial, key id and CA, never anything secret.
    pub credential: String,
    pub endpoint: String,
}

impl Joined {
    /// What a join with `token` grants on a node with `limits` and `--admin-max-grant`
    /// `max_grant_days`, at `now`.
    pub fn new(token: &Token, limits: &Limits, max_grant_days: u32, now: Timestamp) -> Joined {
        let days = limits.join_days().min(max_grant_days);
        Joined {
            source: "join".into(),
            fleet: token.fleet.clone(),
            node: token.node.clone(),
            key: token.signer.clone(),
            role: token.role.min(limits.join_role),
            scopes: limits.join_scopes(),
            not_after: now + days_of(days),
            joined: now,
            token: token.id(),
            endpoint: token.url.clone(),
            ca: false,
        }
    }

    /// What a certificate join (`certified`) grants on a node with `limits` and
    /// `--admin-max-grant` `max_grant_days`, at `now`: `join_role`, as no token asks for less,
    /// for the CA.
    pub fn certified(
        certified: &Certified,
        limits: &Limits,
        max_grant_days: u32,
        now: Timestamp,
    ) -> Joined {
        let days = limits.join_days().min(max_grant_days);
        Joined {
            source: "join".into(),
            fleet: certified.fleet.clone(),
            node: certified.node.clone(),
            key: certified.ca.clone(),
            role: limits.join_role,
            scopes: limits.join_scopes(),
            not_after: now + days_of(days),
            joined: now,
            token: certified.credential.clone(),
            endpoint: certified.endpoint.clone(),
            ca: true,
        }
    }

    /// The identity the grant is loaded as.
    pub fn identity(&self) -> String {
        format!("fleet-{}", self.fleet)
    }

    /// The anchor's fingerprint.
    pub fn signer(&self) -> String {
        PublicKey::from_openssh(&self.key)
            .map(|k| fingerprint(&k))
            .unwrap_or_default()
    }

    /// The grant as the node's `limits` allow it now: the role no higher than `join_role`,
    /// the scopes within `join_scopes` and the §7 scopes, the end no later than
    /// `join_max_days` and `max_grant_days` after the join, and the §7 approvals floor. A CA
    /// grant has no signers: a certificate gives a login, never a bundle signature (§14.6).
    pub fn grant(&self, limits: &Limits, _now: Timestamp) -> AdminGrant {
        let end = self.joined + days_of(limits.join_days());
        let allowed = limits.join_scopes();
        AdminGrant {
            role: Some(self.role.min(limits.join_role).as_str().to_owned()),
            scopes: self
                .scopes
                .iter()
                .filter(|s| allowed.contains(s))
                .cloned()
                .collect(),
            not_after: Some(self.not_after.min(end)),
            signers: if self.ca {
                Vec::new()
            } else {
                vec![self.signer()]
            },
            approvals: limits.approvals,
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("plain data")
    }

    /// Reads a joined file strictly and within [`MAX_JOINED_BYTES`].
    pub fn parse(bytes: &[u8]) -> Result<Joined, String> {
        if bytes.len() > MAX_JOINED_BYTES {
            return Err(format!("a joined file is at most {MAX_JOINED_BYTES} bytes"));
        }
        let joined: Joined =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid joined file: {e}"))?;
        if joined.source != "join" {
            return Err("invalid joined file: source is not \"join\"".into());
        }
        for (field, value) in [("fleet", &joined.fleet), ("node", &joined.node)] {
            if !is_name(value) {
                return Err(format!(
                    "invalid joined file: {field} {value:?} {NAME_RULE}"
                ));
            }
        }
        for (field, value) in [
            ("key", &joined.key),
            ("token", &joined.token),
            ("endpoint", &joined.endpoint),
        ] {
            plain(field, value).map_err(|e| format!("invalid joined file: {e}"))?;
        }
        PublicKey::from_openssh(&joined.key)
            .map_err(|_| "invalid joined file: key is not a public key".to_owned())?;
        if let Some(scope) = joined
            .scopes
            .iter()
            .find(|s| !crate::admin::SCOPES.contains(&s.as_str()))
        {
            return Err(format!("invalid joined file: unknown scope {scope:?}"));
        }
        Ok(joined)
    }
}

/// A timestamp as its RFC 3339 text, as the identities file writes `not_after`.
mod rfc3339 {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(time: &Timestamp, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&time.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Timestamp, D::Error> {
        let text = String::deserialize(from)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

fn days_of(days: u32) -> SignedDuration {
    SignedDuration::from_hours(i64::from(days) * 24)
}

#[cfg(test)]
mod tests;
