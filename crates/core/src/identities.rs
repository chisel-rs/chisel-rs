//! The `--identities` file (decision 0006 §2): client ed25519 keys, each bound to one named
//! identity with its own remote ACL. chisel-rs only, read only with `--extended`.

use std::collections::BTreeMap;

use russh::keys::{Algorithm, HashAlg, PublicKey};
use serde::Deserialize;

use crate::admin::parse_grant;
use crate::extensions::Capability;
use crate::mappings::{MappingPolicy, parse_policy};
use crate::users::{AddrPattern, AuthfileError};
use crate::vpn::VpnPolicy;

/// The `identity` extension (decision 0006 §6, §11.2): version 1 for a session signed in by
/// key, 2 for one bound to a client certificate (a change of meaning). It uses SSH's own
/// `publickey` and `none` methods and the `config` exchange, so it needs no wire names.
pub const CAPABILITY: Capability = Capability {
    name: "identity",
    versions: &[1, 2],
    wire_names: false,
};

/// What the server bound a key session to (§6); defined with the agreed set, which carries
/// it to the client.
pub use crate::extensions::IdentityData;

/// One identity: a name, the keys that authenticate as it and the addresses it may reach.
#[derive(Debug, Clone)]
pub struct Identity {
    pub name: String,
    pub keys: Vec<IdentityKey>,
    /// Verified client certificates that authenticate as this identity (decision 0006 §11.1).
    pub certs: Vec<CertBinding>,
    /// `"require": "any"`: a key or a certificate suffices; the default needs both when both
    /// are listed (§11.2).
    pub require_any: bool,
    /// Address regexes, with the authfile's semantics (`""`/`"*"` allow all); empty allows
    /// nothing.
    pub remotes: Vec<AddrPattern>,
    /// Dynamic mappings (decision 0011 §3); `None` grants none.
    pub mappings: Option<MappingPolicy>,
    /// VPN access (decision 0007 §7); `None` grants none.
    pub vpn: Option<VpnPolicy>,
    /// The admin grant (decision 0015 §2); `None` when the identity has no `admin` field.
    pub admin: Option<crate::admin::AdminGrant>,
}

impl Identity {
    /// Like an authfile user's `HasAccess`: any pattern matches anywhere in `addr`.
    pub fn has_access(&self, addr: &str) -> bool {
        self.remotes.iter().any(|p| p.is_match(addr))
    }
}

/// What names a client certificate in an identity's `certs` (decision 0006 §11.1): one exact
/// attribute. Never a subject DN, CN, wildcard or prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertBinding {
    /// A URI SAN, such as a SPIFFE ID; compared byte for byte.
    Uri(String),
    /// A DNS SAN; compared ignoring ASCII case, as DNS does.
    Dns(String),
    /// `SHA256:<base64>` of the certificate's DER.
    Fingerprint(String),
    /// `SHA256:<base64>` of the certificate's SubjectPublicKeyInfo DER.
    Spki(String),
}

impl CertBinding {
    /// Whether `cert` carries exactly this attribute.
    pub fn matches(&self, cert: &PeerCert) -> bool {
        match self {
            Self::Uri(u) => cert.uris.iter().any(|c| c == u),
            Self::Dns(d) => cert.dns.iter().any(|c| c.eq_ignore_ascii_case(d)),
            Self::Fingerprint(f) => cert.fingerprint == *f,
            Self::Spki(f) => cert.spki == *f,
        }
    }

    /// A SAN binding: only as trustworthy as the CA that issued the certificate (§11.2), so a
    /// server needs a CA to use one. Fingerprint and SPKI pins need none (§11.6b).
    pub fn is_san(&self) -> bool {
        self.san().is_some()
    }

    /// A SAN binding's kind (`uri` or `dns`) and name; `None` for a pin.
    pub fn san(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Uri(v) => Some(("uri", v)),
            Self::Dns(v) => Some(("dns", v)),
            Self::Fingerprint(_) | Self::Spki(_) => None,
        }
    }

    /// The key two bindings clash on: the kind and the value, DNS lower-cased.
    fn clash_key(&self) -> String {
        match self {
            Self::Dns(d) => format!("dns {}", d.to_ascii_lowercase()),
            other => other.to_string(),
        }
    }
}

impl std::fmt::Display for CertBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, value) = match self {
            Self::Uri(v) => ("uri", v),
            Self::Dns(v) => ("dns", v),
            Self::Fingerprint(v) => ("fingerprint", v),
            Self::Spki(v) => ("spki", v),
        };
        write!(f, "{kind} {value}")
    }
}

/// The parts of a verified client certificate an identity can bind to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCert {
    /// `SHA256:<base64>` of the DER.
    pub fingerprint: String,
    /// `SHA256:<base64>` of the SubjectPublicKeyInfo DER.
    pub spki: String,
    /// The URI SANs.
    pub uris: Vec<String>,
    /// The DNS SANs.
    pub dns: Vec<String>,
    /// The end of its validity, to the second (decision 0006 §11.3.2: a session it signed in
    /// closes then). A `notAfter` outside jiff's range is clamped to its nearer end.
    pub not_after: jiff::Timestamp,
}

impl PeerCert {
    /// Read `der` (the leaf of a chain the TLS layer verified).
    pub fn from_der(der: &[u8]) -> Result<Self, String> {
        use x509_parser::extensions::GeneralName;
        let (rest, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|e| format!("invalid certificate: {e}"))?;
        if !rest.is_empty() {
            return Err("invalid certificate: trailing data".into());
        }
        let (mut uris, mut dns) = (Vec::new(), Vec::new());
        let san = cert
            .subject_alternative_name()
            .map_err(|e| format!("invalid certificate: {e}"))?;
        for name in san.iter().flat_map(|san| &san.value.general_names) {
            match name {
                GeneralName::URI(u) => uris.push((*u).to_string()),
                GeneralName::DNSName(d) => dns.push((*d).to_string()),
                _ => {}
            }
        }
        let end = cert.validity().not_after.timestamp();
        let not_after = jiff::Timestamp::from_second(end).unwrap_or(if end < 0 {
            jiff::Timestamp::MIN
        } else {
            jiff::Timestamp::MAX
        });
        Ok(Self {
            fingerprint: sha256_label(der),
            spki: sha256_label(cert.public_key().raw),
            uris,
            dns,
            not_after,
        })
    }
}

/// `SHA256:<base64 without padding>` of `data`, the form OpenSSH prints for a key.
fn sha256_label(data: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(data))
    )
}

/// One `certs` entry as written: exactly one attribute.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCert {
    uri: Option<String>,
    dns: Option<String>,
    fingerprint: Option<String>,
    spki: Option<String>,
}

impl RawCert {
    fn into_binding(self) -> Result<CertBinding, String> {
        const ONE_OF: &str = "one of uri, dns, fingerprint or spki";
        match (self.uri, self.dns, self.fingerprint, self.spki) {
            (None, None, None, None) => Err(format!("a certs entry needs {ONE_OF}")),
            (Some(v), None, None, None) => uri_binding(v),
            (None, Some(v), None, None) => dns_binding(v),
            (None, None, Some(v), None) => digest("fingerprint", v).map(CertBinding::Fingerprint),
            (None, None, None, Some(v)) => digest("spki", v).map(CertBinding::Spki),
            _ => Err(format!("a certs entry needs exactly {ONE_OF}")),
        }
    }
}

/// The refusal of a certs `value` of `kind`. The value is shown `{:?}`-escaped, so no
/// whitespace, control, format or separator character in it reaches the log raw.
fn refused(kind: &str, value: &str, why: &str) -> String {
    format!("certs {kind} {value:?} {why}")
}

/// `value` unchanged if it is a non-empty literal: no wildcard, which no binding may carry, and
/// no whitespace, control, format or separator character, which no real SAN carries and which
/// would blur the `Open` line.
fn exact(kind: &str, value: String) -> Result<String, String> {
    if value.is_empty() || value.contains('*') {
        Err(refused(
            kind,
            &value,
            "must be an exact value (no wildcard)",
        ))
    } else if value
        .chars()
        .any(|c| c.is_whitespace() || crate::control::hides_or_moves_text(c))
    {
        Err(refused(
            kind,
            &value,
            "contains whitespace or a control character",
        ))
    } else {
        Ok(value)
    }
}

/// A DNS name in LDH form: letters, digits and hyphens in dot-separated labels of 1 to 63
/// characters, none starting or ending with a hyphen, at most 253 characters in all.
fn dns_binding(value: String) -> Result<CertBinding, String> {
    let value = exact("dns", value)?;
    let ldh = |label: &str| {
        (1..=63).contains(&label.len())
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if value.len() <= 253 && value.split('.').all(ldh) {
        Ok(CertBinding::Dns(value))
    } else {
        Err(refused(
            "dns",
            &value,
            "is not a DNS name: letters, digits and hyphens in dot-separated labels of 1 to 63 \
             characters, none starting or ending with a hyphen, at most 253 characters in all",
        ))
    }
}

fn uri_binding(value: String) -> Result<CertBinding, String> {
    let value = exact("uri", value)?;
    let scheme = value.split_once(':').map_or("", |(s, _)| s);
    let valid = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    if valid {
        Ok(CertBinding::Uri(value))
    } else {
        Err(refused("uri", &value, "is not a URI with a scheme"))
    }
}

/// A `SHA256:<base64>` digest.
fn digest(kind: &str, value: String) -> Result<String, String> {
    if value.strip_prefix("SHA256:").is_none_or(str::is_empty) {
        Err(refused(kind, &value, "must be SHA256:<base64>"))
    } else {
        Ok(value)
    }
}

/// A public key of an identity.
#[derive(Debug, Clone)]
pub struct IdentityKey {
    pub key: PublicKey,
    /// OpenSSH's `SHA256:<base64>`, as `ssh-keygen -lf` prints it.
    pub fingerprint: String,
    /// The key line's comment, for logs only.
    pub comment: String,
}

/// OpenSSH's `SHA256:<base64, no padding>` fingerprint of `key`.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// Why the identities file was refused; `Display` is the log and startup line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitiesError(String);

impl std::fmt::Display for IdentitiesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid identities file: {}", self.0)
    }
}

impl std::error::Error for IdentitiesError {}

impl IdentitiesError {
    /// A refusal with `message`, which `Display` prefixes.
    #[cfg(feature = "ext")]
    pub(crate) fn new(message: String) -> IdentitiesError {
        IdentitiesError(message)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    certs: Vec<RawCert>,
    require: Option<String>,
    #[serde(default)]
    remotes: Vec<String>,
    mappings: Option<serde_json::Value>,
    vpn: Option<VpnPolicy>,
    admin: Option<serde_json::Value>,
}

/// Parse the content of an `--identities` file. Identities are returned sorted by name.
pub fn parse_identities(content: &str) -> Result<Vec<Identity>, IdentitiesError> {
    let raw = serde_json::from_str(content).map_err(|e| IdentitiesError(e.to_string()))?;
    build(raw)
}

/// [`parse_identities`] after `extract` has taken the extensions' sections out of each
/// identity's object (decision 0016 §6): what stays is parsed as strictly as ever, so an unknown
/// field nobody took still fails the load. `extract`'s error is reported under the identity.
#[cfg(feature = "ext")]
pub(crate) fn parse_extracting(
    content: &str,
    mut extract: impl FnMut(&str, &mut serde_json::Map<String, serde_json::Value>) -> Result<(), String>,
) -> Result<Vec<Identity>, IdentitiesError> {
    let mut entries: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(content).map_err(|e| IdentitiesError(e.to_string()))?;
    for (name, entry) in &mut entries {
        if let Some(object) = entry.as_object_mut() {
            extract(name, object)
                .map_err(|e| IdentitiesError(format!("identity {name:?}: {e}")))?;
        }
    }
    let raw = serde_json::from_value(serde_json::Value::Object(entries.into_iter().collect()))
        .map_err(|e| IdentitiesError(e.to_string()))?;
    build(raw)
}

fn build(raw: BTreeMap<String, RawIdentity>) -> Result<Vec<Identity>, IdentitiesError> {
    let err = |m: String| IdentitiesError(m);
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    let mut cert_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut identities = Vec::with_capacity(raw.len());
    for (name, raw) in raw {
        if name.is_empty() {
            return Err(err("empty identity name".into()));
        }
        if name.contains(':') {
            return Err(err(format!("identity name {name:?} contains ':'")));
        }
        if raw.keys.is_empty() && raw.certs.is_empty() {
            return Err(err(format!("identity {name:?} has no keys or certs")));
        }
        let require_any = match raw.require.as_deref() {
            None | Some("all") => false,
            Some("any") => true,
            Some(other) => {
                return Err(err(format!(
                    "identity {name:?}: require is {other:?}, not \"all\" or \"any\""
                )));
            }
        };
        let certs = raw
            .certs
            .into_iter()
            .map(|c| {
                c.into_binding()
                    .map_err(|e| err(format!("identity {name:?}: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for cert in &certs {
            if let Some(owner) = cert_owners.insert(cert.clash_key(), name.clone()) {
                return Err(err(format!(
                    "certificate {cert} appears under both {owner:?} and {name:?}"
                )));
            }
        }
        let keys = raw
            .keys
            .iter()
            .map(|line| parse_key(line).map_err(|e| err(format!("identity {name:?}: {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        for key in &keys {
            if let Some(owner) = owners.insert(key.fingerprint.clone(), name.clone()) {
                return Err(err(format!(
                    "key {} appears under both {owner:?} and {name:?}",
                    key.fingerprint
                )));
            }
        }
        let remotes = raw
            .remotes
            .into_iter()
            .map(AddrPattern::from_remote)
            .collect::<Result<_, AuthfileError>>()
            .map_err(|e| err(format!("identity {name:?}: {e}")))?;
        let mappings = raw
            .mappings
            .as_ref()
            .map(parse_policy)
            .transpose()
            .map_err(|e| err(format!("identity {name:?}: mappings: {e}")))?;
        let unreachable = raw
            .vpn
            .as_ref()
            .and_then(|vpn| vpn.dns.iter().find(|r| !vpn.allows(**r)));
        if let Some(resolver) = unreachable {
            return Err(err(format!(
                "identity {name:?}: vpn resolver {resolver} is outside its allow list, \
                 so the client could not reach it"
            )));
        }
        if raw.admin.is_some() && keys.is_empty() {
            return Err(err(format!(
                "identity {name:?}: admin needs a key: a certificate cannot administer a node"
            )));
        }
        let admin = raw
            .admin
            .map(parse_grant)
            .transpose()
            .map_err(|e| err(format!("identity {name:?}: admin: {e}")))?;
        identities.push(Identity {
            name,
            keys,
            certs,
            require_any,
            remotes,
            mappings,
            vpn: raw.vpn,
            admin,
        });
    }
    Ok(identities)
}

/// An OpenSSH public key line, ed25519 only (decision 0006 §1).
fn parse_key(line: &str) -> Result<IdentityKey, String> {
    let key = PublicKey::from_openssh(line).map_err(|e| format!("invalid public key: {e}"))?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(format!(
            "key type {} is not supported (ssh-ed25519 only)",
            key.algorithm()
        ));
    }
    Ok(IdentityKey {
        fingerprint: fingerprint(&key),
        comment: key.comment().to_string(),
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 32 random bytes, for a test key.
    fn seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("system randomness");
        seed
    }

    /// The public line of an ed25519 key made up at run time, `ssh-ed25519 <base64> <comment>`
    /// as `ssh-keygen -t ed25519` writes a `.pub` file: no key material in the source.
    fn generated_key(comment: &str) -> String {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::Ed25519Keypair;
        let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed()));
        key.set_comment(comment);
        key.public_key().to_openssh().unwrap()
    }

    /// A fresh `ecdsa-sha2-nistp256` public key line: a valid key of a type v1 refuses.
    fn ecdsa(comment: &str) -> String {
        let secret = p256::SecretKey::from_slice(&seed()).expect("a P-256 scalar");
        let point =
            p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false);
        let mut blob = Vec::new();
        for field in [
            b"ecdsa-sha2-nistp256".as_slice(),
            b"nistp256",
            point.as_bytes(),
        ] {
            blob.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(field);
        }
        use base64::Engine;
        format!(
            "ecdsa-sha2-nistp256 {} {comment}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        )
    }

    /// What `ssh-keygen -lf` prints for a key line: `SHA256:` and the unpadded base64 of the
    /// SHA-256 of the key blob, computed here without the code under test.
    fn ssh_keygen_fingerprint(line: &str) -> String {
        use base64::Engine;
        use sha2::Digest;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(line.split(' ').nth(1).expect("a key field"))
            .expect("base64");
        let digest = sha2::Sha256::digest(blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        )
    }

    fn parse(json: serde_json::Value) -> Result<Vec<Identity>, IdentitiesError> {
        parse_identities(&json.to_string())
    }

    fn error(json: serde_json::Value) -> String {
        parse(json).unwrap_err().to_string()
    }

    #[test]
    fn identities_carry_their_keys_fingerprints_and_remotes() {
        let (laptop, phone, runner) = (
            generated_key("test-alice"),
            generated_key("test-phone"),
            generated_key("test-ci"),
        );
        let ids = parse(serde_json::json!({
            "alice": {"keys": [laptop, phone], "remotes": ["^0.0.0.0:3000$"]},
            "ci": {"keys": [runner], "remotes": ["*"]},
        }))
        .unwrap();
        assert_eq!(ids.len(), 2);
        let alice = &ids[0];
        assert_eq!(alice.name, "alice");
        let fingerprints: Vec<_> = alice.keys.iter().map(|k| k.fingerprint.clone()).collect();
        assert_eq!(
            fingerprints,
            [
                ssh_keygen_fingerprint(&laptop),
                ssh_keygen_fingerprint(&phone)
            ]
        );
        assert_eq!(alice.keys[0].comment, "test-alice");
        assert!(alice.has_access("0.0.0.0:3000"));
        assert!(!alice.has_access("0.0.0.0:3001"));
        let ci = &ids[1];
        assert_eq!(ci.keys[0].fingerprint, ssh_keygen_fingerprint(&runner));
        assert!(ci.has_access("anything:1"), "\"*\" allows everything");
    }

    #[test]
    fn absent_or_empty_remotes_allow_nothing() {
        let ids = parse(serde_json::json!({
            "a": {"keys": [generated_key("a")]},
            "b": {"keys": [generated_key("b")], "remotes": []},
        }))
        .unwrap();
        assert!(ids.iter().all(|i| !i.has_access("0.0.0.0:3000")));
    }

    #[test]
    fn empty_string_remote_allows_everything() {
        let ids = parse(serde_json::json!({"a": {"keys": [generated_key("a")], "remotes": [""]}}))
            .unwrap();
        assert!(ids[0].has_access("R:0.0.0.0:80"));
    }

    #[test]
    fn a_key_under_two_identities_fails_the_load() {
        let (shared, other) = (generated_key("test-alice"), generated_key("test-phone"));
        let fp = ssh_keygen_fingerprint(&shared);
        assert_eq!(
            error(serde_json::json!({
                "alice": {"keys": [shared]},
                "bob": {"keys": [other, shared]},
            })),
            format!("Invalid identities file: key {fp} appears under both \"alice\" and \"bob\"")
        );
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": [shared, shared]}})),
            format!("Invalid identities file: key {fp} appears under both \"alice\" and \"alice\"")
        );
    }

    #[test]
    fn names_must_be_non_empty_and_free_of_colons() {
        assert_eq!(
            error(serde_json::json!({"alice:pw": {"keys": [generated_key("a")]}})),
            "Invalid identities file: identity name \"alice:pw\" contains ':'"
        );
        assert_eq!(
            error(serde_json::json!({"": {"keys": [generated_key("a")]}})),
            "Invalid identities file: empty identity name"
        );
    }

    #[test]
    fn unknown_fields_fail_the_load() {
        let err =
            error(serde_json::json!({"alice": {"keys": [generated_key("a")], "remote": ["*"]}}));
        assert!(
            err.starts_with("Invalid identities file: ") && err.contains("unknown field `remote`"),
            "{err}"
        );
    }

    /// Superseded by `an_identity_needs_keys_or_certs`: an identity may now hold only `certs`
    /// (decision 0006 §11.1), so `keys` is no longer required, but an empty list is still no
    /// credential.
    #[test]
    fn keys_may_be_absent_when_certs_are_listed() {
        let ids = parse(serde_json::json!({"alice": {"certs": [{"dns": "a.example"}]}})).unwrap();
        assert!(ids[0].keys.is_empty());
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": []}})),
            "Invalid identities file: identity \"alice\" has no keys or certs"
        );
    }

    /// 0015 §2: an identity's `admin` field is parsed into its grant.
    #[test]
    fn the_admin_field_is_parsed() {
        let ids = parse(serde_json::json!({"ops": {
            "keys": [generated_key("a")],
            "admin": {
                "role": "operator",
                "scopes": ["identities.vpn"],
                "not_after": "2026-12-14T00:00:00Z",
                "signers": ["SHA256:abc"],
                "approvals": 2,
            },
        }}))
        .unwrap();
        let grant = ids[0].admin.as_ref().expect("a grant");
        assert_eq!(grant.role.as_deref(), Some("operator"));
        assert_eq!(grant.scopes, ["identities.vpn"]);
        assert_eq!(
            grant.not_after,
            Some("2026-12-14T00:00:00Z".parse().unwrap())
        );
        assert_eq!(grant.signers, ["SHA256:abc"]);
        assert_eq!(grant.approvals, 2);
    }

    /// 0015 §2: a bad grant fails the whole load, with the identity named.
    #[test]
    fn a_bad_admin_field_fails_the_load() {
        let key = generated_key("a");
        let admin = |admin: serde_json::Value| {
            error(serde_json::json!({"ops": {"keys": [key], "admin": admin}}))
        };
        for (grant, why) in [
            (
                serde_json::json!({"role": "root"}),
                "role is \"root\", not \"reader\", \"operator\" or \"owner\"",
            ),
            (
                serde_json::json!({"role": "operator"}),
                "role \"operator\" needs not_after",
            ),
            (
                serde_json::json!({"role": "owner"}),
                "role \"owner\" needs not_after",
            ),
            (
                serde_json::json!({"role": "reader", "scopes": ["secrets"]}),
                "unknown scope \"secrets\"",
            ),
            (
                serde_json::json!({"role": "reader", "not_after": "tomorrow"}),
                "not_after",
            ),
            (
                serde_json::json!({"role": "reader", "approvals": 0}),
                "approvals must be at least 1",
            ),
            (
                serde_json::json!({"role": "reader", "signers": ["ssh-ed25519 AAAA"]}),
                "signer",
            ),
            (
                serde_json::json!({"rolle": "reader"}),
                "unknown field `rolle`",
            ),
        ] {
            let err = admin(grant.clone());
            assert!(
                err.starts_with("Invalid identities file: ")
                    && err.contains("ops")
                    && err.contains(why),
                "{grant}: {err}"
            );
        }
        assert_eq!(
            error(serde_json::json!({"ops": {
                "certs": [{"dns": "a.example"}],
                "admin": {"role": "reader"},
            }})),
            "Invalid identities file: identity \"ops\": admin needs a key: a certificate \
             cannot administer a node"
        );
    }

    #[test]
    fn only_ed25519_keys_are_supported() {
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": [ecdsa("test-ecdsa")]}})),
            "Invalid identities file: identity \"alice\": key type ecdsa-sha2-nistp256 \
             is not supported (ssh-ed25519 only)"
        );
    }

    #[test]
    fn a_malformed_key_fails_the_load() {
        let err = error(serde_json::json!({"alice": {"keys": ["ssh-ed25519 !!!"]}}));
        assert!(
            err.starts_with("Invalid identities file: identity \"alice\": invalid public key"),
            "{err}"
        );
    }

    #[test]
    fn a_bad_remote_regex_fails_the_load() {
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": [generated_key("a")], "remotes": ["("]}})),
            "Invalid identities file: identity \"alice\": Invalid address regex"
        );
    }

    /// Decision 0006 §6, §11.2: the `identity` capability is version 1 (a key) and 2 (a
    /// certificate), with no wire names of its own.
    #[test]
    fn the_identity_capability_is_versions_1_and_2_without_wire_names() {
        assert_eq!(CAPABILITY.name, "identity");
        assert_eq!(CAPABILITY.versions, &[1, 2]);
        const { assert!(!CAPABILITY.wire_names) };
    }

    /// §6: a key session's answer `Data.identity` is `{"Name":…,"Key":…}`, and reads back.
    #[test]
    fn identity_data_is_name_and_key() {
        let data = IdentityData {
            name: "alice".into(),
            key: "SHA256:abc".into(),
        };
        let value = serde_json::to_value(&data).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"Name": "alice", "Key": "SHA256:abc"})
        );
        assert_eq!(serde_json::from_value::<IdentityData>(value).unwrap(), data);
    }

    /// §11.2: a certificate session adds `"Cert":"SHA256:…"`; a certificate-only one has no key,
    /// so no `Key` at all.
    #[test]
    fn identity_data_may_carry_the_certificate() {
        let both = IdentityData {
            name: "alice".into(),
            key: "SHA256:k".into(),
        };
        assert_eq!(
            both.to_value_bound(Some("SHA256:c")),
            serde_json::json!({"Name": "alice", "Key": "SHA256:k", "Cert": "SHA256:c"})
        );
        let cert_only = IdentityData {
            name: "alice".into(),
            key: String::new(),
        };
        assert_eq!(
            cert_only.to_value_bound(Some("SHA256:c")),
            serde_json::json!({"Name": "alice", "Cert": "SHA256:c"})
        );
    }

    /// Decision 0011 §3: `mappings` is the identity's dynamic-mapping permission; absent
    /// grants nothing.
    #[test]
    fn mappings_are_an_identitys_permission() {
        let ids = parse(serde_json::json!({
            "alice": {"keys": [generated_key("test-alice")], "mappings": {
                "max": 2,
                "reverse": [{"bind": "127.0.0.1", "ports": "20000-20999"}]
            }},
            "ci": {"keys": [generated_key("test-ci")]},
        }))
        .unwrap();
        let alice = ids[0].mappings.as_ref().expect("alice has mappings");
        assert_eq!(alice.max, 2);
        assert!(
            alice
                .check_reverse("127.0.0.1", 20080, crate::mappings::Proto::Tcp, false)
                .is_ok()
        );
        assert!(ids[1].mappings.is_none(), "absent grants nothing");
    }

    #[test]
    fn a_bad_mappings_permission_fails_the_load_naming_the_identity() {
        let key = generated_key("test-alice");
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": [key], "mappings": {"max": 0}}})),
            "Invalid identities file: identity \"alice\": mappings: max 0 is out of range (1 to 256)"
        );
        let err =
            error(serde_json::json!({"alice": {"keys": [key], "mappings": {"max": 1, "x": 1}}}));
        assert!(
            err.starts_with("Invalid identities file: identity \"alice\": mappings: ")
                && err.contains("unknown field `x`"),
            "{err}"
        );
    }

    /// Decision 0007 §7: an identity's `vpn` entry lists the prefixes it may reach; absent, it
    /// has no VPN.
    #[test]
    fn an_identity_may_carry_a_vpn_policy() {
        let ids = parse(serde_json::json!({
            "alice": {"keys": [generated_key("test-alice")], "vpn": {"allow": ["10.0.0.0/8", "fd00::/8"]}},
            "ci": {"keys": [generated_key("test-ci")]},
        }))
        .unwrap();
        let allow: Vec<String> = ids[0]
            .vpn
            .as_ref()
            .unwrap()
            .allow
            .iter()
            .map(|p| p.to_string())
            .collect();
        assert_eq!(allow, ["10.0.0.0/8", "fd00::/8"]);
        assert_eq!(ids[1].vpn, None);
    }

    #[test]
    fn a_bad_vpn_policy_fails_the_load() {
        let err = error(
            serde_json::json!({"alice": {"keys": [generated_key("test-alice")], "vpn": {"allow": ["10.0.0.1/8"]}}}),
        );
        assert!(
            err.starts_with("Invalid identities file: ")
                && err.contains("bits set beyond the prefix length"),
            "{err}"
        );
        let err = error(
            serde_json::json!({"alice": {"keys": [generated_key("test-alice")], "vpn": {"routes": []}}}),
        );
        assert!(err.contains("unknown field `routes`"), "{err}");
    }

    /// Decision 0007 §3, §7: an identity may fix its VPN addresses and name its resolvers.
    #[test]
    fn a_vpn_policy_may_give_static_addresses_and_resolvers() {
        let ids = parse(serde_json::json!({
            "alice": {"keys": [generated_key("test-alice")], "vpn": {
                "allow": ["10.0.0.0/8", "fd00::/8"],
                "address4": "100.70.0.5",
                "address6": "fd7a:1::5",
                "dns": ["10.0.0.53", "fd00::53"],
            }},
            "ci": {"keys": [generated_key("test-ci")], "vpn": {"allow": ["10.0.0.0/8"]}},
        }))
        .unwrap();
        let alice = ids[0].vpn.as_ref().unwrap();
        assert_eq!(alice.address4, Some("100.70.0.5".parse().unwrap()));
        assert_eq!(alice.address6, Some("fd7a:1::5".parse().unwrap()));
        assert_eq!(
            alice.dns,
            [
                "10.0.0.53".parse::<std::net::IpAddr>().unwrap(),
                "fd00::53".parse().unwrap()
            ]
        );
        let ci = ids[1].vpn.as_ref().unwrap();
        assert_eq!((ci.address4, ci.address6), (None, None));
        assert!(ci.dns.is_empty());
    }

    #[test]
    fn a_bad_vpn_address_or_resolver_fails_the_load() {
        let vpn = |vpn: serde_json::Value| {
            error(serde_json::json!({"alice": {"keys": [generated_key("test-alice")], "vpn": vpn}}))
        };
        let err = vpn(serde_json::json!({"allow": ["10.0.0.0/8"], "address4": "fd00::5"}));
        assert!(err.contains("invalid IPv4 address syntax"), "{err}");
        let err = vpn(serde_json::json!({"allow": ["10.0.0.0/8"], "address6": "10.0.0.5"}));
        assert!(err.contains("invalid IPv6 address syntax"), "{err}");
        let err = vpn(serde_json::json!({"allow": ["10.0.0.0/8"], "dns": ["10.0.0.53:53"]}));
        assert!(err.contains("invalid IP address syntax"), "{err}");
        assert_eq!(
            vpn(serde_json::json!({"allow": ["10.0.0.0/8"], "dns": ["8.8.8.8"]})),
            "Invalid identities file: identity \"alice\": vpn resolver 8.8.8.8 is outside its \
             allow list, so the client could not reach it"
        );
    }

    /// A self-signed certificate (DER) with the given SANs, made at run time.
    fn cert_der(uris: &[&str], dns: &[&str]) -> Vec<u8> {
        use rcgen::{CertificateParams, KeyPair, SanType};
        let mut params = CertificateParams::new(vec![]).unwrap();
        for u in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*u).try_into().unwrap()));
        }
        for d in dns {
            params
                .subject_alt_names
                .push(SanType::DnsName((*d).try_into().unwrap()));
        }
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn peer(uris: &[&str], dns: &[&str]) -> PeerCert {
        PeerCert::from_der(&cert_der(uris, dns)).unwrap()
    }

    /// Decision 0006 §11.1: a certificate entry has exactly one of `uri`, `dns`,
    /// `fingerprint`, `spki`; an identity may have `certs` and no keys.
    #[test]
    fn certs_entries_parse_into_exact_matchers() {
        let ids = parse(serde_json::json!({"alice": {"certs": [
            {"uri": "spiffe://example.org/ns/prod/sa/alice"},
            {"dns": "alice.example.org"},
            {"fingerprint": "SHA256:abc"},
            {"spki": "SHA256:def"},
        ]}}))
        .unwrap();
        assert_eq!(
            ids[0].certs,
            [
                CertBinding::Uri("spiffe://example.org/ns/prod/sa/alice".into()),
                CertBinding::Dns("alice.example.org".into()),
                CertBinding::Fingerprint("SHA256:abc".into()),
                CertBinding::Spki("SHA256:def".into()),
            ]
        );
        assert!(ids[0].keys.is_empty());
    }

    #[test]
    fn a_certs_entry_needs_exactly_one_attribute() {
        let one = |cert: serde_json::Value| error(serde_json::json!({"alice": {"certs": [cert]}}));
        assert_eq!(
            one(serde_json::json!({})),
            "Invalid identities file: identity \"alice\": a certs entry needs one of \
             uri, dns, fingerprint or spki"
        );
        assert_eq!(
            one(serde_json::json!({"uri": "spiffe://a/b", "dns": "a.example"})),
            "Invalid identities file: identity \"alice\": a certs entry needs exactly one of \
             uri, dns, fingerprint or spki"
        );
        // No subject, CN or other attribute is a matcher.
        let err = one(serde_json::json!({"cn": "alice"}));
        assert!(err.contains("unknown field `cn`"), "{err}");
    }

    #[test]
    fn matchers_are_exact_never_patterns() {
        for (cert, why) in [
            (serde_json::json!({"dns": "*.example.org"}), "wildcard"),
            (serde_json::json!({"dns": ""}), "empty"),
            (
                serde_json::json!({"uri": "spiffe://example.org/*"}),
                "pattern",
            ),
            (serde_json::json!({"uri": "not-a-uri"}), "no scheme"),
            (
                serde_json::json!({"fingerprint": "abc"}),
                "no SHA256: prefix",
            ),
            (serde_json::json!({"spki": "SHA256:"}), "empty digest"),
        ] {
            let err = error(serde_json::json!({"alice": {"certs": [cert]}}));
            assert!(
                err.starts_with("Invalid identities file: identity \"alice\": "),
                "{why}: {err}"
            );
        }
    }

    /// No real URI or DNS SAN carries whitespace, a control, format (bidi, zero-width) or
    /// separator character, so such a value fails the load, named by identity and field and shown
    /// escaped, never raw (crs-p7dt; T-MTLS-7).
    #[test]
    fn a_san_value_with_whitespace_or_a_control_character_fails_the_load() {
        for bad in [
            ' ', '\t', '\n', '\r', '\u{1b}', '\u{7f}', '\u{85}', '\u{a0}', '\u{200b}', '\u{202e}',
            '\u{2066}', '\u{2028}', '\u{3000}', '\u{feff}',
        ] {
            for (kind, value) in [
                ("uri", format!("spiffe://example.org/{bad}x addr=1.2.3.4:5")),
                ("dns", format!("alice.example{bad}org")),
            ] {
                let err = error(serde_json::json!({"alice": {"certs": [{kind: value}]}}));
                let prefix = format!("Invalid identities file: identity \"alice\": certs {kind} ");
                assert!(err.starts_with(&prefix), "{kind} {bad:?}: {err}");
                assert!(
                    err.contains("whitespace or a control character"),
                    "{kind} {bad:?}: {err}"
                );
                assert!(
                    bad == ' ' || !err.contains(bad),
                    "{kind} {bad:?} echoed raw: {err}"
                );
            }
        }
    }

    /// A `dns` binding is a host name in LDH form (letters, digits, hyphens; labels of 1 to 63
    /// characters, no leading or trailing hyphen; at most 253 in all); case is free (crs-p7dt).
    #[test]
    fn a_dns_binding_is_an_ldh_name() {
        let label63 = "a".repeat(63);
        let name253 = format!("{0}.{0}.{0}.{1}", label63, "b".repeat(61));
        assert_eq!(name253.len(), 253);
        for good in [
            "localhost",
            "a-b.example",
            "A1.Example.ORG",
            "xn--bcher-kva.example",
            "1.2.3.4",
            &format!("{label63}.example"),
            &name253,
        ] {
            let ids = parse(serde_json::json!({"alice": {"certs": [{"dns": good}]}}))
                .unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(ids[0].certs, [CertBinding::Dns(good.into())]);
        }
        for bad in [
            "a_b.example",
            "-a.example",
            "a-.example",
            "a..example",
            ".a.example",
            "a.example.",
            "bücher.example",
            "a/b.example",
            "a@example.org",
            &format!("{}a.example", label63),
            &format!("{name253}c"),
        ] {
            let err = error(serde_json::json!({"alice": {"certs": [{"dns": bad}]}}));
            assert!(
                err.starts_with("Invalid identities file: identity \"alice\": certs dns "),
                "{bad}: {err}"
            );
            assert!(err.contains("is not a DNS name"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_uri_san_matches_only_the_exact_uri() {
        let cert = peer(&["spiffe://example.org/ns/prod/sa/alice"], &[]);
        let uri = |u: &str| CertBinding::Uri(u.into());
        assert!(uri("spiffe://example.org/ns/prod/sa/alice").matches(&cert));
        for near in [
            "spiffe://example.org/ns/prod/sa/alic",
            "spiffe://example.org/ns/prod/sa/alice/",
            "spiffe://example.org/ns/prod/sa/alicex",
            "spiffe://example.org/ns/prod/sa/ALICE",
            "SPIFFE://example.org/ns/prod/sa/alice",
            "spiffe://example.org",
        ] {
            assert!(!uri(near).matches(&cert), "{near}");
        }
    }

    #[test]
    fn a_dns_san_matches_the_exact_name_ignoring_case_only() {
        let cert = peer(&[], &["alice.example.org"]);
        let dns = |d: &str| CertBinding::Dns(d.into());
        assert!(dns("alice.example.org").matches(&cert));
        assert!(
            dns("Alice.Example.ORG").matches(&cert),
            "DNS is case-insensitive"
        );
        for near in [
            "example.org",
            "bob.example.org",
            "xalice.example.org",
            "alice.example.org.",
        ] {
            assert!(!dns(near).matches(&cert), "{near}");
        }
    }

    /// A URI binding never matches a DNS SAN of the same text, and the reverse.
    #[test]
    fn san_kinds_do_not_cross() {
        let cert = peer(&["spiffe://a/b"], &["a.example"]);
        assert!(!CertBinding::Dns("spiffe://a/b".into()).matches(&cert));
        assert!(!CertBinding::Uri("a.example".into()).matches(&cert));
    }

    #[test]
    fn a_wildcard_san_in_a_certificate_matches_no_binding() {
        let cert = peer(&[], &["*.example.org"]);
        assert!(!CertBinding::Dns("alice.example.org".into()).matches(&cert));
    }

    /// §11.1: the fingerprint is SHA-256 of the DER, the SPKI fingerprint SHA-256 of the
    /// public key's DER, both `SHA256:<base64 without padding>`; computed here independently.
    #[test]
    fn fingerprint_and_spki_are_sha256_of_the_der() {
        use base64::Engine;
        use sha2::Digest;
        let der = cert_der(&[], &["a.example"]);
        let cert = PeerCert::from_der(&der).unwrap();
        let b64 = |d: &[u8]| {
            format!(
                "SHA256:{}",
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(d))
            )
        };
        assert_eq!(cert.fingerprint, b64(&der));
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(cert.spki, b64(parsed.public_key().raw));
        assert!(CertBinding::Fingerprint(cert.fingerprint.clone()).matches(&cert));
        assert!(CertBinding::Spki(cert.spki.clone()).matches(&cert));
        assert!(!CertBinding::Fingerprint(cert.spki.clone()).matches(&cert));
        let other = peer(&[], &["a.example"]);
        assert!(!CertBinding::Fingerprint(other.fingerprint).matches(&cert));
        assert!(!CertBinding::Spki(other.spki).matches(&cert));
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(PeerCert::from_der(b"not a certificate").is_err());
        assert!(PeerCert::from_der(&[]).is_err());
    }

    /// §11.1: a match must be unique, or the load fails.
    #[test]
    fn a_binding_under_two_identities_fails_the_load() {
        assert_eq!(
            error(serde_json::json!({
                "alice": {"certs": [{"uri": "spiffe://a/x"}]},
                "bob": {"certs": [{"dns": "b.example"}, {"uri": "spiffe://a/x"}]},
            })),
            "Invalid identities file: certificate uri spiffe://a/x appears under both \
             \"alice\" and \"bob\""
        );
        let err = error(serde_json::json!({"alice": {"certs": [
            {"dns": "A.example"}, {"dns": "a.EXAMPLE"}
        ]}}));
        assert!(
            err.contains("appears under both \"alice\" and \"alice\""),
            "{err}"
        );
    }

    /// An identity needs some credential, and `require` is `all` (default) or `any`.
    #[test]
    fn an_identity_needs_keys_or_certs() {
        assert_eq!(
            error(serde_json::json!({"alice": {"remotes": ["*"]}})),
            "Invalid identities file: identity \"alice\" has no keys or certs"
        );
        assert_eq!(
            error(serde_json::json!({"alice": {"keys": [], "certs": []}})),
            "Invalid identities file: identity \"alice\" has no keys or certs"
        );
    }

    #[test]
    fn require_is_all_by_default_and_any_on_request() {
        let both = |extra: serde_json::Value| {
            let mut alice = serde_json::json!({
                "keys": [generated_key("a")], "certs": [{"dns": "a.example"}]});
            alice
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            parse(serde_json::json!({"alice": alice}))
        };
        assert!(!both(serde_json::json!({})).unwrap()[0].require_any);
        assert!(!both(serde_json::json!({"require": "all"})).unwrap()[0].require_any);
        assert!(both(serde_json::json!({"require": "any"})).unwrap()[0].require_any);
        let err = both(serde_json::json!({"require": "either"}))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "Invalid identities file: identity \"alice\": require is \"either\", \
             not \"all\" or \"any\""
        );
    }

    #[test]
    fn identities_without_certs_are_unchanged() {
        let ids = parse(serde_json::json!({"alice": {"keys": [generated_key("a")]}})).unwrap();
        assert!(ids[0].certs.is_empty() && !ids[0].require_any);
    }

    #[test]
    fn malformed_json_fails_the_load() {
        let err = parse_identities("[").unwrap_err().to_string();
        assert!(err.starts_with("Invalid identities file: "), "{err}");
    }
}
