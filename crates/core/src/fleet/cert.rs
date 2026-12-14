//! Auto-join by fleet CA certificate (decision 0015 §14.3, credential 2): pure checks, shared by
//! the accepting side, the joining node and a node's admin login.
//!
//! Chisel holds no CA key and signs no certificate (0021 §13): it only verifies OpenSSH
//! certificates against a CA public key it was given, exactly:
//!
//! - the CA is the pinned key, compared byte for byte, and an ed25519 key;
//! - the type is the key usage: a **host** certificate for a node's host key (its principal
//!   `<fleet>/<node>`, and the accepting side's own, principal `<fleet>`), a **user**
//!   certificate for the fleet admin's login on a node (principal `<fleet>`);
//! - the principal is matched exactly, and an empty list (OpenSSH's "any principal") is refused;
//! - the window holds now, with [`CLOCK_SKEW`] at most for a certificate not valid yet, none for
//!   one that ended, and lasts [`MAX_VALIDITY`] at most;
//! - no critical option: this side acts on none, so it ignores none.

pub use russh::keys::ssh_key::Certificate;
pub use russh::keys::ssh_key::certificate::CertType;
use russh::keys::{Algorithm, HashAlg, PublicKey};

use super::topology::{NAME_RULE, is_name};
use crate::control::{hides_or_moves_text, safe_text};
use crate::identities::fingerprint;

/// The longest certificate line read.
pub const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
/// How early a certificate may be used, in seconds: the clocks of the CA's host and this one
/// may differ this much. An ended certificate gets no such allowance.
pub const CLOCK_SKEW: u64 = 60;
/// The longest window a certificate may have, in seconds: 31 days. Expiry is the main
/// revocation (0015 §14.6, 0021 §13), so a certificate valid for ever is refused.
pub const MAX_VALIDITY: u64 = 31 * 24 * 60 * 60;
/// The longest key id or principal kept in the audit.
const MAX_SHOWN: usize = 64;
/// How OpenSSH's `authorized_keys` marks a CA key, and how `--fleet-trust` does.
const CA_MARK: &str = "cert-authority";

/// The node's trust anchor (`--fleet-trust`): the fleet admin's key, which signs enrolment
/// tokens, or a fleet CA, which certifies node and admin keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    Key(PublicKey),
    Ca(PublicKey),
}

impl Trust {
    pub fn key(&self) -> &PublicKey {
        match self {
            Trust::Key(key) | Trust::Ca(key) => key,
        }
    }

    pub fn is_ca(&self) -> bool {
        matches!(self, Trust::Ca(_))
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(self.key())
    }
}

/// Reads `--fleet-trust`: one line, a public key, or `cert-authority` and a public key for a
/// fleet CA. Nothing else is taken on the line: no options, no host patterns.
pub fn read_trust(text: &str) -> Result<Trust, String> {
    let line = one_line(text, "the trust anchor file")?;
    match line.strip_prefix(CA_MARK) {
        Some(rest) if rest.starts_with([' ', '\t']) => ca_key(rest.trim()).map(Trust::Ca),
        Some(_) => Err(format!(
            "the trust anchor is {CA_MARK:?} and a public key, and nothing else"
        )),
        None => PublicKey::from_openssh(line)
            .map(Trust::Key)
            .map_err(|e| format!("the trust anchor is not a public key: {e}")),
    }
}

/// Reads the accepting side's `--fleet-join-ca`: one CA key line, with or without the
/// `cert-authority` mark.
pub fn read_ca(text: &str) -> Result<PublicKey, String> {
    match read_trust(text)? {
        Trust::Key(key) => check_ca_algorithm(key),
        Trust::Ca(key) => Ok(key),
    }
}

fn ca_key(line: &str) -> Result<PublicKey, String> {
    let key = PublicKey::from_openssh(line)
        .map_err(|e| format!("the fleet CA is not a public key: {e}"))?;
    check_ca_algorithm(key)
}

fn check_ca_algorithm(key: PublicKey) -> Result<PublicKey, String> {
    if !matches!(key.algorithm(), Algorithm::Ed25519 | Algorithm::SkEd25519) {
        return Err(format!(
            "the fleet CA is a {} key: it must be ed25519",
            key.algorithm()
        ));
    }
    Ok(key)
}

/// The one non-empty line of `text`, bounded and free of hidden text.
fn one_line<'a>(text: &'a str, what: &str) -> Result<&'a str, String> {
    if text.len() > MAX_CERTIFICATE_BYTES {
        return Err(format!(
            "{what} is longer than {MAX_CERTIFICATE_BYTES} bytes"
        ));
    }
    if text
        .chars()
        .any(|c| c != '\n' && c != '\r' && hides_or_moves_text(c))
    {
        return Err(format!("{what} holds a control or format character"));
    }
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let line = lines.next().ok_or_else(|| format!("{what} is empty"))?;
    if lines.next().is_some() {
        return Err(format!("{what} holds more than one line"));
    }
    Ok(line)
}

/// Reads one OpenSSH certificate line strictly.
pub fn parse_certificate(text: &str) -> Result<Certificate, String> {
    let line = one_line(text, "the certificate")?;
    Certificate::from_openssh(line).map_err(|e| format!("not an OpenSSH certificate: {e}"))
}

/// A node's principal: `<fleet>/<node>`.
pub fn node_principal(fleet: &str, node: &str) -> String {
    format!("{fleet}/{node}")
}

/// The fleet and node of `cert`'s one `<fleet>/<node>` principal for `fleet`, both names by the
/// rule. None, two, or one outside the rule is refused.
pub fn node_of(cert: &Certificate, fleet: &str) -> Result<(String, String), String> {
    let mut nodes = cert
        .valid_principals()
        .iter()
        .filter_map(|p| p.strip_prefix(fleet)?.strip_prefix('/'));
    let node = nodes
        .next()
        .ok_or_else(|| format!("the certificate has no principal {fleet}/<node>"))?;
    if nodes.next().is_some() {
        return Err(format!(
            "the certificate has more than one principal {fleet}/<node>"
        ));
    }
    if !is_name(node) {
        return Err(format!(
            "the certificate's principal {:?}: the node name {NAME_RULE}",
            safe_text(&node_principal(fleet, node), MAX_SHOWN)
        ));
    }
    Ok((fleet.to_owned(), node.to_owned()))
}

/// The fleets a host certificate names as principals (the accepting side's own: `<fleet>`),
/// those that are names by the rule.
pub fn fleets_of(cert: &Certificate) -> Vec<String> {
    cert.valid_principals()
        .iter()
        .filter(|p| is_name(p))
        .cloned()
        .collect()
}

/// Whether `cert` holds for `principal` as a certificate of type `kind`, signed by `ca`, at
/// `now` (Unix seconds), with a non-zero serial (a KRL can revoke it by serial). The error says why not: it goes to the log and the audit, never to the
/// peer.
pub fn check(
    cert: &Certificate,
    ca: &PublicKey,
    kind: CertType,
    principal: &str,
    now: u64,
) -> Result<(), String> {
    if cert.signature_key() != ca.key_data() {
        return Err(format!(
            "the certificate is signed by {}, not the fleet CA {}",
            cert.signature_key().fingerprint(HashAlg::Sha256),
            fingerprint(ca)
        ));
    }
    // The signature and the CA: `validate_at` checks the window too, so it is asked at a time
    // inside it, and the window is checked below with the skew this side allows.
    cert.validate_at(cert.valid_after(), [&ca.fingerprint(HashAlg::Sha256)])
        .map_err(|_| "the certificate's signature does not verify".to_owned())?;
    if cert.cert_type() != kind {
        let want = match kind {
            CertType::Host => "a host certificate",
            CertType::User => "a user certificate",
        };
        return Err(format!("the certificate is not {want}"));
    }
    // A KRL revokes nothing by serial 0, which `ssh-keygen -s` issues unless told otherwise.
    if cert.serial() == 0 {
        return Err(
            "the certificate has serial 0, which a KRL cannot revoke; issue it with -z <serial>"
                .into(),
        );
    }
    if let Some((name, _)) = cert.critical_options().iter().next() {
        return Err(format!(
            "the certificate has a critical option {:?}, which this side does not act on",
            safe_text(name, MAX_SHOWN)
        ));
    }
    if !cert.valid_principals().iter().any(|p| p == principal) {
        return Err(format!(
            "the certificate does not name the principal {principal:?}"
        ));
    }
    let (after, before) = (cert.valid_after(), cert.valid_before());
    if before.saturating_sub(after) > MAX_VALIDITY {
        return Err(format!(
            "the certificate is valid longer than {} days",
            MAX_VALIDITY / 86_400
        ));
    }
    if now >= before {
        return Err("the certificate has expired".into());
    }
    if after > now.saturating_add(CLOCK_SKEW) {
        return Err("the certificate is not valid yet".into());
    }
    Ok(())
}

/// What the audit and the joined grant name a certificate by: its serial, its key id (through
/// the safe-text path) and its CA, never anything secret.
pub fn credential_id(cert: &Certificate) -> String {
    format!(
        "cert serial {} id {:?} ca {}",
        cert.serial(),
        safe_text(cert.key_id(), MAX_SHOWN),
        cert.signature_key().fingerprint(HashAlg::Sha256)
    )
}

#[cfg(test)]
mod tests;
