//! The CLI's half of control-plane sign-in (decision 0023 §4 items 1 and 2, crs-jnep.25): what
//! `chisel control login` checks before it signs, the key behind the `Signer` seam, and the
//! session file it keeps.
//!
//! The phishing guard: the CLI signs only a challenge that names the origin the operator typed
//! (pinned here, never taken from the service), the tenant and operator it asked for, a time
//! close to its own clock, and the namespace `chisel-control-login@<domain>`. A hostile service
//! that relays another service's challenge, or asks for a signature in any other namespace (a
//! bundle's, a release's), gets nothing.

pub mod request;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::go_regex::in_category;
use russh::keys::ssh_key::{Certificate, HashAlg, LineEnding, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};

/// The namespace prefix of a sign-in signature; the service appends its domain.
pub const NAMESPACE_PREFIX: &str = "chisel-control-login@";

/// The largest difference, in seconds, between the service's clock (the challenge's `time:`)
/// and this machine's that the CLI signs through.
pub const MAX_SKEW: u64 = 300;

/// A difference, in seconds, worth naming when a sign-in is refused: a certificate is checked
/// at the service's time, so a skewed clock can make one look expired or not yet valid.
pub const NOTE_SKEW: u64 = 30;

/// The most characters of one piece of service text shown to the operator.
pub const SHOWN_MAX: usize = 200;

/// Text from the service (an error, a challenge field, a browser's address or user agent), made
/// safe to put on the operator's terminal: control characters (C0, C1, DEL), every invisible
/// format character (general category Cf: bidi overrides and isolates, zero-width marks, the
/// BOM, the soft hyphen, tag characters...) and the line and paragraph separators become `?`,
/// and anything past `max` characters becomes `…`, so a hostile service cannot draw or hide a
/// line.
pub fn safe_text(text: &str, max: usize) -> String {
    let long = text.chars().count() > max;
    let mut shown: String = text
        .chars()
        .take(if long { max.saturating_sub(1) } else { max })
        .map(|c| if hides_or_moves_text(c) { '?' } else { c })
        .collect();
    if long {
        shown.push('…');
    }
    shown
}

/// A character that drives the terminal or reorders or hides the text around it: general
/// category Cc, Cf, Zl or Zp, from the Unicode tables the Go regexp port is generated from.
pub fn hides_or_moves_text(c: char) -> bool {
    c.is_control() || ["Cf", "Zl", "Zp"].iter().any(|cat| in_category(cat, c))
}

/// The service's origin as the operator typed it: `https://host[:port]`, lower case, without
/// the default port. Only `https` is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    origin: String,
    host: String,
    port: u16,
}

impl Origin {
    /// Parses the URL the operator typed.
    pub fn parse(url: &str) -> Result<Origin, String> {
        let bad = |why: &str| format!("{url:?} is not a control plane address: {why}");
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| bad("give https://host[:port]"))?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(bad(
                "only https is accepted, so the service's certificate is always checked",
            ));
        }
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty()
            || !authority.bytes().all(|b| b.is_ascii_graphic())
            || authority.contains(['/', '?', '#', '@', '\\'])
        {
            return Err(bad("only https://host[:port], with nothing after it"));
        }
        let (host, port) = split_authority(authority).ok_or_else(|| bad("a bad host or port"))?;
        let port = match port {
            None => 443,
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| bad("a bad port"))?,
            Some(_) => return Err(bad("a bad port")),
        };
        let host = host.to_ascii_lowercase();
        let shown = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let origin = if port == 443 {
            format!("https://{shown}")
        } else {
            format!("https://{shown}:{port}")
        };
        Ok(Origin { origin, host, port })
    }

    /// `https://host[:port]`.
    pub fn as_str(&self) -> &str {
        &self.origin
    }

    /// The host, as TLS verifies it (an IPv6 address without its brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The `Host` header: the origin's authority.
    pub fn authority(&self) -> &str {
        &self.origin["https://".len()..]
    }

    /// `host:port` to connect to.
    pub fn dial(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// `host[:port]` or `[v6][:port]`: the host (without brackets) and the port as written.
fn split_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let valid = !host.is_empty() && host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        return valid.then_some((host, port));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let valid = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then_some((host, port))
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.origin)
    }
}

/// What the CLI asked for, which the challenge must repeat.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    pub origin: &'a Origin,
    pub tenant: &'a str,
    pub operator: &'a str,
}

/// A challenge that passed: the service's sign-in domain and its clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub domain: String,
    pub time: u64,
}

/// Why the CLI will not sign a challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not the C1 challenge format, line for line.
    Format(String),
    /// The challenge names another service: a relayed challenge.
    Origin { pinned: String, named: String },
    /// The challenge names another tenant or operator than the one asked for.
    Subject(String),
    /// The namespace is not `chisel-control-login@<domain>`.
    Namespace(String),
    /// The service's clock and this machine's differ by more than [`MAX_SKEW`].
    Skew { service: u64, local: u64 },
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Format(why) => write!(
                f,
                "not signing: the service sent something that is not a sign-in challenge ({why})"
            ),
            Refused::Origin { pinned, named } => write!(
                f,
                "not signing: you asked to sign in to {pinned}, but the challenge is for {named}; \
                 the service at {pinned} may be relaying another service's sign-in"
            ),
            Refused::Subject(why) => write!(f, "not signing: {why}"),
            Refused::Namespace(namespace) => write!(
                f,
                "not signing: the service asked for a signature in {namespace:?}, not \
                 {NAMESPACE_PREFIX}<domain>"
            ),
            Refused::Skew { service, local } => write!(
                f,
                "not signing: the service's clock and this machine's differ by {} seconds \
                 (more than {MAX_SKEW}); set the clock right (here or on the service) and sign in \
                 again",
                service.abs_diff(*local)
            ),
        }
    }
}

/// Checks the challenge the service sent before anything is signed.
pub fn check_challenge(
    text: &str,
    namespace: &str,
    expected: Expected<'_>,
    now: u64,
) -> Result<Checked, Refused> {
    let domain = namespace
        .strip_prefix(NAMESPACE_PREFIX)
        .filter(|d| is_domain(d))
        .ok_or_else(|| Refused::Namespace(safe_text(namespace, SHOWN_MAX)))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| Refused::Format("no final newline".into()))?;
    let mut lines = body.split('\n');
    if lines.next() != Some("chisel-control-login") {
        return Err(Refused::Format("no chisel-control-login header".into()));
    }
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|l| l.strip_prefix(name)?.strip_prefix(": "))
            .filter(|v| !v.is_empty() && !v.contains('\r'))
            .ok_or_else(|| Refused::Format(format!("no {name} line")))
    };
    let service = field("service")?;
    let tenant = field("tenant")?;
    let operator = field("operator")?;
    let nonce = field("nonce")?;
    let time = field("time")?;
    if lines.next().is_some() {
        return Err(Refused::Format("lines after time".into()));
    }
    if nonce.len() != 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refused::Format("a bad nonce".into()));
    }
    let time: u64 = time
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| time.parse().ok())
        .flatten()
        .ok_or_else(|| Refused::Format("a bad time".into()))?;
    let named = Origin::parse(service).map_err(|_| Refused::Origin {
        pinned: expected.origin.to_string(),
        named: safe_text(service, SHOWN_MAX),
    })?;
    if named != *expected.origin {
        return Err(Refused::Origin {
            pinned: expected.origin.to_string(),
            named: named.to_string(),
        });
    }
    if tenant != expected.tenant || operator != expected.operator {
        return Err(Refused::Subject(format!(
            "you asked to sign in as {}/{}, but the challenge is for {}/{}",
            expected.tenant,
            expected.operator,
            safe_text(tenant, SHOWN_MAX),
            safe_text(operator, SHOWN_MAX)
        )));
    }
    if time.abs_diff(now) > MAX_SKEW {
        return Err(Refused::Skew {
            service: time,
            local: now,
        });
    }
    Ok(Checked {
        domain: domain.to_owned(),
        time,
    })
}

/// A plain DNS name: letters, digits, `-` and `.`.
fn is_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// What to tell the operator when the service refused the signed challenge. The service says
/// only "refused" (so a refusal reveals nothing about who exists); the CLI adds the likely
/// causes, and the clock difference when it is large enough to matter.
pub fn refused_message(expected: Expected<'_>, service_time: u64, local: u64) -> String {
    let mut message = format!(
        "sign-in refused: {} does not accept this key for {}/{} (the key is not registered to \
         the operator, or the certificate is expired, not yet valid, revoked, from a CA the \
         tenant does not trust, or for another principal)",
        expected.origin, expected.tenant, expected.operator
    );
    let skew = local.abs_diff(service_time);
    if skew > NOTE_SKEW {
        let way = if local > service_time {
            "ahead of"
        } else {
            "behind"
        };
        message.push_str(&format!(
            "; this machine's clock is {skew} seconds {way} the service's, which can make a \
             certificate look expired or not yet valid"
        ));
    }
    message
}

/// A key that signs sign-in challenges: a key file now, an agent or a hardware token behind
/// the same seam later (0015 §12).
pub trait Signer {
    /// The public key, as the service will see it.
    fn public_key(&self) -> PublicKey;
    /// An armored SSHSIG (SHA-512) of `message` in `namespace`.
    fn sign(&self, namespace: &str, message: &[u8]) -> Result<String, String>;

    /// The public key's SHA-256 fingerprint, as `ssh-keygen -l` shows it.
    fn fingerprint(&self) -> String {
        self.public_key().fingerprint(HashAlg::Sha256).to_string()
    }
}

/// An OpenSSH private key file.
pub struct KeyFile {
    key: PrivateKey,
}

impl KeyFile {
    /// Reads `path`. An encrypted key is refused with a clear error (no passphrase prompt yet).
    pub fn load(path: &Path) -> Result<KeyFile, String> {
        let shown = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("key {shown}: {e}"))?;
        let key = PrivateKey::from_openssh(&text)
            .map_err(|e| format!("key {shown}: not an OpenSSH private key: {e}"))?;
        if key.is_encrypted() {
            return Err(format!(
                "key {shown} is encrypted: give an unencrypted key (signing through an agent \
                 is not supported yet)"
            ));
        }
        Ok(KeyFile { key })
    }

    /// A key already in memory.
    pub fn from_key(key: PrivateKey) -> KeyFile {
        KeyFile { key }
    }
}

impl Signer for KeyFile {
    fn public_key(&self) -> PublicKey {
        self.key.public_key().clone()
    }

    fn sign(&self, namespace: &str, message: &[u8]) -> Result<String, String> {
        self.key
            .sign(namespace, HashAlg::Sha512, message)
            .and_then(|sig| sig.to_pem(LineEnding::LF))
            .map_err(|e| format!("cannot sign: {e}"))
    }
}

/// The OpenSSH user certificate in `path`, checked to certify `key` (the `--key` it goes with);
/// its one-line form, as the service takes it.
pub fn read_certificate(path: &Path, key: &PublicKey) -> Result<String, String> {
    let shown = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| format!("certificate {shown}: {e}"))?;
    let text = text.trim();
    let certificate = Certificate::from_openssh(text)
        .map_err(|e| format!("{shown} is not an OpenSSH certificate: {e}"))?;
    if certificate.public_key() != key.key_data() {
        return Err(format!(
            "certificate {shown} certifies another key than --key ({})",
            key.fingerprint(HashAlg::Sha256)
        ));
    }
    Ok(text.to_owned())
}

/// A CLI session: what `chisel control login` keeps for later commands.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub origin: String,
    pub tenant: String,
    pub operator: String,
    pub token: String,
    pub expires: u64,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("origin", &self.origin)
            .field("tenant", &self.tenant)
            .field("operator", &self.operator)
            .field("token", &"<redacted>")
            .field("expires", &self.expires)
            .finish()
    }
}

/// Where the session for `origin` is kept under the config directory `base`
/// (`~/.config` and so on): `<base>/chisel/control/<host>[_<port>].json`.
pub fn session_path(base: &Path, origin: &Origin) -> PathBuf {
    let name: String = origin
        .authority()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    base.join("chisel")
        .join("control")
        .join(format!("{name}.json"))
}

/// Writes `session` to `path`, readable by its owner only, through a file created new beside it
/// and renamed into place: a link at either name is replaced, never followed.
pub fn write_session(path: &Path, session: &Session) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(session).map_err(std::io::Error::other)?;
    crate::fsperm::write_private_file(path, text.as_bytes())
}

/// Reads the session for `origin` from `path`, refusing one for another origin or one that has
/// expired at `now`.
pub fn read_session(path: &Path, origin: &Origin, now: u64) -> Result<Session, String> {
    let shown = path.display();
    let text = std::fs::read_to_string(path).map_err(|_| {
        format!(
            "not signed in to {origin} (no session in {shown}): run `chisel control login` first"
        )
    })?;
    let session: Session = serde_json::from_str(&text)
        .map_err(|e| format!("session {shown}: {e}: run `chisel control login` again"))?;
    if session.origin != origin.as_str() {
        return Err(format!(
            "session {shown} is for {}, not {origin}",
            session.origin
        ));
    }
    if session.expires <= now {
        return Err(format!(
            "the session for {origin} expired: run `chisel control login` again"
        ));
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const NONCE: &str = "5f1c0b6e3a9d4f2e8b7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f";

    fn origin() -> Origin {
        Origin::parse("https://control.example").unwrap()
    }

    fn challenge(service: &str, tenant: &str, operator: &str, time: u64) -> String {
        format!(
            "chisel-control-login\nservice: {service}\ntenant: {tenant}\noperator: {operator}\n\
             nonce: {NONCE}\ntime: {time}\n"
        )
    }

    fn expected(origin: &Origin) -> Expected<'_> {
        Expected {
            origin,
            tenant: "acme",
            operator: "alice",
        }
    }

    #[test]
    fn service_text_is_made_safe_for_the_terminal() {
        // Each character that drives the terminal or moves text becomes `?`; what is left of an
        // escape sequence once its ESC is gone (`[2K`) is inert text.
        for bad in [
            '\x1b', '\x07', '\r', '\n', '\x7f', '\u{9b}', '\u{202a}', '\u{202e}', '\u{2066}',
            '\u{2069}', '\u{200b}', '\u{200f}', '\u{feff}', '\u{061c}', '\u{2028}',
        ] {
            assert_eq!(safe_text(&format!("a{bad}b"), SHOWN_MAX), "a?b", "{bad:?}");
        }
        assert_eq!(safe_text("\x1b[2K\x1b]0;t\x07", SHOWN_MAX), "?[2K?]0;t?");
        assert_eq!(
            safe_text("Firefox/1.0 café 中文", SHOWN_MAX),
            "Firefox/1.0 café 中文"
        );
        let long = safe_text(&"x".repeat(300), SHOWN_MAX);
        assert_eq!(long.chars().count(), SHOWN_MAX);
        assert!(long.ends_with('…'));
        assert_eq!(
            safe_text(&"x".repeat(SHOWN_MAX), SHOWN_MAX),
            "x".repeat(SHOWN_MAX)
        );
    }

    #[test]
    fn every_invisible_format_or_separator_character_is_hidden() {
        // General category Cf from each block that has it, and Zl, Zp: a node or a service could
        // hide text behind any of them (tag characters spell words no one sees).
        for hidden in [
            '\u{ad}',
            '\u{600}',
            '\u{605}',
            '\u{6dd}',
            '\u{70f}',
            '\u{890}',
            '\u{8e2}',
            '\u{180e}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{2060}',
            '\u{2064}',
            '\u{206f}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{2028}',
            '\u{2029}',
        ] {
            assert_eq!(
                safe_text(&format!("a{hidden}b"), SHOWN_MAX),
                "a?b",
                "{hidden:?}"
            );
        }
        // Visible text next to those blocks stays as it is.
        for shown in [
            '\u{ac}',
            '\u{ae}',
            '\u{180d}',
            '\u{2027}',
            '\u{202f}',
            '\u{fffc}',
            '\u{e0080}',
        ] {
            assert_eq!(
                safe_text(&format!("a{shown}b"), SHOWN_MAX),
                format!("a{shown}b"),
                "{shown:?}"
            );
        }
    }

    /// A refused challenge's message names what the service sent: never raw, so escapes cannot
    /// hide the warning.
    #[test]
    fn a_refused_challenge_never_echoes_escapes() {
        let origin = origin();
        for text in [
            challenge("https://evil\x1b[2K.example", "acme", "alice", NOW),
            challenge("https://evil.example\u{202e}", "acme", "alice", NOW),
            challenge(
                "https://control.example",
                "acme\x1b[1A\x1b[2K",
                "alice",
                NOW,
            ),
            challenge("https://control.example", "acme", "alice\u{2066}", NOW),
        ] {
            let message = check_challenge(
                &text,
                "chisel-control-login@example.org",
                expected(&origin),
                NOW,
            )
            .unwrap_err()
            .to_string();
            assert!(
                !message.contains(['\x1b', '\u{202e}', '\u{2066}']),
                "{message:?}"
            );
            assert!(message.contains("not signing"), "{message:?}");
        }
    }

    #[test]
    fn an_origin_is_pinned_from_the_url_the_operator_typed() {
        for (typed, pinned, authority, dial) in [
            (
                "https://control.example",
                "https://control.example",
                "control.example",
                "control.example:443",
            ),
            (
                "https://Control.Example/",
                "https://control.example",
                "control.example",
                "control.example:443",
            ),
            (
                "HTTPS://control.example:443",
                "https://control.example",
                "control.example",
                "control.example:443",
            ),
            (
                "https://control.example:8443",
                "https://control.example:8443",
                "control.example:8443",
                "control.example:8443",
            ),
            (
                "https://127.0.0.1:9000",
                "https://127.0.0.1:9000",
                "127.0.0.1:9000",
                "127.0.0.1:9000",
            ),
            (
                "https://[::1]:9000",
                "https://[::1]:9000",
                "[::1]:9000",
                "[::1]:9000",
            ),
        ] {
            let origin = Origin::parse(typed).unwrap_or_else(|e| panic!("{typed}: {e}"));
            assert_eq!(origin.as_str(), pinned, "{typed}");
            assert_eq!(origin.authority(), authority, "{typed}");
            assert_eq!(origin.dial(), dial, "{typed}");
        }
        assert_eq!(Origin::parse("https://[::1]:9000").unwrap().host(), "::1");
    }

    #[test]
    fn an_origin_that_is_not_plain_https_is_refused() {
        for typed in [
            "http://control.example",
            "http://localhost:8443",
            "control.example",
            "https://",
            "https://user@control.example",
            "https://control.example/path",
            "https://control.example?x=1",
            "https://control.example#x",
            "https://control.example:0",
            "https://control.example:65536",
            "https://control.example:x",
            "https://contr ol.example",
            "https://[::1",
        ] {
            assert!(Origin::parse(typed).is_err(), "{typed} was accepted");
        }
    }

    #[test]
    fn a_challenge_for_the_pinned_origin_passes() {
        let origin = origin();
        let text = challenge("https://control.example", "acme", "alice", NOW + 5);
        assert_eq!(
            check_challenge(
                &text,
                "chisel-control-login@example.org",
                expected(&origin),
                NOW
            ),
            Ok(Checked {
                domain: "example.org".into(),
                time: NOW + 5
            })
        );
    }

    #[test]
    fn the_service_line_is_compared_as_an_origin() {
        let origin = origin();
        let text = challenge("https://Control.Example:443", "acme", "alice", NOW);
        assert!(
            check_challenge(
                &text,
                "chisel-control-login@example.org",
                expected(&origin),
                NOW
            )
            .is_ok()
        );
    }

    /// The phishing guard: a hostile service relaying another service's challenge.
    #[test]
    fn a_challenge_naming_another_service_is_refused() {
        let pinned = Origin::parse("https://evil.example").unwrap();
        let text = challenge("https://control.example", "acme", "alice", NOW);
        let refused = check_challenge(
            &text,
            "chisel-control-login@example.org",
            expected(&pinned),
            NOW,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            Refused::Origin {
                pinned: "https://evil.example".into(),
                named: "https://control.example".into()
            }
        );
        let message = refused.to_string();
        assert!(
            message.contains("https://evil.example") && message.contains("https://control.example"),
            "{message}"
        );
    }

    #[test]
    fn a_challenge_for_another_tenant_or_operator_is_refused() {
        let origin = origin();
        for text in [
            challenge("https://control.example", "other", "alice", NOW),
            challenge("https://control.example", "acme", "mallory", NOW),
        ] {
            assert!(matches!(
                check_challenge(
                    &text,
                    "chisel-control-login@example.org",
                    expected(&origin),
                    NOW
                ),
                Err(Refused::Subject(_))
            ));
        }
    }

    #[test]
    fn a_signature_is_never_made_in_another_namespace() {
        let origin = origin();
        let text = challenge("https://control.example", "acme", "alice", NOW);
        for namespace in [
            "chisel-fleet-bundle@example.org",
            "chisel-control-login@",
            "chisel-control-login@exa mple.org",
            "chisel-control-login@example.org\n",
            "chisel-control-login@ex@ample.org",
            "file",
            "",
        ] {
            assert!(
                matches!(
                    check_challenge(&text, namespace, expected(&origin), NOW),
                    Err(Refused::Namespace(_))
                ),
                "{namespace:?}"
            );
        }
    }

    #[test]
    fn anything_but_the_exact_challenge_format_is_refused() {
        let origin = origin();
        let good = challenge("https://control.example", "acme", "alice", NOW);
        for bad in [
            String::new(),
            good.replacen("chisel-control-login\n", "chisel-fleet-bundle\n", 1),
            good.trim_end().to_string(),
            format!("{good}extra: 1\n"),
            good.replacen("nonce: ", "nonce:", 1),
            good.replacen(NONCE, "short", 1),
            good.replacen(&format!("time: {NOW}"), "time: soon", 1),
            good.replacen("tenant: acme\n", "", 1),
            good.replace('\n', "\r\n"),
        ] {
            assert!(
                matches!(
                    check_challenge(
                        &bad,
                        "chisel-control-login@example.org",
                        expected(&origin),
                        NOW
                    ),
                    Err(Refused::Format(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_clock_far_from_the_services_is_refused_with_both_times() {
        let origin = origin();
        for service in [NOW - MAX_SKEW - 1, NOW + MAX_SKEW + 1] {
            let text = challenge("https://control.example", "acme", "alice", service);
            let refused = check_challenge(
                &text,
                "chisel-control-login@example.org",
                expected(&origin),
                NOW,
            )
            .unwrap_err();
            assert_eq!(
                refused,
                Refused::Skew {
                    service,
                    local: NOW
                }
            );
            let message = refused.to_string();
            assert!(
                message.contains("301 seconds") && message.contains("clock"),
                "{message}"
            );
        }
        let text = challenge("https://control.example", "acme", "alice", NOW - MAX_SKEW);
        assert!(
            check_challenge(
                &text,
                "chisel-control-login@example.org",
                expected(&origin),
                NOW
            )
            .is_ok()
        );
    }

    #[test]
    fn a_refusal_names_the_likely_causes_and_a_skew_that_matters() {
        let origin = origin();
        let plain = refused_message(expected(&origin), NOW, NOW + 2);
        assert!(
            plain.contains("acme/alice") && plain.contains("refused"),
            "{plain}"
        );
        assert!(
            plain.contains("registered") && plain.contains("certificate"),
            "{plain}"
        );
        assert!(!plain.contains("clock"), "{plain}");
        let skewed = refused_message(expected(&origin), NOW, NOW + 120);
        assert!(
            skewed.contains("clock") && skewed.contains("120 seconds ahead"),
            "{skewed}"
        );
        let behind = refused_message(expected(&origin), NOW, NOW - 90);
        assert!(behind.contains("90 seconds behind"), "{behind}");
    }

    #[test]
    fn a_key_file_signs_sshsig_that_verifies_in_the_namespace() {
        let key = test_key();
        let signer = KeyFile::from_key(key);
        let armored = signer
            .sign("chisel-control-login@example.org", b"hello")
            .unwrap();
        let sig: russh::keys::ssh_key::SshSig = armored.parse().unwrap();
        assert_eq!(sig.hash_alg(), HashAlg::Sha512);
        signer
            .public_key()
            .verify("chisel-control-login@example.org", b"hello", &sig)
            .unwrap();
    }

    fn test_key() -> PrivateKey {
        PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[7; 32],
        ))
    }

    fn dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("chisel-control-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_key_file_loads_and_a_missing_one_is_named() {
        let dir = dir("keyfile");
        let key = test_key();
        let plain = dir.join("id_ed25519");
        key.write_openssh_file(&plain, russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        assert_eq!(
            KeyFile::load(&plain).unwrap().public_key(),
            *key.public_key()
        );
        let err = KeyFile::load(&dir.join("missing")).err().unwrap();
        assert!(err.contains("missing"), "{err}");
    }

    fn certificate_for(subject: &PrivateKey) -> String {
        use russh::keys::ssh_key::certificate::{Builder, CertType};
        let ca = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[9; 32],
        ));
        let mut builder = Builder::new(
            [1u8; 16],
            subject.public_key().key_data().clone(),
            NOW,
            NOW + 60,
        )
        .unwrap();
        builder
            .cert_type(CertType::User)
            .unwrap()
            .valid_principal("acme/alice")
            .unwrap();
        builder.sign(&ca).unwrap().to_openssh().unwrap()
    }

    #[test]
    fn a_certificate_is_read_only_for_its_own_key() {
        let dir = dir("certificate");
        let key = test_key();
        let path = dir.join("id_ed25519-cert.pub");
        let text = certificate_for(&key);
        std::fs::write(&path, format!("{text}\n")).unwrap();
        assert_eq!(read_certificate(&path, key.public_key()), Ok(text));

        let other = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[8; 32],
        ));
        let err = read_certificate(&path, other.public_key()).unwrap_err();
        assert!(err.contains("another key"), "{err}");

        std::fs::write(&path, key.public_key().to_openssh().unwrap()).unwrap();
        let err = read_certificate(&path, key.public_key()).unwrap_err();
        assert!(err.contains("not an OpenSSH certificate"), "{err}");
    }

    fn session() -> Session {
        Session {
            origin: "https://control.example".into(),
            tenant: "acme".into(),
            operator: "alice".into(),
            token: "secret-token".into(),
            expires: NOW + 3600,
        }
    }

    #[test]
    fn the_session_path_is_per_origin_under_the_config_dir() {
        let base = Path::new("/cfg");
        assert_eq!(
            session_path(base, &origin()),
            Path::new("/cfg/chisel/control/control.example.json")
        );
        assert_eq!(
            session_path(base, &Origin::parse("https://127.0.0.1:9000").unwrap()),
            Path::new("/cfg/chisel/control/127.0.0.1_9000.json")
        );
        assert_eq!(
            session_path(base, &Origin::parse("https://[::1]:9000").unwrap()),
            Path::new("/cfg/chisel/control/___1__9000.json")
        );
    }

    #[test]
    fn a_session_round_trips_and_never_prints_its_token() {
        let dir = dir("session");
        let path = dir.join("chisel/control/control.example.json");
        write_session(&path, &session()).unwrap();
        assert_eq!(read_session(&path, &origin(), NOW), Ok(session()));
        assert!(!format!("{:?}", session()).contains("secret-token"));
    }

    #[test]
    fn a_session_for_another_origin_or_expired_is_refused() {
        let dir = dir("session-refused");
        let path = dir.join("s.json");
        write_session(&path, &session()).unwrap();
        let other = Origin::parse("https://evil.example").unwrap();
        let err = read_session(&path, &other, NOW).unwrap_err();
        assert!(err.contains("https://control.example"), "{err}");
        let err = read_session(&path, &origin(), NOW + 3600).unwrap_err();
        assert!(
            err.contains("expired") && err.contains("chisel control login"),
            "{err}"
        );
        let err = read_session(&dir.join("none.json"), &origin(), NOW).unwrap_err();
        assert!(err.contains("chisel control login"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn the_session_file_is_owner_only_and_links_are_never_followed() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = dir("session-links");
        let path = dir.join("control/s.json");
        write_session(&path, &session()).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.join("control")), 0o700);

        // A link planted at the session's name or at its temporary name: the target is
        // never written, and the session ends up in a regular file of its own.
        let target = dir.join("target");
        std::fs::write(&target, "untouched").unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        write_session(&path, &session()).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(mode(&path), 0o600);

        let next = path.with_file_name("s.json.new");
        symlink(&target, &next).unwrap();
        write_session(&path, &session()).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        assert_eq!(read_session(&path, &origin(), NOW), Ok(session()));
    }
}
