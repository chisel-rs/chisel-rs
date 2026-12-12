//! The CLI's half of control-plane sign-in (decision 0023 §4 items 1 and 2, crs-jnep.25): what
//! `chisel control login` checks before it signs, the key behind the `Signer` seam, and the
//! session file it keeps.
//!
//! The phishing guard: the CLI signs only a challenge that names the origin the operator typed
//! (pinned here, never taken from the service), the tenant and operator it asked for, a time
//! close to its own clock, and the namespace `chisel-control-login@<domain>`. A hostile service
//! that relays another service's challenge, or asks for a signature in any other namespace (a
//! bundle's, a release's), gets nothing.

use std::fmt;
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::{HashAlg, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};

/// The namespace prefix of a sign-in signature; the service appends its domain.
pub const NAMESPACE_PREFIX: &str = "chisel-control-login@";

/// The largest difference, in seconds, between the service's clock (the challenge's `time:`)
/// and this machine's that the CLI signs through.
pub const MAX_SKEW: u64 = 300;

/// A difference, in seconds, worth naming when a sign-in is refused: a certificate is checked
/// at the service's time, so a skewed clock can make one look expired or not yet valid.
pub const NOTE_SKEW: u64 = 30;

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
        let _ = url;
        Err("not implemented".into())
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
        let _ = f;
        Ok(())
    }
}

/// Checks the challenge the service sent before anything is signed.
pub fn check_challenge(
    text: &str,
    namespace: &str,
    expected: Expected<'_>,
    now: u64,
) -> Result<Checked, Refused> {
    let _ = (text, namespace, expected, now);
    Err(Refused::Format("not implemented".into()))
}

/// What to tell the operator when the service refused the signed challenge. The service says
/// only "refused" (so a refusal reveals nothing about who exists); the CLI adds the likely
/// causes, and the clock difference when it is large enough to matter.
pub fn refused_message(expected: Expected<'_>, service_time: u64, local: u64) -> String {
    let _ = (expected, service_time, local);
    String::new()
}

/// A key that signs sign-in challenges: a key file now, an agent or a hardware token behind
/// the same seam later (0015 §12).
pub trait Signer {
    /// The public key, as the service will see it.
    fn public_key(&self) -> PublicKey;
    /// An armored SSHSIG (SHA-512) of `message` in `namespace`.
    fn sign(&self, namespace: &str, message: &[u8]) -> Result<String, String>;
}

/// An OpenSSH private key file.
pub struct KeyFile {
    key: PrivateKey,
}

impl KeyFile {
    /// Reads `path`. An encrypted key is refused with a clear error (no passphrase prompt yet).
    pub fn load(path: &Path) -> Result<KeyFile, String> {
        let _ = path;
        Err("not implemented".into())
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
        let _ = (namespace, message, HashAlg::Sha512);
        Err("not implemented".into())
    }
}

/// The OpenSSH user certificate in `path`, checked to certify `key` (the `--key` it goes with);
/// its one-line form, as the service takes it.
pub fn read_certificate(path: &Path, key: &PublicKey) -> Result<String, String> {
    let _ = (path, key);
    Err("not implemented".into())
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
    let _ = (base, origin);
    PathBuf::new()
}

/// Writes `session` to `path`, readable by its owner only, through a file created new beside it
/// and renamed into place: a link at either name is replaced, never followed.
pub fn write_session(path: &Path, session: &Session) -> std::io::Result<()> {
    let _ = (path, session);
    Err(std::io::Error::other("not implemented"))
}

/// Reads the session for `origin` from `path`, refusing one for another origin or one that has
/// expired at `now`.
pub fn read_session(path: &Path, origin: &Origin, now: u64) -> Result<Session, String> {
    let _ = (path, origin, now);
    Err("not implemented".into())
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
