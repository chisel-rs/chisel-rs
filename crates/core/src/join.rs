//! Invite and join (decision 0015 §16): a new box enrols its public key with a one-line token.
//! chisel-rs only, off unless the server runs with `--invites`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{LineEnding, PrivateKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::fsperm::{private_options, replace_private};
use crate::identities::parse_identities;
use crate::prefix::Prefix;

/// The SSH user a joining node signs in as, with the token's secret as the password. With
/// `--invites` it is the invite check's alone.
pub const JOIN_USER: &str = "chisel-join";
/// The global request of an enrolment session, before the operator's domain.
pub const REQUEST: &str = "fleet-join";
/// What every token starts with.
pub const TOKEN_PREFIX: &str = "chisel-join-1:";
/// How long an invite lives unless `--ttl` says otherwise.
pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
/// The longest `--ttl` accepted.
pub const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Unix seconds now, the clock invites expire by.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What `chisel join` is given: where the server is, how to know it, and the one secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub url: String,
    pub fingerprint: String,
    pub domain: String,
    pub secret: String,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("url", &self.url)
            .field("fingerprint", &self.fingerprint)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl Token {
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("a token is plain strings");
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    pub fn parse(text: &str) -> Result<Token, String> {
        let body = text.trim().strip_prefix(TOKEN_PREFIX).ok_or_else(|| {
            format!("not a join token: it starts with {TOKEN_PREFIX:?} (see `chisel invite`)")
        })?;
        let damaged = || "the join token is damaged: copy the whole line".to_string();
        let json = URL_SAFE_NO_PAD.decode(body).map_err(|_| damaged())?;
        serde_json::from_slice(&json).map_err(|_| damaged())
    }
}

/// One `--reach NAME:NET` grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reach {
    pub from: String,
    pub to: String,
}

/// What an invite grants; empty grants nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grants {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offer: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<Reach>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    name: String,
    secret_sha256: String,
    /// Unix seconds.
    expires: u64,
    grants: Grants,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    invites: Vec<Invite>,
}

impl Pending {
    fn find(&self, secret: &str, now: u64) -> Result<usize, String> {
        let hash = hash(secret);
        let stored = self.invites.iter().map(|i| i.secret_sha256.as_str());
        let i = crate::redact::find_constant_time(stored, &hash)
            .ok_or("unknown or already used invite")?;
        if self.invites[i].expires <= now {
            return Err("the invite has expired".into());
        }
        Ok(i)
    }
}

fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The body of a `fleet-join@D` request: the new box's public key line, and nothing else.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub key: String,
}

/// The server's reply to a join: the identity made and what it was granted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub name: String,
    #[serde(flatten)]
    pub grants: Grants,
}

/// The invites file of a server (`--invites`): the pending invites, each stored as the hash of
/// its secret.
#[derive(Debug, Clone)]
pub struct Invites {
    path: String,
}

impl Invites {
    pub fn new(path: impl Into<String>) -> Invites {
        Invites { path: path.into() }
    }

    /// Runs `change` on the pending invites, holding the file's lock so that `chisel invite`
    /// and the server cannot undo each other, and writes them back if it succeeds.
    fn locked<T>(
        &self,
        now: u64,
        change: impl FnOnce(&mut Pending) -> Result<T, String>,
    ) -> Result<T, String> {
        let error = |e: std::io::Error| format!("invites file {}: {e}", self.path);
        let lock = private_options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(format!("{}.lock", self.path))
            .map_err(error)?;
        lock.lock().map_err(error)?;
        let mut pending = self.read()?;
        let out = change(&mut pending)?;
        pending.invites.retain(|i| i.expires > now);
        let json = serde_json::to_string_pretty(&pending).expect("plain data");
        replace_private(std::path::Path::new(&self.path), json.as_bytes()).map_err(error)?;
        Ok(out)
    }

    /// The file as it is now; a missing one holds no invite.
    fn read(&self) -> Result<Pending, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("invalid invites file {}: {e}", self.path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Pending::default()),
            Err(e) => Err(format!("invites file {}: {e}", self.path)),
        }
    }

    /// A new invite for the identity `name`, replacing a pending one of that name; returns its
    /// secret, which is stored nowhere.
    pub fn add(
        &self,
        name: &str,
        grants: &Grants,
        ttl: Duration,
        now: u64,
    ) -> Result<String, String> {
        if ttl > MAX_TTL {
            return Err("an invite lives at most 24 hours".into());
        }
        // Refuse a name or a grant the identities file would not load, now rather than when
        // the new box joins.
        let probe = public_line(&new_client_key("probe")?)?;
        add_identity("{}", name, &probe, grants)?;
        let secret = URL_SAFE_NO_PAD.encode(random()?);
        let invite = Invite {
            name: name.to_owned(),
            secret_sha256: hash(&secret),
            expires: now + ttl.as_secs(),
            grants: grants.clone(),
        };
        self.locked(now, |pending| {
            pending.invites.retain(|i| i.name != name);
            pending.invites.push(invite);
            Ok(secret)
        })
    }

    /// Drops the pending invite of `name`; whether there was one.
    pub fn revoke(&self, name: &str) -> Result<bool, String> {
        self.locked(0, |pending| {
            let before = pending.invites.len();
            pending.invites.retain(|i| i.name != name);
            Ok(pending.invites.len() < before)
        })
    }

    /// The name `secret` invites now; the invite stays pending.
    pub fn check(&self, secret: &str, now: u64) -> Result<String, String> {
        let mut pending = self.read()?;
        let i = pending.find(secret, now)?;
        Ok(pending.invites.swap_remove(i).name)
    }

    /// Consumes the invite of `secret` if `apply` succeeds on it, so a refused request can be
    /// put right and sent again.
    pub fn redeem<T>(
        &self,
        secret: &str,
        now: u64,
        apply: impl FnOnce(&str, &Grants) -> Result<T, String>,
    ) -> Result<(String, T), String> {
        self.locked(now, |pending| {
            let i = pending.find(secret, now)?;
            let out = apply(&pending.invites[i].name, &pending.invites[i].grants)?;
            Ok((pending.invites.remove(i).name, out))
        })
    }
}

fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("system randomness: {e}"))?;
    Ok(bytes)
}

/// The identities file `content` with the identity `name` added, holding `key` and `grants`.
/// The result is checked to load; an existing name is refused.
pub fn add_identity(
    content: &str,
    name: &str,
    key: &str,
    grants: &Grants,
) -> Result<String, String> {
    let mut file: serde_json::Map<String, Value> =
        serde_json::from_str(content).map_err(|e| format!("invalid identities file: {e}"))?;
    if name == JOIN_USER {
        return Err(format!("the name {JOIN_USER:?} is reserved"));
    }
    // A grant is a network: an identities file also takes host names, which these are not.
    let nets_given = grants.offer.iter().chain(&grants.allow);
    for net in nets_given.chain(grants.reach.iter().map(|r| &r.to)) {
        net.parse::<Prefix>()?;
    }
    if file.contains_key(name) {
        return Err(format!("an identity named {name:?} already exists"));
    }
    let mut identity = json!({ "keys": [key] });
    if !grants.remotes.is_empty() {
        identity["remotes"] = json!(grants.remotes);
    }
    let mut vpn = serde_json::Map::new();
    let nets = |list: &[String]| {
        list.iter()
            .map(|to| json!({ "to": to }))
            .collect::<Vec<_>>()
    };
    if !grants.allow.is_empty() {
        vpn.insert("allow".into(), json!(grants.allow));
    }
    if !grants.offer.is_empty() {
        vpn.insert("offer".into(), json!(nets(&grants.offer)));
    }
    if !grants.reach.is_empty() {
        vpn.insert("reach".into(), json!(grants.reach));
    }
    if !vpn.is_empty() {
        identity["vpn"] = Value::Object(vpn);
    }
    file.insert(name.to_owned(), identity);
    let text = serde_json::to_string_pretty(&file).expect("plain data");
    parse_identities(&text).map_err(|e| e.to_string())?;
    Ok(text)
}

/// A new unencrypted ed25519 key in the OpenSSH format `--identity` reads.
pub fn new_client_key(comment: &str) -> Result<String, String> {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&random()?));
    key.set_comment(comment);
    key.to_openssh(LineEnding::LF)
        .map(|text| text.to_string())
        .map_err(|e| e.to_string())
}

/// The one-line public key of an OpenSSH private key: all that ever leaves the node.
pub fn public_line(private: &str) -> Result<String, String> {
    let key = PrivateKey::from_openssh(private).map_err(|e| format!("invalid client key: {e}"))?;
    if key.is_encrypted() {
        return Err("client key is encrypted: not supported".into());
    }
    key.public_key().to_openssh().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identities::parse_identities;

    const MINUTE: Duration = Duration::from_secs(60);

    fn dir(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("chisel-join-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("invites.json").to_str().unwrap().to_owned()
    }

    fn token() -> Token {
        Token {
            url: "https://chisel.example.com".into(),
            fingerprint: "abc=".into(),
            domain: "chisel.example.com".into(),
            secret: "s3cret".into(),
        }
    }

    #[test]
    fn a_token_survives_a_round_trip_and_hides_its_secret() {
        let text = token().encode();
        assert!(text.starts_with(TOKEN_PREFIX), "no token prefix");
        assert!(!text.contains(char::is_whitespace));
        assert_eq!(Token::parse(&format!("  {text}\n")).unwrap(), token());
        assert!(!format!("{:?}", token()).contains("s3cret"));
        for bad in ["", "hello", "chisel-join-1:!!!", "chisel-join-1:e30"] {
            assert!(Token::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_invite_is_single_use_expires_and_is_stored_hashed() {
        let path = dir("single");
        let invites = Invites::new(&path);
        let secret = invites.add("gw", &Grants::default(), MINUTE, 1000).unwrap();
        let length = secret.len();
        assert!(length >= 40, "a secret of {length} characters");
        assert!(!std::fs::read_to_string(&path).unwrap().contains(&secret));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(invites.check(&secret, 1059).unwrap(), "gw");
        assert!(
            invites
                .check(&secret, 1060)
                .unwrap_err()
                .contains("expired")
        );
        assert!(invites.check("wrong", 1000).is_err());

        let refused = invites.redeem(&secret, 1000, |_, _| Err::<(), _>("no".into()));
        assert_eq!(refused.unwrap_err(), "no");
        let (name, got) = invites.redeem(&secret, 1000, |_, _| Ok(7)).unwrap();
        assert_eq!((name.as_str(), got), ("gw", 7));
        assert!(invites.redeem(&secret, 1000, |_, _| Ok(())).is_err());
        assert!(invites.check(&secret, 1000).is_err());
    }

    #[test]
    fn an_invite_can_be_replaced_or_revoked_and_its_life_is_bounded() {
        let invites = Invites::new(dir("revoke"));
        let first = invites.add("gw", &Grants::default(), MINUTE, 0).unwrap();
        let second = invites.add("gw", &Grants::default(), MINUTE, 0).unwrap();
        assert!(invites.check(&first, 0).is_err());
        assert!(invites.check(&second, 0).is_ok());
        assert!(invites.revoke("gw").unwrap());
        assert!(!invites.revoke("gw").unwrap());
        assert!(invites.check(&second, 0).is_err());
        let long = MAX_TTL + MINUTE;
        assert!(invites.add("gw", &Grants::default(), long, 0).is_err());
        assert!(invites.add("a:b", &Grants::default(), MINUTE, 0).is_err());
        let bad = Grants {
            offer: vec!["not-a-network".into()],
            ..Grants::default()
        };
        assert!(invites.add("gw", &bad, MINUTE, 0).is_err());
    }

    fn public_key() -> String {
        public_line(&new_client_key("gw@test").unwrap()).unwrap()
    }

    #[test]
    fn a_new_key_is_ed25519_and_only_its_public_line_is_public() {
        let private = new_client_key("gw@test").unwrap();
        assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        let public = public_line(&private).unwrap();
        assert!(public.starts_with("ssh-ed25519 "), "{public}");
        assert!(public.ends_with(" gw@test"), "{public}");
        assert_ne!(private, new_client_key("gw@test").unwrap());
    }

    #[test]
    fn joining_adds_exactly_the_invited_grants() {
        let none = add_identity("{}", "gw", &public_key(), &Grants::default()).unwrap();
        let ids = parse_identities(&none).unwrap();
        assert_eq!(ids.len(), 1);
        assert!(ids[0].remotes.is_empty() && ids[0].vpn.is_none() && ids[0].mappings.is_none());

        let grants = Grants {
            remotes: vec!["^127.0.0.1:22$".into()],
            offer: vec!["10.1.0.0/24".into()],
            reach: vec![Reach {
                from: "lab".into(),
                to: "10.2.0.0/24".into(),
            }],
            allow: vec!["10.3.0.0/24".into()],
        };
        let two = add_identity(&none, "box", &public_key(), &grants).unwrap();
        let ids = parse_identities(&two).unwrap();
        let added = ids.iter().find(|i| i.name == "box").unwrap();
        assert!(added.has_access("127.0.0.1:22"));
        let vpn = added.vpn.as_ref().unwrap();
        assert_eq!(
            (vpn.offer.len(), vpn.reach.len(), vpn.allow.len()),
            (1, 1, 1)
        );
        assert_eq!(ids.len(), 2);

        let again = add_identity(&two, "box", &public_key(), &Grants::default());
        assert!(again.unwrap_err().contains("already"));
        assert!(add_identity("{}", "gw", "ssh-ed25519 nonsense", &Grants::default()).is_err());
        assert!(add_identity("not json", "gw", &public_key(), &Grants::default()).is_err());
    }
}
