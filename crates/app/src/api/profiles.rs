//! The app's side of the control API (decision 0010 §5.4, §12): saved profiles, their secrets
//! and the link. A secret goes one way: the frontend sets one (`secret.set`) and learns only
//! whether it is saved in the keychain or held for the session, never its value.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ts_rs::TS;

use crate::profile::{Profile, SecretKind};
use crate::secrets::Secret;

/// One of a profile's secrets, by what it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SecretRef {
    /// The `--auth` password of the profile's user.
    Auth,
    /// The proxy's password.
    Proxy,
    /// The identity private key.
    Identity,
    /// The value of the header of this name.
    Header { name: String },
}

impl SecretRef {
    pub fn kind(&self) -> SecretKind {
        match self {
            SecretRef::Auth => SecretKind::Auth,
            SecretRef::Proxy => SecretKind::Proxy,
            SecretRef::Identity => SecretKind::Identity,
            SecretRef::Header { name } => SecretKind::Header(name.clone()),
        }
    }
}

impl From<&SecretKind> for SecretRef {
    fn from(kind: &SecretKind) -> SecretRef {
        match kind {
            SecretKind::Auth => SecretRef::Auth,
            SecretKind::Proxy => SecretRef::Proxy,
            SecretKind::Identity => SecretRef::Identity,
            SecretKind::Header(name) => SecretRef::Header { name: name.clone() },
        }
    }
}

/// Where a secret the frontend sets is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum Keep {
    /// In the OS keychain; refused when there is none.
    Keychain,
    /// In memory, until the app quits.
    Session,
}

/// A secret's value as a request carries it: a JSON string, wiped from memory when dropped and
/// never shown by `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretText(pub Secret);

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose())
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<SecretText, D::Error> {
        String::deserialize(d).map(|value| SecretText(Secret::new(value)))
    }
}

/// Whether a secret is saved, or held for the session; never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct SecretState {
    pub secret: SecretRef,
    /// Saved in the keychain.
    pub saved: bool,
    /// Held in memory for the next connect.
    pub session: bool,
    /// Held by the live link that uses it, until that link ends.
    pub held: bool,
}

/// A profile and the state of each secret it refers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProfileEntry {
    pub profile: Profile,
    pub secrets: Vec<SecretState>,
}

/// The saved profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProfilesReply {
    pub profiles: Vec<ProfileEntry>,
}

/// A profile that was deleted, with its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ProfileDeleted {
    pub profile: String,
}

/// An imported profile, and the secret settings the import left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ImportReply {
    pub profile: Profile,
    pub secrets: Vec<SecretState>,
    /// The node config's settings that hold a secret (`auth`, `identity`): never imported.
    pub skipped_secrets: Vec<String>,
    /// Its settings that lower TLS or name a local file (`tls-skip-verify`, `tls-ca`,
    /// `tls-cert`, `tls-key`): never imported, for the user to set deliberately.
    pub skipped_settings: Vec<String>,
}

/// A profile as a node config file (decision 0015 §17), without secrets: its JSON text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct ExportReply {
    pub config: String,
}
