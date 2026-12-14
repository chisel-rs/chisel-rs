//! Secrets (decision 0010 §12): the `--auth` password, the identity private key, proxy
//! credentials and header values marked secret. They live in the OS keychain or in memory,
//! never in the profile file, a log or a `Debug` line.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::profile::{Profile, SecretId};

/// A secret value, wiped from memory when dropped, and shown by `Debug` as every other secret
/// in chisel-rs is: only whether it is set.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(Zeroizing::new(value.into()))
    }

    /// The value, to hand to the engine at connect time.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// `Secret`'s one field is a `Zeroizing<String>`, which wipes the string when dropped.
impl zeroize::ZeroizeOnDrop for Secret {}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The form of `chisel_core::redact::Secret`, which the API's types cannot depend on.
        f.write_str(if self.expose().is_empty() {
            "Secret(\"\")"
        } else {
            "Secret(\"[redacted]\")"
        })
    }
}

/// Why a secret could not be saved, read or deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// There is no keychain to save it in. The app does not fall back to a file: it asks for
    /// the secret at each connect and keeps it in memory for the session.
    Unavailable(String),
    /// The keychain refused or failed (locked, denied, broken).
    Backend(String),
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretError::Unavailable(why) => write!(f, "no keychain: {why}"),
            SecretError::Backend(why) => write!(f, "keychain: {why}"),
        }
    }
}

impl std::error::Error for SecretError {}

/// Where secrets are kept: an OS keychain (Keychain, Credential Manager, Secret Service, an
/// Android Keystore-backed store), or [`MemoryStore`]. A store never writes a secret in the
/// clear to a file.
pub trait SecretStore: Send + Sync {
    /// The backend's name, for the settings screen.
    fn name(&self) -> &'static str;
    /// Saves `secret` as `id`, replacing what was there.
    fn set(&self, id: &SecretId, secret: &Secret) -> Result<(), SecretError>;
    /// The secret saved as `id`, if any.
    fn get(&self, id: &SecretId) -> Result<Option<Secret>, SecretError>;
    /// Deletes the secret saved as `id`; nothing to delete is not an error.
    fn delete(&self, id: &SecretId) -> Result<(), SecretError>;
}

/// Secrets in this process's memory only, wiped when dropped: the session's secrets when there
/// is no keychain, and the test double of the [`SecretStore`] interface.
#[derive(Default)]
pub struct MemoryStore(Mutex<BTreeMap<SecretId, Secret>>);

impl MemoryStore {
    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }

    /// Removes `id`'s secret and hands it over.
    fn take(&self, id: &SecretId) -> Option<Secret> {
        self.0.lock().unwrap().remove(id)
    }
}

impl std::fmt::Debug for MemoryStore {
    /// The ids it holds, not the secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<String> = self
            .0
            .lock()
            .unwrap()
            .keys()
            .map(SecretId::to_string)
            .collect();
        f.debug_tuple("MemoryStore").field(&ids).finish()
    }
}

impl SecretStore for MemoryStore {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn set(&self, id: &SecretId, secret: &Secret) -> Result<(), SecretError> {
        self.0.lock().unwrap().insert(id.clone(), secret.clone());
        Ok(())
    }

    fn get(&self, id: &SecretId) -> Result<Option<Secret>, SecretError> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }

    fn delete(&self, id: &SecretId) -> Result<(), SecretError> {
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

/// The app's secrets: those saved in the keychain, when there is one, and those the user typed
/// for this session only.
pub struct Secrets {
    keychain: Option<Arc<dyn SecretStore>>,
    session: MemoryStore,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("keychain", &self.keychain.as_ref().map(|k| k.name()))
            .field("session", &self.session)
            .finish()
    }
}

impl Secrets {
    pub fn with_keychain(keychain: Arc<dyn SecretStore>) -> Secrets {
        Secrets {
            keychain: Some(keychain),
            session: MemoryStore::default(),
        }
    }

    /// No keychain: nothing is saved, and the user types each secret once per session.
    pub fn without_keychain() -> Secrets {
        Secrets {
            keychain: None,
            session: MemoryStore::default(),
        }
    }

    /// The OS keychain when this build has one for the platform and it answers, else none.
    pub fn from_os() -> Secrets {
        match os_keychain() {
            Ok(keychain) => Secrets::with_keychain(keychain),
            Err(_) => Secrets::without_keychain(),
        }
    }

    pub fn has_keychain(&self) -> bool {
        self.keychain.is_some()
    }

    /// Saves `secret` in the keychain; refused with no keychain, and never kept elsewhere when
    /// the keychain fails.
    pub fn save(&self, id: &SecretId, secret: Secret) -> Result<(), SecretError> {
        let keychain = self.keychain.as_ref().ok_or_else(|| {
            SecretError::Unavailable(
                "this system has no keychain the app can use, so secrets are not saved: \
                 type it when you connect, and it is kept in memory until the app quits"
                    .into(),
            )
        })?;
        keychain.set(id, &secret)?;
        self.session.delete(id)
    }

    /// Whether `id` is saved in the keychain (the frontend shows "saved", never the value).
    pub fn is_saved(&self, id: &SecretId) -> Result<bool, SecretError> {
        match &self.keychain {
            Some(k) => Ok(k.get(id)?.is_some()),
            None => Ok(false),
        }
    }

    /// Whether `id` is held in memory for this session.
    pub fn in_session(&self, id: &SecretId) -> bool {
        self.session.get(id).ok().flatten().is_some()
    }

    /// Forgets `id`, from the session and the keychain.
    pub fn forget(&self, id: &SecretId) -> Result<(), SecretError> {
        let _ = self.session.delete(id);
        match &self.keychain {
            Some(k) => k.delete(id),
            None => Ok(()),
        }
    }

    /// Keeps `secret` in memory for the next connect, which takes it ([`Secrets::take_session`]):
    /// it then lives as long as that connection, and is wiped when the connection ends.
    pub fn remember_for_session(&self, id: &SecretId, secret: Secret) {
        let _ = self.session.set(id, &secret);
    }

    /// Removes the session's copies of `profile`'s secrets and hands them over, to the
    /// connection that uses them.
    pub fn take_session(&self, profile: &Profile) -> Vec<(SecretId, Secret)> {
        profile
            .secret_ids()
            .into_iter()
            .filter_map(|id| self.session.take(&id).map(|secret| (id, secret)))
            .collect()
    }

    /// Every secret `profile` refers to, the session's first, then the keychain's; or the ids
    /// of those that are neither, for the app to ask for. A keychain that fails counts as not
    /// having them, so the user can type them for the session.
    pub fn resolve(&self, profile: &Profile) -> Result<Vec<(SecretId, Secret)>, Vec<SecretId>> {
        self.resolve_with(profile, &[])
    }

    /// As [`Secrets::resolve`], taking first the secrets in `held` (a live connection's).
    pub fn resolve_with(
        &self,
        profile: &Profile,
        held: &[(SecretId, Secret)],
    ) -> Result<Vec<(SecretId, Secret)>, Vec<SecretId>> {
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for id in profile.secret_ids() {
            let held = || held.iter().find(|(h, _)| *h == id).map(|(_, s)| s.clone());
            let saved = || match &self.keychain {
                Some(k) => k.get(&id).ok().flatten(),
                None => None,
            };
            match held()
                .or_else(|| self.session.get(&id).ok().flatten())
                .or_else(saved)
            {
                Some(secret) => found.push((id, secret)),
                None => missing.push(id),
            }
        }
        if missing.is_empty() {
            Ok(found)
        } else {
            Err(missing)
        }
    }

    /// Deletes every secret of `profile`, from the session and the keychain.
    pub fn forget_profile(&self, profile: &Profile) -> Result<(), SecretError> {
        let mut result = Ok(());
        for id in profile.secret_ids() {
            let _ = self.session.delete(&id);
            if let Some(Err(e)) = self.keychain.as_ref().map(|k| k.delete(&id)) {
                result = Err(e);
            }
        }
        result
    }
}

/// This platform's keychain, when this build has a backend for it and it answers.
pub fn os_keychain() -> Result<Arc<dyn SecretStore>, SecretError> {
    Err(SecretError::Unavailable(
        "this build has no keychain backend for this platform".into(),
    ))
}
