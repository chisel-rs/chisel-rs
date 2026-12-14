//! The profile file: `profiles.json`, read strictly within bounds and migrated forward, and
//! written private to its owner.

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::rules::invalid;
use super::{
    EngineHost, Header, MAX_FILE_BYTES, MAX_PROFILES, MAX_REMOTES, Mapping, Profile, ProfileError,
    SCHEMA, Tls,
};

/// The profile file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profiles {
    profiles: Vec<Profile>,
}

/// The file in this schema.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: u32,
    profiles: Vec<Profile>,
}

impl Profiles {
    /// The file's content, migrated to this schema.
    pub fn parse(bytes: &[u8]) -> Result<Profiles, ProfileError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ProfileError::TooLarge);
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| invalid(format!("not JSON: {e}")))?;
        let schema = value
            .get("schema")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("no schema"))?;
        let profiles = match schema {
            1 => v1::migrate(value)?,
            // Schema 3 only added the optional VPN settings: a schema 2 file has none.
            2 | 3 => {
                File::deserialize(value)
                    .map_err(|e| invalid(e.to_string()))?
                    .profiles
            }
            n => match u32::try_from(n) {
                Ok(n) if n > SCHEMA => return Err(ProfileError::FutureSchema(n)),
                _ => return Err(invalid(format!("unknown schema {n}"))),
            },
        };
        let mut file = Profiles::default();
        for profile in profiles {
            file.insert(profile)?;
        }
        Ok(file)
    }

    /// The file at `path`; an empty store when there is none.
    pub fn load(path: &Path) -> Result<Profiles, ProfileError> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Profiles::default()),
            Err(e) => return Err(ProfileError::Io(e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(ProfileError::Io)?;
        Profiles::parse(&bytes)
    }

    /// Writes the file, private to its owner, making its directory.
    pub fn save(&self, path: &Path) -> Result<(), ProfileError> {
        chisel_core::fsperm::write_private_file(path, &self.to_json()).map_err(ProfileError::Io)
    }

    /// The file's content, in this schema.
    pub fn to_json(&self) -> Vec<u8> {
        let file = File {
            schema: SCHEMA,
            profiles: self.profiles.clone(),
        };
        let mut text = serde_json::to_vec_pretty(&file).expect("plain data");
        text.push(b'\n');
        text
    }

    pub fn profiles(&self) -> &[Profile] {
        &self.profiles
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Adds `profile`, or replaces the one with its id.
    pub fn upsert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.check()?;
        match self.profiles.iter_mut().find(|p| p.id == profile.id) {
            Some(slot) => *slot = profile,
            None => self.insert(profile)?,
        }
        Ok(())
    }

    /// Removes a profile, returning it so its secrets can be deleted too.
    pub fn remove(&mut self, id: &str) -> Option<Profile> {
        let at = self.profiles.iter().position(|p| p.id == id)?;
        Some(self.profiles.remove(at))
    }

    /// Adds a profile whose id must be new.
    fn insert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.check()?;
        if self.get(&profile.id).is_some() {
            return Err(invalid(format!(
                "two profiles have the id {:?}",
                profile.id
            )));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(invalid(format!("more than {MAX_PROFILES} profiles")));
        }
        self.profiles.push(profile);
        Ok(())
    }
}

/// Schema 1: remotes as strings, before structured mappings, the engine host and auto-connect.
mod v1 {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        #[allow(dead_code)]
        schema: u32,
        profiles: Vec<Profile>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Profile {
        id: String,
        name: String,
        server: String,
        fingerprint: String,
        user: Option<String>,
        proxy: String,
        proxy_user: Option<String>,
        headers: Vec<Header>,
        tls: Tls,
        remotes: Vec<String>,
        keepalive: Option<String>,
        extended: bool,
        require_pq: bool,
        identity: bool,
    }

    /// Every field carried over by name (no `..`, so a field added to schema 1 cannot be
    /// dropped by accident), and every remote kept, or the migration refused.
    pub(super) fn migrate(value: Value) -> Result<Vec<super::Profile>, ProfileError> {
        let file = File::deserialize(value).map_err(|e| invalid(e.to_string()))?;
        if file.profiles.len() > MAX_PROFILES {
            return Err(invalid(format!("more than {MAX_PROFILES} profiles")));
        }
        file.profiles
            .into_iter()
            .map(|old| {
                let Profile {
                    id,
                    name,
                    server,
                    fingerprint,
                    user,
                    proxy,
                    proxy_user,
                    headers,
                    tls,
                    remotes,
                    keepalive,
                    extended,
                    require_pq,
                    identity,
                } = old;
                if remotes.len() > MAX_REMOTES {
                    return Err(invalid(format!("more than {MAX_REMOTES} remotes")));
                }
                let remotes = remotes
                    .iter()
                    .map(|r| Mapping::parse(r))
                    .collect::<Result<_, _>>()
                    .map_err(invalid)?;
                Ok(super::Profile {
                    id,
                    name,
                    server,
                    fingerprint,
                    user,
                    proxy,
                    proxy_user,
                    headers,
                    tls,
                    remotes,
                    keepalive,
                    extended,
                    require_pq,
                    identity,
                    auto_connect: false,
                    engine_host: EngineHost::InProcess,
                    vpn: None,
                })
            })
            .collect()
    }
}
