//! The app endpoint (decision 0010 §4): the control API served over the profile store, the
//! secret store and the engine, as a shell's transport (Tauri IPC, the web UI's WebSocket)
//! hands it requests. It serves the engine's and the profiles' commands; the fleet commands
//! belong to a control plane, and are refused `not-available`.

use std::path::PathBuf;
use std::sync::Mutex;

use crate::api::{
    self, ApiError, Command, ErrorCode, ExportReply, HelloReply, ImportReply, Keep, ProfileDeleted,
    ProfileEntry, ProfilesReply, Reply, Request, Response, SecretRef, SecretState,
};
use crate::engine::{Engine, EngineError};
use crate::profile::{
    ImportError, Profile, ProfileError, Profiles, SecretId, export_node_config, import_node_config,
    is_sha256_fingerprint,
};
use crate::secrets::{SecretError, Secrets};

/// The commands this endpoint serves.
pub const COMMANDS: &[&str] = &[
    "hello",
    "status.get",
    "mappings.list",
    "sessions.list",
    "watch",
    "profiles.list",
    "profile.save",
    "profile.delete",
    "profile.import",
    "profile.export",
    "profile.pin",
    "secret.set",
    "secret.forget",
    "link.connect",
    "link.disconnect",
    "vpn.get",
    "vpn.set",
];

/// What a caller may do: everything its OS user may, or only look (decision 0010 §5.6, the
/// node-served UI's `--read-only`, for a wall display).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Access {
    #[default]
    Full,
    /// Every view, and no command that changes anything.
    ReadOnly,
}

/// The app: its profiles (in the file at `path`), its secrets and its engine.
pub struct App {
    path: PathBuf,
    profiles: Mutex<Profiles>,
    secrets: Secrets,
    engine: Engine,
}

/// A refusal of the request being answered.
type Refusal = ApiError;

fn refuse(code: ErrorCode, text: impl Into<String>) -> Refusal {
    ApiError::new(code, text)
}

impl App {
    /// The app over the profile file at `path` (an empty store when there is none).
    pub fn open(path: PathBuf, secrets: Secrets, engine: Engine) -> Result<App, ProfileError> {
        let profiles = Profiles::load(&path)?;
        Ok(App {
            path,
            profiles: Mutex::new(profiles),
            secrets,
            engine,
        })
    }

    /// The engine, whose events a transport sends after `watch`.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Answers one request as its JSON bytes came.
    pub async fn handle_json(&self, body: &[u8]) -> Response {
        self.handle_json_as(body, Access::Full).await
    }

    /// Answers one request as its JSON bytes came, from a caller with `access`: a read-only
    /// one is refused every command that changes anything, before it runs.
    pub async fn handle_json_as(&self, body: &[u8], access: Access) -> Response {
        match api::decode_request(body) {
            Ok(request) if access == Access::ReadOnly && request.command.changes_state() => {
                Response::error(
                    request.id,
                    refuse(
                        ErrorCode::Forbidden,
                        "this session is read-only: it shows everything and changes nothing",
                    ),
                )
            }
            Ok(request) => self.handle(request).await,
            Err(refusal) => *refusal,
        }
    }

    /// Answers one request.
    pub async fn handle(&self, request: Request) -> Response {
        let id = request.id;
        match self.answer(request.command).await {
            Ok(reply) => Response::ok(id, reply),
            Err(refusal) => Response::error(id, refusal),
        }
    }

    async fn answer(&self, command: Command) -> Result<Reply, Refusal> {
        Ok(match command {
            Command::Hello => Reply::Hello(HelloReply {
                versions: api::VERSIONS.to_vec(),
                build: env!("CARGO_PKG_VERSION").into(),
                commands: COMMANDS.iter().map(|c| (*c).into()).collect(),
            }),
            Command::StatusGet => Reply::StatusGet(self.engine.status()),
            Command::MappingsList => Reply::MappingsList(self.engine.mappings()),
            Command::SessionsList => Reply::SessionsList(self.engine.sessions()),
            // The transport sends the engine's events on this channel from now on.
            Command::Watch { .. } => Reply::Watch,
            Command::ProfilesList => {
                let profiles = self.profiles.lock().unwrap().profiles().to_vec();
                Reply::ProfilesList(ProfilesReply {
                    profiles: profiles.into_iter().map(|p| self.entry(p)).collect(),
                })
            }
            Command::ProfileSave { profile } => {
                let mut profile = *profile;
                let (old, new_server) = self.change(|file| {
                    let old = file.get(&profile.id).cloned();
                    let new_server = match &old {
                        Some(old) => retrust(old, &mut profile)?,
                        None => false,
                    };
                    file.upsert(profile.clone())
                        .map(|()| (old, new_server))
                        .map_err(Into::into)
                })?;
                // Secrets the profile no longer refers to go with the reference.
                for id in old.map(|o| o.secret_ids()).unwrap_or_default() {
                    if !profile.secret_ids().contains(&id) {
                        let _ = self.secrets.forget(&id);
                    }
                }
                if new_server {
                    // Another server is trusted with nothing yet: the link and every secret
                    // typed for the old one go, and nothing reconnects until it is pinned.
                    if self.engine.connected_profile().as_deref() == Some(profile.id.as_str()) {
                        self.engine.disconnect().await;
                    }
                    drop(self.secrets.take_session(&profile));
                } else {
                    self.reapply(&profile).await;
                }
                Reply::ProfileSave(Box::new(self.entry(profile)))
            }
            Command::ProfileDelete { profile } => {
                let removed = self.change(|file| {
                    file.remove(&profile)
                        .ok_or_else(|| not_found(&profile))
                        .map_err(Into::into)
                });
                let removed = removed?;
                if self.engine.connected_profile().as_deref() == Some(profile.as_str()) {
                    self.engine.disconnect().await;
                }
                self.secrets
                    .forget_profile(&removed)
                    .map_err(secret_refusal)?;
                Reply::ProfileDelete(ProfileDeleted { profile })
            }
            Command::ProfileImport {
                profile,
                name,
                config,
            } => {
                let imported = import_node_config(config.as_bytes(), &profile, &name).map_err(
                    |e| match e {
                        ImportError::TooLarge | ImportError::Invalid(_) => {
                            refuse(ErrorCode::BadRequest, e.to_string())
                        }
                    },
                )?;
                self.change(|file| match file.get(&profile) {
                    Some(_) => Err(Changed::Refused(refuse(
                        ErrorCode::Conflict,
                        format!("there is a profile {profile:?} already: delete it or import under another id"),
                    ))),
                    None => file.upsert(imported.profile.clone()).map_err(Into::into),
                })?;
                let secrets = self.entry(imported.profile.clone()).secrets;
                Reply::ProfileImport(Box::new(ImportReply {
                    profile: imported.profile,
                    secrets,
                    skipped_secrets: imported.skipped_secrets,
                    skipped_settings: imported.skipped_settings,
                }))
            }
            Command::ProfileExport { profile } => {
                let found = self.profile(&profile)?;
                Reply::ProfileExport(ExportReply {
                    config: export_node_config(&found).to_string(),
                })
            }
            Command::ProfilePin {
                profile,
                fingerprint,
                verified,
            } => {
                let mut pinned = self.profile(&profile)?;
                if !is_sha256_fingerprint(&fingerprint) {
                    return Err(refuse(
                        ErrorCode::BadRequest,
                        "a fingerprint is a key's SHA-256 in base64, as the server prints it",
                    ));
                }
                let presented = self.engine.presented(&pinned);
                if presented.as_deref() != Some(fingerprint.as_str()) && verified != Some(true) {
                    return Err(refuse(
                        ErrorCode::BadRequest,
                        "that is not the key the server presented: connect to see it, or pin \
                         one you verified another way with verified",
                    ));
                }
                pinned.fingerprint = fingerprint;
                self.change(|file| file.upsert(pinned.clone()).map_err(Into::into))?;
                self.reapply(&pinned).await;
                Reply::ProfilePin(Box::new(self.entry(pinned)))
            }
            Command::SecretSet {
                profile,
                secret,
                value,
                keep,
            } => {
                let id = self.secret_of(&profile, &secret)?;
                match keep {
                    Keep::Keychain => self.secrets.save(&id, value.0).map_err(secret_refusal)?,
                    Keep::Session => self.secrets.remember_for_session(&id, value.0),
                }
                Reply::SecretSet(self.state(&id))
            }
            Command::SecretForget { profile, secret } => {
                let id = self.secret_of(&profile, &secret)?;
                self.secrets.forget(&id).map_err(secret_refusal)?;
                Reply::SecretForget(self.state(&id))
            }
            Command::LinkConnect { profile } => {
                let found = self.profile(&profile)?;
                if found.fingerprint.is_empty() {
                    // Unpinned: the link only learns the server's key, for the user to confirm,
                    // and needs no secret, since it sends none.
                    self.engine
                        .connect(&found, &[])
                        .await
                        .map_err(engine_refusal)?;
                    return Ok(Reply::LinkConnect(self.engine.status()));
                }
                let secrets = self.secrets.resolve(&found).map_err(|missing| {
                    ApiError::secret_required(
                        missing
                            .iter()
                            .map(|id| SecretRef::from(id.kind()))
                            .collect(),
                    )
                })?;
                self.engine
                    .connect(&found, &secrets)
                    .await
                    .map_err(engine_refusal)?;
                // The connection holds the typed secrets now, and wipes them when it ends.
                drop(self.secrets.take_session(&found));
                Reply::LinkConnect(self.engine.status())
            }
            Command::LinkDisconnect => {
                self.engine.disconnect().await;
                Reply::LinkDisconnect(self.engine.status())
            }
            Command::VpnGet => Reply::VpnGet(Box::new(self.engine.vpn())),
            Command::VpnSet { profile, vpn } => {
                let mut changed = self.profile(&profile)?;
                changed.vpn = Some(vpn);
                self.change(|file| file.upsert(changed.clone()).map_err(Into::into))?;
                self.reapply(&changed).await;
                Reply::VpnSet(Box::new(self.engine.vpn()))
            }
            Command::FleetsList
            | Command::NodesList { .. }
            | Command::NodeGet { .. }
            | Command::ReleasesList { .. }
            | Command::ReleaseGet { .. }
            | Command::RolloutGet { .. }
            | Command::RolloutPause { .. }
            | Command::RolloutResume { .. }
            | Command::HaltRequest { .. } => {
                return Err(refuse(
                    ErrorCode::NotAvailable,
                    "this endpoint runs an engine: fleet commands go to a control plane",
                ));
            }
        })
    }

    /// Changes the profile file with `edit` and saves it; nothing is saved when `edit` refuses.
    fn change<T>(
        &self,
        edit: impl FnOnce(&mut Profiles) -> Result<T, Changed>,
    ) -> Result<T, Refusal> {
        let mut file = self.profiles.lock().unwrap();
        let mut next = file.clone();
        let out = edit(&mut next).map_err(Changed::refusal)?;
        next.save(&self.path)
            .map_err(|e| refuse(ErrorCode::Internal, e.to_string()))?;
        *file = next;
        Ok(out)
    }

    fn profile(&self, id: &str) -> Result<Profile, Refusal> {
        let file = self.profiles.lock().unwrap();
        file.get(id).cloned().ok_or_else(|| not_found(id))
    }

    /// The id of `secret` of `profile`, which must refer to it.
    fn secret_of(&self, profile: &str, secret: &SecretRef) -> Result<SecretId, Refusal> {
        let found = self.profile(profile)?;
        let id = SecretId::new(profile, secret.kind());
        if found.secret_ids().contains(&id) {
            Ok(id)
        } else {
            Err(refuse(
                ErrorCode::BadRequest,
                format!("profile {profile:?} does not use that secret"),
            ))
        }
    }

    /// A changed profile's link, if it has one up, reconnects with it.
    async fn reapply(&self, profile: &Profile) {
        if self.engine.connected_profile().as_deref() != Some(profile.id.as_str()) {
            return;
        }
        // Without its secrets the link goes on with its old settings: the next connect asks.
        let held = self.engine.held_secrets(&profile.id);
        if let Ok(secrets) = self.secrets.resolve_with(profile, &held) {
            let _ = self.engine.update(profile, &secrets).await;
        }
    }

    fn entry(&self, profile: Profile) -> ProfileEntry {
        let secrets = profile
            .secret_ids()
            .iter()
            .map(|id| self.state(id))
            .collect();
        ProfileEntry { profile, secrets }
    }

    fn state(&self, id: &SecretId) -> SecretState {
        SecretState {
            secret: SecretRef::from(id.kind()),
            saved: self.secrets.is_saved(id).unwrap_or(false),
            session: self.secrets.in_session(id),
            held: self.engine.holds(id),
        }
    }
}

/// Why a change of the profile file was refused.
enum Changed {
    Invalid(ProfileError),
    Refused(Refusal),
}

impl From<ProfileError> for Changed {
    fn from(e: ProfileError) -> Changed {
        Changed::Invalid(e)
    }
}

impl From<Refusal> for Changed {
    fn from(r: Refusal) -> Changed {
        Changed::Refused(r)
    }
}

impl Changed {
    fn refusal(self) -> Refusal {
        match self {
            Changed::Invalid(e) => refuse(ErrorCode::BadRequest, e.to_string()),
            Changed::Refused(r) => r,
        }
    }
}

/// Checks a save of `old` as `new` against its trust: the pin changes only through
/// `profile.pin`, and a new server drops it. Whether the server changed.
fn retrust(old: &Profile, new: &mut Profile) -> Result<bool, Changed> {
    if new.server != old.server {
        if !new.fingerprint.is_empty() && new.fingerprint != old.fingerprint {
            return Err(pin_through_pin());
        }
        new.fingerprint.clear();
        return Ok(true);
    }
    if new.fingerprint != old.fingerprint {
        return Err(pin_through_pin());
    }
    Ok(false)
}

fn pin_through_pin() -> Changed {
    Changed::Refused(refuse(
        ErrorCode::BadRequest,
        "a profile's pin changes only through profile.pin",
    ))
}

fn not_found(profile: &str) -> Refusal {
    refuse(ErrorCode::NotFound, format!("no profile {profile:?}"))
}

fn secret_refusal(e: SecretError) -> Refusal {
    match e {
        SecretError::Unavailable(_) => refuse(ErrorCode::NotAvailable, e.to_string()),
        SecretError::Backend(_) => refuse(ErrorCode::Internal, e.to_string()),
    }
}

fn engine_refusal(e: EngineError) -> Refusal {
    match e {
        EngineError::Profile(_) => refuse(ErrorCode::BadRequest, e.to_string()),
        EngineError::Client(_) | EngineError::Server(_) => {
            refuse(ErrorCode::Internal, e.to_string())
        }
    }
}
