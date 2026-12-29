//! The server's key identity index: `--identities` (decision 0006 §2, §5), extension mode only.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use chisel_core::admin::AdminGrant;
use chisel_core::fleet::cert::{self, Certificate, read_trust};
use chisel_core::fleet::enrol::{Joined, MAX_ANCHOR_BYTES, MAX_JOINED_BYTES};
use chisel_core::fleet::plan::POLICY_FIELDS;
use chisel_core::identities::{CertBinding, Identity, PeerCert, fingerprint};
use chisel_core::log::Logger;
use chisel_core::policy::{Consumer, Lists, parse_lists};
use chisel_core::vpn::VpnPolicy;
use chisel_core::vpn::pool::{Addresses, Pool, Wanted};
use russh::keys::PublicKey;
use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::admin::{Pushable, identity_policy, pick};
use crate::log::{debug, info};
use crate::users::{Users, unanchored};
use chisel_core::watch::watch_file;

/// What the extension API adds to a load (decision 0016 §6); nothing without the `ext`
/// feature, so `reload` reads the same either way.
#[cfg(feature = "ext")]
pub(crate) use chisel_core::ext::{ExtPolicy, Globals};

#[cfg(not(feature = "ext"))]
#[derive(Debug, Clone, Default)]
pub(crate) struct ExtPolicy;

#[cfg(not(feature = "ext"))]
pub(crate) struct Staged;

/// The policy file's extension sections: none without the feature.
#[cfg(not(feature = "ext"))]
#[derive(Debug, Default)]
pub(crate) struct Globals(());

#[cfg(not(feature = "ext"))]
impl Staged {
    fn with_global(self, _: Arc<Lists>, _: Globals) -> Staged {
        self
    }
}

#[cfg(not(feature = "ext"))]
impl ExtPolicy {
    fn parse(
        &self,
        content: &str,
    ) -> Result<(Vec<Identity>, Staged), chisel_core::identities::IdentitiesError> {
        chisel_core::identities::parse_identities(content).map(|identities| (identities, Staged))
    }

    fn publish(&self, _: Staged) -> Vec<String> {
        Vec::new()
    }

    /// The policy file's `"ext"` object names extensions this build cannot run.
    fn parse_global(&self, ext: Option<Value>) -> Result<Globals, String> {
        match ext {
            None => Ok(Globals::default()),
            Some(_) => Err("ext needs a chisel built with the ext feature".into()),
        }
    }
}

/// Who a session authenticated as: the identity's name and the key's fingerprint, which is
/// empty for a certificate-only login (decision 0006 §11.2; see [`Principal::key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub name: String,
    pub fingerprint: String,
}

impl Principal {
    /// An identity signed in by its client certificate alone: no key.
    pub fn certificate_only(name: impl Into<String>) -> Principal {
        Principal {
            name: name.into(),
            fingerprint: String::new(),
        }
    }

    /// The fingerprint of the key it signed in by; `None` for a certificate-only login.
    pub fn key(&self) -> Option<&str> {
        Some(self.fingerprint.as_str()).filter(|f| !f.is_empty())
    }
}

/// Who a verified client certificate authenticated as (decision 0006 §11.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPrincipal {
    pub name: String,
    /// The `certs` entry that matched, for the `Open` log line.
    pub binding: CertBinding,
    /// The certificate's `SHA256:` fingerprint.
    pub fingerprint: String,
}

/// What a verified client certificate binds to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertLookup {
    Bound(CertPrincipal),
    /// No identity lists it.
    Unbound,
    /// Several identities match it, through different attributes: refused, never guessed
    /// (§11.1 wants a unique match). The names, sorted.
    Ambiguous(Vec<String>),
}

/// What one reload produces, swapped in whole so that no reader sees a new index with the
/// old addresses (crs-wwxa.22).
#[derive(Debug, Default)]
struct Snapshot {
    identities: Vec<Identity>,
    /// Each VPN identity's addresses from `vpn_pool`.
    addresses: BTreeMap<String, Addresses>,
    /// The global policy file's lists (empty without one).
    global: Arc<Lists>,
    /// What the admin API reports; empty without `--admin`.
    pushable: Arc<Pushable>,
    /// The identities file as read, which a plan's candidate is built on.
    content: String,
    /// The joined grant this load took (decision 0015 §14.4), if any.
    joined: Option<Joined>,
}

/// What `--admin` adds to a load (decision 0015 §2, §14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdminLoad {
    /// The longest an admin grant may last, in days (`--admin-max-grant`).
    pub max_days: u32,
    /// Where a joined grant may be, with `--fleet-join` or after it was removed.
    pub joined: Option<JoinedSource>,
}

/// Where a node with `--fleet-join` finds its joined grant (decision 0015 §14.4), and what it
/// must match to be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinedSource {
    /// `joined.fleet.json` in the admin store.
    pub file: String,
    /// `--fleet-join`; `None`: the node no longer consents, so the file is dropped.
    pub fleet: Option<String>,
    /// `--fleet-trust`: the grant's key must be this anchor.
    pub trust: Option<String>,
    /// `--fleet-krl`: revoked certificates, read at every certificate login (§14.6, §17).
    pub krl: Option<String>,
}

/// An identity's live VPN access: its policy and its addresses, read together.
#[derive(Debug, Clone, PartialEq)]
pub struct VpnGrant {
    pub policy: VpnPolicy,
    /// `None` without a VPN pool.
    pub addresses: Option<Addresses>,
    /// The global lists (0013 §10) of the same reload.
    pub global: Arc<Lists>,
}

impl VpnGrant {
    /// The consumer of `name`'s flows, matched by its identity and pool address.
    pub fn consumer<'a>(&self, name: &'a str) -> Consumer<'a> {
        self.borrowed().consumer(name)
    }

    /// This grant, borrowed.
    pub fn borrowed(&self) -> GrantRef<'_> {
        GrantRef {
            policy: &self.policy,
            addresses: self.addresses,
            global: &self.global,
        }
    }
}

/// A [`VpnGrant`] borrowed from one snapshot, for a check that need not own it (a discovery
/// frame is judged for every consumer, crs-yxd5).
#[derive(Debug, Clone, Copy)]
pub struct GrantRef<'a> {
    pub policy: &'a VpnPolicy,
    pub addresses: Option<Addresses>,
    pub global: &'a Arc<Lists>,
}

impl GrantRef<'_> {
    /// The consumer of `name`'s flows, matched by its identity and pool address.
    pub fn consumer<'a>(&self, name: &'a str) -> Consumer<'a> {
        Consumer::Identity {
            name,
            address: self.addresses.map(|a| std::net::IpAddr::V4(a.v4)),
        }
    }
}

/// The live identities index, swapped whole by [`Identities::reload`].
#[derive(Debug)]
pub struct Identities {
    current: RwLock<Snapshot>,
    path: String,
    /// The password users, for the shared-name warning.
    users: Arc<Users>,
    log: Logger,
    /// Bumped after every successful reload, so live sessions re-check their key (§5).
    generation: watch::Sender<u64>,
    /// The VPN address pool, with `--vpn` (decision 0007 §3).
    vpn_pool: Option<Pool>,
    /// `--vpn-policy`: the global allow and deny lists (0013 §10), read with the identities.
    policy_path: Option<String>,
    /// The extensions' policy sections, read and published with the identities (0016 §6).
    ext: ExtPolicy,
    /// With `--admin`, the longest an admin grant may last, in days; without it, `admin`
    /// fields fail the load (0015 §2).
    admin_max_days: Option<u32>,
    /// The pushed config in force (decision 0015 §6, §8), overlaid on the node's files at
    /// every load; empty until a bundle is applied.
    fleet: RwLock<Arc<Map<String, Value>>>,
    /// With `--admin`, where a joined grant may be (decision 0015 §14).
    joined: Option<JoinedSource>,
}

impl Identities {
    /// Read the file at `path`; `Err` is the fatal startup message. With `vpn_pool`, each
    /// identity with a `vpn` entry gets its addresses from it (decision 0007 §3).
    #[cfg(test)]
    pub fn load(
        path: &str,
        users: Arc<Users>,
        log: Logger,
        vpn_pool: Option<Pool>,
    ) -> Result<Identities, String> {
        Identities::load_with(path, users, log, vpn_pool, None)
    }

    /// [`load`](Identities::load) with the global policy file `policy` (0013 §10), which is
    /// read and reloaded with the identities.
    #[cfg(test)]
    pub fn load_with(
        path: &str,
        users: Arc<Users>,
        log: Logger,
        vpn_pool: Option<Pool>,
        policy: Option<&str>,
    ) -> Result<Identities, String> {
        Identities::load_ext(path, users, log, vpn_pool, policy, Default::default(), None)
    }

    /// [`load_with`](Identities::load_with) with the sections of the extensions in `ext`, which
    /// every load and reload parses, checks and publishes (decision 0016 §6).
    pub(crate) fn load_ext(
        path: &str,
        users: Arc<Users>,
        log: Logger,
        vpn_pool: Option<Pool>,
        policy: Option<&str>,
        ext: ExtPolicy,
        admin: Option<AdminLoad>,
    ) -> Result<Identities, String> {
        info!(log, "Loading identities file {path}");
        let file = "identities file";
        let warnings = [
            chisel_core::fsperm::secret_file_warning(
                path,
                file,
                "it names who may connect and how",
            ),
            chisel_core::fsperm::world_writable_warning(
                path,
                file,
                chisel_core::fsperm::WHO_MAY_CONNECT,
            ),
        ];
        for warning in warnings.into_iter().flatten() {
            info!(log, "{warning}");
        }
        let identities = Identities {
            current: RwLock::default(),
            path: path.to_owned(),
            users,
            log,
            generation: watch::Sender::new(0),
            vpn_pool,
            policy_path: policy.map(str::to_owned),
            ext,
            admin_max_days: admin.as_ref().map(|a| a.max_days),
            fleet: RwLock::default(),
            joined: admin.and_then(|a| a.joined),
        };
        identities.reload()?;
        Ok(identities)
    }

    /// [`load`](Identities::load) on a node with `--admin` and grants of at most `max_days`.
    #[cfg(test)]
    pub(crate) fn load_admin(
        path: &str,
        users: Arc<Users>,
        log: Logger,
        max_days: u32,
    ) -> Result<Identities, String> {
        let ext = Default::default();
        let admin = Some(AdminLoad {
            max_days,
            joined: None,
        });
        Identities::load_ext(path, users, log, None, None, ext, admin)
    }

    /// [`load_admin`](Identities::load_admin) with the joined grant of `joined`.
    #[cfg(test)]
    pub(crate) fn load_joined(
        path: &str,
        users: Arc<Users>,
        log: Logger,
        max_days: u32,
        joined: JoinedSource,
    ) -> Result<Identities, String> {
        let ext = Default::default();
        let admin = Some(AdminLoad {
            max_days,
            joined: Some(joined),
        });
        Identities::load_ext(path, users, log, None, None, ext, admin)
    }

    /// Re-read the file. On error the previous index stays (as for the authfile); on success
    /// subscribers are notified.
    pub fn reload(&self) -> Result<(), String> {
        let content = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("Failed to read identities file: {}, error: {e}", self.path))?;
        let fleet = self.fleet.read().unwrap_or_else(|e| e.into_inner()).clone();
        let merged = overlay(&content, &fleet)?;
        let joined = self.joined_grant();
        let with_joined = joined.as_ref().map(|joined| {
            self.with_joined(&merged, joined)
                .and_then(|text| self.ext.parse(&text).map_err(|e| e.to_string()))
        });
        let (identities, staged, joined) = match (with_joined, joined) {
            (Some(Ok((identities, staged))), joined) => (identities, staged, joined),
            (Some(Err(e)), Some(joined)) => {
                info!(
                    self.log,
                    "The joined grant of fleet {} is not loaded: {e}", joined.fleet
                );
                let (identities, staged) = self.ext.parse(&merged).map_err(|e| e.to_string())?;
                (identities, staged, None)
            }
            _ => {
                let (identities, staged) = self.ext.parse(&merged).map_err(|e| e.to_string())?;
                (identities, staged, None)
            }
        };
        self.check_grants(&identities)?;
        self.log_admins(&identities, joined.as_ref());
        let (global, policy, globals) = match self.read_policy()? {
            Some((lists, written, globals)) => (Some(lists), Some(written), globals),
            None => (None, None, Globals::default()),
        };
        let global = match fleet.get("policy").and_then(Value::as_object) {
            Some(pushed) => Some(overlay_policy(policy.as_ref(), pushed)?),
            None => global,
        };
        let pushable = self
            .admin_max_days
            .map(|_| Pushable::of(&content, policy))
            .unwrap_or_default();
        let addresses = match &self.vpn_pool {
            Some(pool) => pool
                .assign(&vpn_wants(&identities))
                .map_err(|e| format!("Invalid identities file: {e}"))?,
            None => BTreeMap::new(),
        };
        let keys: usize = identities.iter().map(|i| i.keys.len()).sum();
        info!(self.log, "{} identities, {keys} keys", identities.len());
        for identity in &identities {
            for pattern in unanchored_remotes(identity) {
                info!(
                    self.log,
                    "identities: pattern {pattern:?} (identity {}) is unanchored and may \
                     match unintended addresses; anchor it with ^ and $",
                    identity.name
                );
            }
            if self.users.get(&identity.name).is_some() {
                info!(
                    self.log,
                    "name {:?} is both a password user and a key identity; they are separate",
                    identity.name
                );
            }
        }
        let global = Arc::new(global.unwrap_or_default());
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Snapshot {
            identities,
            addresses,
            global: global.clone(),
            pushable: Arc::new(pushable),
            content,
            joined,
        };
        for panic in self.ext.publish(staged.with_global(global, globals)) {
            info!(self.log, "identities: {panic}; the reload stands");
        }
        self.generation.send_modify(|g| *g += 1);
        Ok(())
    }

    /// Whether the node's files with `fleet`'s pushed fields in place would still load
    /// (decision 0015 §5, §8 step 3): the same strict loader as a start or a reload, into
    /// nothing. A field the node's own file sets keeps its local value (§6).
    pub(crate) fn check_pushed(&self, fleet: &Map<String, Value>) -> Result<(), String> {
        let (content, policy) = {
            let snapshot = self.read();
            (
                snapshot.content.clone(),
                snapshot.pushable.config["policy"].clone(),
            )
        };
        let (identities, _) = self
            .ext
            .parse(&overlay(&content, fleet)?)
            .map_err(|e| e.to_string())?;
        self.check_grants(&identities)?;
        if let Some(pool) = &self.vpn_pool {
            pool.assign(&vpn_wants(&identities))
                .map_err(|e| format!("Invalid identities file: {e}"))?;
        }
        if let Some(pushed) = fleet.get("policy").and_then(Value::as_object) {
            overlay_policy(Some(&policy), pushed)?;
        }
        Ok(())
    }

    /// Put `fleet`, a generation's pushed config, in force over the node's files (decision
    /// 0015 §8 step 4): the reload of a start or a `SIGHUP`, so a restart loads the same. On
    /// error the index and the pushed config in force stay as they were.
    pub(crate) fn set_fleet(&self, fleet: Map<String, Value>) -> Result<(), String> {
        let previous = std::mem::replace(
            &mut *self.fleet.write().unwrap_or_else(|e| e.into_inner()),
            Arc::new(fleet),
        );
        let reloaded = self.reload();
        if reloaded.is_err() {
            *self.fleet.write().unwrap_or_else(|e| e.into_inner()) = previous;
        }
        reloaded
    }

    /// Refuse grants this node does not allow (0015 §2, §7).
    fn check_grants(&self, identities: &[Identity]) -> Result<(), String> {
        let now = jiff::Timestamp::now();
        let admins = || {
            identities
                .iter()
                .filter_map(|i| Some((i, i.admin.as_ref()?)))
        };
        for (identity, grant) in admins() {
            let refuse = |why: &str| {
                Err(format!(
                    "Invalid identities file: identity {:?}: {why}",
                    identity.name
                ))
            };
            let Some(days) = self.admin_max_days else {
                return refuse("admin is not enabled (--admin)");
            };
            let longest = now + jiff::SignedDuration::from_hours(i64::from(days) * 24);
            if grant.not_after.is_some_and(|end| end > longest) {
                return refuse(&format!("admin not_after is more than {days} days away"));
            }
        }
        Ok(())
    }

    /// Log each admin identity this load takes (0015 §2).
    fn log_admins(&self, identities: &[Identity], joined: Option<&Joined>) {
        let now = jiff::Timestamp::now();
        let admins = identities
            .iter()
            .filter_map(|i| Some((i, i.admin.as_ref()?)));
        for (identity, grant) in admins {
            let Some(role) = &grant.role else {
                continue;
            };
            let keys: Vec<_> = identity
                .keys
                .iter()
                .map(|k| k.fingerprint.as_str())
                .collect();
            let expiry = match grant.not_after {
                Some(end) if grant.expired(now) => format!("expired {end}"),
                Some(end) => format!("expires {end}"),
                None => "does not expire".to_owned(),
            };
            let source = match joined {
                Some(joined) if joined.identity() == identity.name => ", source: join",
                _ => "",
            };
            info!(
                self.log,
                "admin identity {} ({}): role {role}, scopes [{}], {expiry}{source}",
                identity.name,
                keys.join(", "),
                grant.scopes.join(", ")
            );
        }
    }

    /// The joined grant to load now, if `--fleet-join` consents to it and it names the anchor
    /// `--fleet-trust` holds (decision 0015 §14.4, §14.5). Without `--fleet-join` the file is
    /// dropped; a grant for another fleet or anchor, or a file that does not read, is not
    /// loaded and is said in the log.
    fn joined_grant(&self) -> Option<Joined> {
        let source = self.joined.as_ref()?;
        let Some(fleet) = &source.fleet else {
            if std::path::Path::new(&source.file).exists() {
                match std::fs::remove_file(&source.file) {
                    Ok(()) => info!(
                        self.log,
                        "Fleet join is off: dropped the joined grant {}", source.file
                    ),
                    Err(e) => info!(
                        self.log,
                        "Fleet join is off, and the joined grant {} could not be dropped: {e}",
                        source.file
                    ),
                }
            }
            return None;
        };
        if !std::path::Path::new(&source.file).exists() {
            return None;
        }
        let not_loaded = |why: String| {
            info!(
                self.log,
                "The joined grant {} is not loaded: {why}", source.file
            );
        };
        let joined = crate::fleet_join::read_bounded(&source.file, MAX_JOINED_BYTES)
            .and_then(|text| Joined::parse(text.as_bytes()));
        let joined = match joined {
            Ok(joined) => joined,
            Err(e) => {
                not_loaded(e);
                return None;
            }
        };
        if &joined.fleet != fleet {
            let why = format!(
                "it is for fleet {}, not {fleet} (--fleet-join)",
                joined.fleet
            );
            not_loaded(why);
            return None;
        }
        let anchor = source
            .trust
            .as_deref()
            .ok_or_else(|| "--fleet-trust is not set".to_owned())
            .and_then(|path| crate::fleet_join::read_bounded(path, MAX_ANCHOR_BYTES))
            .and_then(|text| read_trust(&text));
        match anchor {
            Ok(anchor)
                if anchor.fingerprint() == joined.signer() && anchor.is_ca() == joined.ca =>
            {
                Some(joined)
            }
            Ok(anchor) => {
                let kind = |ca| if ca { "fleet CA" } else { "key" };
                not_loaded(format!(
                    "its {} {} is not the trust anchor, the {} {}",
                    kind(joined.ca),
                    joined.signer(),
                    kind(anchor.is_ca()),
                    anchor.fingerprint()
                ));
                None
            }
            Err(e) => {
                not_loaded(e);
                None
            }
        }
    }

    /// The identities file `merged` with the identity of `joined` in it: its anchor key, and a
    /// grant ending no later than `--admin-max-grant` allows. A local identity of its name wins.
    fn with_joined(&self, merged: &str, joined: &Joined) -> Result<String, String> {
        let mut file: Map<String, Value> =
            serde_json::from_str(merged).map_err(|e| format!("invalid identities file: {e}"))?;
        let name = joined.identity();
        if file.contains_key(&name) {
            return Err(format!("a local identity is named {name}"));
        }
        let now = jiff::Timestamp::now();
        let not_after = match self.admin_max_days {
            Some(days) => joined
                .not_after
                .min(now + jiff::SignedDuration::from_hours(i64::from(days) * 24)),
            None => return Err("admin is not enabled (--admin)".into()),
        };
        // A CA grant lists the CA's key so the grant has an owner the session checks are made
        // against, but it never signs in by it (`certificate_login` is its only way in), and it
        // lists no signer: a certificate gives a login, never a bundle signature (§14.6).
        let signers = if joined.ca {
            Vec::new()
        } else {
            vec![joined.signer()]
        };
        file.insert(
            name,
            serde_json::json!({
                "keys": [joined.key],
                "admin": {"role": joined.role.as_str(), "scopes": joined.scopes,
                          "not_after": not_after.to_string(), "signers": signers},
            }),
        );
        Ok(Value::Object(file).to_string())
    }

    /// The joined grant the last load took (decision 0015 §14.4).
    pub(crate) fn joined(&self) -> Option<Joined> {
        self.read().joined.clone()
    }

    /// Whether `principal` is a fleet CA's joined grant, which signs in only by certificate.
    pub(crate) fn is_ca_grant(&self, principal: &Principal) -> bool {
        self.read()
            .joined
            .as_ref()
            .is_some_and(|j| j.ca && j.identity() == principal.name)
    }

    /// Whether any key could sign in by certificate here: a fleet CA's joined grant is loaded.
    pub(crate) fn takes_certificates(&self) -> bool {
        self.read().joined.as_ref().is_some_and(|j| j.ca)
    }

    /// The fleet admin's login by `cert` (decision 0015 §14.3, §14.4): a user certificate from
    /// the CA of the joined grant, for the principal `<fleet>`, certifying an ed25519 key, valid
    /// now. The session is the grant's identity, held by the CA's key, so revoking or dropping
    /// the grant closes it. The error says why not, for the log alone.
    pub(crate) fn certificate_login(&self, cert: &Certificate) -> Result<Principal, String> {
        let joined = self
            .read()
            .joined
            .clone()
            .filter(|j| j.ca)
            .ok_or("no fleet CA grant is loaded")?;
        let ca = PublicKey::from_openssh(&joined.key).map_err(|e| e.to_string())?;
        cert::check(
            cert,
            &ca,
            cert::CertType::User,
            &joined.fleet,
            chisel_core::join::now(),
        )?;
        if cert.public_key().algorithm() != russh::keys::Algorithm::Ed25519 {
            return Err("the certificate does not certify an ed25519 key".into());
        }
        if let Some(path) = self.joined.as_ref().and_then(|j| j.krl.as_deref()) {
            chisel_core::fleet::krl::Krl::check_file(std::path::Path::new(path), cert)
                .map_err(|e| e.to_string())?;
        }
        let principal = Principal {
            name: joined.identity(),
            fingerprint: fingerprint(&ca),
        };
        // The grant's identity as loaded, which a local identity of its name would replace.
        (self.owner(&principal.fingerprint).as_deref() == Some(principal.name.as_str()))
            .then_some(principal)
            .ok_or_else(|| "the fleet CA grant is not loaded".to_owned())
    }

    /// The pushable config as of the last reload.
    pub(crate) fn pushable(&self) -> Arc<Pushable> {
        self.read().pushable.clone()
    }

    /// The identities with an admin role, and their grants.
    pub fn admins(&self) -> Vec<(String, AdminGrant)> {
        self.read()
            .identities
            .iter()
            .filter_map(|i| Some((i.name.clone(), i.admin.clone()?)))
            .filter(|(_, grant)| grant.role.is_some())
            .collect()
    }

    /// The global policy file now, if there is one: its lists, the file's JSON without its
    /// `"ext"` object (which is not pushable, 0016 §12), and the extensions' sections from that
    /// object (0016 §6).
    fn read_policy(&self) -> Result<Option<(Lists, Value, Globals)>, String> {
        let Some(path) = &self.policy_path else {
            return Ok(None);
        };
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read policy file: {path}, error: {e}"))?;
        let invalid = |e: String| format!("Invalid policy file: {e}");
        let mut written: Value = serde_json::from_str(&content).unwrap_or_default();
        let ext = written.as_object_mut().and_then(|o| o.remove("ext"));
        // Without an `ext` object the text is parsed as it is, so errors keep their position.
        let lists = match ext {
            None => parse_lists(&content),
            Some(_) => serde_json::from_value(written.clone()).map_err(|e| e.to_string()),
        }
        .map_err(invalid)?;
        let globals = self.ext.parse_global(ext).map_err(invalid)?;
        info!(
            self.log,
            "policy: {} allow, {} deny",
            lists
                .allow
                .as_ref()
                .map_or("no".to_owned(), |a| a.len().to_string()),
            lists.deny.len()
        );
        Ok(Some((lists, written, globals)))
    }

    /// The global allow and deny lists (empty without a policy file), as of the last reload.
    pub fn global(&self) -> Arc<Lists> {
        self.read().global.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.read().identities.is_empty()
    }

    /// Whether any identity grants dynamic mappings (decision 0011 §3).
    pub fn grants_mappings(&self) -> bool {
        self.read().identities.iter().any(|i| i.mappings.is_some())
    }

    /// The identity `key` authenticates as, if any.
    pub fn find(&self, key: &PublicKey) -> Option<Principal> {
        let fingerprint = fingerprint(key);
        self.owner(&fingerprint)
            .map(|name| Principal { name, fingerprint })
    }

    /// Whether any identity binds a certificate by SAN (§11.2): such a binding needs a CA.
    pub fn binds_san(&self) -> bool {
        self.binds(CertBinding::is_san)
    }

    /// Whether any identity lists a certificate at all.
    pub fn binds_certs(&self) -> bool {
        self.binds(|_| true)
    }

    fn binds(&self, which: impl Fn(&CertBinding) -> bool) -> bool {
        let snapshot = self.read();
        let mut all = snapshot.identities.iter().flat_map(|i| &i.certs);
        all.any(which)
    }

    /// Whether `cert` is one an identity pins by fingerprint or SPKI: what a server with no CA
    /// trusts (§11.6b). A SAN is never enough here, being self-asserted on a self-signed
    /// certificate.
    pub fn pinned(&self, cert: &PeerCert) -> bool {
        let snapshot = self.read();
        let mut pins = snapshot
            .identities
            .iter()
            .flat_map(|i| &i.certs)
            .filter(|b| !b.is_san());
        pins.any(|b| b.matches(cert))
    }

    /// The identity whose `certs` match `cert`, a leaf the TLS layer verified (§11.1).
    pub fn find_cert(&self, cert: &PeerCert) -> CertLookup {
        let snapshot = self.read();
        let mut matches = snapshot.identities.iter().filter_map(|i| {
            let binding = i.certs.iter().find(|b| b.matches(cert))?;
            Some((i.name.clone(), binding.clone()))
        });
        let Some((name, binding)) = matches.next() else {
            return CertLookup::Unbound;
        };
        let rest: Vec<String> = matches.map(|(n, _)| n).collect();
        if rest.is_empty() {
            return CertLookup::Bound(CertPrincipal {
                name,
                binding,
                fingerprint: cert.fingerprint.clone(),
            });
        }
        CertLookup::Ambiguous(std::iter::once(name).chain(rest).collect())
    }

    /// The name of the identity the key with `fingerprint` belongs to now.
    pub fn owner(&self, fingerprint: &str) -> Option<String> {
        self.read()
            .identities
            .iter()
            .find(|i| i.keys.iter().any(|k| k.fingerprint == fingerprint))
            .map(|i| i.name.clone())
    }

    /// A copy of the identity named `name`, if any.
    pub fn get(&self, name: &str) -> Option<Identity> {
        self.read()
            .identities
            .iter()
            .find(|i| i.name == name)
            .cloned()
    }

    /// The identity's `vpn` policy and its addresses from one snapshot, so a reload cannot
    /// land between the two reads: `None` when it has no `vpn` entry.
    pub fn vpn_grant(&self, name: &str) -> Option<VpnGrant> {
        self.with_vpn_grant(name, |grant| VpnGrant {
            policy: grant.policy.clone(),
            addresses: grant.addresses,
            global: grant.global.clone(),
        })
    }

    /// [`vpn_grant`](Self::vpn_grant) borrowed: `f` reads the grant under the snapshot's read
    /// lock, so nothing is cloned. `f` must not block or wait.
    pub fn with_vpn_grant<R>(&self, name: &str, f: impl FnOnce(GrantRef<'_>) -> R) -> Option<R> {
        let snapshot = self.read();
        let policy = snapshot
            .identities
            .iter()
            .find(|i| i.name == name)?
            .vpn
            .as_ref()?;
        Some(f(GrantRef {
            policy,
            addresses: snapshot.addresses.get(name).copied(),
            global: &snapshot.global,
        }))
    }

    /// The identities that may offer networks, with their `vpn` policy, from one snapshot:
    /// whose resolvers and suffixes a client's split DNS is built from (0013 §15.3).
    pub fn offerers(&self) -> Vec<(String, VpnPolicy)> {
        self.read()
            .identities
            .iter()
            .filter_map(|i| Some((i.name.clone(), i.vpn.clone()?)))
            .filter(|(_, vpn)| !vpn.offer.is_empty())
            .collect()
    }

    /// The prefixes some identity's `offer` rules name: reserved while nobody owns them
    /// (decision 0013 §8). A `*` rule names no prefix.
    pub fn offerable(&self) -> Vec<chisel_core::prefix::Prefix> {
        let snapshot = self.read();
        let mut nets: Vec<_> = snapshot
            .identities
            .iter()
            .filter_map(|i| i.vpn.as_ref())
            .flat_map(|vpn| &vpn.offer)
            .filter_map(|rule| match rule.to {
                chisel_core::policy::Dest::Net(net) => Some(net),
                chisel_core::policy::Dest::Any | chisel_core::policy::Dest::Host(_) => None,
            })
            .collect();
        nets.sort();
        nets.dedup();
        nets
    }

    /// The identity's VPN pool IPv4 address, which a source CIDR of a rule matches; only an
    /// identity with a `vpn` entry has one, on a server with a pool.
    pub fn pool_address(&self, name: &str) -> Option<std::net::IpAddr> {
        let snapshot = self.read();
        snapshot
            .addresses
            .get(name)
            .map(|a| std::net::IpAddr::V4(a.v4))
    }

    /// Changes whenever a reload succeeds.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Reload whenever the identities file or the policy file changes, until the task is
    /// dropped; the authfile's watcher.
    pub fn watch(self: Arc<Self>) -> impl Future<Output = ()> + Send + 'static {
        let watching = |path: String, what: &'static str| {
            let ids = self.clone();
            watch_file(path.clone(), move || match ids.reload() {
                Ok(()) => debug!(ids.log, "{what} file successfully reloaded from: {path}"),
                Err(e) => info!(
                    ids.log,
                    "Failed to reload the {} file: {e}",
                    what.to_lowercase()
                ),
            })
        };
        let mut watched = vec![watching(self.path.clone(), "Identities")];
        watched.extend(self.policy_path.clone().map(|p| watching(p, "Policy")));
        // A joined grant and its anchor reload live too (decision 0015 §14).
        if let Some(source) = &self.joined {
            watched.push(watching(source.file.clone(), "Joined grant"));
            watched.extend(source.trust.clone().map(|p| watching(p, "Fleet trust")));
        }
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            for watcher in watched {
                tasks.spawn(watcher);
            }
            while tasks.join_next().await.is_some() {}
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Snapshot> {
        self.current.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// The identities file's `content` with `fleet`'s pushed fields in place (decision 0015 §6):
/// only for identities the file has, only the pushable fields (never a key or an admin grant,
/// whatever wrote the store), and a field the file sets keeps its local value.
fn overlay(content: &str, fleet: &Map<String, Value>) -> Result<String, String> {
    let Some(pushed) = fleet.get("identities").and_then(Value::as_object) else {
        return Ok(content.to_owned());
    };
    let mut entries: Map<String, Value> =
        serde_json::from_str(content).map_err(|e| e.to_string())?;
    for (name, fields) in pushed {
        let entry = entries.get_mut(name).and_then(Value::as_object_mut);
        if let (Some(entry), Some(fields)) = (entry, fields.as_object()) {
            for (field, value) in identity_policy(fields) {
                entry.entry(field).or_insert(value);
            }
        }
    }
    Ok(Value::Object(entries).to_string())
}

/// The global policy file's JSON, `local` (if any), with the `pushed` fields it does not set,
/// through the policy file's loader.
fn overlay_policy(local: Option<&Value>, pushed: &Map<String, Value>) -> Result<Lists, String> {
    let mut merged = local
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (field, value) in pick(pushed, &POLICY_FIELDS) {
        merged.entry(field).or_insert(value);
    }
    parse_lists(&Value::Object(merged).to_string()).map_err(|e| format!("Invalid policy file: {e}"))
}

/// The identity's remote patterns that are not anchored with `^…$`.
fn unanchored_remotes(identity: &Identity) -> impl Iterator<Item = &str> {
    identity
        .remotes
        .iter()
        .map(|p| p.source())
        .filter(|p| unanchored(p))
}

/// What each identity with a `vpn` entry asks of the pool, in name order.
fn vpn_wants(identities: &[Identity]) -> Vec<Wanted> {
    identities
        .iter()
        .filter_map(|i| {
            let vpn = i.vpn.as_ref()?;
            Some(Wanted {
                name: i.name.clone(),
                v4: vpn.address4,
                v6: vpn.address6,
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! Throwaway ed25519 keys, generated afresh for each test run (chisel-test-keys): no key
    //! material in the source.

    use std::sync::{Arc, OnceLock};

    use russh::keys::PrivateKey;

    pub use chisel_test_keys::password;

    /// A generated key with its OpenSSH public line and fingerprint.
    pub struct TestKey {
        pub private: Arc<PrivateKey>,
        /// `ssh-ed25519 AAAA… <comment>`, as an identities file lists it.
        pub line: String,
        pub fingerprint: String,
    }

    impl TestKey {
        fn generate(comment: &str) -> TestKey {
            let mut private = chisel_test_keys::ed25519();
            private.set_comment(comment);
            let public = private.public_key();
            TestKey {
                line: public.to_openssh().unwrap(),
                fingerprint: chisel_core::identities::fingerprint(public),
                private: Arc::new(private),
            }
        }

        pub fn public(&self) -> &russh::keys::PublicKey {
            self.private.public_key()
        }
    }

    pub fn alice() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| TestKey::generate("test-alice"))
    }

    pub fn ci() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| TestKey::generate("test-ci"))
    }

    pub fn phone() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| TestKey::generate("test-phone"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::test_keys::*;
    use super::*;
    use std::sync::Mutex;

    /// The identity's VPN addresses, if it has a `vpn` entry and the server a pool.
    fn addresses(ids: &Identities, name: &str) -> Option<Addresses> {
        ids.vpn_grant(name)?.addresses
    }

    /// A throwaway identities file holding `json`, removed on drop.
    pub(crate) struct File(pub std::path::PathBuf);

    impl File {
        pub fn new(tag: &str, json: &serde_json::Value) -> File {
            let path = std::env::temp_dir().join(format!(
                "chisel-identities-{tag}-{}.json",
                std::process::id()
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            std::io::Write::write_all(
                &mut options.open(&path).unwrap(),
                json.to_string().as_bytes(),
            )
            .unwrap();
            File(path)
        }

        pub fn rewrite(&self, content: &str) {
            std::fs::write(&self.0, content).unwrap();
        }

        pub fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }

        /// A throwaway file holding `json` (the global policy of 0013 §10), `.json` too.
        pub fn policy(tag: &str, json: &str) -> File {
            let file = File::new(tag, &serde_json::Value::Null);
            file.rewrite(json);
            file
        }

        /// The identities index of this file with the global policy file `policy`.
        pub fn load_with_policy(&self, policy: &File) -> Arc<Identities> {
            Arc::new(
                Identities::load_with(
                    self.path(),
                    Arc::default(),
                    crate::log::stderr(),
                    None,
                    Some(policy.path()),
                )
                .unwrap(),
            )
        }

        /// The identities index of this file, loaded without password users or log capture.
        pub fn load(&self) -> Arc<Identities> {
            Arc::new(
                Identities::load(self.path(), Arc::default(), crate::log::stderr(), None).unwrap(),
            )
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// A logger whose info lines are collected.
    fn captured() -> (Logger, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let log = Logger::new(
            "server",
            false,
            Some(chisel_core::log::LogSink::new(move |r| {
                sink.lock().unwrap().push(r.line())
            })),
        );
        (log, lines)
    }

    fn two_identities() -> serde_json::Value {
        serde_json::json!({
            "alice": {"keys": [alice().line, phone().line], "remotes": ["^0.0.0.0:3000$"]},
            "ci": {"keys": [ci().line], "remotes": ["*"]},
        })
    }

    #[test]
    fn load_logs_the_file_and_its_counts() {
        let file = File::new("counts", &two_identities());
        let (log, lines) = captured();
        let ids = Identities::load(file.path(), Arc::default(), log, None).unwrap();
        assert!(!ids.is_empty());
        assert_eq!(
            *lines.lock().unwrap(),
            [
                format!("server: Loading identities file {}", file.path()),
                "server: 2 identities, 3 keys".to_string(),
            ]
        );
    }

    /// 0015 §2: without `--admin` the `admin` field is refused, never ignored.
    #[test]
    fn an_admin_field_is_refused_without_admin() {
        let file = File::new(
            "admin-off",
            &serde_json::json!({"alice": {"keys": [alice().line], "admin": {"role": "reader"}}}),
        );
        let err =
            Identities::load(file.path(), Arc::default(), crate::log::stderr(), None).unwrap_err();
        assert_eq!(
            err,
            "Invalid identities file: identity \"alice\": admin is not enabled (--admin)"
        );
    }

    /// 0015 §2, §7: a grant longer than `--admin-max-grant` fails the load; one in range, and
    /// one already expired, load, and each admin identity is logged.
    #[test]
    fn admin_grants_are_bounded_and_logged() {
        let grant = |days: i64| {
            let not_after = jiff::Timestamp::now() + jiff::Span::new().hours(days * 24);
            serde_json::json!({"alice": {"keys": [alice().line], "admin": {
                "role": "operator", "scopes": ["policy"], "not_after": not_after.to_string(),
            }}})
        };
        let file = File::new("admin-max", &grant(40));
        let (log, lines) = captured();
        let err = Identities::load_admin(file.path(), Arc::default(), log, 30).unwrap_err();
        assert!(
            err.contains("alice") && err.contains("more than 30 days"),
            "{err}"
        );
        file.rewrite(&grant(7).to_string());
        let (log, lines2) = captured();
        let ids = Identities::load_admin(file.path(), Arc::default(), log, 30).unwrap();
        assert!(ids.get("alice").unwrap().admin.is_some());
        let logged = lines2.lock().unwrap().clone();
        assert!(
            logged.iter().any(|l| l.contains("admin identity alice")
                && l.contains(&alice().fingerprint)
                && l.contains("operator")
                && l.contains("policy")),
            "{logged:?}"
        );
        drop(lines);
        file.rewrite(&grant(-1).to_string());
        ids.reload().unwrap();
    }

    /// T-ID-4, T-MAP-5: a file anyone can write, or group or others can read, is warned
    /// about, once, and still loads.
    #[cfg(unix)]
    #[test]
    fn a_loosely_permissioned_identities_file_is_warned_about() {
        use std::os::unix::fs::PermissionsExt;
        let file = File::new("perms", &two_identities());
        let path = file.path().to_owned();
        let load = |mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let (log, lines) = captured();
            Identities::load(&path, Arc::default(), log, None).unwrap();
            let lines = lines.lock().unwrap().clone();
            lines
                .into_iter()
                .filter(|l| l.contains("readable by") || l.contains("writable by"))
                .collect::<Vec<_>>()
        };
        assert_eq!(load(0o600), Vec::<String>::new());
        assert_eq!(
            load(0o644),
            [format!(
                "server: identities file {path} is readable by group or others (mode 644); it names who may connect and how"
            )]
        );
        assert_eq!(
            load(0o666),
            [
                format!(
                    "server: identities file {path} is readable by group or others (mode 666); it names who may connect and how"
                ),
                format!(
                    "server: identities file {path} is writable by everyone (mode 666); anyone could change who may connect: chmod o-w {path}"
                ),
            ]
        );
    }

    /// 0013 §10: `--vpn-policy FILE` is read with the identities file and reloaded the same
    /// way: a good reload applies and wakes subscribers, a bad one keeps the lists.
    #[test]
    fn the_global_policy_is_read_and_reloaded_with_the_identities() {
        let file = File::new("policy-ids", &two_identities());
        let policy = File::policy("policy-file", r#"{"deny": ["10.66.0.0/16"]}"#);
        let ids = file.load_with_policy(&policy);
        assert_eq!(ids.global().deny.len(), 1);
        assert_eq!(ids.global().allow, None);
        let mut changed = ids.subscribe();
        changed.mark_unchanged();
        policy.rewrite(r#"{"allow": ["10.0.0.0/8"], "deny": []}"#);
        ids.reload().unwrap();
        assert!(
            changed.has_changed().unwrap(),
            "a reload wakes the sessions"
        );
        assert_eq!(ids.global().allow.as_ref().map(Vec::len), Some(1));
        assert!(ids.global().deny.is_empty());
        policy.rewrite(r#"{"deny": ["10.0.0.0/33"]}"#);
        let err = ids.reload().unwrap_err();
        assert!(err.starts_with("Invalid policy file: "), "{err}");
        assert_eq!(
            ids.global().allow.as_ref().map(Vec::len),
            Some(1),
            "the previous lists stay"
        );
    }

    /// crs-cbd2: without the `ext` feature an `ext` object in the global policy file refuses the
    /// start, and says why.
    #[cfg(not(feature = "ext"))]
    #[test]
    fn an_ext_object_without_the_ext_feature_is_a_startup_error() {
        let file = File::new("policy-ext-off", &two_identities());
        let bad = File::policy("policy-ext-off-policy", r#"{"ext": {"fleet-x": {}}}"#);
        let err = Identities::load_with(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            None,
            Some(bad.path()),
        )
        .unwrap_err();
        assert_eq!(
            err,
            "Invalid policy file: ext needs a chisel built with the ext feature"
        );
    }

    /// Without the flag there are no lists, and a bad file stops the server at startup.
    #[test]
    fn a_missing_global_policy_is_empty_and_a_bad_one_is_a_startup_error() {
        let file = File::new("policy-none", &two_identities());
        assert_eq!(*file.load().global(), chisel_core::policy::Lists::default());
        for (tag, body, why) in [
            (
                "policy-unknown",
                r#"{"permit": []}"#,
                "unknown field `permit`",
            ),
            ("policy-yaml", "allow: []", "expected value"),
        ] {
            let bad = File::policy(tag, body);
            let err = Identities::load_with(
                file.path(),
                Arc::default(),
                crate::log::stderr(),
                None,
                Some(bad.path()),
            )
            .unwrap_err();
            assert!(
                err.starts_with("Invalid policy file: ") && err.contains(why),
                "{err}"
            );
        }
        let err = Identities::load_with(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            None,
            Some("/nonexistent/policy.json"),
        )
        .unwrap_err();
        assert!(err.starts_with("Failed to read policy file: "), "{err}");
    }

    fn vpn_pool() -> Pool {
        Pool::derived("identities-test")
            .with(&["100.99.0.0/16".into(), "fd00:99::/48".into()])
            .unwrap()
    }

    /// crs-vsmm: a mapping's consumer is matched by the identity's pool address, which only
    /// an identity with a `vpn` entry has, on a server with a pool.
    #[test]
    fn the_pool_address_is_the_identitys_ipv4_address() {
        let file = File::new(
            "pool-address",
            &serde_json::json!({
                "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}},
                "bob": {"keys": [phone().line]},
            }),
        );
        let ids = Identities::load(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            Some(vpn_pool()),
        )
        .unwrap();
        let alice = ids.pool_address("alice").expect("alice has a vpn entry");
        assert_eq!(Some(alice), addresses(&ids, "alice").map(|a| a.v4.into()));
        assert_eq!(ids.pool_address("bob"), None, "no vpn entry");
        assert_eq!(ids.pool_address("nobody"), None);
    }

    /// crs-wwxa.22: an identity's `vpn` policy and its addresses come from one snapshot, so
    /// a reload that adds or removes its `vpn` entry never shows one without the other.
    /// (The torn state cannot be provoked on demand with the old two-call API: it needs a
    /// reload to land between two separate reads, so this pins the new single-read API.)
    #[test]
    fn a_vpn_grant_is_the_policy_and_its_addresses_together() {
        let with_vpn = serde_json::json!({
            "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}},
        });
        let without = serde_json::json!({"alice": {"keys": [alice().line]}});
        let file = File::new("vpn-grant", &with_vpn);
        let ids = Identities::load(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            Some(vpn_pool()),
        )
        .unwrap();
        let grant = ids.vpn_grant("alice").expect("alice has a vpn entry");
        assert!(grant.addresses.is_some());
        assert_eq!(ids.vpn_grant("nobody"), None);
        file.rewrite(&without.to_string());
        ids.reload().unwrap();
        assert_eq!(ids.vpn_grant("alice"), None, "no vpn entry, no grant");
    }

    /// While a writer flips an identity's `vpn` entry on and off, a reader never sees a
    /// policy without addresses (or addresses without a policy).
    #[test]
    fn a_reload_never_tears_the_grant() {
        let with_vpn = serde_json::json!({
            "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}},
        })
        .to_string();
        let without = serde_json::json!({"alice": {"keys": [alice().line]}}).to_string();
        let file = File::new("vpn-torn", &serde_json::from_str(&with_vpn).unwrap());
        let ids = Arc::new(
            Identities::load(
                file.path(),
                Arc::default(),
                crate::log::stderr(),
                Some(vpn_pool()),
            )
            .unwrap(),
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = {
            let (ids, stop) = (ids.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut seen = 0u32;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Some(grant) = ids.vpn_grant("alice") {
                        assert!(grant.addresses.is_some(), "a policy without addresses");
                        seen += 1;
                    }
                }
                seen
            })
        };
        for i in 0..200 {
            file.rewrite(if i % 2 == 0 { &without } else { &with_vpn });
            ids.reload().unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reader.join().unwrap();
    }

    /// Decision 0007 §3: each identity with a `vpn` entry gets addresses from the pool, its
    /// static ones or else derived from its name, the same after a reload.
    #[test]
    fn vpn_identities_get_addresses_from_the_pool() {
        let file = File::new(
            "vpn-addresses",
            &serde_json::json!({
                "alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"]}},
                "bob": {"keys": [phone().line], "vpn": {"allow": ["10.0.0.0/8"], "address4": "100.99.0.7"}},
                "ci": {"keys": [ci().line]},
            }),
        );
        let ids = Identities::load(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            Some(vpn_pool()),
        )
        .unwrap();
        let pool = vpn_pool();
        let alice_addresses = addresses(&ids, "alice").expect("alice has a vpn entry");
        assert!(pool.v4.contains(alice_addresses.v4.into()));
        assert!(pool.v6.contains(alice_addresses.v6.into()));
        let bob = addresses(&ids, "bob").unwrap();
        assert_eq!(bob.v4, std::net::Ipv4Addr::new(100, 99, 0, 7));
        assert!(pool.v6.contains(bob.v6.into()));
        assert_eq!(addresses(&ids, "ci"), None, "no vpn entry");
        ids.reload().unwrap();
        assert_eq!(addresses(&ids, "alice"), Some(alice_addresses));
        let no_pool = file.load();
        assert_eq!(addresses(&no_pool, "alice"), None);
    }

    #[test]
    fn a_static_vpn_address_outside_the_pool_fails_the_load() {
        let file = File::new(
            "vpn-outside",
            &serde_json::json!({"alice": {"keys": [alice().line], "vpn": {"allow": ["10.0.0.0/8"], "address4": "100.98.0.7"}}}),
        );
        let err = Identities::load(
            file.path(),
            Arc::default(),
            crate::log::stderr(),
            Some(vpn_pool()),
        )
        .unwrap_err();
        assert_eq!(
            err,
            "Invalid identities file: identity \"alice\": vpn address4 100.98.0.7 is outside \
             the pool 100.99.0.0/16"
        );
    }

    #[test]
    fn keys_resolve_to_their_identity() {
        let file = File::new("find", &two_identities());
        let ids = file.load();
        assert_eq!(
            ids.find(alice().public()),
            Some(Principal {
                name: "alice".into(),
                fingerprint: alice().fingerprint.clone(),
            })
        );
        assert_eq!(ids.owner(&ci().fingerprint).as_deref(), Some("ci"));
        assert!(ids.get("alice").unwrap().has_access("0.0.0.0:3000"));
        assert!(ids.get("bob").is_none());
    }

    /// A certificate (made at run time) with the given SANs, as the TLS layer would hand over.
    fn peer(uris: &[&str], dns: &[&str]) -> chisel_core::identities::PeerCert {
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
        let der = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        chisel_core::identities::PeerCert::from_der(der.der()).unwrap()
    }

    /// Decision 0006 §11.1: a verified certificate resolves to the identity whose `certs`
    /// entry matches it; the answer names the entry that matched, for the `Open` log line.
    #[test]
    fn a_certificate_resolves_to_its_identity() {
        let cert = peer(&["spiffe://example.org/alice"], &["a.example"]);
        let file = File::new(
            "certfind",
            &serde_json::json!({
                "alice": {"certs": [{"uri": "spiffe://example.org/alice"}]},
                "bob": {"certs": [{"fingerprint": "SHA256:nope"}], "keys": [alice().line]},
            }),
        );
        let ids = file.load();
        assert_eq!(
            ids.find_cert(&cert),
            CertLookup::Bound(CertPrincipal {
                name: "alice".into(),
                binding: CertBinding::Uri("spiffe://example.org/alice".into()),
                fingerprint: cert.fingerprint.clone(),
            })
        );
        assert_eq!(
            ids.find_cert(&peer(&[], &["other.example"])),
            CertLookup::Unbound
        );
    }

    /// A certificate that matches two identities through different attributes is refused,
    /// naming both, never resolved to whichever sorts first (§11.1: a match must be unique).
    #[test]
    fn a_certificate_matching_two_identities_is_ambiguous() {
        let cert = peer(&["spiffe://example.org/x"], &["x.example"]);
        let file = File::new(
            "certamb",
            &serde_json::json!({
                "alice": {"certs": [{"uri": "spiffe://example.org/x"}]},
                "bob": {"certs": [{"fingerprint": cert.fingerprint}]},
            }),
        );
        assert_eq!(
            file.load().find_cert(&cert),
            CertLookup::Ambiguous(vec!["alice".into(), "bob".into()])
        );
    }

    /// §5: the identities file is live. A cert entry added or removed takes effect on reload.
    #[test]
    fn certs_follow_a_reload() {
        let cert = peer(&[], &["a.example"]);
        let file = File::new(
            "certreload",
            &serde_json::json!({"alice": {"keys": [alice().line]}}),
        );
        let ids = file.load();
        assert_eq!(ids.find_cert(&cert), CertLookup::Unbound);
        file.rewrite(&serde_json::json!({"alice": {"certs": [{"dns": "a.example"}]}}).to_string());
        ids.reload().unwrap();
        assert!(matches!(ids.find_cert(&cert), CertLookup::Bound(p) if p.name == "alice"));
        file.rewrite(&serde_json::json!({"alice": {"keys": [alice().line]}}).to_string());
        ids.reload().unwrap();
        assert_eq!(ids.find_cert(&cert), CertLookup::Unbound);
    }

    /// A reload that would bring in a `dns` or `uri` value with whitespace or a control character
    /// is refused like any bad file: the old certs stay bound (crs-p7dt).
    #[test]
    fn a_reload_with_a_bad_san_value_keeps_the_old_certs() {
        let cert = peer(&[], &["a.example"]);
        let good = serde_json::json!({"alice": {"certs": [{"dns": "a.example"}]}});
        let file = File::new("badsan", &good);
        let ids = file.load();
        for bad in [
            serde_json::json!({"dns": "a.example b.example"}),
            serde_json::json!({"uri": "spiffe://a/b\u{202e}"}),
        ] {
            file.rewrite(
                &serde_json::json!({"alice": {"certs": [{"dns": "a.example"}, bad]}}).to_string(),
            );
            let err = ids.reload().unwrap_err();
            assert!(err.contains("identity \"alice\": certs "), "{err}");
            assert!(
                matches!(ids.find_cert(&cert), CertLookup::Bound(p) if p.name == "alice"),
                "the old binding went with a refused reload"
            );
        }
    }

    /// An identity with only certs has no key, so no key finds it.
    #[test]
    fn a_certs_only_identity_has_no_key() {
        let file = File::new(
            "certonly",
            &serde_json::json!({"alice": {"certs": [{"dns": "a.example"}]}}),
        );
        let ids = file.load();
        assert_eq!(ids.find(alice().public()), None);
        assert!(!ids.is_empty());
    }

    #[test]
    fn an_empty_file_is_an_empty_index() {
        let file = File::new("empty", &serde_json::json!({}));
        let ids = file.load();
        assert!(ids.is_empty());
        assert_eq!(ids.find(alice().public()), None);
    }

    #[test]
    fn a_missing_or_invalid_file_fails_the_load() {
        let err = Identities::load(
            "/nonexistent/ids.json",
            Arc::default(),
            crate::log::stderr(),
            None,
        )
        .unwrap_err();
        assert!(
            err.starts_with("Failed to read identities file: /nonexistent/ids.json, error: "),
            "{err}"
        );
        let file = File::new(
            "invalid",
            &serde_json::json!({"a:b": {"keys": [alice().line]}}),
        );
        let err =
            Identities::load(file.path(), Arc::default(), crate::log::stderr(), None).unwrap_err();
        assert_eq!(
            err,
            "Invalid identities file: identity name \"a:b\" contains ':'"
        );
    }

    #[test]
    fn unanchored_remotes_and_names_shared_with_password_users_are_warned_about() {
        let file = File::new(
            "warn",
            &serde_json::json!({"alice": {"keys": [alice().line], "remotes": ["0.0.0.0:3000", "^ok$", "*"]}}),
        );
        let users = crate::users::Users::default();
        users.upsert(chisel_core::users::User::allow_all("alice", &password()));
        let (log, lines) = captured();
        Identities::load(file.path(), Arc::new(users), log, None).unwrap();
        let lines = lines.lock().unwrap();
        assert!(
            lines.contains(
                &"server: identities: pattern \"0.0.0.0:3000\" (identity alice) is unanchored \
                  and may match unintended addresses; anchor it with ^ and $"
                    .to_string()
            ),
            "{lines:?}"
        );
        assert!(
            lines.contains(
                &"server: name \"alice\" is both a password user and a key identity; \
                  they are separate"
                    .to_string()
            ),
            "{lines:?}"
        );
        assert_eq!(lines.len(), 4, "one warning each: {lines:?}");
    }

    #[test]
    fn a_failed_reload_keeps_the_old_index_and_a_good_one_notifies() {
        let file = File::new("reload", &two_identities());
        let ids = file.load();
        let mut changed = ids.subscribe();
        file.rewrite("{");
        assert!(ids.reload().is_err());
        assert_eq!(ids.owner(&alice().fingerprint).as_deref(), Some("alice"));
        assert!(!changed.has_changed().unwrap(), "a failed reload notified");
        file.rewrite(&serde_json::json!({"ci": {"keys": [ci().line]}}).to_string());
        ids.reload().unwrap();
        assert!(changed.has_changed().unwrap(), "a reload did not notify");
        changed.mark_unchanged();
        assert_eq!(ids.owner(&alice().fingerprint), None);
        assert!(
            !ids.get("ci").unwrap().has_access("x:1"),
            "remotes now absent"
        );
    }

    /// The file is watched like the authfile: a change is reloaded once it settles. On a paused
    /// clock the debounce ticks pass at once.
    #[tokio::test(start_paused = true)]
    async fn the_watcher_reloads_a_changed_file() {
        let file = File::new("watch", &two_identities());
        let ids = file.load();
        let watcher = tokio::spawn(ids.clone().watch());
        file.rewrite(&serde_json::json!({"bob": {"keys": [alice().line]}}).to_string());
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        watcher.abort();
        assert_eq!(ids.owner(&alice().fingerprint).as_deref(), Some("bob"));
    }

    /// Decision 0016 §6 (crs-37p1): an extension's sections ride the same load, reload and
    /// watcher as the identities, and a reload that fails changes nothing.
    #[cfg(feature = "ext")]
    mod ext_sections {
        use super::*;
        use chisel_core::ext::{
            AuthMethod, Capability, Error, ExtPolicy, Extension, PolicyView, Principal, Section,
            SectionSpec, SessionCtx, SessionFacts,
        };
        use serde_json::{Value, json};

        /// The section `fleet-x` holds: its `pool`, which must not start with `!`.
        #[derive(Debug, PartialEq)]
        struct Pool(String);

        #[derive(Default)]
        struct Fleet {
            changed: Mutex<Vec<u64>>,
        }

        impl Extension for Fleet {
            fn capability(&self) -> Capability {
                Capability::new("fleet-x", &[1])
            }
            fn init(&self, _: &Value) -> Result<(), Error> {
                Ok(())
            }
            fn sections(&self) -> Vec<SectionSpec> {
                vec![SectionSpec::new(&["fleet-x"])]
            }
            fn parse_section(
                &self,
                owner: &str,
                _: &SectionSpec,
                raw: &Value,
            ) -> Result<Section, String> {
                match raw["pool"].as_str() {
                    Some(p) if !p.starts_with('!') => Ok(Section::new(Pool(p.to_owned()))),
                    _ => Err(format!("{owner} has no usable pool")),
                }
            }
            fn parse_global(&self, raw: &Value) -> Result<Section, String> {
                match raw["pool"].as_str() {
                    Some(p) if !p.starts_with('!') => Ok(Section::new(Pool(p.to_owned()))),
                    _ => Err("no usable pool".into()),
                }
            }
            fn policy_changed(&self, view: &PolicyView) {
                self.changed.lock().unwrap().push(view.generation());
            }
        }

        /// An extension that takes no global section: `parse_global` is the default.
        struct Quiet;

        impl Extension for Quiet {
            fn capability(&self) -> Capability {
                Capability::new("quiet", &[1])
            }
            fn init(&self, _: &Value) -> Result<(), Error> {
                Ok(())
            }
        }

        fn fleet_file(tag: &str, pool: &str) -> File {
            File::new(
                tag,
                &json!({"alice": {"keys": [alice().line], "fleet-x": {"pool": pool}}}),
            )
        }

        fn open(
            file: &File,
            fleet: &Arc<Fleet>,
            enabled: bool,
            log: Logger,
        ) -> Result<(Arc<Identities>, ExtPolicy), String> {
            let registered: Vec<Arc<dyn Extension>> = vec![fleet.clone()];
            let on = if enabled {
                registered.clone()
            } else {
                Vec::new()
            };
            let policy = ExtPolicy::new(&registered, &on);
            let ids = Identities::load_ext(
                file.path(),
                Arc::default(),
                log,
                None,
                None,
                policy.clone(),
                None,
            )?;
            Ok((Arc::new(ids), policy))
        }

        fn ctx(policy: &ExtPolicy, auth: AuthMethod) -> SessionCtx {
            let principal =
                Principal::new("alice", alice().fingerprint.clone(), "ssh-ed25519", auth);
            SessionCtx::new(1, Some(principal), SessionFacts::new(None, 1))
                .with_policy(policy.store().handle("fleet-x"))
        }

        #[test]
        fn the_sections_are_published_by_the_load_and_by_every_reload() {
            let file = fleet_file("ext-reload", "a");
            let fleet = Arc::new(Fleet::default());
            let (ids, policy) = open(&file, &fleet, true, crate::log::stderr()).unwrap();
            let ctx = ctx(&policy, AuthMethod::Key);
            assert_eq!(ctx.section::<Pool>().unwrap().0, "a");
            assert_eq!(ctx.generation(), 1);
            file.rewrite(
                &json!({"alice": {"keys": [alice().line], "fleet-x": {"pool": "b"}}}).to_string(),
            );
            ids.reload().unwrap();
            assert_eq!(ctx.section::<Pool>().unwrap().0, "b");
            assert_eq!(ctx.generation(), 2);
            assert_eq!(*fleet.changed.lock().unwrap(), [1, 2]);
        }

        #[test]
        fn a_reload_the_extension_refuses_keeps_the_identities_and_the_sections() {
            let file = fleet_file("ext-refused", "a");
            let fleet = Arc::new(Fleet::default());
            let (ids, policy) = open(&file, &fleet, true, crate::log::stderr()).unwrap();
            // The file would also drop alice's key for ci's, but the extension refuses it.
            file.rewrite(
                &json!({"ci": {"keys": [ci().line], "fleet-x": {"pool": "!x"}}}).to_string(),
            );
            let err = ids.reload().unwrap_err();
            assert_eq!(
                err,
                "Invalid identities file: identity \"ci\": extension \"fleet-x\": section \
                 \"fleet-x\": ci has no usable pool"
            );
            assert_eq!(ids.owner(&alice().fingerprint).as_deref(), Some("alice"));
            assert_eq!(ids.owner(&ci().fingerprint), None);
            let ctx = ctx(&policy, AuthMethod::Key);
            assert_eq!(ctx.section::<Pool>().unwrap().0, "a");
            assert_eq!(ctx.generation(), 1);
        }

        #[test]
        fn a_section_of_an_extension_that_is_not_enabled_refuses_the_start() {
            let file = fleet_file("ext-off", "a");
            let err = open(
                &file,
                &Arc::new(Fleet::default()),
                false,
                crate::log::stderr(),
            )
            .expect_err("refused");
            assert_eq!(
                err,
                "Invalid identities file: identity \"alice\": section \"fleet-x\" belongs to \
                 extension \"fleet-x\", which is not enabled"
            );
        }

        /// crs-h5u7 (0016 §7): `ctx.policy()` decides against the global policy file as it was
        /// last loaded.
        #[test]
        fn the_evaluator_follows_the_global_policy_file() {
            use chisel_core::ext::policy::{Consumer, Denial, Flow, Proto, parse_lists};
            let file = fleet_file("ext-global", "a");
            let global = File::policy("ext-global-policy", "{}");
            let policy = ExtPolicy::new(
                &[Arc::new(Fleet::default()) as _],
                &[Arc::new(Fleet::default()) as _],
            );
            let ids = Identities::load_ext(
                file.path(),
                Arc::default(),
                crate::log::stderr(),
                None,
                Some(global.path()),
                policy.clone(),
                None,
            )
            .unwrap();
            let ctx = ctx(&policy, AuthMethod::Key);
            let grant = parse_lists(r#"{"allow":["*"]}"#).unwrap();
            let flow = Flow::new(
                Consumer::Identity {
                    name: "alice",
                    address: None,
                },
                "10.8.0.1:80".parse().unwrap(),
                Proto::Tcp,
            );
            assert_eq!(ctx.policy().evaluate(&grant, &flow), Ok(()));
            global.rewrite(r#"{"deny":["@any -> 10.8.0.0/16"]}"#);
            ids.reload().unwrap();
            assert_eq!(
                ctx.policy().evaluate(&grant, &flow),
                Err(Denial::Deny {
                    global: true,
                    index: 0
                })
            );
        }

        #[test]
        fn a_password_session_has_no_section_even_under_a_key_identitys_name() {
            let file = fleet_file("ext-password", "a");
            let (_ids, policy) = open(&file, &Arc::default(), true, crate::log::stderr()).unwrap();
            assert!(
                ctx(&policy, AuthMethod::Password)
                    .section::<Pool>()
                    .is_none()
            );
        }

        /// What a session's extension is handed reads the live sections (§6): the host gives
        /// every context the store the identities publish into.
        #[test]
        fn a_sessions_extension_context_reads_what_the_identities_publish() {
            let file = fleet_file("ext-host", "a");
            let fleet = Arc::new(Fleet::default());
            let (ids, policy) = open(&file, &fleet, true, crate::log::stderr()).unwrap();
            let enabled: Vec<Arc<dyn Extension>> = vec![fleet];
            let (timeout, grace) = (
                std::time::Duration::from_secs(30),
                std::time::Duration::ZERO,
            );
            let host =
                chisel_core::ext::Host::new(&enabled, timeout, 8, grace, crate::log::stderr())
                    .with_policy(policy.store());
            let who = chisel_core::ext::Who {
                role: chisel_core::ext::Role::Acceptor,
                id: 7,
                principal: Some(Principal::new(
                    "alice",
                    alice().fingerprint.clone(),
                    "ssh-ed25519",
                    AuthMethod::Key,
                )),
                peer: None,
                post_quantum: false,
            };
            let ctx = host.context(&who, "fleet-x", 1);
            assert_eq!(ctx.section::<Pool>().unwrap().0, "a");
            file.rewrite(
                &json!({"alice": {"keys": [alice().line], "fleet-x": {"pool": "b"}}}).to_string(),
            );
            ids.reload().unwrap();
            assert_eq!(
                ctx.section::<Pool>().unwrap().0,
                "b",
                "the same context, live"
            );
        }

        /// Identities with the global policy file `global` and the extensions `registered`,
        /// of which `enabled` run.
        fn open_global(
            file: &File,
            global: &File,
            registered: &[Arc<dyn Extension>],
            enabled: &[Arc<dyn Extension>],
        ) -> Result<(Arc<Identities>, ExtPolicy), String> {
            open_global_admin(file, global, registered, enabled, None)
        }

        /// [`open_global`] for a node with a fleet admin (`admin`), whose config is pushable.
        fn open_global_admin(
            file: &File,
            global: &File,
            registered: &[Arc<dyn Extension>],
            enabled: &[Arc<dyn Extension>],
            admin: Option<AdminLoad>,
        ) -> Result<(Arc<Identities>, ExtPolicy), String> {
            let policy = ExtPolicy::new(registered, enabled);
            let ids = Identities::load_ext(
                file.path(),
                Arc::default(),
                crate::log::stderr(),
                None,
                Some(global.path()),
                policy.clone(),
                admin,
            )?;
            Ok((Arc::new(ids), policy))
        }

        fn global_with(pool: &str) -> String {
            json!({"deny": [], "ext": {"fleet-x": {"pool": pool}}}).to_string()
        }

        /// crs-cbd2 (0016 §12, T-API-14): the `ext` object is the node's own. The fleet
        /// admin's pushable view of the policy file leaves it out, and one in a pushed policy
        /// is not taken: neither the check nor the reload reads it.
        #[test]
        fn the_global_ext_object_is_neither_pushable_nor_taken_from_a_push() {
            let file = fleet_file("ext-gpush", "a");
            let global = File::policy("ext-gpush-policy", &global_with("g1"));
            let fleet = Arc::new(Fleet::default());
            let on: Vec<Arc<dyn Extension>> = vec![fleet.clone()];
            let admin = AdminLoad {
                max_days: 30,
                joined: None,
            };
            let (ids, policy) = open_global_admin(&file, &global, &on, &on, Some(admin)).unwrap();
            let pushable = ids.pushable();
            assert_eq!(
                pushable.config["policy"],
                json!({"deny": []}),
                "no ext in it"
            );
            let pushed: Map<String, Value> = serde_json::from_value(json!({
                "policy": {"deny": [], "ext": {"fleet-x": {"pool": "!refused"}}}
            }))
            .unwrap();
            ids.check_pushed(&pushed)
                .expect("the pushed ext is not read");
            ids.set_fleet(pushed).expect("the pushed ext is not read");
            let ctx = ctx(&policy, AuthMethod::Key);
            assert_eq!(ctx.policy().global_section::<Pool>().unwrap().0, "g1");
        }

        /// crs-cbd2 (0016 §6): the global policy file's `ext` object holds each extension's
        /// global section, parsed by the extension and published with the lists of the same
        /// load, so a reload moves it and `policy_changed` sees it.
        #[test]
        fn the_global_ext_object_is_published_with_the_lists_and_reloaded() {
            let file = fleet_file("ext-gx", "a");
            let global = File::policy("ext-gx-policy", &global_with("g1"));
            let fleet = Arc::new(Fleet::default());
            let on: Vec<Arc<dyn Extension>> = vec![fleet.clone()];
            let (ids, policy) = open_global(&file, &global, &on, &on).unwrap();
            let ctx = ctx(&policy, AuthMethod::Key);
            assert_eq!(ctx.policy().global_section::<Pool>().unwrap().0, "g1");
            global.rewrite(&global_with("g2"));
            ids.reload().unwrap();
            assert_eq!(ctx.policy().global_section::<Pool>().unwrap().0, "g2");
            assert_eq!(*fleet.changed.lock().unwrap(), [1, 2]);
            let other = SessionCtx::new(1, None, SessionFacts::new(None, 1))
                .with_policy(policy.store().handle("quiet"))
                .policy();
            assert!(other.global_section::<Pool>().is_none(), "only its own");
        }

        /// A bad `ext` object fails the load like any bad policy file: the last good one stays.
        /// Keys are checked and shown escaped, and each value is bounded.
        #[test]
        fn a_bad_global_ext_object_fails_the_reload_and_keeps_the_last_good_one() {
            let file = fleet_file("ext-gx-bad", "a");
            let global = File::policy("ext-gx-bad-policy", &global_with("g1"));
            let on: Vec<Arc<dyn Extension>> = vec![Arc::new(Fleet::default()), Arc::new(Quiet)];
            let (ids, policy) = open_global(&file, &global, &on, &on).unwrap();
            let big = "x".repeat(70_000);
            let escaped = format!("{:?}", "Bad\u{1b}");
            // A long key is shown cut to 64 characters, so it cannot flood the log.
            let long = format!("Bad{}", "y".repeat(300));
            let cut = format!("{:?}", format!("Bad{}…", "y".repeat(60)));
            for (body, want) in [
                (
                    r#"{"ext": [1]}"#.to_owned(),
                    "ext must be an object keyed by extension name".to_owned(),
                ),
                (
                    r#"{"ext": {"nope": {}}}"#.to_owned(),
                    "ext \"nope\" belongs to no registered extension".to_owned(),
                ),
                (
                    r#"{"ext": {"Bad\u001b": {}}}"#.to_owned(),
                    format!("ext {escaped} is not an extension name"),
                ),
                (
                    json!({"ext": {long.clone(): {}}}).to_string(),
                    format!("ext {cut} is not an extension name"),
                ),
                (
                    global_with("!x"),
                    "ext \"fleet-x\": no usable pool".to_owned(),
                ),
                (
                    global_with(&big),
                    "ext \"fleet-x\" is larger than 65536 bytes".to_owned(),
                ),
                (
                    r#"{"ext": {"quiet": {}}}"#.to_owned(),
                    "ext \"quiet\": the extension takes no global section".to_owned(),
                ),
                (
                    r#"{"ext": {}, "permit": []}"#.to_owned(),
                    "unknown field `permit`".to_owned(),
                ),
            ] {
                global.rewrite(&body);
                let err = ids.reload().unwrap_err();
                assert!(
                    err.starts_with("Invalid policy file: ") && err.contains(&want),
                    "{body:.80}: {err}"
                );
                let ctx = ctx(&policy, AuthMethod::Key);
                assert_eq!(ctx.policy().global_section::<Pool>().unwrap().0, "g1");
                assert_eq!(ctx.generation(), 1);
            }
        }

        /// An `ext` entry of an extension that is registered but not enabled refuses the start,
        /// as a section of one does (0016 §6.2): a grant is never silently ignored.
        #[test]
        fn a_global_section_of_an_extension_that_is_not_enabled_refuses_the_start() {
            let file = File::new("ext-gx-off", &json!({"alice": {"keys": [alice().line]}}));
            let global = File::policy("ext-gx-off-policy", &global_with("g1"));
            let registered: Vec<Arc<dyn Extension>> = vec![Arc::new(Fleet::default())];
            let err = open_global(&file, &global, &registered, &[]).expect_err("refused");
            assert_eq!(
                err,
                "Invalid policy file: ext \"fleet-x\" belongs to extension \"fleet-x\", which \
                 is not enabled"
            );
        }

        /// The watcher reloads the file like any change; a refused one is logged with the
        /// extension's name and changes nothing.
        #[tokio::test(start_paused = true)]
        async fn the_watcher_logs_a_refused_section_and_keeps_the_last_good_one() {
            let file = fleet_file("ext-watch", "a");
            let (log, lines) = captured();
            let (ids, policy) = open(&file, &Arc::default(), true, log).unwrap();
            let watcher = tokio::spawn(ids.clone().watch());
            file.rewrite(
                &json!({"alice": {"keys": [alice().line], "fleet-x": {"pool": "!unusable"}}})
                    .to_string(),
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            watcher.abort();
            assert_eq!(
                ctx(&policy, AuthMethod::Key).section::<Pool>().unwrap().0,
                "a"
            );
            let lines = lines.lock().unwrap();
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("Failed to reload the identities file")
                        && l.contains("extension \"fleet-x\"")),
                "{lines:?}"
            );
        }
    }
}
