//! The scoped data layer (decision 0023 §3): the only module that may issue SQL, checked by
//! `tests/sql_only_in_the_data_layer.rs`.
//!
//! Every table but the list of tenants has a non-null tenant column, and every function that
//! reads or writes a tenant's records takes a [`TenantScope`]. A scope is produced only here:
//! from a live session ([`Storage::session`]), so a request can only ever reach its own tenant.
//! An id of another tenant is "not found", never "forbidden", which would confirm it exists.
//!
//! The service talks to a [`Storage`]; [`Sqlite`] is the MVP's (0023 §2.3), and PostgreSQL is a
//! later implementation (C10).

mod sqlite;
#[cfg(test)]
pub(crate) mod testing;

pub use sqlite::Sqlite;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::{CaId, FleetId, OperatorId, SessionId, TenantId};
use crate::roles::Role;

/// The tenant a request is confined to. Only the data layer makes one, from a live session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantScope {
    tenant: TenantId,
}

impl TenantScope {
    fn new(tenant: TenantId) -> TenantScope {
        TenantScope { tenant }
    }

    /// The tenant.
    pub fn tenant(&self) -> TenantId {
        self.tenant
    }
}

/// Why the data layer refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// No such record in this scope (also: a record of another tenant).
    NotFound,
    /// The change would break a rule: a duplicate name, or a tenant with no owner.
    Conflict(&'static str),
    /// A value the layer will not store, such as a public key that does not parse.
    Invalid(String),
    /// The database failed.
    Storage(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => f.write_str("not found"),
            Error::Conflict(why) => f.write_str(why),
            Error::Invalid(why) => f.write_str(why),
            Error::Storage(why) => write!(f, "storage: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The data layer's result.
pub type Result<T> = std::result::Result<T, Error>;

/// An operator to add.
#[derive(Clone, Debug)]
pub struct NewOperator {
    /// Unique in the tenant.
    pub name: String,
    pub role: Role,
    /// OpenSSH public keys (`ssh-ed25519 AAAA… comment`); may be empty when the operator signs
    /// in by certificate.
    pub keys: Vec<String>,
}

/// An operator and their membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Operator {
    pub id: OperatorId,
    pub name: String,
    pub role: Role,
    /// Their registered public keys, in OpenSSH form without comments.
    pub keys: Vec<String>,
}

/// A certificate authority a tenant owner registered (0023 §4 item 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ca {
    pub id: CaId,
    /// The CA's public key, in OpenSSH form.
    pub public_key: String,
    /// Its SHA-256 fingerprint (`SHA256:…`).
    pub fingerprint: String,
}

/// A fleet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Fleet {
    pub id: FleetId,
    pub name: String,
    pub created: u64,
}

/// How a session was made, and so how it is presented: a CLI's bearer token or a browser's
/// cookie, never the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionKind {
    Cli,
    Browser,
}

/// A session to record. Only its token's hash is stored.
#[derive(Clone, Copy, Debug)]
pub struct NewSession<'a> {
    pub kind: SessionKind,
    pub token_hash: &'a str,
    pub lifetime: Lifetime,
    /// When its operator last proved their key: now for a sign-in, the approving session's for
    /// a browser a CLI approved (step-up, 0023 §4 item 5).
    pub auth_time: u64,
    /// The certificate it is opened with; `None` for a registered key.
    pub certified: Option<&'a Certified>,
}

/// When a new session ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime {
    /// Unix seconds after which it is over, however active.
    pub expires: u64,
    /// Seconds without a request after which it is over; `None` for no idle limit.
    pub idle: Option<u64>,
}

/// A live session, as [`Storage::session`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub kind: SessionKind,
    pub operator: Operator,
    pub created: u64,
    /// When its operator last proved their key: sign-in, or a CLI approval (step-up, 0023 §4).
    pub auth_time: u64,
    /// The certificate it was opened with; `None` for a registered key.
    pub certified: Option<Certified>,
}

/// The certificate behind a session: revoking its key id or removing its CA ends the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certified {
    /// The certificate's key id.
    pub key_id: String,
    /// The SHA-256 fingerprint of the CA that signed it, as [`Ca::fingerprint`] writes it.
    pub ca: String,
}

/// What sign-in needs to know about one operator of one tenant, before any session exists.
/// Only the data layer makes one ([`Storage::login_record`]), so a session can only be made in
/// the tenant the record came from.
#[derive(Clone, Debug)]
pub struct LoginRecord {
    tenant: TenantId,
    operator: Operator,
    cas: Vec<String>,
    revoked_key_ids: Vec<String>,
}

impl LoginRecord {
    /// The operator.
    pub fn operator(&self) -> &Operator {
        &self.operator
    }

    /// The tenant's CA public keys, in OpenSSH form.
    pub fn cas(&self) -> &[String] {
        &self.cas
    }

    /// The certificate key ids the tenant revoked.
    pub fn revoked_key_ids(&self) -> &[String] {
        &self.revoked_key_ids
    }
}

/// One state change, for the audit (0023 §9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Who: the operator and the key or certificate that signed them in.
    pub actor: String,
    /// What, such as `sign-in` or `member.add`.
    pub action: String,
    /// The object ids.
    pub object: String,
    /// From where: address and client.
    pub source: String,
    /// `ok`, or the refusal.
    pub result: String,
}

/// An audit row: the event, when, and its place in the tenant's chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRow {
    /// 1 for a tenant's first row, and one more for each row after it.
    pub seq: u64,
    pub at: u64,
    #[serde(flatten)]
    pub event: AuditEvent,
    /// The hash of the tenant's previous row (64 zeros for the first).
    pub prev_hash: String,
    /// The SHA-256 of this row with `prev_hash` (see [`crate::audit`]).
    pub hash: String,
}

/// A tenant, as its export names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRecord {
    pub id: TenantId,
    pub name: String,
    pub created: u64,
}

/// A revoked certificate key id, and when it was revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedKeyId {
    pub key_id: String,
    pub created: u64,
}

/// What a tenant export holds but its audit, read at one moment, and how long the audit was
/// then: the export takes the audit up to `audit_seq`, page by page ([`Storage::audit_page`]).
/// Sessions and their token hashes are not in it: a backup holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub tenant: TenantRecord,
    pub members: Vec<Operator>,
    pub cas: Vec<Ca>,
    pub revoked_key_ids: Vec<RevokedKeyId>,
    pub fleets: Vec<Fleet>,
    pub audit_seq: u64,
}

/// Where the service keeps its own records (0023 §2.3, §5).
pub trait Storage: Send + Sync {
    // Unscoped: the list of tenants, bootstrap and sign-in, before any session exists.

    /// How many tenants there are (bootstrap prints a set-up token while there are none).
    fn tenant_count(&self) -> Result<u64>;

    /// Creates a tenant, its first owner and, if given, the CA that certifies its operators,
    /// and audits it: bootstrap, in one transaction (0023 §3).
    fn create_tenant(
        &self,
        name: &str,
        owner: NewOperator,
        ca: Option<&str>,
        now: u64,
        event: AuditEvent,
    ) -> Result<(TenantId, OperatorId)>;

    /// What sign-in needs to check `operator` of `tenant`; `None` when either does not exist.
    fn login_record(&self, tenant: &str, operator: &str) -> Result<Option<LoginRecord>>;

    /// Records a session for the record's operator and audits it.
    fn create_session(
        &self,
        record: &LoginRecord,
        session: NewSession<'_>,
        now: u64,
        event: AuditEvent,
    ) -> Result<SessionId>;

    /// Audits a refused sign-in in the record's tenant.
    fn audit_refusal(&self, record: &LoginRecord, event: AuditEvent, now: u64) -> Result<()>;

    /// The live session whose token hashes to `token_hash`, and its scope; marks it used.
    /// `None` when there is none, or it is revoked, past its end or idle too long.
    fn session(&self, token_hash: &str, now: u64) -> Result<Option<(TenantScope, Session)>>;

    /// The tenant a fleet belongs to, for routing the service's own events to that tenant's
    /// sockets. Never a caller's lookup: it makes no scope.
    fn fleet_tenant(&self, fleet: FleetId) -> Result<Option<TenantId>>;

    /// Whether the session whose token hashes to `token_hash` is still live, without marking it
    /// used: how an open event socket learns that its session ended.
    fn session_live(&self, token_hash: &str, now: u64) -> Result<bool>;

    // Scoped: everything else.

    /// The tenant's name.
    fn tenant_name(&self, scope: TenantScope) -> Result<String>;

    /// Records a session for `operator` of the scope's tenant (a browser approved by a CLI).
    fn create_scoped_session(
        &self,
        scope: TenantScope,
        operator: OperatorId,
        session: NewSession<'_>,
        now: u64,
    ) -> Result<SessionId>;

    /// Sets when the session's operator last proved their key (step-up).
    fn set_auth_time(&self, scope: TenantScope, session: SessionId, now: u64) -> Result<()>;

    /// Ends one session.
    fn revoke_session(&self, scope: TenantScope, session: SessionId) -> Result<()>;

    /// Ends every session of `operator`.
    fn revoke_sessions_of(&self, scope: TenantScope, operator: OperatorId) -> Result<()>;

    /// One operator.
    fn operator(&self, scope: TenantScope, id: OperatorId) -> Result<Operator>;

    /// Every operator, by name.
    fn members(&self, scope: TenantScope) -> Result<Vec<Operator>>;

    /// Adds an operator.
    fn add_member(&self, scope: TenantScope, operator: NewOperator, now: u64)
    -> Result<OperatorId>;

    /// Changes an operator's role; refuses to leave the tenant with no owner.
    fn set_role(&self, scope: TenantScope, id: OperatorId, role: Role) -> Result<()>;

    /// Removes an operator and their sessions; refuses to remove the last owner.
    fn remove_member(&self, scope: TenantScope, id: OperatorId) -> Result<()>;

    /// Registers a CA whose user certificates sign operators in.
    fn add_ca(&self, scope: TenantScope, public_key: &str, now: u64) -> Result<CaId>;

    /// The tenant's CAs.
    fn cas(&self, scope: TenantScope) -> Result<Vec<Ca>>;

    /// Removes a CA.
    fn remove_ca(&self, scope: TenantScope, id: CaId) -> Result<()>;

    /// Revokes a certificate key id.
    fn revoke_key_id(&self, scope: TenantScope, key_id: &str, now: u64) -> Result<()>;

    /// The revoked certificate key ids.
    fn revoked_key_ids(&self, scope: TenantScope) -> Result<Vec<String>>;

    /// Creates a fleet.
    fn create_fleet(&self, scope: TenantScope, name: &str, now: u64) -> Result<FleetId>;

    /// One fleet.
    fn fleet(&self, scope: TenantScope, id: FleetId) -> Result<Fleet>;

    /// Every fleet, by name.
    fn fleets(&self, scope: TenantScope) -> Result<Vec<Fleet>>;

    /// Appends to the tenant's audit chain.
    fn audit(&self, scope: TenantScope, event: AuditEvent, now: u64) -> Result<()>;

    /// The tenant's audit, oldest first.
    fn audit_log(&self, scope: TenantScope) -> Result<Vec<AuditRow>>;

    /// The tenant's records for an export, read at one moment ([`Snapshot`]).
    fn export_snapshot(&self, scope: TenantScope) -> Result<Snapshot>;

    /// At most `limit` of the tenant's audit rows after `after` and up to `through`, oldest first:
    /// an export reads the chain a page at a time, so it never holds the database for long.
    fn audit_page(
        &self,
        scope: TenantScope,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditRow>>;
}
