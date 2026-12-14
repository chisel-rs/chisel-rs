//! The MVP's storage: one SQLite file (decision 0023 §2.3). SQLite holds only the service's own
//! index and state; models, bundles and releases stay blobs in their own forms (C2, C3).

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, ErrorCode, OptionalExtension, Transaction, params};
use ssh_key::{HashAlg, PublicKey};

use super::{
    AuditEvent, AuditRow, Ca, Certified, Error, Fleet, LoginRecord, NewOperator, NewSession,
    Operator, Result, RevokedKeyId, Session, SessionKind, Snapshot, Storage, TenantRecord,
    TenantScope,
};
use crate::audit;
use crate::ids::{CaId, FleetId, OperatorId, SessionId, TenantId};
use crate::roles::Role;

/// The schema, by version: `PRAGMA user_version` says how many of these a database has had. A
/// migration runs in one transaction, so a failed one leaves the old schema (0023 §8.2).
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL
);
CREATE TABLE operators (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);
CREATE TABLE operator_keys (
    tenant_id TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    PRIMARY KEY (tenant_id, operator_id, fingerprint),
    FOREIGN KEY (tenant_id, operator_id) REFERENCES operators(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE cas (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, fingerprint)
);
CREATE TABLE revoked_key_ids (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    key_id TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, key_id)
);
CREATE TABLE sessions (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    auth_time INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    idle INTEGER,
    cert_key_id TEXT,
    cert_ca TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, operator_id) REFERENCES operators(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE fleets (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, name)
);
CREATE TABLE audit (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    seq INTEGER NOT NULL,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object TEXT NOT NULL,
    source TEXT NOT NULL,
    result TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
"#];

/// A SQLite database.
pub struct Sqlite {
    conn: Mutex<Connection>,
}

fn storage(e: rusqlite::Error) -> Error {
    Error::Storage(e.to_string())
}

/// A unique constraint is a conflict; anything else is the database failing.
fn unique(why: &'static str) -> impl Fn(rusqlite::Error) -> Error {
    move |e| match &e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == ErrorCode::ConstraintViolation => {
            Error::Conflict(why)
        }
        _ => storage(e),
    }
}

/// A public key in OpenSSH form without its comment, and its SHA-256 fingerprint.
fn normalise_key(text: &str) -> Result<(String, String)> {
    let key = PublicKey::from_openssh(text.trim())
        .map_err(|e| Error::Invalid(format!("not an OpenSSH public key: {e}")))?;
    let bare = PublicKey::new(key.key_data().clone(), "");
    let openssh = bare
        .to_openssh()
        .map_err(|e| Error::Invalid(e.to_string()))?;
    Ok((openssh, bare.fingerprint(HashAlg::Sha256).to_string()))
}

fn id_of<T>(text: String, parse: fn(&str) -> Option<T>) -> rusqlite::Result<T> {
    parse(&text)
        .ok_or_else(|| rusqlite::Error::InvalidColumnType(0, text, rusqlite::types::Type::Text))
}

fn role_of(text: String) -> rusqlite::Result<Role> {
    Role::parse(&text)
        .ok_or_else(|| rusqlite::Error::InvalidColumnType(0, text, rusqlite::types::Type::Text))
}

fn kind_name(kind: SessionKind) -> &'static str {
    match kind {
        SessionKind::Cli => "cli",
        SessionKind::Browser => "browser",
    }
}

/// Every row `sql` finds, each read by `row`.
fn all<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let rows = stmt.query_map(params, row).map_err(storage)?;
    rows.collect::<rusqlite::Result<_>>().map_err(storage)
}

/// Runs a change that must touch a row in the scope: touching none is "not found".
fn change_one(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<()> {
    match conn.execute(sql, params).map_err(storage)? {
        0 => Err(Error::NotFound),
        _ => Ok(()),
    }
}

/// The operator `id` of `tenant`, with their keys.
fn load_operator(conn: &Connection, tenant: TenantId, id: OperatorId) -> Result<Operator> {
    let (name, role) = conn
        .query_row(
            "SELECT name, role FROM operators WHERE tenant_id = ?1 AND id = ?2",
            params![tenant.to_string(), id.to_string()],
            |r| Ok((r.get::<_, String>(0)?, role_of(r.get(1)?)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let keys = all(
        conn,
        "SELECT public_key FROM operator_keys WHERE tenant_id = ?1 AND operator_id = ?2 \
         ORDER BY public_key",
        params![tenant.to_string(), id.to_string()],
        |r| r.get(0),
    )?;
    Ok(Operator {
        id,
        name,
        role,
        keys,
    })
}

fn insert_operator(
    tx: &Transaction<'_>,
    tenant: TenantId,
    op: &NewOperator,
    now: u64,
) -> Result<OperatorId> {
    let keys = op
        .keys
        .iter()
        .map(|k| normalise_key(k))
        .collect::<Result<Vec<_>>>()?;
    let id = OperatorId::random();
    tx.execute(
        "INSERT INTO operators (tenant_id, id, name, role, created) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            tenant.to_string(),
            id.to_string(),
            op.name,
            op.role.as_str(),
            now
        ],
    )
    .map_err(unique("name taken"))?;
    for (openssh, fingerprint) in keys {
        tx.execute(
            "INSERT OR IGNORE INTO operator_keys (tenant_id, operator_id, public_key, fingerprint) \
             VALUES (?1, ?2, ?3, ?4)",
            params![tenant.to_string(), id.to_string(), openssh, fingerprint],
        )
        .map_err(storage)?;
    }
    Ok(id)
}

fn insert_session(
    conn: &Connection,
    tenant: TenantId,
    operator: OperatorId,
    session: NewSession<'_>,
    now: u64,
) -> Result<SessionId> {
    let NewSession {
        kind,
        token_hash,
        lifetime,
        auth_time,
        certified,
    } = session;
    let id = SessionId::random();
    conn.execute(
        "INSERT INTO sessions (tenant_id, id, operator_id, kind, token_hash, created, last_seen, \
         auth_time, expires, idle, cert_key_id, cert_ca) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            tenant.to_string(),
            id.to_string(),
            operator.to_string(),
            kind_name(kind),
            token_hash,
            now,
            auth_time,
            lifetime.expires,
            lifetime.idle,
            certified.map(|c| &c.key_id),
            certified.map(|c| &c.ca),
        ],
    )
    .map_err(unique("token taken"))?;
    Ok(id)
}

/// Appends `event` to `tenant`'s chain.
fn append_audit(conn: &Connection, tenant: TenantId, event: &AuditEvent, now: u64) -> Result<()> {
    let last: Option<(u64, String)> = conn
        .query_row(
            "SELECT seq, hash FROM audit WHERE tenant_id = ?1 ORDER BY seq DESC LIMIT 1",
            params![tenant.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    let (seq, prev) = last.map_or((1, audit::GENESIS.to_string()), |(s, h)| (s + 1, h));
    let hash = audit::row_hash(&prev, seq, now, event);
    conn.execute(
        "INSERT INTO audit (tenant_id, seq, at, actor, action, object, source, result, prev_hash, \
         hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            tenant.to_string(),
            seq,
            now,
            event.actor,
            event.action,
            event.object,
            event.source,
            event.result,
            prev,
            hash,
        ],
    )
    .map_err(storage)?;
    Ok(())
}

fn insert_ca(conn: &Connection, tenant: TenantId, public_key: &str, now: u64) -> Result<CaId> {
    let (openssh, fingerprint) = normalise_key(public_key)?;
    let id = CaId::random();
    conn.execute(
        "INSERT INTO cas (tenant_id, id, public_key, fingerprint, created) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![tenant.to_string(), id.to_string(), openssh, fingerprint, now],
    )
    .map_err(unique("CA already registered"))?;
    Ok(id)
}

fn owner_count(conn: &Connection, tenant: TenantId) -> Result<u64> {
    conn.query_row(
        "SELECT COUNT(*) FROM operators WHERE tenant_id = ?1 AND role = ?2",
        params![tenant.to_string(), Role::TenantOwner.as_str()],
        |r| r.get(0),
    )
    .map_err(storage)
}

/// Refuses a change that takes `id`'s ownership away when they are the last owner.
fn keep_an_owner(conn: &Connection, tenant: TenantId, id: OperatorId) -> Result<()> {
    let op = load_operator(conn, tenant, id)?;
    if op.role == Role::TenantOwner && owner_count(conn, tenant)? <= 1 {
        return Err(Error::Conflict("a tenant needs an owner"));
    }
    Ok(())
}

impl Sqlite {
    /// Opens (creating if need be) the database at `path`, or an in-memory one for `None`, and
    /// brings its schema up to date.
    pub fn open(path: Option<&Path>) -> Result<Sqlite> {
        let mut conn = match path {
            Some(p) => Connection::open(p),
            None => Connection::open_in_memory(),
        }
        .map_err(storage)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(storage)?;
        let version: usize = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(storage)?;
        for (n, migration) in MIGRATIONS.iter().enumerate().skip(version) {
            let tx = conn.transaction().map_err(storage)?;
            tx.execute_batch(migration).map_err(storage)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", n + 1))
                .map_err(storage)?;
            tx.commit().map_err(storage)?;
        }
        Ok(Sqlite {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves no half-written transaction behind.
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Storage for Sqlite {
    fn tenant_count(&self) -> Result<u64> {
        self.conn()
            .query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))
            .map_err(storage)
    }

    fn create_tenant(
        &self,
        name: &str,
        owner: NewOperator,
        ca: Option<&str>,
        now: u64,
        event: AuditEvent,
    ) -> Result<(TenantId, OperatorId)> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        let tenant = TenantId::random();
        tx.execute(
            "INSERT INTO tenants (id, name, created) VALUES (?1, ?2, ?3)",
            params![tenant.to_string(), name, now],
        )
        .map_err(unique("name taken"))?;
        let owner = insert_operator(&tx, tenant, &owner, now)?;
        if let Some(ca) = ca {
            insert_ca(&tx, tenant, ca, now)?;
        }
        append_audit(&tx, tenant, &event, now)?;
        tx.commit().map_err(storage)?;
        Ok((tenant, owner))
    }

    fn login_record(&self, tenant: &str, operator: &str) -> Result<Option<LoginRecord>> {
        let conn = self.conn();
        let found: Option<(String, String)> = conn
            .query_row(
                "SELECT t.id, o.id FROM tenants t JOIN operators o ON o.tenant_id = t.id \
                 WHERE t.name = ?1 AND o.name = ?2",
                params![tenant, operator],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((tenant_id, operator_id)) = found else {
            return Ok(None);
        };
        let tenant = TenantId::parse(&tenant_id).ok_or(Error::NotFound)?;
        let operator = load_operator(
            &conn,
            tenant,
            OperatorId::parse(&operator_id).ok_or(Error::NotFound)?,
        )?;
        let column = |sql| all(&conn, sql, params![tenant.to_string()], |r| r.get(0));
        let cas = column("SELECT public_key FROM cas WHERE tenant_id = ?1 ORDER BY created")?;
        let revoked_key_ids =
            column("SELECT key_id FROM revoked_key_ids WHERE tenant_id = ?1 ORDER BY key_id")?;
        Ok(Some(LoginRecord {
            tenant,
            operator,
            cas,
            revoked_key_ids,
        }))
    }

    fn create_session(
        &self,
        record: &LoginRecord,
        session: NewSession<'_>,
        now: u64,
        event: AuditEvent,
    ) -> Result<SessionId> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        let id = insert_session(&tx, record.tenant, record.operator.id, session, now)?;
        append_audit(&tx, record.tenant, &event, now)?;
        tx.commit().map_err(storage)?;
        Ok(id)
    }

    fn audit_refusal(&self, record: &LoginRecord, event: AuditEvent, now: u64) -> Result<()> {
        append_audit(&self.conn(), record.tenant, &event, now)
    }

    fn fleet_tenant(&self, fleet: FleetId) -> Result<Option<TenantId>> {
        self.conn()
            .query_row(
                "SELECT tenant_id FROM fleets WHERE id = ?1",
                params![fleet.to_string()],
                |r| id_of(r.get(0)?, TenantId::parse),
            )
            .optional()
            .map_err(storage)
    }

    fn session_live(&self, token_hash: &str, now: u64) -> Result<bool> {
        self.conn()
            .query_row(
                "SELECT 1 FROM sessions \
                 WHERE token_hash = ?1 AND revoked = 0 AND expires > ?2 \
                 AND (idle IS NULL OR last_seen + idle > ?2)",
                params![token_hash, now],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(storage)
    }

    fn session(&self, token_hash: &str, now: u64) -> Result<Option<(TenantScope, Session)>> {
        let conn = self.conn();
        let found = conn
            .query_row(
                "SELECT tenant_id, id, operator_id, kind, created, auth_time, cert_key_id, cert_ca \
                 FROM sessions \
                 WHERE token_hash = ?1 AND revoked = 0 AND expires > ?2 \
                 AND (idle IS NULL OR last_seen + idle > ?2)",
                params![token_hash, now],
                |r| {
                    Ok((
                        id_of(r.get(0)?, TenantId::parse)?,
                        id_of(r.get(1)?, SessionId::parse)?,
                        id_of(r.get(2)?, OperatorId::parse)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, u64>(4)?,
                        r.get::<_, u64>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(storage)?;
        let Some((tenant, id, operator, kind, created, auth_time, key_id, ca)) = found else {
            return Ok(None);
        };
        conn.execute(
            "UPDATE sessions SET last_seen = ?1 WHERE tenant_id = ?2 AND id = ?3",
            params![now, tenant.to_string(), id.to_string()],
        )
        .map_err(storage)?;
        let kind = if kind == "browser" {
            SessionKind::Browser
        } else {
            SessionKind::Cli
        };
        let operator = load_operator(&conn, tenant, operator)?;
        Ok(Some((
            TenantScope::new(tenant),
            Session {
                id,
                kind,
                operator,
                created,
                auth_time,
                certified: key_id.zip(ca).map(|(key_id, ca)| Certified { key_id, ca }),
            },
        )))
    }

    fn tenant_name(&self, scope: TenantScope) -> Result<String> {
        self.conn()
            .query_row(
                "SELECT name FROM tenants WHERE id = ?1",
                params![scope.tenant.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)
    }

    fn create_scoped_session(
        &self,
        scope: TenantScope,
        operator: OperatorId,
        session: NewSession<'_>,
        now: u64,
    ) -> Result<SessionId> {
        let conn = self.conn();
        load_operator(&conn, scope.tenant, operator)?;
        insert_session(&conn, scope.tenant, operator, session, now)
    }

    fn set_auth_time(&self, scope: TenantScope, session: SessionId, now: u64) -> Result<()> {
        change_one(
            &self.conn(),
            "UPDATE sessions SET auth_time = ?1 WHERE tenant_id = ?2 AND id = ?3 AND revoked = 0",
            params![now, scope.tenant.to_string(), session.to_string()],
        )
    }

    fn revoke_session(&self, scope: TenantScope, session: SessionId) -> Result<()> {
        change_one(
            &self.conn(),
            "UPDATE sessions SET revoked = 1 WHERE tenant_id = ?1 AND id = ?2",
            params![scope.tenant.to_string(), session.to_string()],
        )
    }

    fn revoke_sessions_of(&self, scope: TenantScope, operator: OperatorId) -> Result<()> {
        let conn = self.conn();
        load_operator(&conn, scope.tenant, operator)?;
        conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE tenant_id = ?1 AND operator_id = ?2",
            params![scope.tenant.to_string(), operator.to_string()],
        )
        .map_err(storage)?;
        Ok(())
    }

    fn operator(&self, scope: TenantScope, id: OperatorId) -> Result<Operator> {
        load_operator(&self.conn(), scope.tenant, id)
    }

    fn members(&self, scope: TenantScope) -> Result<Vec<Operator>> {
        let conn = self.conn();
        let ids = all(
            &conn,
            "SELECT id FROM operators WHERE tenant_id = ?1 ORDER BY name",
            params![scope.tenant.to_string()],
            |r| id_of(r.get(0)?, OperatorId::parse),
        )?;
        ids.into_iter()
            .map(|id| load_operator(&conn, scope.tenant, id))
            .collect()
    }

    fn add_member(
        &self,
        scope: TenantScope,
        operator: NewOperator,
        now: u64,
    ) -> Result<OperatorId> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        let id = insert_operator(&tx, scope.tenant, &operator, now)?;
        tx.commit().map_err(storage)?;
        Ok(id)
    }

    fn set_role(&self, scope: TenantScope, id: OperatorId, role: Role) -> Result<()> {
        let conn = self.conn();
        if role != Role::TenantOwner {
            keep_an_owner(&conn, scope.tenant, id)?;
        }
        change_one(
            &conn,
            "UPDATE operators SET role = ?1 WHERE tenant_id = ?2 AND id = ?3",
            params![role.as_str(), scope.tenant.to_string(), id.to_string()],
        )
    }

    fn remove_member(&self, scope: TenantScope, id: OperatorId) -> Result<()> {
        let conn = self.conn();
        keep_an_owner(&conn, scope.tenant, id)?;
        change_one(
            &conn,
            "DELETE FROM operators WHERE tenant_id = ?1 AND id = ?2",
            params![scope.tenant.to_string(), id.to_string()],
        )
    }

    fn add_ca(&self, scope: TenantScope, public_key: &str, now: u64) -> Result<CaId> {
        insert_ca(&self.conn(), scope.tenant, public_key, now)
    }

    fn cas(&self, scope: TenantScope) -> Result<Vec<Ca>> {
        all(
            &self.conn(),
            "SELECT id, public_key, fingerprint FROM cas WHERE tenant_id = ?1 ORDER BY created, id",
            params![scope.tenant.to_string()],
            |r| {
                Ok(Ca {
                    id: id_of(r.get(0)?, CaId::parse)?,
                    public_key: r.get(1)?,
                    fingerprint: r.get(2)?,
                })
            },
        )
    }

    fn remove_ca(&self, scope: TenantScope, id: CaId) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        let tenant = scope.tenant.to_string();
        let fingerprint: String = tx
            .query_row(
                "SELECT fingerprint FROM cas WHERE tenant_id = ?1 AND id = ?2",
                params![tenant, id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)?;
        change_one(
            &tx,
            "DELETE FROM cas WHERE tenant_id = ?1 AND id = ?2",
            params![tenant, id.to_string()],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked = 1 WHERE tenant_id = ?1 AND cert_ca = ?2",
            params![tenant, fingerprint],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }

    fn revoke_key_id(&self, scope: TenantScope, key_id: &str, now: u64) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        let tenant = scope.tenant.to_string();
        tx.execute(
            "INSERT OR IGNORE INTO revoked_key_ids (tenant_id, key_id, created) VALUES (?1, ?2, ?3)",
            params![tenant, key_id, now],
        )
        .map_err(storage)?;
        tx.execute(
            "UPDATE sessions SET revoked = 1 WHERE tenant_id = ?1 AND cert_key_id = ?2",
            params![tenant, key_id],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }

    fn revoked_key_ids(&self, scope: TenantScope) -> Result<Vec<String>> {
        all(
            &self.conn(),
            "SELECT key_id FROM revoked_key_ids WHERE tenant_id = ?1 ORDER BY key_id",
            params![scope.tenant.to_string()],
            |r| r.get(0),
        )
    }

    fn create_fleet(&self, scope: TenantScope, name: &str, now: u64) -> Result<FleetId> {
        let id = FleetId::random();
        self.conn()
            .execute(
                "INSERT INTO fleets (tenant_id, id, name, created) VALUES (?1, ?2, ?3, ?4)",
                params![scope.tenant.to_string(), id.to_string(), name, now],
            )
            .map_err(unique("name taken"))?;
        Ok(id)
    }

    fn fleet(&self, scope: TenantScope, id: FleetId) -> Result<Fleet> {
        self.conn()
            .query_row(
                "SELECT name, created FROM fleets WHERE tenant_id = ?1 AND id = ?2",
                params![scope.tenant.to_string(), id.to_string()],
                |r| {
                    Ok(Fleet {
                        id,
                        name: r.get(0)?,
                        created: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)
    }

    fn fleets(&self, scope: TenantScope) -> Result<Vec<Fleet>> {
        all(
            &self.conn(),
            "SELECT id, name, created FROM fleets WHERE tenant_id = ?1 ORDER BY name",
            params![scope.tenant.to_string()],
            |r| {
                Ok(Fleet {
                    id: id_of(r.get(0)?, FleetId::parse)?,
                    name: r.get(1)?,
                    created: r.get(2)?,
                })
            },
        )
    }

    fn audit(&self, scope: TenantScope, event: AuditEvent, now: u64) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(storage)?;
        append_audit(&tx, scope.tenant, &event, now)?;
        tx.commit().map_err(storage)
    }

    fn audit_log(&self, scope: TenantScope) -> Result<Vec<AuditRow>> {
        all(
            &self.conn(),
            "SELECT seq, at, actor, action, object, source, result, prev_hash, hash FROM audit \
             WHERE tenant_id = ?1 ORDER BY seq",
            params![scope.tenant.to_string()],
            |r| {
                Ok(AuditRow {
                    seq: r.get(0)?,
                    at: r.get(1)?,
                    event: AuditEvent {
                        actor: r.get(2)?,
                        action: r.get(3)?,
                        object: r.get(4)?,
                        source: r.get(5)?,
                        result: r.get(6)?,
                    },
                    prev_hash: r.get(7)?,
                    hash: r.get(8)?,
                })
            },
        )
    }

    fn export_snapshot(&self, scope: TenantScope) -> Result<Snapshot> {
        let mut conn = self.conn();
        // One transaction: the sections and the audit's length are of one moment.
        let tx = conn.transaction().map_err(storage)?;
        let tenant = scope.tenant.to_string();
        let (name, created) = tx
            .query_row(
                "SELECT name, created FROM tenants WHERE id = ?1",
                params![tenant],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)?;
        let ids = all(
            &tx,
            "SELECT id FROM operators WHERE tenant_id = ?1 ORDER BY name",
            params![tenant],
            |r| id_of(r.get(0)?, OperatorId::parse),
        )?;
        let members = ids
            .into_iter()
            .map(|id| load_operator(&tx, scope.tenant, id))
            .collect::<Result<_>>()?;
        let cas = all(
            &tx,
            "SELECT id, public_key, fingerprint FROM cas WHERE tenant_id = ?1 ORDER BY created, id",
            params![tenant],
            |r| {
                Ok(Ca {
                    id: id_of(r.get(0)?, CaId::parse)?,
                    public_key: r.get(1)?,
                    fingerprint: r.get(2)?,
                })
            },
        )?;
        let revoked_key_ids = all(
            &tx,
            "SELECT key_id, created FROM revoked_key_ids WHERE tenant_id = ?1 ORDER BY key_id",
            params![tenant],
            |r| {
                Ok(RevokedKeyId {
                    key_id: r.get(0)?,
                    created: r.get(1)?,
                })
            },
        )?;
        let fleets = all(
            &tx,
            "SELECT id, name, created FROM fleets WHERE tenant_id = ?1 ORDER BY name",
            params![tenant],
            |r| {
                Ok(Fleet {
                    id: id_of(r.get(0)?, FleetId::parse)?,
                    name: r.get(1)?,
                    created: r.get(2)?,
                })
            },
        )?;
        let audit_seq = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM audit WHERE tenant_id = ?1",
                params![tenant],
                |r| r.get(0),
            )
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(Snapshot {
            tenant: TenantRecord {
                id: scope.tenant,
                name,
                created,
            },
            members,
            cas,
            revoked_key_ids,
            fleets,
            audit_seq,
        })
    }

    fn audit_page(
        &self,
        scope: TenantScope,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditRow>> {
        // SQLite's integers are signed: a bound past them is the end of the chain.
        let through = i64::try_from(through).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        all(
            &self.conn(),
            "SELECT seq, at, actor, action, object, source, result, prev_hash, hash FROM audit \
             WHERE tenant_id = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq LIMIT ?4",
            params![scope.tenant.to_string(), after, through, limit],
            |r| {
                Ok(AuditRow {
                    seq: r.get(0)?,
                    at: r.get(1)?,
                    event: AuditEvent {
                        actor: r.get(2)?,
                        action: r.get(3)?,
                        object: r.get(4)?,
                        source: r.get(5)?,
                        result: r.get(6)?,
                    },
                    prev_hash: r.get(7)?,
                    hash: r.get(8)?,
                })
            },
        )
    }
}

/// The hostile second tenant (0023 §3): every scoped function, called with tenant B's scope on
/// tenant A's records, finds nothing and changes nothing.
#[cfg(test)]
mod tests {
    use ssh_key::PrivateKey;
    use ssh_key::private::Ed25519Keypair;

    use super::*;
    use crate::data::Lifetime;

    fn key(seed: u8) -> String {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        key.public_key().to_openssh().unwrap()
    }

    fn new(kind: SessionKind, token_hash: &str, lifetime: Lifetime) -> NewSession<'_> {
        NewSession {
            kind,
            token_hash,
            lifetime,
            auth_time: 100,
            certified: None,
        }
    }

    fn owner(name: &str, seed: u8) -> NewOperator {
        NewOperator {
            name: name.into(),
            role: Role::TenantOwner,
            keys: vec![key(seed)],
        }
    }

    const LIFE: Lifetime = Lifetime {
        expires: 2_000,
        idle: None,
    };

    /// Tenant A with one of everything, and tenant B with only its owner.
    struct Two {
        db: Sqlite,
        a: TenantScope,
        b: TenantScope,
        a_owner: OperatorId,
        a_viewer: OperatorId,
        a_fleet: FleetId,
        a_ca: CaId,
        a_session: SessionId,
    }

    fn two() -> Two {
        let db = Sqlite::open(None).unwrap();
        let (a, a_owner) = db
            .create_tenant("alpha", owner("ann", 1), None, 100, event("setup"))
            .unwrap();
        let (b, _) = db
            .create_tenant("beta", owner("bob", 2), None, 100, event("setup"))
            .unwrap();
        let (a, b) = (TenantScope::new(a), TenantScope::new(b));
        let viewer = NewOperator {
            name: "val".into(),
            role: Role::Viewer,
            keys: vec![key(3)],
        };
        let a_viewer = db.add_member(a, viewer, 100).unwrap();
        let a_fleet = db.create_fleet(a, "edge", 100).unwrap();
        let a_ca = db.add_ca(a, &key(4), 100).unwrap();
        db.revoke_key_id(a, "ann-old", 100).unwrap();
        db.audit(a, event("member.add"), 100).unwrap();
        let a_session = db
            .create_scoped_session(a, a_owner, new(SessionKind::Cli, "hash-a", LIFE), 100)
            .unwrap();
        Two {
            db,
            a,
            b,
            a_owner,
            a_viewer,
            a_fleet,
            a_ca,
            a_session,
        }
    }

    fn event(action: &str) -> AuditEvent {
        AuditEvent {
            actor: "test".into(),
            action: action.into(),
            ..AuditEvent::default()
        }
    }

    #[test]
    fn b_reads_none_of_a_by_id() {
        let t = two();
        assert_eq!(t.db.operator(t.b, t.a_owner), Err(Error::NotFound));
        assert_eq!(t.db.fleet(t.b, t.a_fleet), Err(Error::NotFound));
        assert_eq!(
            t.db.operator(t.b, OperatorId::random()),
            Err(Error::NotFound)
        );
        assert_eq!(t.db.fleet(t.b, FleetId::random()), Err(Error::NotFound));
        assert_eq!(t.db.operator(t.a, t.a_owner).unwrap().name, "ann");
    }

    #[test]
    fn b_lists_none_of_a() {
        let t = two();
        let names: Vec<_> =
            t.db.members(t.b)
                .unwrap()
                .into_iter()
                .map(|o| o.name)
                .collect();
        assert_eq!(names, ["bob"]);
        assert!(t.db.fleets(t.b).unwrap().is_empty());
        assert!(t.db.cas(t.b).unwrap().is_empty());
        assert!(t.db.revoked_key_ids(t.b).unwrap().is_empty());
        assert!(
            t.db.audit_log(t.b)
                .unwrap()
                .iter()
                .all(|r| r.event.action != "member.add")
        );
        assert_eq!(t.db.members(t.a).unwrap().len(), 2);
    }

    #[test]
    fn b_changes_none_of_a() {
        let t = two();
        assert_eq!(
            t.db.set_role(t.b, t.a_viewer, Role::TenantOwner),
            Err(Error::NotFound)
        );
        assert_eq!(t.db.remove_member(t.b, t.a_viewer), Err(Error::NotFound));
        assert_eq!(t.db.remove_ca(t.b, t.a_ca), Err(Error::NotFound));
        assert_eq!(
            t.db.set_auth_time(t.b, t.a_session, 500),
            Err(Error::NotFound)
        );
        assert_eq!(t.db.revoke_session(t.b, t.a_session), Err(Error::NotFound));
        assert_eq!(
            t.db.revoke_sessions_of(t.b, t.a_owner),
            Err(Error::NotFound)
        );
        let made =
            t.db.create_scoped_session(t.b, t.a_owner, new(SessionKind::Cli, "h", LIFE), 100);
        assert_eq!(made, Err(Error::NotFound));

        assert_eq!(t.db.operator(t.a, t.a_viewer).unwrap().role, Role::Viewer);
        assert_eq!(t.db.cas(t.a).unwrap().len(), 1);
        let (scope, session) = t.db.session("hash-a", 200).unwrap().unwrap();
        assert_eq!((scope, session.auth_time), (t.a, 100));
    }

    #[test]
    fn b_exports_none_of_a() {
        let t = two();
        let snap = t.db.export_snapshot(t.b).unwrap();
        assert_eq!(snap.tenant.name, "beta");
        assert_eq!(snap.tenant.id, t.b.tenant());
        let names: Vec<_> = snap.members.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(names, ["bob"]);
        assert!(snap.cas.is_empty() && snap.fleets.is_empty());
        assert!(snap.revoked_key_ids.is_empty());
        let b_rows = t.db.audit_page(t.b, 0, u64::MAX, 1000).unwrap();
        assert_eq!(snap.audit_seq, b_rows.len() as u64);
        assert!(b_rows.iter().all(|r| r.event.action == "setup"));
        // Asking past B's own chain, or over A's sequence numbers, finds only B's rows.
        assert!(t.db.audit_page(t.b, 1, u64::MAX, 1000).unwrap().is_empty());

        let snap = t.db.export_snapshot(t.a).unwrap();
        assert_eq!(snap.tenant.name, "alpha");
        assert_eq!(
            (snap.members.len(), snap.cas.len(), snap.fleets.len()),
            (2, 1, 1)
        );
        assert_eq!(snap.cas[0].id, t.a_ca);
        assert_eq!(snap.fleets[0].id, t.a_fleet);
        assert_eq!(
            snap.revoked_key_ids,
            [RevokedKeyId {
                key_id: "ann-old".into(),
                created: 100
            }]
        );
        assert_eq!(snap.audit_seq, 2);
    }

    #[test]
    fn an_audit_page_is_a_window_of_the_chain() {
        let t = two();
        for n in 0..5 {
            t.db.audit(t.a, event(&format!("step.{n}")), 100).unwrap();
        }
        let whole = t.db.audit_log(t.a).unwrap();
        assert_eq!(whole.len(), 7);
        let page = t.db.audit_page(t.a, 2, 6, 3).unwrap();
        assert_eq!(page, whole[2..5]);
        let rest = t.db.audit_page(t.a, 5, 6, 3).unwrap();
        assert_eq!(rest, whole[5..6], "nothing past `through`");
    }

    #[test]
    fn names_and_chains_are_per_tenant() {
        let t = two();
        t.db.create_fleet(t.b, "edge", 100).unwrap();
        assert_eq!(
            t.db.create_fleet(t.a, "edge", 100),
            Err(Error::Conflict("name taken"))
        );
        t.db.audit(t.b, event("fleet.create"), 100).unwrap();
        let b_log = t.db.audit_log(t.b).unwrap();
        assert_eq!(b_log.last().unwrap().seq, b_log.len() as u64);
        assert_eq!(crate::audit::verify(&b_log), Ok(()));
        assert_eq!(crate::audit::verify(&t.db.audit_log(t.a).unwrap()), Ok(()));
    }

    #[test]
    fn a_session_resolves_to_its_own_tenant_only() {
        let t = two();
        assert_eq!(t.db.session("hash-a", 200).unwrap().unwrap().0, t.a);
        assert_eq!(t.db.session("hash-b", 200).unwrap(), None);
    }

    #[test]
    fn a_login_record_carries_only_its_tenants_policy() {
        let t = two();
        let a = t.db.login_record("alpha", "ann").unwrap().unwrap();
        assert_eq!(
            (a.cas().len(), a.revoked_key_ids()),
            (1, &["ann-old".to_string()][..])
        );
        let b = t.db.login_record("beta", "bob").unwrap().unwrap();
        assert!(b.cas().is_empty() && b.revoked_key_ids().is_empty());
        assert!(t.db.login_record("beta", "ann").unwrap().is_none());
        assert!(t.db.login_record("gamma", "ann").unwrap().is_none());
    }

    #[test]
    fn a_session_ends_at_its_end_when_idle_and_when_revoked() {
        let t = two();
        let idle = Lifetime {
            expires: 10_000,
            idle: Some(50),
        };
        t.db.create_scoped_session(t.a, t.a_owner, new(SessionKind::Browser, "idle", idle), 100)
            .unwrap();
        assert!(t.db.session("idle", 140).unwrap().is_some());
        assert!(
            t.db.session("idle", 180).unwrap().is_some(),
            "use moved its idle limit"
        );
        assert!(t.db.session("idle", 231).unwrap().is_none());
        assert!(t.db.session("hash-a", 1_999).unwrap().is_some());
        assert!(t.db.session("hash-a", 2_000).unwrap().is_none());
        let fresh = Lifetime {
            expires: 9_000,
            idle: None,
        };
        let s =
            t.db.create_scoped_session(t.a, t.a_owner, new(SessionKind::Cli, "r", fresh), 100);
        t.db.revoke_session(t.a, s.unwrap()).unwrap();
        assert!(t.db.session("r", 101).unwrap().is_none());
    }

    #[test]
    fn a_tenant_keeps_an_owner() {
        let t = two();
        let refused = Err(Error::Conflict("a tenant needs an owner"));
        assert_eq!(t.db.set_role(t.a, t.a_owner, Role::Viewer), refused);
        assert_eq!(t.db.remove_member(t.a, t.a_owner), refused);
        t.db.set_role(t.a, t.a_viewer, Role::TenantOwner).unwrap();
        t.db.set_role(t.a, t.a_owner, Role::Viewer).unwrap();
    }

    #[test]
    fn removing_a_member_ends_their_sessions() {
        let t = two();
        let s =
            t.db.create_scoped_session(t.a, t.a_viewer, new(SessionKind::Cli, "v", LIFE), 100);
        s.unwrap();
        t.db.remove_member(t.a, t.a_viewer).unwrap();
        assert!(t.db.session("v", 101).unwrap().is_none());
    }

    #[test]
    fn keys_that_do_not_parse_are_refused() {
        let t = two();
        let bad = NewOperator {
            name: "x".into(),
            role: Role::Viewer,
            keys: vec!["nope".into()],
        };
        assert!(matches!(
            t.db.add_member(t.a, bad, 100),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            t.db.add_ca(t.a, "nope", 100),
            Err(Error::Invalid(_))
        ));
    }
}
