//! Tenant export (decision 0023 §3: "Export is MVP: it is a backup of one tenant"; crs-jnep.27):
//! everything a tenant has, as one JSON document that a tenant owner downloads and anyone can
//! check offline with [`check`].
//!
//! The document is versioned and made of sections:
//!
//! ```text
//! {"format": "chisel-control-export", "version": 1, "exported_at": <unix seconds>,
//!  "tenant": {"id", "name", "created"},
//!  "sections": {"members": [...], "cas": [...], "revoked_key_ids": [...], "fleets": [...],
//!               "audit": {"rows": [...], "head": {"seq", "hash"}}}}
//! ```
//!
//! A later slice adds a section (revisions, releases, signatures, status history) without a new
//! version, and a reader of this version reads past a section it does not know; the version
//! changes only when a section it knows changes meaning. The audit is the tenant's whole chain up
//! to the moment of the export, with each row's `prev_hash` and `hash`, and the head the service
//! held then, so [`check`] can tell an edited, missing or cut-off row.
//!
//! What is never in it: sessions and their token hashes, set-up and browser secrets, private
//! keys (the service holds none), and anything of another tenant. Each section is written from
//! a type of this module that lists its fields, so a field added to the service's own records
//! does not reach an export by accident.
//!
//! An export is bounded: [`write`] reads the audit a page at a time, so the database is never
//! held for long, gives up at its deadline, and stops as soon as the document would pass its
//! size cap.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};

use serde::{Deserialize, Serialize};

use crate::audit;
use crate::data::{self, AuditRow, Storage, TenantScope};
use crate::roles::Role;

/// The document's `format`.
pub const FORMAT: &str = "chisel-control-export";
/// The document's `version`.
pub const VERSION: u32 = 1;

/// A tenant export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub format: String,
    pub version: u32,
    /// When it was made, in Unix seconds.
    pub exported_at: u64,
    pub tenant: Tenant,
    pub sections: Sections,
}

/// The exported tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub id: String,
    pub name: String,
    pub created: u64,
}

/// The sections a version 1 reader knows; any other is read past.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sections {
    pub members: Vec<Member>,
    pub cas: Vec<CaKey>,
    pub revoked_key_ids: Vec<RevokedKeyId>,
    pub fleets: Vec<Fleet>,
    pub audit: Audit,
}

/// An operator and their membership: public keys only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub keys: Vec<String>,
}

/// A certificate authority: its public key and fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaKey {
    pub id: String,
    pub public_key: String,
    pub fingerprint: String,
}

/// A revoked certificate key id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedKeyId {
    pub key_id: String,
    pub created: u64,
}

/// A fleet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fleet {
    pub id: String,
    pub name: String,
    pub created: u64,
}

/// The audit chain, and its head when the export was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audit {
    pub rows: Vec<AuditRow>,
    pub head: Head,
}

/// The last row's `seq` and `hash`, or `0` and [`audit::GENESIS`] for an empty chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub seq: u64,
    pub hash: String,
}

/// Why a document does not check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// It is not JSON of this shape.
    Json(String),
    /// Its `format` is not [`FORMAT`].
    Format(String),
    /// A version this reader does not know.
    Version(u32),
    /// The audit row with this `seq` does not follow the one before it.
    Chain(u64),
    /// The chain does not end at the head: rows were cut off, or the head was changed.
    Head,
    /// The chain does not hold the head pinned earlier ([`check_pinned`]): rows up to it were
    /// rewritten, or the export is older than the pin.
    Pinned,
}

/// Reads and checks a tenant export: its format and version, its audit chain row by row, and
/// that the chain ends at the head it states.
pub fn check(bytes: &[u8]) -> Result<Document, Invalid> {
    let document: Document =
        serde_json::from_slice(bytes).map_err(|e| Invalid::Json(e.to_string()))?;
    if document.format != FORMAT {
        return Err(Invalid::Format(document.format));
    }
    if document.version != VERSION {
        return Err(Invalid::Version(document.version));
    }
    let audit = &document.sections.audit;
    audit::verify(&audit.rows).map_err(Invalid::Chain)?;
    let (seq, hash) = audit::head(&audit.rows);
    if (seq, hash) != (audit.head.seq, audit.head.hash.as_str()) {
        return Err(Invalid::Head);
    }
    Ok(document)
}

/// [`check`], and that the chain holds `pinned`, a head the auditor got earlier by another
/// channel (the audit API, a printout, a log). The hashes are unkeyed and the document carries
/// its own head, so [`check`] alone tells damage and a cut-off chain but not rows rewritten with
/// their hashes recomputed; a pinned head tells those, for every row up to it.
pub fn check_pinned(bytes: &[u8], pinned: &Head) -> Result<Document, Invalid> {
    let document = check(bytes)?;
    if (pinned.seq, pinned.hash.as_str()) == (0, audit::GENESIS) {
        return Ok(document);
    }
    // `check` saw the rows numbered from 1 with no gap, so row `seq` is at `seq - 1`.
    let row = usize::try_from(pinned.seq)
        .ok()
        .and_then(|seq| seq.checked_sub(1))
        .and_then(|at| document.sections.audit.rows.get(at));
    match row {
        Some(row) if row.seq == pinned.seq && row.hash == pinned.hash => Ok(document),
        _ => Err(Invalid::Pinned),
    }
}

/// The pieces an export is sent in.
const PIECE: usize = 16 * 1024;

/// An export's body, sent a piece at a time by a task that holds `hold` (the export's place)
/// and the document only while the client reads, and lets go of both once it is sent, the
/// client has gone, or `within` has passed. A reader that stalls past it keeps at most a
/// piece or two buffered, and its body ends in an error, never as a short document.
pub(crate) fn send<H: Send + 'static>(document: Vec<u8>, hold: H, within: Duration) -> Body {
    let total = document.len();
    let (pieces, received) = tokio::sync::mpsc::channel::<Bytes>(1);
    tokio::spawn(async move {
        let _hold = hold;
        let deadline = tokio::time::Instant::now() + within;
        for piece in document.chunks(PIECE) {
            let piece = Bytes::copy_from_slice(piece);
            match tokio::time::timeout_at(deadline, pieces.send(piece)).await {
                Ok(Ok(())) => {}
                // Past the deadline, or the client went away.
                _ => return,
            }
        }
    });
    let stream =
        futures_util::stream::unfold((received, 0), move |(mut received, sent)| async move {
            match received.recv().await {
                Some(piece) => {
                    let sent = sent + piece.len();
                    Some((Ok(piece), (received, sent)))
                }
                None if sent < total => {
                    let cut = io::Error::other("the export was not sent in time");
                    Some((Err(cut), (received, total)))
                }
                None => None,
            }
        });
    Body::from_stream(stream)
}

/// A test seam: an export of a tenant whose gate is closed waits at its start until the gate
/// opens, so a test can act while builds are in progress. Not in the service's build.
#[cfg(test)]
pub(crate) mod gate {
    use std::sync::{Arc, Condvar, Mutex};

    use crate::ids::TenantId;

    /// A gate: whether it is open, and how many builds wait at it.
    #[derive(Default)]
    pub(crate) struct Gate {
        state: Mutex<(bool, usize)>,
        changed: Condvar,
    }

    static GATES: Mutex<Vec<(TenantId, Arc<Gate>)>> = Mutex::new(Vec::new());

    /// Closes `tenant`'s gate.
    pub(crate) fn close(tenant: TenantId) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        GATES.lock().unwrap().push((tenant, gate.clone()));
        gate
    }

    /// Waits while `tenant`'s gate, if it has one, is closed.
    pub(crate) fn wait(tenant: TenantId) {
        let gate = GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(t, _)| *t == tenant)
            .map(|(_, g)| g.clone());
        let Some(gate) = gate else { return };
        let mut state = gate.state.lock().unwrap();
        state.1 += 1;
        while !state.0 {
            state = gate.changed.wait(state).unwrap();
        }
        state.1 -= 1;
    }

    impl Gate {
        /// The builds waiting at it.
        pub(crate) fn waiting(&self) -> usize {
            self.state.lock().unwrap().1
        }

        /// Lets every build through, now and later.
        pub(crate) fn open(&self) {
            self.state.lock().unwrap().0 = true;
            self.changed.notify_all();
        }
    }
}

/// What bounds one export.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// The largest document, in bytes.
    pub max_bytes: usize,
    /// When it is given up.
    pub deadline: Instant,
    /// The audit rows read at a time.
    pub page: usize,
}

/// Why an export was not made.
#[derive(Debug)]
pub(crate) enum Failed {
    /// The document would pass [`Bounds::max_bytes`].
    TooLarge,
    /// It ran past [`Bounds::deadline`].
    Timeout,
    /// The data layer failed.
    Data(data::Error),
}

impl From<data::Error> for Failed {
    fn from(e: data::Error) -> Failed {
        Failed::Data(e)
    }
}

/// A buffer that refuses to grow past its cap.
struct Capped {
    bytes: Vec<u8>,
    max: usize,
    over: bool,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.bytes.len() + buf.len();
        if needed > self.max {
            self.over = true;
            return Err(io::Error::other("the export is too large"));
        }
        if needed > self.bytes.capacity() {
            // Grow by doubling, but never reserve past the cap.
            let target = needed.saturating_mul(2).min(self.max);
            self.bytes.reserve_exact(target - self.bytes.len());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capped {
    /// Writes raw JSON text.
    fn raw(&mut self, text: &str) -> Result<(), Failed> {
        self.write_all(text.as_bytes())
            .map_err(|_| Failed::TooLarge)
    }

    /// Writes a value as JSON.
    fn value(&mut self, value: &impl Serialize) -> Result<(), Failed> {
        match serde_json::to_writer(&mut *self, value) {
            Ok(()) => Ok(()),
            Err(_) if self.over => Err(Failed::TooLarge),
            Err(e) => Err(Failed::Data(data::Error::Storage(e.to_string()))),
        }
    }
}

/// Makes the tenant's export document, as of `now`.
pub(crate) fn write(
    store: &dyn Storage,
    scope: TenantScope,
    now: u64,
    bounds: &Bounds,
) -> Result<Vec<u8>, Failed> {
    #[cfg(test)]
    gate::wait(scope.tenant());
    let in_time = || {
        if Instant::now() < bounds.deadline {
            Ok(())
        } else {
            Err(Failed::Timeout)
        }
    };
    in_time()?;
    let snapshot = store.export_snapshot(scope)?;
    let mut out = Capped {
        bytes: Vec::new(),
        max: bounds.max_bytes,
        over: false,
    };
    let tenant = Tenant {
        id: snapshot.tenant.id.to_string(),
        name: snapshot.tenant.name,
        created: snapshot.tenant.created,
    };
    let members: Vec<_> = snapshot
        .members
        .into_iter()
        .map(|m| Member {
            id: m.id.to_string(),
            name: m.name,
            role: m.role,
            keys: m.keys,
        })
        .collect();
    let cas: Vec<_> = snapshot
        .cas
        .into_iter()
        .map(|c| CaKey {
            id: c.id.to_string(),
            public_key: c.public_key,
            fingerprint: c.fingerprint,
        })
        .collect();
    let revoked: Vec<_> = snapshot
        .revoked_key_ids
        .into_iter()
        .map(|r| RevokedKeyId {
            key_id: r.key_id,
            created: r.created,
        })
        .collect();
    let fleets: Vec<_> = snapshot
        .fleets
        .into_iter()
        .map(|f| Fleet {
            id: f.id.to_string(),
            name: f.name,
            created: f.created,
        })
        .collect();

    out.raw("{\"format\":")?;
    out.value(&FORMAT)?;
    out.raw(",\"version\":")?;
    out.value(&VERSION)?;
    out.raw(",\"exported_at\":")?;
    out.value(&now)?;
    out.raw(",\"tenant\":")?;
    out.value(&tenant)?;
    out.raw(",\"sections\":{\"members\":")?;
    out.value(&members)?;
    out.raw(",\"cas\":")?;
    out.value(&cas)?;
    out.raw(",\"revoked_key_ids\":")?;
    out.value(&revoked)?;
    out.raw(",\"fleets\":")?;
    out.value(&fleets)?;
    out.raw(",\"audit\":{\"rows\":[")?;
    let mut head = Head {
        seq: 0,
        hash: audit::GENESIS.to_string(),
    };
    let mut first = true;
    while head.seq < snapshot.audit_seq {
        in_time()?;
        let page = store.audit_page(scope, head.seq, snapshot.audit_seq, bounds.page.max(1))?;
        let Some(last) = page.last() else { break };
        let next = Head {
            seq: last.seq,
            hash: last.hash.clone(),
        };
        for row in &page {
            if !first {
                out.raw(",")?;
            }
            first = false;
            out.value(row)?;
        }
        head = next;
    }
    out.raw("],\"head\":")?;
    out.value(&head)?;
    out.raw("}}}")?;
    Ok(out.bytes)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::data::{
        AuditEvent, Lifetime, NewOperator, NewSession, SessionKind, Sqlite, Storage, TenantScope,
    };
    use crate::roles::Role;

    /// A store with tenant `alpha`, `audits` audit rows past its set-up, and its scope.
    fn alpha(audits: usize) -> (Sqlite, TenantScope) {
        let db = Sqlite::open(None).unwrap();
        let key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[1; 32]));
        let owner = NewOperator {
            name: "ann".into(),
            role: Role::TenantOwner,
            keys: vec![key.public_key().to_openssh().unwrap()],
        };
        let event = |action: &str| AuditEvent {
            actor: "ann".into(),
            action: action.into(),
            ..AuditEvent::default()
        };
        db.create_tenant("alpha", owner, None, 100, event("setup"))
            .unwrap();
        let record = db.login_record("alpha", "ann").unwrap().unwrap();
        let session = NewSession {
            kind: SessionKind::Cli,
            token_hash: "h",
            lifetime: Lifetime {
                expires: 1_000,
                idle: None,
            },
            auth_time: 100,
            certified: None,
        };
        db.create_session(&record, session, 100, event("sign-in"))
            .unwrap();
        let (scope, _) = db.session("h", 100).unwrap().unwrap();
        for n in 0..audits {
            db.audit(scope, event(&format!("step.{n}")), 100 + n as u64)
                .unwrap();
        }
        (db, scope)
    }

    fn bounds(page: usize) -> Bounds {
        Bounds {
            max_bytes: 1 << 20,
            deadline: Instant::now() + Duration::from_secs(60),
            page,
        }
    }

    #[test]
    fn the_audit_is_written_page_by_page_into_the_same_document() {
        let (db, scope) = alpha(10);
        let whole = write(&db, scope, 500, &bounds(1000)).unwrap();
        for page in [1, 2, 3, 11, 12] {
            assert_eq!(
                write(&db, scope, 500, &bounds(page)).unwrap(),
                whole,
                "page {page}"
            );
        }
        let doc = check(&whole).unwrap();
        assert_eq!(doc.sections.audit.rows.len(), 12);
        assert_eq!(doc.sections.audit.head.seq, 12);
        assert_eq!(doc, serde_json::from_slice::<Document>(&whole).unwrap());
    }

    #[test]
    fn the_export_stops_at_its_deadline_and_its_size() {
        let (db, scope) = alpha(10);
        let past = Bounds {
            deadline: Instant::now(),
            ..bounds(2)
        };
        assert!(matches!(
            write(&db, scope, 500, &past),
            Err(Failed::Timeout)
        ));
        let whole = write(&db, scope, 500, &bounds(2)).unwrap();
        let tight = Bounds {
            max_bytes: whole.len() - 1,
            ..bounds(2)
        };
        assert!(matches!(
            write(&db, scope, 500, &tight),
            Err(Failed::TooLarge)
        ));
        let exact = Bounds {
            max_bytes: whole.len(),
            ..bounds(2)
        };
        assert_eq!(write(&db, scope, 500, &exact).unwrap(), whole);
    }

    #[test]
    fn the_buffer_never_reserves_past_its_cap() {
        let mut out = Capped {
            bytes: Vec::new(),
            max: 1000,
            over: false,
        };
        for _ in 0..10 {
            out.write_all(&[b'x'; 100]).unwrap();
            assert!(out.bytes.capacity() <= 1000, "{}", out.bytes.capacity());
        }
        assert!(out.write_all(b"x").is_err());
    }
}
