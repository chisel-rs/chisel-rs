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
}
