//! Test helpers for the crate's own tests: a tenant and a signed-in owner, made through the
//! store's own calls, so a test reaches a [`TenantScope`] the way a request does.

use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;

use super::{AuditEvent, Lifetime, NewOperator, NewSession, SessionKind, Storage, TenantScope};
use crate::roles::Role;

/// Tenant `alpha`, its owner `ann` and a CLI session whose token hashes to `token_hash`,
/// signed in at `now` and live for an hour; its scope.
pub(crate) fn alpha_signed_in(store: &dyn Storage, token_hash: &str, now: u64) -> TenantScope {
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32]));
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
    store
        .create_tenant("alpha", owner, None, now, event("setup"))
        .unwrap();
    let record = store.login_record("alpha", "ann").unwrap().unwrap();
    let session = NewSession {
        kind: SessionKind::Cli,
        token_hash,
        lifetime: Lifetime {
            expires: now + 3600,
            idle: None,
        },
        auth_time: now,
        certified: None,
    };
    store
        .create_session(&record, session, now, event("sign-in"))
        .unwrap();
    store.session(token_hash, now).unwrap().unwrap().0
}
