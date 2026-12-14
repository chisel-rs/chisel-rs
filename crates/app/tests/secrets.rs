//! The secret store (decision 0010 §12, crs-jnep.30): one `SecretStore` interface over the OS
//! keychains, tested here through an in-memory double; with no keychain the app refuses to save
//! a secret and keeps what the user types for this session only, in memory, never in a file.

use std::sync::{Arc, Mutex};

use chisel_app::profile::{Header, Profile, SecretId, SecretKind};
use chisel_app::secrets::{MemoryStore, Secret, SecretError, SecretStore, Secrets, os_keychain};

fn id(what: SecretKind) -> SecretId {
    SecretId::new("office", what)
}

fn profile() -> Profile {
    let mut p = Profile::new("office", "Office", "https://chisel.example.com");
    p.user = Some("alice".into());
    p.identity = true;
    p.headers.push(Header::secret("X-Token"));
    p
}

#[test]
fn a_saved_secret_is_read_back_and_deleted() {
    let store = MemoryStore::default();
    store
        .set(&id(SecretKind::Auth), &Secret::new("pa55"))
        .unwrap();
    assert_eq!(
        store.get(&id(SecretKind::Auth)).unwrap().unwrap().expose(),
        "pa55"
    );
    store.delete(&id(SecretKind::Auth)).unwrap();
    assert!(store.get(&id(SecretKind::Auth)).unwrap().is_none());
    // Deleting what is not there is not an error.
    store.delete(&id(SecretKind::Auth)).unwrap();
}

#[test]
fn secrets_with_a_keychain_are_saved_in_it() {
    let keychain = Arc::new(MemoryStore::default());
    let secrets = Secrets::with_keychain(keychain.clone());
    assert!(secrets.has_keychain());
    secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55"))
        .unwrap();
    assert!(keychain.get(&id(SecretKind::Auth)).unwrap().is_some());
    assert!(secrets.is_saved(&id(SecretKind::Auth)).unwrap());
}

#[test]
fn without_a_keychain_a_secret_is_refused_not_saved_elsewhere() {
    let secrets = Secrets::without_keychain();
    assert!(!secrets.has_keychain());
    let err = secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55"))
        .unwrap_err();
    assert!(matches!(err, SecretError::Unavailable(_)), "{err:?}");
    assert!(!secrets.is_saved(&id(SecretKind::Auth)).unwrap());
    assert!(secrets.resolve(&profile()).is_err());
}

#[test]
fn without_a_keychain_a_typed_secret_lives_for_the_session_only() {
    let secrets = Secrets::without_keychain();
    secrets.remember_for_session(&id(SecretKind::Auth), Secret::new("pa55"));
    assert!(!secrets.is_saved(&id(SecretKind::Auth)).unwrap());
    let fresh = Secrets::without_keychain();
    assert!(
        fresh.resolve(&profile()).is_err(),
        "a new session asks again"
    );
}

#[test]
fn without_a_keychain_every_write_is_refused() {
    let secrets = Secrets::without_keychain();
    for what in [
        SecretKind::Auth,
        SecretKind::Proxy,
        SecretKind::Identity,
        SecretKind::Header("X-Token".into()),
    ] {
        let id = id(what);
        let refused = secrets.save(&id, Secret::new("pa55"));
        assert!(
            matches!(refused, Err(SecretError::Unavailable(_))),
            "{refused:?}"
        );
        assert!(!secrets.is_saved(&id).unwrap());
        assert!(!secrets.in_session(&id), "a refused save keeps no copy");
    }
}

#[test]
fn a_connection_takes_the_session_copies() {
    let secrets = Secrets::without_keychain();
    secrets.remember_for_session(&id(SecretKind::Auth), Secret::new("pa55"));
    secrets.remember_for_session(
        &id(SecretKind::Header("X-Token".into())),
        Secret::new("t0ken"),
    );
    let taken = secrets.take_session(&profile());
    let ids: Vec<&SecretId> = taken.iter().map(|(id, _)| id).collect();
    assert_eq!(
        ids,
        [
            &id(SecretKind::Auth),
            &id(SecretKind::Header("X-Token".into()))
        ]
    );
    assert!(!secrets.in_session(&id(SecretKind::Auth)));
    assert!(
        secrets.resolve(&profile()).is_err(),
        "nothing is left behind"
    );
}

#[test]
fn a_secret_is_wiped_when_dropped() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<Secret>();
}

#[test]
fn a_profile_resolves_to_every_secret_it_refers_to() {
    let secrets = Secrets::with_keychain(Arc::new(MemoryStore::default()));
    secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55"))
        .unwrap();
    secrets
        .save(&id(SecretKind::Identity), Secret::new("key"))
        .unwrap();
    // One typed for this session only, beside the saved ones.
    secrets.remember_for_session(
        &id(SecretKind::Header("X-Token".into())),
        Secret::new("t0ken"),
    );
    let resolved = secrets.resolve(&profile()).unwrap();
    assert_eq!(resolved.len(), 3);
    let config = profile().to_client_config(&resolved).unwrap();
    assert_eq!(config.auth, "alice:pa55");
    assert_eq!(config.headers[0].1, "t0ken");
}

#[test]
fn a_missing_secret_is_named_so_the_app_can_ask_for_it() {
    let secrets = Secrets::with_keychain(Arc::new(MemoryStore::default()));
    secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55"))
        .unwrap();
    let missing = secrets.resolve(&profile()).unwrap_err();
    assert_eq!(
        missing,
        [
            id(SecretKind::Identity),
            id(SecretKind::Header("X-Token".into()))
        ]
    );
}

#[test]
fn deleting_a_profile_deletes_its_secrets() {
    let keychain = Arc::new(MemoryStore::default());
    let secrets = Secrets::with_keychain(keychain.clone());
    for what in [SecretKind::Auth, SecretKind::Identity] {
        secrets.save(&id(what), Secret::new("x")).unwrap();
    }
    secrets.remember_for_session(&id(SecretKind::Header("X-Token".into())), Secret::new("t"));
    secrets.forget_profile(&profile()).unwrap();
    assert!(keychain.is_empty());
    assert!(secrets.resolve(&profile()).unwrap_err().len() == 3);
}

/// A keychain that fails, as a locked or broken one does.
struct Broken(Mutex<u32>);

impl SecretStore for Broken {
    fn name(&self) -> &'static str {
        "broken"
    }
    fn set(&self, _: &SecretId, _: &Secret) -> Result<(), SecretError> {
        *self.0.lock().unwrap() += 1;
        Err(SecretError::Backend("locked".into()))
    }
    fn get(&self, _: &SecretId) -> Result<Option<Secret>, SecretError> {
        Err(SecretError::Backend("locked".into()))
    }
    fn delete(&self, _: &SecretId) -> Result<(), SecretError> {
        Err(SecretError::Backend("locked".into()))
    }
}

#[test]
fn a_failing_keychain_is_an_error_and_nothing_falls_back() {
    let broken = Arc::new(Broken(Mutex::new(0)));
    let secrets = Secrets::with_keychain(broken.clone());
    let err = secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55"))
        .unwrap_err();
    assert!(matches!(err, SecretError::Backend(_)), "{err:?}");
    assert_eq!(*broken.0.lock().unwrap(), 1);
    // Not kept in memory behind the user's back either.
    assert!(secrets.resolve(&profile()).is_err());
}

#[test]
fn no_debug_line_shows_a_secret() {
    let secrets = Secrets::with_keychain(Arc::new(MemoryStore::default()));
    secrets
        .save(&id(SecretKind::Auth), Secret::new("pa55word"))
        .unwrap();
    secrets.remember_for_session(&id(SecretKind::Identity), Secret::new("k3y-material"));
    let text = format!("{secrets:?} {:?}", secrets.resolve(&profile()));
    assert!(
        !text.contains("pa55word") && !text.contains("k3y-material"),
        "the secret store's Debug output holds a saved or session secret"
    );
    let store = MemoryStore::default();
    store
        .set(&id(SecretKind::Auth), &Secret::new("pa55word"))
        .unwrap();
    let text = format!("{store:?}");
    assert!(
        !text.contains("pa55word"),
        "the memory store's Debug output holds the saved secret"
    );
}

#[test]
fn the_os_keychain_is_a_store_or_a_refusal_never_a_file() {
    match os_keychain() {
        Ok(store) => assert!(!store.name().is_empty()),
        Err(e) => assert!(matches!(e, SecretError::Unavailable(_)), "{e:?}"),
    }
}
