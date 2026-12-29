//! Panics outside the session handlers (decision 0016 §5; crs-mv7v): in `init`,
//! `parse_section`, `parse_global`, `validate_all` and `policy_changed`. A panic while starting or loading fails
//! that start or load with the extension named; one in `policy_changed`, after the load is
//! live, is reported and never stops later reloads.
#![cfg(feature = "ext")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use chisel_core::ext::{
    Capability, Error, ExtPolicy, Extension, PolicyView, Section, SectionSpec, plan_registration,
};
use serde_json::{Value, json};

/// Where `Boom` panics.
#[derive(Clone, Copy, PartialEq)]
enum In {
    Init,
    ParseSection,
    ParseGlobal,
    ValidateAll,
    PolicyChanged,
}

/// An extension with the section `fleet-x` that panics in one method while `armed`.
struct Boom {
    at: In,
    armed: AtomicBool,
    changed: AtomicUsize,
}

impl Boom {
    fn new(at: In) -> Arc<Boom> {
        Arc::new(Boom {
            at,
            armed: AtomicBool::new(true),
            changed: AtomicUsize::new(0),
        })
    }

    fn maybe(&self, at: In) {
        if self.at == at && self.armed.load(Ordering::Relaxed) {
            panic!("boom");
        }
    }
}

impl Extension for Boom {
    fn capability(&self) -> Capability {
        Capability::new("fleet-x", &[1])
    }

    fn init(&self, _: &Value) -> Result<(), Error> {
        self.maybe(In::Init);
        Ok(())
    }

    fn sections(&self) -> Vec<SectionSpec> {
        vec![SectionSpec::new(&["fleet-x"])]
    }

    fn parse_section(&self, _: &str, _: &SectionSpec, _: &Value) -> Result<Section, String> {
        self.maybe(In::ParseSection);
        Ok(Section::new(()))
    }

    fn parse_global(&self, _: &Value) -> Result<Section, String> {
        self.maybe(In::ParseGlobal);
        Ok(Section::new(()))
    }

    fn validate_all(&self, _: &PolicyView) -> Result<(), String> {
        self.maybe(In::ValidateAll);
        Ok(())
    }

    fn policy_changed(&self, _: &PolicyView) {
        self.changed.fetch_add(1, Ordering::Relaxed);
        self.maybe(In::PolicyChanged);
    }
}

fn policy(boom: &Arc<Boom>) -> ExtPolicy {
    let registered: Vec<Arc<dyn Extension>> = vec![boom.clone()];
    ExtPolicy::new(&registered, &registered)
}

/// An identities file whose one identity has a `fleet-x` section; `n` makes each one new.
fn identities(n: u32) -> String {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("system randomness");
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let line = key.public_key().to_openssh().unwrap();
    json!({"alice": {"keys": [line], "fleet-x": {"n": n}}}).to_string()
}

#[test]
fn a_panic_in_init_refuses_the_start_naming_the_extension() {
    let boom = Boom::new(In::Init);
    let registered: Vec<Arc<dyn Extension>> = vec![boom];
    let err = match plan_registration(
        &registered,
        &["fleet-x".into()],
        &Default::default(),
        &[],
        true,
    ) {
        Ok(_) => panic!("started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("\"fleet-x\"") && err.contains("init panicked: boom"),
        "{err}"
    );
}

#[test]
fn a_panic_in_parse_section_fails_the_load_naming_the_extension() {
    let boom = Boom::new(In::ParseSection);
    let err = match policy(&boom).parse(&identities(1)) {
        Ok(_) => panic!("loaded"),
        Err(e) => e.to_string(),
    };
    assert_eq!(
        err,
        "Invalid identities file: identity \"alice\": extension \"fleet-x\": section \
         \"fleet-x\": parse_section panicked: boom"
    );
}

#[test]
fn a_panic_in_parse_global_fails_the_load_naming_the_extension() {
    let boom = Boom::new(In::ParseGlobal);
    let err = policy(&boom)
        .parse_global(Some(json!({"fleet-x": {}})))
        .map(drop)
        .expect_err("refused");
    assert_eq!(err, "ext \"fleet-x\": parse_global panicked: boom");
}

#[test]
fn a_panic_in_validate_all_fails_the_load_naming_the_extension() {
    let boom = Boom::new(In::ValidateAll);
    let err = match policy(&boom).parse(&identities(1)) {
        Ok(_) => panic!("loaded"),
        Err(e) => e.to_string(),
    };
    assert_eq!(
        err,
        "Invalid identities file: extension \"fleet-x\": validate_all panicked: boom"
    );
}

/// The load is already live when `policy_changed` runs: its panic is reported for the log, the
/// generation still moves, and the next reload runs it again.
#[test]
fn a_panic_in_policy_changed_is_reported_and_later_reloads_go_on() {
    let boom = Boom::new(In::PolicyChanged);
    let policy = policy(&boom);
    let (_, staged) = policy.parse(&identities(1)).unwrap();
    assert_eq!(
        policy.publish(staged),
        ["extension \"fleet-x\": policy_changed panicked: boom"]
    );
    assert_eq!(policy.store().generation(), 1);
    boom.armed.store(false, Ordering::Relaxed);
    let (_, staged) = policy.parse(&identities(2)).unwrap();
    assert!(policy.publish(staged).is_empty());
    assert_eq!(policy.store().generation(), 2);
    assert_eq!(boom.changed.load(Ordering::Relaxed), 2);
}
