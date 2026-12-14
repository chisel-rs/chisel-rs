//! Policy sections of the extension API (decision 0016 §6; crs-37p1): where an extension's
//! section may live in an identity, how the loader treats it, and how a reload publishes it.
#![cfg(feature = "ext")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chisel_core::ext::{
    AuthMethod, Capability, Error, ExtPolicy, Extension, PolicyView, Principal, Section,
    SectionSpec, SessionCtx, SessionFacts, plan_registration,
};
use chisel_core::identities::Identity;
use serde_json::{Value, json};

/// A section as `Demo` validates it: where it was found, and what it said.
#[derive(Debug, PartialEq)]
struct Grant {
    owner: String,
    path: String,
    raw: Value,
}

/// A type no extension here parses into.
struct Other;

/// An extension with sections at the paths it is given; it refuses a section with `"bad"`
/// in it, and (once `reject_all` is set) every cross-section check.
struct Demo {
    name: &'static str,
    specs: Vec<SectionSpec>,
    changed: Mutex<Vec<u64>>,
    reject_all: AtomicBool,
}

impl Demo {
    fn new(name: &'static str, paths: &[&[&str]]) -> Arc<Demo> {
        Arc::new(Demo {
            name,
            specs: paths.iter().map(|p| SectionSpec::new(p)).collect(),
            changed: Mutex::new(Vec::new()),
            reject_all: AtomicBool::new(false),
        })
    }

    fn changes(&self) -> Vec<u64> {
        self.changed.lock().unwrap().clone()
    }
}

impl Extension for Demo {
    fn capability(&self) -> Capability {
        Capability::new(self.name, &[1])
    }

    fn init(&self, _: &Value) -> Result<(), Error> {
        Ok(())
    }

    fn sections(&self) -> Vec<SectionSpec> {
        self.specs.clone()
    }

    fn parse_section(
        &self,
        owner: &str,
        spec: &SectionSpec,
        raw: &Value,
    ) -> Result<Section, String> {
        if raw.get("bad").is_some() {
            return Err(format!("{owner} is bad"));
        }
        Ok(Section::new(Grant {
            owner: owner.to_owned(),
            path: spec.to_string(),
            raw: raw.clone(),
        }))
    }

    fn validate_all(&self, view: &PolicyView) -> Result<(), String> {
        if self.reject_all.load(Ordering::Relaxed) {
            return Err("no section is acceptable today".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for (owner, grant) in view.sections::<Grant>() {
            if let Some(addr) = grant.raw["addr"].as_str()
                && !seen.insert(addr.to_owned())
            {
                return Err(format!("{owner} shares address {addr}"));
            }
        }
        Ok(())
    }

    fn policy_changed(&self, view: &PolicyView) {
        self.changed.lock().unwrap().push(view.generation());
    }
}

fn as_registered(ext: &Arc<Demo>) -> Arc<dyn Extension> {
    ext.clone()
}

/// A policy with `enabled` and `idle` registered, only `enabled` also enabled.
fn policy(enabled: &[&Arc<Demo>], idle: &[&Arc<Demo>]) -> ExtPolicy {
    let on: Vec<_> = enabled.iter().map(|e| as_registered(e)).collect();
    let registered: Vec<_> = enabled
        .iter()
        .chain(idle)
        .map(|e| as_registered(e))
        .collect();
    ExtPolicy::new(&registered, &on)
}

/// The public line of an ed25519 key made up at run time.
fn key(comment: &str) -> String {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("system randomness");
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment(comment);
    key.public_key().to_openssh().unwrap()
}

fn load(
    policy: &ExtPolicy,
    identities: Value,
) -> Result<Vec<Identity>, chisel_core::identities::IdentitiesError> {
    let (ids, staged) = policy.parse(&identities.to_string())?;
    policy.publish(staged);
    Ok(ids)
}

fn rejected(policy: &ExtPolicy, identities: Value) -> String {
    match policy.parse(&identities.to_string()) {
        Ok(_) => panic!("the file loaded"),
        Err(e) => e.to_string(),
    }
}

fn ctx_of(policy: &ExtPolicy, extension: &str, identity: Option<(&str, AuthMethod)>) -> SessionCtx {
    let principal =
        identity.map(|(name, auth)| Principal::new(name, "SHA256:x", "ssh-ed25519", auth));
    SessionCtx::new(1, principal, SessionFacts::new(None, 1))
        .with_policy(policy.store().handle(extension))
}

// --- where a section may live (§6) ----------------------------------------------------------

#[test]
fn a_spec_names_its_path() {
    let spec = SectionSpec::new(&["vpn", "l2"]);
    assert_eq!(spec.path(), ["vpn", "l2"]);
    assert_eq!(spec.to_string(), "vpn.l2");
    assert_eq!(SectionSpec::new(&["fleet-x"]).to_string(), "fleet-x");
}

#[test]
fn a_section_may_be_a_sub_key_of_vpn_or_an_identity_level_field() {
    let nested = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let top = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&nested, &top], &[]);
    let ids = load(
        &policy,
        json!({"alice": {
            "keys": [key("a")],
            "vpn": {"allow": ["10.0.0.0/8"], "l2": {"vlan": 7}},
            "fleet-x": {"pool": "a"},
        }}),
    )
    .unwrap();
    // The built-in parse is as without the sections.
    assert_eq!(ids[0].vpn.as_ref().unwrap().allow.len(), 1);
    let l2 = ctx_of(&policy, "vpn-l2", Some(("alice", AuthMethod::Key)));
    assert_eq!(
        *l2.section::<Grant>().expect("alice has an l2 section"),
        Grant {
            owner: "alice".into(),
            path: "vpn.l2".into(),
            raw: json!({"vlan": 7}),
        }
    );
    let fleet = ctx_of(&policy, "fleet-x", Some(("alice", AuthMethod::Key)));
    assert_eq!(fleet.section::<Grant>().unwrap().raw, json!({"pool": "a"}));
}

#[test]
fn a_vpn_entry_may_hold_nothing_but_an_extension_section() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let policy = policy(&[&l2], &[]);
    let ids = load(
        &policy,
        json!({"alice": {"keys": [key("a")], "vpn": {"l2": {}}}}),
    )
    .unwrap();
    assert_eq!(ids[0].vpn, None, "no L3 grant of its own");
    let ctx = ctx_of(&policy, "vpn-l2", Some(("alice", AuthMethod::Key)));
    assert!(ctx.section::<Grant>().is_some());
}

#[test]
fn an_identity_without_the_section_has_no_grant() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let policy = policy(&[&l2], &[]);
    load(
        &policy,
        json!({
            "alice": {"keys": [key("a")], "vpn": {"l2": {}}},
            "bob": {"keys": [key("b")], "vpn": {"allow": ["10.0.0.0/8"]}},
        }),
    )
    .unwrap();
    let bob = ctx_of(&policy, "vpn-l2", Some(("bob", AuthMethod::Key)));
    assert!(bob.section::<Grant>().is_none(), "absent means no grant");
}

#[test]
fn a_section_nobody_registered_still_fails_the_load() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let policy = policy(&[&l2], &[]);
    let err = rejected(
        &policy,
        json!({"alice": {"keys": [key("a")], "fleet-x": {}}}),
    );
    assert!(
        err.starts_with("Invalid identities file: ") && err.contains("unknown field `fleet-x`"),
        "{err}"
    );
    let err = rejected(
        &policy,
        json!({"alice": {"keys": [key("a")], "vpn": {"allow": ["10.0.0.0/8"], "l9": {}}}}),
    );
    assert!(err.contains("unknown field `l9`"), "{err}");
}

#[test]
fn a_section_of_an_extension_that_is_not_enabled_fails_the_load_naming_it() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[&l2]);
    assert_eq!(
        rejected(
            &policy,
            json!({"alice": {"keys": [key("a")], "vpn": {"allow": ["10.0.0.0/8"], "l2": {}}}})
        ),
        "Invalid identities file: identity \"alice\": section \"vpn.l2\" belongs to extension \
         \"vpn-l2\", which is not enabled"
    );
    // The same for an extension that is registered and nowhere enabled.
    let policy = self::policy(&[], &[&fleet]);
    assert_eq!(
        rejected(
            &policy,
            json!({"alice": {"keys": [key("a")], "fleet-x": {}}})
        ),
        "Invalid identities file: identity \"alice\": section \"fleet-x\" belongs to extension \
         \"fleet-x\", which is not enabled"
    );
}

// --- the extension's own checks (§6.3, §6.5) -------------------------------------------------

#[test]
fn a_section_the_extension_refuses_fails_the_load_naming_identity_extension_and_path() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let policy = policy(&[&l2], &[]);
    assert_eq!(
        rejected(
            &policy,
            json!({
                "alice": {"keys": [key("a")], "vpn": {"l2": {}}},
                "bob": {"keys": [key("b")], "vpn": {"l2": {"bad": 1}}},
            })
        ),
        "Invalid identities file: identity \"bob\": extension \"vpn-l2\": section \"vpn.l2\": \
         bob is bad"
    );
}

#[test]
fn the_cross_section_check_sees_every_identity_and_can_fail_the_load() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    assert_eq!(
        rejected(
            &policy,
            json!({
                "alice": {"keys": [key("a")], "fleet-x": {"addr": "10.0.0.5"}},
                "bob": {"keys": [key("b")], "fleet-x": {"addr": "10.0.0.5"}},
            })
        ),
        "Invalid identities file: extension \"fleet-x\": bob shares address 10.0.0.5"
    );
    load(
        &policy,
        json!({
            "alice": {"keys": [key("a")], "fleet-x": {"addr": "10.0.0.5"}},
            "bob": {"keys": [key("b")], "fleet-x": {"addr": "10.0.0.6"}},
        }),
    )
    .expect("distinct addresses load");
}

// --- reload: all or nothing, the generation and policy_changed (§6.5, §6.6) ------------------

#[test]
fn a_reload_bumps_the_generation_and_tells_the_extension() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    let store = policy.store();
    assert_eq!(store.generation(), 0, "nothing is loaded yet");
    load(
        &policy,
        json!({"a": {"keys": [key("a")], "fleet-x": {"n": 1}}}),
    )
    .unwrap();
    assert_eq!(store.generation(), 1);
    load(
        &policy,
        json!({"a": {"keys": [key("a")], "fleet-x": {"n": 2}}}),
    )
    .unwrap();
    assert_eq!(store.generation(), 2);
    assert_eq!(
        fleet.changes(),
        [1, 2],
        "once per reload, with the new generation"
    );
}

#[test]
fn a_failed_reload_keeps_the_previous_sections_and_generation() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    load(
        &policy,
        json!({"a": {"keys": [key("a")], "fleet-x": {"n": 1}}}),
    )
    .unwrap();
    let ctx = ctx_of(&policy, "fleet-x", Some(("a", AuthMethod::Key)));
    let before = ctx.generation();

    // The extension refuses one section, then the cross-section check refuses the lot.
    rejected(
        &policy,
        json!({"a": {"keys": [key("a")], "fleet-x": {"bad": 1}}}),
    );
    fleet.reject_all.store(true, Ordering::Relaxed);
    rejected(
        &policy,
        json!({"a": {"keys": [key("a")], "fleet-x": {"n": 9}}}),
    );
    // The built-in parse refuses it before the extension is asked.
    rejected(&policy, json!({"a": {"remotes": [], "fleet-x": {}}}));

    assert_eq!(ctx.generation(), before, "nothing was published");
    assert_eq!(ctx.section::<Grant>().unwrap().raw, json!({"n": 1}));
    assert_eq!(
        fleet.changes(),
        [1],
        "the extension heard of the good reload only"
    );
}

#[test]
fn a_reload_replaces_a_section_whole_and_drops_one_that_vanished() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    load(
        &policy,
        json!({
            "a": {"keys": [key("a")], "fleet-x": {"n": 1}},
            "b": {"keys": [key("b")], "fleet-x": {"n": 1}},
        }),
    )
    .unwrap();
    let b = ctx_of(&policy, "fleet-x", Some(("b", AuthMethod::Key)));
    assert!(b.section::<Grant>().is_some());
    load(
        &policy,
        json!({
            "a": {"keys": [key("a")], "fleet-x": {"n": 2}},
            "b": {"keys": [key("b")]},
        }),
    )
    .unwrap();
    assert!(
        b.section::<Grant>().is_none(),
        "the grant vanished with the section"
    );
    let a = ctx_of(&policy, "fleet-x", Some(("a", AuthMethod::Key)));
    assert_eq!(a.section::<Grant>().unwrap().raw, json!({"n": 2}));
}

// --- who sees a section (§6, last paragraphs; 0006 §8) ---------------------------------------

#[test]
fn a_password_session_and_an_unauthenticated_one_never_see_a_section() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    load(
        &policy,
        json!({"alice": {"keys": [key("a")], "fleet-x": {}}}),
    )
    .unwrap();
    // A password user may share a key identity's name; they stay separate (0006 §2).
    let by_password = ctx_of(&policy, "fleet-x", Some(("alice", AuthMethod::Password)));
    assert!(by_password.section::<Grant>().is_none());
    assert!(by_password.section_of::<Grant>("alice").is_none());
    let nobody = ctx_of(&policy, "fleet-x", None);
    assert!(nobody.section::<Grant>().is_none());
}

#[test]
fn a_certificate_identity_sees_its_section_as_a_key_identity_does() {
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&fleet], &[]);
    load(
        &policy,
        json!({"alice": {"keys": [key("a")], "fleet-x": {}}}),
    )
    .unwrap();
    // 0006 §11.2: a certificate signs in an identity, so its sections are its own.
    let by_cert = ctx_of(&policy, "fleet-x", Some(("alice", AuthMethod::Certificate)));
    assert!(by_cert.section::<Grant>().is_some());
}

#[test]
fn an_extension_reads_only_its_own_sections_and_only_as_the_type_it_made() {
    let l2 = Demo::new("vpn-l2", &[&["vpn", "l2"]]);
    let fleet = Demo::new("fleet-x", &[&["fleet-x"]]);
    let policy = policy(&[&l2, &fleet], &[]);
    load(
        &policy,
        json!({
            "alice": {"keys": [key("a")], "vpn": {"l2": {"vlan": 1}}, "fleet-x": {"p": 1}},
            "bob": {"keys": [key("b")], "fleet-x": {"p": 2}},
        }),
    )
    .unwrap();
    let ctx = ctx_of(&policy, "vpn-l2", Some(("bob", AuthMethod::Key)));
    assert!(
        ctx.section::<Grant>().is_none(),
        "bob has no vpn-l2 section"
    );
    // Another identity's section, of this extension only.
    assert_eq!(ctx.section_of::<Grant>("alice").unwrap().path, "vpn.l2");
    assert!(ctx.section_of::<Grant>("nobody").is_none());
    assert!(ctx.section_of::<Other>("alice").is_none(), "wrong type");
}

#[test]
fn a_context_without_a_policy_store_has_no_sections() {
    let ctx = SessionCtx::new(
        1,
        Some(Principal::new(
            "alice",
            "SHA256:x",
            "ssh-ed25519",
            AuthMethod::Key,
        )),
        SessionFacts::new(None, 1),
    );
    assert!(ctx.section::<Grant>().is_none());
    assert_eq!(ctx.generation(), 0);
}

// --- registration of sections (§3, §6) -------------------------------------------------------

fn registration(exts: &[Arc<Demo>]) -> Result<(), String> {
    let registered: Vec<_> = exts.iter().map(as_registered).collect();
    plan_registration(&registered, &[], &Default::default(), &[], true)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn a_registered_extension_with_well_formed_sections_is_accepted() {
    registration(&[
        Demo::new("vpn-l2", &[&["vpn", "l2"], &["vpn", "l2-extra"]]),
        Demo::new("fleet-x", &[&["fleet-x"]]),
    ])
    .expect("accepted");
}

#[test]
fn a_section_path_must_be_the_extensions_own_name_or_a_vpn_sub_key() {
    for (paths, why) in [
        (&[&["other"][..]][..], "must be named after the extension"),
        (
            &[&["fleet-x", "sub"][..]][..],
            "only vpn has extension slots",
        ),
        (&[&["vpn"][..]][..], "must be named after the extension"),
        (&[&["vpn", "allow"][..]][..], "is a built-in key of vpn"),
        (&[&["vpn", "Bad Key"][..]][..], "is not a valid key"),
        (&[&["vpn", "a", "b"][..]][..], "one or two parts"),
        (&[&[][..]][..], "one or two parts"),
    ] {
        let err = registration(&[Demo::new("fleet-x", paths)]).unwrap_err();
        assert!(
            err.starts_with("invalid extension configuration: extension \"fleet-x\": section ")
                && err.contains(why),
            "{paths:?}: {err}"
        );
    }
}

#[test]
fn an_extension_may_not_claim_a_built_in_identity_field() {
    // `keys` and `remotes` are no reserved capability names, but they are identity fields.
    for field in ["keys", "remotes"] {
        let err = registration(&[Demo::new(field, &[&[field]])]).unwrap_err();
        assert!(err.contains("a built-in identity field"), "{field}: {err}");
    }
}

#[test]
fn two_extensions_may_not_claim_the_same_section() {
    let err = registration(&[
        Demo::new("vpn-l2", &[&["vpn", "x"]]),
        Demo::new("vpn-l9", &[&["vpn", "x"]]),
    ])
    .unwrap_err();
    assert!(
        err.contains("section \"vpn.x\" is another extension's"),
        "{err}"
    );
    let err = registration(&[Demo::new("vpn-l2", &[&["vpn", "x"], &["vpn", "x"]])]).unwrap_err();
    assert!(err.contains("section \"vpn.x\" is declared twice"), "{err}");
}

// --- the global ext object, and an extension that was disabled (§6, §8) ---------------------

/// An extension with a section in identities (`spy` in it), a global section, or both, that
/// counts each call the loader makes into it.
#[derive(Default)]
struct Spy {
    identity_section: bool,
    calls: Mutex<Vec<&'static str>>,
    changed: Mutex<Vec<u64>>,
}

impl Spy {
    fn new(identity_section: bool) -> Arc<Spy> {
        Arc::new(Spy {
            identity_section,
            ..Spy::default()
        })
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn changes(&self) -> Vec<u64> {
        self.changed.lock().unwrap().clone()
    }
}

impl Extension for Spy {
    fn capability(&self) -> Capability {
        Capability::new("spy", &[1])
    }

    fn init(&self, _: &Value) -> Result<(), Error> {
        Ok(())
    }

    fn sections(&self) -> Vec<SectionSpec> {
        if self.identity_section {
            vec![SectionSpec::new(&["spy"])]
        } else {
            Vec::new()
        }
    }

    fn parse_section(&self, _: &str, _: &SectionSpec, _: &Value) -> Result<Section, String> {
        self.calls.lock().unwrap().push("parse_section");
        Ok(Section::new(()))
    }

    fn parse_global(&self, raw: &Value) -> Result<Section, String> {
        self.calls.lock().unwrap().push("parse_global");
        Ok(Section::new(raw.clone()))
    }

    fn validate_all(&self, _: &PolicyView) -> Result<(), String> {
        self.calls.lock().unwrap().push("validate_all");
        Ok(())
    }

    fn policy_changed(&self, view: &PolicyView) {
        self.changed.lock().unwrap().push(view.generation());
    }
}

/// Load `identities` and the global `ext` object `ext` (none when `None`) as one reload.
fn load_with_global(policy: &ExtPolicy, identities: Value, ext: Option<Value>) {
    let (_, staged) = policy.parse(&identities.to_string()).unwrap();
    let globals = policy.parse_global(ext).unwrap();
    policy.publish(staged.with_global(Arc::default(), globals));
}

/// An extension with no identity section and only a global one is told of the load that
/// brings it, the one that changes it and the one that removes it, then no more.
#[test]
fn an_extension_with_only_a_global_section_is_told_when_it_comes_changes_and_goes() {
    let spy = Spy::new(false);
    let on: Vec<Arc<dyn Extension>> = vec![spy.clone()];
    let policy = ExtPolicy::new(&on, &on);
    let ctx = SessionCtx::new(1, None, SessionFacts::new(None, 1))
        .with_policy(policy.store().handle("spy"));
    let ids = json!({"a": {"keys": [key("a")]}});
    load_with_global(&policy, ids.clone(), Some(json!({"spy": {"n": 1}})));
    load_with_global(&policy, ids.clone(), Some(json!({"spy": {"n": 2}})));
    assert_eq!(
        *ctx.policy().global_section::<Value>().unwrap(),
        json!({"n": 2})
    );
    load_with_global(&policy, ids.clone(), None);
    assert!(ctx.policy().global_section::<Value>().is_none());
    load_with_global(&policy, ids, None);
    assert_eq!(
        spy.changes(),
        [1, 2, 3],
        "not told of a load it has no part in"
    );
}

/// Once the host has disabled an extension (`disable_extension` or the breaker), a reload no
/// longer calls it: its sections and `ext` entry are left unread, and the reload goes on.
#[test]
fn a_reload_after_the_extension_was_disabled_does_not_call_it() {
    let spy = Spy::new(true);
    let on: Vec<Arc<dyn Extension>> = vec![spy.clone()];
    let policy = ExtPolicy::new(&on, &on);
    let log = chisel_core::log::Logger::new("test", false, None);
    let host = chisel_core::ext::Host::new(
        &on,
        std::time::Duration::from_secs(1),
        8,
        std::time::Duration::from_secs(1),
        log,
    )
    .with_policy(policy.store());
    let ids = json!({"a": {"keys": [key("a")], "spy": {"n": 1}}});
    load_with_global(&policy, ids.clone(), Some(json!({"spy": {"n": 1}})));
    assert_eq!(spy.changes(), [1]);
    assert!(host.disable("spy", "disabled by the test"));
    let before = spy.calls();
    load_with_global(&policy, ids, Some(json!({"spy": {"n": 2}})));
    assert_eq!(spy.calls(), before, "not parsed or validated once disabled");
    assert_eq!(spy.changes(), [1], "not told once disabled");
    assert_eq!(policy.store().generation(), 2, "the reload itself went on");
}
