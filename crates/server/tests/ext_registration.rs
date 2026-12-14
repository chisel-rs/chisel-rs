//! Registering and enabling extensions (decision 0016 §3, §8; crs-6uur): the checks run in
//! `Server::new`, and an extension runs only if it is registered and enabled. No traffic yet.
#![cfg(feature = "ext")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chisel_core::ext::{API_LEVEL, Capability, Error, Extension};
use chisel_server::{Config, Server};
use serde_json::{Value, json};

struct Fake {
    capability: Capability,
    api_level: u32,
    requires: Vec<&'static str>,
    init_error: Option<&'static str>,
    inits: AtomicUsize,
    seen: Mutex<Option<Value>>,
}

impl Fake {
    fn new(name: &str) -> Fake {
        Fake {
            capability: Capability::new(name, &[1]).with_wire_names([format!("{name}-req")]),
            api_level: API_LEVEL,
            requires: Vec::new(),
            init_error: None,
            inits: AtomicUsize::new(0),
            seen: Mutex::new(None),
        }
    }
}

impl Extension for Fake {
    fn capability(&self) -> Capability {
        self.capability.clone()
    }
    fn api_level(&self) -> u32 {
        self.api_level
    }
    fn requires(&self) -> Vec<&'static str> {
        self.requires.clone()
    }
    fn init(&self, settings: &Value) -> Result<(), Error> {
        self.inits.fetch_add(1, Ordering::SeqCst);
        *self.seen.lock().unwrap() = Some(settings.clone());
        match self.init_error {
            Some(m) => Err(Error::Config(m.into())),
            None => Ok(()),
        }
    }
}

fn config(registered: Vec<Arc<Fake>>, enabled: &[&str]) -> Config {
    let mut c = Config::default();
    c.extended = true;
    // The fakes have wire names, which an enabled extension needs a domain for (0016 A1).
    c.extension_domain = "example.org".into();
    c.extensions = registered
        .into_iter()
        .map(|f| f as Arc<dyn Extension>)
        .collect();
    c.enabled_extensions = enabled.iter().map(|n| (*n).to_owned()).collect();
    c
}

fn refused(c: Config) -> String {
    match Server::new(c) {
        Ok(_) => panic!("the server started"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_registered_and_enabled_extension_is_initialised_with_its_settings() {
    let f = Arc::new(Fake::new("demo"));
    let mut c = config(vec![f.clone()], &["demo"]);
    c.extension_settings
        .insert("demo".into(), json!({ "pool": ["a"] }));
    Server::new(c).expect("starts");
    assert_eq!(f.inits.load(Ordering::SeqCst), 1);
    assert_eq!(*f.seen.lock().unwrap(), Some(json!({ "pool": ["a"] })));
}

#[test]
fn an_enabled_extension_without_settings_gets_an_empty_object() {
    let f = Arc::new(Fake::new("demo"));
    Server::new(config(vec![f.clone()], &["demo"])).expect("starts");
    assert_eq!(*f.seen.lock().unwrap(), Some(json!({})));
}

#[test]
fn a_registered_but_not_enabled_extension_costs_nothing() {
    let f = Arc::new(Fake::new("demo"));
    Server::new(config(vec![f.clone()], &[])).expect("starts");
    assert_eq!(f.inits.load(Ordering::SeqCst), 0);
}

#[test]
fn enabling_an_extension_that_is_not_registered_is_refused() {
    let m = refused(config(vec![], &["ghost"]));
    assert!(m.contains("ghost") && m.contains("no such extension compiled into this binary"));
}

#[test]
fn enabling_an_extension_needs_extended() {
    let mut c = config(vec![Arc::new(Fake::new("demo"))], &["demo"]);
    c.extended = false;
    assert!(refused(c).contains("extended"));
}

#[test]
fn an_unsupported_api_level_is_refused_naming_both_levels() {
    let mut f = Fake::new("demo");
    f.api_level = API_LEVEL + 1;
    let m = refused(config(vec![Arc::new(f)], &[]));
    assert!(m.contains("demo"));
    assert!(m.contains(&(API_LEVEL + 1).to_string()) && m.contains(&API_LEVEL.to_string()));
}

#[test]
fn an_init_error_refuses_the_start_naming_the_extension() {
    let mut f = Fake::new("demo");
    f.init_error = Some("no tap pool");
    let m = refused(config(vec![Arc::new(f)], &["demo"]));
    assert!(m.contains("demo") && m.contains("no tap pool"));
}

#[test]
fn a_requirement_the_binary_does_not_have_is_refused() {
    let mut f = Fake::new("demo");
    f.requires = vec!["nothing-like-it"];
    let m = refused(config(vec![Arc::new(f)], &[]));
    assert!(m.contains("demo") && m.contains("nothing-like-it"));
}

#[test]
fn a_requirement_that_is_registered_but_not_enabled_is_refused_at_start() {
    let mut a = Fake::new("demo");
    a.requires = vec!["base"];
    let base = Arc::new(Fake::new("base"));
    let m = refused(config(vec![Arc::new(a), base], &["demo"]));
    assert!(m.contains("demo") && m.contains("base"));
}

#[test]
fn a_requirement_that_is_enabled_is_met() {
    let mut a = Fake::new("demo");
    a.requires = vec!["base"];
    let base = Arc::new(Fake::new("base"));
    Server::new(config(vec![Arc::new(a), base], &["demo", "base"])).expect("starts");
}

#[test]
fn a_requirement_on_a_built_in_the_server_does_not_run_is_refused() {
    // `identity` is offered only with an identities file.
    let mut f = Fake::new("demo");
    f.requires = vec!["identity"];
    let m = refused(config(vec![Arc::new(f)], &["demo"]));
    assert!(m.contains("demo") && m.contains("identity"));
}

#[test]
fn names_are_checked_at_registration_even_when_not_enabled() {
    let dup = || Arc::new(Fake::new("demo"));
    assert!(refused(config(vec![dup(), dup()], &[])).contains("demo"));
    for built_in in [
        "identity",
        "vpn",
        "vpn-offer",
        "mappings",
        "quic",
        "masque",
        "admin",
    ] {
        let m = refused(config(vec![Arc::new(Fake::new(built_in))], &[]));
        assert!(m.contains(built_in), "{built_in}: {m}");
    }
    for bad in [
        "",
        "Demo",
        "has space",
        "under_score",
        "-lead",
        &"x".repeat(33),
    ] {
        let m = refused(config(vec![Arc::new(Fake::new(bad))], &[]));
        assert!(m.contains("name"), "{bad:?}: {m}");
    }
}

#[test]
fn local_wire_names_may_not_shadow_the_protocol_or_a_built_in() {
    for local in [
        "config",
        "ping",
        "chisel",
        "vpn-setup",
        "mapping-add",
        "Upper",
        "",
    ] {
        let mut f = Fake::new("demo");
        f.capability = Capability::new("demo", &[1]).with_wire_names([local]);
        let m = refused(config(vec![Arc::new(f)], &[]));
        assert!(
            m.contains("demo") && m.contains("wire name"),
            "{local:?}: {m}"
        );
    }
}

#[test]
fn settings_for_an_extension_that_is_not_registered_are_refused() {
    let mut c = config(vec![], &[]);
    c.extension_settings.insert("ghost".into(), json!({}));
    assert!(refused(c).contains("ghost"));
}

/// A name the library does not know, from a settings key or an enabled name, is shown
/// escaped: a control or format character never reaches the log raw (review of PR 481).
#[test]
fn an_unknown_name_is_shown_escaped() {
    let mut c = config(vec![], &[]);
    c.extension_settings
        .insert("gh\nost\u{1b}[31m\u{202e}".into(), json!({}));
    let e = refused(c);
    assert!(
        e.contains(r#"extension "gh\nost\u{1b}[31m\u{202e}""#),
        "{e}"
    );
    assert!(!e.contains(['\n', '\u{1b}', '\u{202e}']), "{e:?}");
    let e = refused(config(vec![], &["x\u{7}"]));
    assert!(e.contains(r#"extension "x\u{7}""#), "{e}");
    assert!(!e.contains('\u{7}'), "{e:?}");
}

#[test]
fn an_extension_with_no_versions_is_refused() {
    let mut f = Fake::new("demo");
    f.capability = Capability::new("demo", &[]);
    assert!(refused(config(vec![Arc::new(f)], &[])).contains("demo"));
}

#[test]
fn a_server_with_no_extensions_is_unchanged() {
    Server::new(Config::default()).expect("starts");
}

#[test]
fn two_extensions_may_not_claim_the_same_wire_name() {
    let mut a = Fake::new("one");
    a.capability = Capability::new("one", &[1]).with_wire_names(["shared"]);
    let mut b = Fake::new("two");
    b.capability = Capability::new("two", &[1]).with_wire_names(["shared"]);
    let m = refused(config(vec![Arc::new(a), Arc::new(b)], &[]));
    assert!(m.contains("two") && m.contains("wire name"));
}

#[test]
fn enabling_an_extension_with_wire_names_needs_extension_domain() {
    let mut c = config(vec![Arc::new(Fake::new("demo"))], &["demo"]);
    c.extension_domain.clear();
    let m = refused(c);
    assert!(
        m.contains("demo") && m.contains("wire names") && m.contains("extension_domain"),
        "{m}"
    );
}

#[test]
fn an_extension_without_wire_names_needs_no_domain() {
    let mut f = Fake::new("demo");
    f.capability = Capability::new("demo", &[1]);
    let mut c = config(vec![Arc::new(f)], &["demo"]);
    c.extension_domain.clear();
    Server::new(c).expect("starts");
}

#[test]
fn a_registered_but_not_enabled_extension_needs_no_domain() {
    let mut c = config(vec![Arc::new(Fake::new("demo"))], &[]);
    c.extension_domain.clear();
    Server::new(c).expect("starts");
}
