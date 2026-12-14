//! The shared types of the extension API (decision 0016 §2, §4; crs-nqit): they exist behind
//! the `ext` feature, with the documented shape. Experimental in 0.5: the shape may change in
//! a minor release, with a bumped `API_LEVEL`.
#![cfg(feature = "ext")]

use chisel_rs::ext::{
    API_LEVEL, AuthMethod, Error, Principal, Refusal, RefusalCode, Reply, SessionFacts,
};

#[test]
fn the_api_level_starts_at_one() {
    assert_eq!(API_LEVEL, 2);
}

#[test]
fn a_principal_is_who_authenticated_and_what_they_were_granted() {
    let p = Principal::new("alice", "SHA256:abc", "ssh-ed25519", AuthMethod::Key)
        .with_grants(true, false, true);
    assert_eq!(p.identity(), "alice");
    assert_eq!(p.fingerprint(), "SHA256:abc");
    assert_eq!(p.algorithm(), "ssh-ed25519");
    assert_eq!(p.auth_method(), AuthMethod::Key);
    assert!(p.has_remotes());
    assert!(!p.has_vpn());
    assert!(p.has_mappings());
}

#[test]
fn a_principal_has_no_grants_until_given_some() {
    let p = Principal::new(
        "bob",
        "SHA256:def",
        "ecdsa-sha2-nistp256",
        AuthMethod::Password,
    );
    assert_eq!(p.auth_method(), AuthMethod::Password);
    assert!(!p.has_remotes() && !p.has_vpn() && !p.has_mappings());
}

#[test]
fn a_principal_names_no_certificate_unless_one_bound_the_session() {
    let p = Principal::new("alice", "SHA256:abc", "ssh-ed25519", AuthMethod::Key);
    assert_eq!(p.certificate_fingerprint(), None);
}

#[test]
fn a_certificate_login_names_its_certificate_and_no_key() {
    let p = Principal::certificate("alice", "SHA256:cert").with_grants(true, false, false);
    assert_eq!(p.identity(), "alice");
    assert_eq!(p.auth_method(), AuthMethod::Certificate);
    assert_eq!(p.fingerprint(), "SHA256:cert");
    assert_eq!(p.algorithm(), "x509");
    assert_eq!(p.certificate_fingerprint(), Some("SHA256:cert"));
    assert!(p.has_remotes());
}

#[test]
fn a_two_factor_login_is_a_key_login_that_names_its_certificate() {
    let p = Principal::new("alice", "SHA256:key", "ssh-ed25519", AuthMethod::Key)
        .with_certificate("SHA256:cert");
    assert_eq!(p.auth_method(), AuthMethod::Key);
    assert_eq!(p.fingerprint(), "SHA256:key");
    assert_eq!(p.certificate_fingerprint(), Some("SHA256:cert"));
}

#[test]
fn session_facts_hold_what_the_server_saw() {
    let peer = "192.0.2.7:4000".parse().unwrap();
    let f = SessionFacts::new(Some(peer), 2)
        .with_post_quantum(true)
        .with_mtls_identity("client.example");
    assert_eq!(f.peer_addr(), Some(peer));
    assert!(f.post_quantum());
    assert_eq!(f.mtls_identity(), Some("client.example"));
    assert_eq!(f.version(), 2);
}

#[test]
fn session_facts_default_to_nothing_verified() {
    let f = SessionFacts::new(None, 1);
    assert_eq!(f.peer_addr(), None);
    assert!(!f.post_quantum());
    assert_eq!(f.mtls_identity(), None);
}

#[test]
fn a_refusal_carries_a_code_and_a_short_peer_message() {
    let r = Refusal::new(RefusalCode::Denied, "no grant").with_detail("alice lacks vpn.l2");
    assert_eq!(r.code(), RefusalCode::Denied);
    assert_eq!(r.peer_message(), "no grant");
    assert_eq!(r.detail(), Some("alice lacks vpn.l2"));
    assert_eq!(Refusal::new(RefusalCode::Limit, "full").detail(), None);
}

#[test]
fn the_peer_message_is_capped_and_stripped_of_control_characters() {
    let r = Refusal::new(
        RefusalCode::Invalid,
        format!("a\nb\u{7}{}", "é".repeat(200)),
    );
    let m = r.peer_message();
    assert!(m.len() <= 200, "{} bytes", m.len());
    assert!(m.starts_with("ab") && !m.chars().any(char::is_control));
    assert!(m.is_char_boundary(m.len()));
}

#[test]
fn a_refusal_displays_its_code_and_peer_message_but_not_its_detail() {
    let r = Refusal::new(RefusalCode::Unavailable, "try later").with_detail("secret-ish");
    let text = r.to_string();
    assert!(
        text.contains("try later") && !text.contains("secret-ish"),
        "{text}"
    );
}

#[test]
fn a_reply_is_a_payload() {
    let r = Reply::new(vec![1, 2, 3]);
    assert_eq!(r.payload(), &[1, 2, 3]);
    assert_eq!(r.into_payload(), vec![1, 2, 3]);
    assert!(Reply::default().payload().is_empty());
}

#[test]
fn an_error_names_what_went_wrong() {
    let e = Error::Config("bad mtu".into());
    assert!(e.to_string().contains("bad mtu"), "{e}");
    let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(Error::Failed("boom".into()));
    assert!(boxed.to_string().contains("boom"));
}

/// Registration is reachable from the facade (crs-6uur): the trait and capability from
/// `chisel_rs::ext`, the fields on `chisel_rs::server::Config`.
#[cfg(feature = "server")]
#[test]
fn an_extension_registers_through_the_facade() {
    use chisel_rs::ext::{Capability, Extension};
    use std::sync::Arc;

    struct Demo;
    impl Extension for Demo {
        fn capability(&self) -> Capability {
            Capability::new("demo", &[1])
        }
        fn init(&self, _: &serde_json::Value) -> Result<(), Error> {
            Ok(())
        }
    }
    let mut config = chisel_rs::server::Config::default();
    config.extended = true;
    config.extensions = vec![Arc::new(Demo)];
    config.enabled_extensions = vec!["demo".into()];
    config
        .extension_settings
        .insert("demo".into(), serde_json::json!({}));
    chisel_rs::server::Server::new(config).expect("starts");
}

/// A binary built on the CLI registers its extensions through `cli::run_with` (0016 §8,
/// crs-rzpq): a `Registry` of the extensions, which `--extension NAME` then enables.
#[cfg(feature = "cli")]
#[test]
fn a_binary_registers_extensions_through_cli_run_with() {
    use chisel_rs::cli::{Registry, run_with};
    use chisel_rs::ext::{Capability, Extension};
    use std::sync::Arc;

    struct Named(&'static str);
    impl Extension for Named {
        fn capability(&self) -> Capability {
            Capability::new(self.0, &[1])
        }
        fn init(&self, _: &serde_json::Value) -> Result<(), Error> {
            Ok(())
        }
    }
    let registry = Registry::new()
        .register(Arc::new(Named("demo")))
        .register(Arc::new(Named("other")));
    assert_eq!(registry.names(), ["demo", "other"]);
    assert!(Registry::default().names().is_empty());
    let _: fn(Registry) -> std::process::ExitCode = run_with;
}
