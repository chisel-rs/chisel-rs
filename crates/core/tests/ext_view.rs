//! `ctx.policy()` (decision 0016 §4, §7; crs-h5u7): the live global lists and the generation,
//! for the evaluator.
#![cfg(feature = "ext")]

use std::sync::Arc;

use chisel_core::ext::policy::{Consumer, Denial, Flow, Proto, parse_lists};
use chisel_core::ext::{AuthMethod, ExtPolicy, Principal, SessionCtx, SessionFacts};

#[test]
fn a_context_evaluates_a_grant_against_the_live_global_lists() {
    let policy = ExtPolicy::new(&[], &[]);
    let ctx = SessionCtx::new(
        1,
        Some(Principal::new(
            "alice",
            "SHA256:a",
            "ssh-ed25519",
            AuthMethod::Key,
        )),
        SessionFacts::new(None, 1),
    )
    .with_policy(policy.store().handle("demo"));
    let grant = parse_lists(r#"{"allow":["*"]}"#).unwrap();
    let flow = Flow::new(
        Consumer::Identity {
            name: "alice",
            address: None,
        },
        "10.8.0.1:80".parse().unwrap(),
        Proto::Tcp,
    );
    let before = ctx.policy();
    assert_eq!(before.evaluate(&grant, &flow), Ok(()));

    let global = chisel_core::policy::parse_lists(r#"{"deny":["10.8.0.0/16"]}"#).unwrap();
    let (_, staged) = policy.parse(r#"{}"#).unwrap();
    policy.publish(staged.with_global(Arc::new(global), Default::default()));

    let after = ctx.policy();
    assert!(after.generation() > before.generation());
    assert_eq!(
        after.evaluate(&grant, &flow),
        Err(Denial::Deny {
            global: true,
            index: 0
        })
    );
}
