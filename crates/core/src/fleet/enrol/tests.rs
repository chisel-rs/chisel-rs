//! Decision 0015 §14: the enrolment token, the admin side's token store and the node's joined
//! grant.

use std::sync::{Arc, Barrier};
use std::time::Duration;

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKey};

use super::*;
use crate::fleet::limits::Limits;

const MINUTE: Duration = Duration::from_secs(60);

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn public(seed: u8) -> PublicKey {
    key(seed).public_key().clone()
}

fn claims(expires: u64) -> Claims {
    Claims {
        url: "https://admin.example.com".into(),
        fingerprint: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
        domain: "example.com".into(),
        fleet: "home".into(),
        node: "gw-b".into(),
        role: JoinRole::Operator,
        expires,
    }
}

fn token(expires: u64) -> Token {
    Token::mint(&key(1), claims(expires), "s3cret-s3cret-s3cret".into()).unwrap()
}

fn store(name: &str) -> Tokens {
    let dir = std::env::temp_dir().join(format!("chisel-enrol-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Tokens::new(dir.join("tokens.json"))
}

fn claim(node: &str) -> Claim {
    Claim {
        fleet: "home".into(),
        node: node.into(),
        key: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
        address: "192.0.2.7".into(),
    }
}

/// §14.3: the token round-trips, carries its claims, and never shows its secret.
#[test]
fn a_token_round_trips_and_hides_its_secret() {
    let token = token(2000);
    let text = token.encode();
    assert!(text.starts_with(TOKEN_PREFIX), "{text}");
    assert!(!text.contains(char::is_whitespace));
    let back = Token::parse(&format!(" {text}\n")).unwrap();
    assert_eq!(back, token);
    assert_eq!(back.secret(), "s3cret-s3cret-s3cret");
    assert_eq!((back.fleet.as_str(), back.node.as_str()), ("home", "gw-b"));
    assert_eq!(back.role, JoinRole::Operator);
    let shown = format!("{back:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(!back.id().contains("s3cret"));
    assert!(back.id().starts_with("sha256:"), "{}", back.id());
}

/// The node reads a token strictly and within bounds: damaged, oversized, a role of owner,
/// a name outside the rules or text that hides or moves what is around it fail.
#[test]
fn a_bad_token_is_refused() {
    let long = format!("{TOKEN_PREFIX}{}", "A".repeat(MAX_TOKEN_BYTES));
    for bad in [
        "",
        "chisel-join-1:e30",
        "chisel-fleet-1:!!!",
        "chisel-fleet-1:e30",
        long.as_str(),
    ] {
        assert!(Token::parse(bad).is_err(), "{bad:?}");
    }
    let mut owner = claims(2000);
    owner.role = JoinRole::Reader;
    let mut value: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            Token::mint(&key(1), owner, "s".into())
                .unwrap()
                .encode()
                .strip_prefix(TOKEN_PREFIX)
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    for (field, bad) in [
        ("role", "owner"),
        ("node", "a b"),
        ("fleet", ""),
        ("url", "https://x\u{202e}y"),
        ("domain", "ex\u{7}ample.com"),
    ] {
        let good = value[field].clone();
        value[field] = bad.into();
        let text = format!(
            "{TOKEN_PREFIX}{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                value.to_string()
            )
        );
        assert!(Token::parse(&text).is_err(), "{field}: {bad:?}");
        value[field] = good;
    }
    assert!(JoinRole::parse("owner").unwrap_err().contains("never"));
}

/// §14.3: the node verifies the token against its trust anchor alone: another key, another
/// fleet, an altered claim or an expired token are refused.
#[test]
fn a_token_verifies_only_against_the_anchor() {
    let token = token(2000);
    token.verify(&public(1), "home", 1999).unwrap();
    let stranger = token.verify(&public(2), "home", 1999).unwrap_err();
    assert!(stranger.contains("anchor"), "{stranger}");
    let fleet = token.verify(&public(1), "work", 1999).unwrap_err();
    assert!(fleet.contains("fleet"), "{fleet}");
    let expired = token.verify(&public(1), "home", 2000).unwrap_err();
    assert!(expired.contains("expired"), "{expired}");

    // A token signed by a stranger but claiming the anchor as its signer.
    let mut forged = Token::mint(&key(2), claims(2000), "s".into()).unwrap();
    forged.signer = token.signer.clone();
    assert!(forged.verify(&public(1), "home", 1999).is_err());

    // Raising the role after signing breaks the signature.
    let mut raised = Token::mint(
        &key(1),
        Claims {
            role: JoinRole::Reader,
            ..claims(2000)
        },
        "s".into(),
    )
    .unwrap();
    raised.role = JoinRole::Operator;
    let reparsed = Token::parse(&raised.encode()).unwrap();
    assert!(reparsed.verify(&public(1), "home", 1999).is_err());
}

/// §14.3: a token's secret is 256 random bits, stored only as its hash; it lives 15 minutes
/// by default and at most 24 hours; the store file is private to its owner.
#[test]
fn a_stored_token_is_hashed_and_its_life_bounded() {
    let tokens = store("bounded");
    let made = tokens
        .create("home", "gw-b", JoinRole::Reader, DEFAULT_TTL, 1000)
        .unwrap();
    // 32 bytes in unpadded base64url.
    assert_eq!(made.secret.len(), 43, "the token is 32 bytes");
    let file = std::fs::read_to_string(tokens.path()).unwrap();
    assert!(!file.contains(&made.secret));
    assert!(file.contains(&made.id), "{file}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tokens.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(DEFAULT_TTL, 15 * MINUTE);
    let offer = tokens.check(&made.secret, 1000 + 15 * 60 - 1).unwrap();
    assert_eq!(
        (offer.fleet.as_str(), offer.node.as_str()),
        ("home", "gw-b")
    );
    assert_eq!(
        tokens.check(&made.secret, 1000 + 15 * 60).unwrap_err(),
        Refused::Expired
    );
    let long = tokens.create("home", "gw-c", JoinRole::Reader, MAX_TTL + MINUTE, 0);
    assert!(long.unwrap_err().contains("24 hours"));
    assert!(
        tokens
            .create("home", "gw-c", JoinRole::Reader, Duration::ZERO, 0)
            .is_err()
    );
    assert!(
        tokens
            .create("home", "a b", JoinRole::Reader, MINUTE, 0)
            .is_err()
    );
    assert_ne!(
        made.secret,
        tokens
            .create("home", "gw-b", JoinRole::Reader, MINUTE, 0)
            .unwrap()
            .secret
    );
}

/// §14.3, §14.6: the first valid presentation consumes the token; a second is refused as
/// used, an unknown one as unknown, a revoked one as revoked, and the token must be presented
/// for its own fleet and node.
#[test]
fn a_token_is_single_use_and_bound_to_its_fleet_and_node() {
    let tokens = store("single");
    let made = tokens
        .create("home", "gw-b", JoinRole::Operator, MINUTE, 1000)
        .unwrap();
    let rules = Rules::default();
    let other = tokens.consume(&made.secret, 1000, &claim("gw-c"), &rules);
    assert!(matches!(other, Err(Refused::Mismatch(_))), "{other:?}");
    let consumed = tokens
        .consume(&made.secret, 1000, &claim("gw-b"), &rules)
        .unwrap();
    assert_eq!(consumed.id, made.id);
    assert_eq!(consumed.role, JoinRole::Operator);
    assert!(!consumed.pending);
    assert_eq!(
        tokens
            .consume(&made.secret, 1001, &claim("gw-b"), &rules)
            .unwrap_err(),
        Refused::Used
    );
    assert_eq!(tokens.check(&made.secret, 1001).unwrap_err(), Refused::Used);
    assert_eq!(tokens.check("guess", 1001).unwrap_err(), Refused::Unknown);

    let nodes = tokens.nodes().unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node, "gw-b");
    assert_eq!(nodes[0].key, claim("gw-b").key);
    assert!(!nodes[0].pending);

    let revoked = tokens
        .create("home", "gw-d", JoinRole::Reader, MINUTE, 1000)
        .unwrap();
    assert!(tokens.revoke("home", "gw-d").unwrap());
    assert!(!tokens.revoke("home", "gw-d").unwrap());
    assert_eq!(
        tokens.check(&revoked.secret, 1000).unwrap_err(),
        Refused::Revoked
    );
}

/// §14.3: two joins presenting one token at once: exactly one wins.
#[test]
fn concurrent_joins_with_one_token_have_one_winner() {
    let tokens = Arc::new(store("race"));
    let made = tokens
        .create("home", "gw-b", JoinRole::Reader, MINUTE, 1000)
        .unwrap();
    let racers = 8;
    let start = Arc::new(Barrier::new(racers));
    let handles: Vec<_> = (0..racers)
        .map(|_| {
            let (tokens, start, secret) = (tokens.clone(), start.clone(), made.secret.clone());
            std::thread::spawn(move || {
                start.wait();
                tokens.consume(&secret, 1000, &claim("gw-b"), &Rules::default())
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let won = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(won, 1, "{results:?}");
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| *e == Refused::Used)
    );
    assert_eq!(tokens.nodes().unwrap().len(), 1);
}

/// §14.2: `max_nodes` caps the joined nodes, and `confirm` holds a new node as pending until
/// it is accepted.
#[test]
fn max_nodes_and_confirm_bound_the_joins() {
    let tokens = store("max");
    let a = tokens
        .create("home", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    let b = tokens
        .create("home", "gw-b", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    let rules = Rules {
        max_nodes: Some(1),
        confirm: true,
    };
    let first = tokens
        .consume(&a.secret, 0, &claim("gw-a"), &rules)
        .unwrap();
    assert!(first.pending);
    assert_eq!(
        tokens
            .consume(&b.secret, 0, &claim("gw-b"), &rules)
            .unwrap_err(),
        Refused::Full
    );
    // Refused for the cap, the token is still good once there is room.
    assert!(tokens.check(&b.secret, 0).is_ok());
    assert!(tokens.nodes().unwrap()[0].pending);
    assert!(tokens.accept("home", "gw-a").unwrap());
    assert!(!tokens.accept("home", "gw-z").unwrap());
    assert!(!tokens.nodes().unwrap()[0].pending);
}

/// The store is parsed strictly: an unknown field or a damaged file is an error, never a
/// fresh store.
#[test]
fn a_damaged_store_is_an_error() {
    let tokens = store("damaged");
    std::fs::write(tokens.path(), r#"{"tokens":[],"nodes":[],"extra":1}"#).unwrap();
    assert!(
        tokens
            .check("x", 0)
            .is_err_and(|e| matches!(e, Refused::Store(_)))
    );
    std::fs::write(tokens.path(), "not json").unwrap();
    assert!(
        tokens
            .create("home", "gw", JoinRole::Reader, MINUTE, 0)
            .is_err()
    );
}

fn limits(text: &str) -> Limits {
    Limits::parse(text).unwrap()
}

fn now() -> jiff::Timestamp {
    "2026-12-14T00:00:00Z".parse().unwrap()
}

/// §14.4: what a join gives: a grant for the anchor's key, the smaller of the token's role and
/// `join_role`, `join_scopes` ∩ §7 scopes, and `not_after` within `join_max_days`, the
/// node's `max_grant_days` and its `--admin-max-grant`.
#[test]
fn a_join_grants_no_more_than_the_node_allows() {
    let token = token(2000);
    let joined = Joined::new(&token, &limits("{}"), 30, now());
    assert_eq!(joined.source, "join");
    assert_eq!(joined.fleet, "home");
    assert_eq!(joined.token, token.id());
    assert_eq!(joined.key, token.signer);
    assert_eq!(
        joined.role,
        JoinRole::Reader,
        "join_role defaults to reader"
    );
    assert_eq!(
        joined.scopes,
        ["identities.mappings", "identities.vpn", "policy"]
    );
    assert_eq!(
        joined.not_after,
        "2026-12-21T00:00:00Z".parse::<jiff::Timestamp>().unwrap()
    );

    let wide = limits(
        r#"{"scopes": ["policy", "listen"], "join_role": "operator",
            "join_scopes": ["policy", "identities"], "join_max_days": 20,
            "max_grant_days": 10}"#,
    );
    let joined = Joined::new(&token, &wide, 30, now());
    assert_eq!(joined.role, JoinRole::Operator);
    assert_eq!(joined.scopes, ["policy"]);
    assert_eq!(
        joined.not_after,
        "2026-12-24T00:00:00Z".parse::<jiff::Timestamp>().unwrap()
    );
    let flag = Joined::new(&token, &wide, 3, now());
    assert_eq!(
        flag.not_after,
        "2026-12-17T00:00:00Z".parse::<jiff::Timestamp>().unwrap()
    );

    let reader_token = Token::mint(
        &key(1),
        Claims {
            role: JoinRole::Reader,
            ..claims(2000)
        },
        "s".into(),
    )
    .unwrap();
    assert_eq!(
        Joined::new(&reader_token, &wide, 30, now()).role,
        JoinRole::Reader
    );
}

/// §14.4, §14.8: the grant is read again against the node's settings as they are now: a
/// lowered `join_role`, narrowed scopes or a shorter `join_max_days` bind a grant made
/// before, and the result is never `owner`.
#[test]
fn a_joined_grant_follows_the_limits_as_they_are_now() {
    let token = token(2000);
    let wide = limits(r#"{"join_role": "operator", "scopes": ["policy", "identities.vpn"]}"#);
    let joined = Joined::new(&token, &wide, 30, now());
    let grant = joined.grant(&wide, now());
    assert_eq!(grant.role.as_deref(), Some("operator"));
    assert_eq!(grant.signers, [crate::identities::fingerprint(&public(1))]);
    assert_eq!(grant.approvals, 1);

    let narrow = limits(r#"{"scopes": ["policy"], "join_max_days": 1, "approvals": 2}"#);
    let grant = joined.grant(&narrow, now());
    assert_eq!(grant.role.as_deref(), Some("reader"));
    assert_eq!(grant.scopes, ["policy"]);
    assert_eq!(
        grant.not_after,
        Some("2026-12-15T00:00:00Z".parse().unwrap())
    );
    assert_eq!(grant.approvals, 2);
}

fn certified() -> Certified {
    Certified {
        fleet: "home".into(),
        node: "gw-b".into(),
        ca: public(1).to_openssh().unwrap(),
        credential: "cert serial 7".into(),
        endpoint: "https://admin.example.com".into(),
    }
}

/// §14.4 and §14.6 with a fleet CA anchor: the grant names the CA (its admin principal logs
/// in), takes `join_role` and the node's other limits as a token join does, never owner, and
/// has **no signers**: a certificate gives a login, never a bundle signature, so not even the
/// CA's own key can sign for it.
#[test]
fn a_certificate_join_gives_a_login_and_no_signer() {
    let joined = Joined::certified(&certified(), &limits("{}"), 30, now());
    assert!(joined.ca);
    assert_eq!(joined.key, public(1).to_openssh().unwrap());
    assert_eq!(joined.token, "cert serial 7");
    assert_eq!(joined.role, JoinRole::Reader);
    assert_eq!(
        joined.not_after,
        "2026-12-21T00:00:00Z".parse::<jiff::Timestamp>().unwrap()
    );
    let grant = joined.grant(&limits("{}"), now());
    assert_eq!(grant.role.as_deref(), Some("reader"));
    assert!(grant.signers.is_empty(), "{:?}", grant.signers);

    let wide = limits(r#"{"join_role": "operator", "join_max_days": 2, "scopes": ["policy"]}"#);
    let joined = Joined::certified(&certified(), &wide, 30, now());
    let grant = joined.grant(&wide, now());
    assert_eq!(grant.role.as_deref(), Some("operator"));
    assert_eq!(grant.scopes, ["policy"]);
    assert_eq!(
        grant.not_after,
        Some("2026-12-16T00:00:00Z".parse().unwrap())
    );
    assert!(grant.signers.is_empty());

    // The file says which anchor it is for, and round-trips; a file from before has none.
    let text = joined.to_json();
    assert_eq!(Joined::parse(text.as_bytes()).unwrap(), joined);
    let by_token = Joined::new(&token(2000), &limits("{}"), 30, now());
    assert!(!by_token.ca);
    assert!(!by_token.to_json().contains("\"ca\""));
}

/// The joined file is parsed strictly and within bounds, and round-trips.
#[test]
fn the_joined_file_is_strict() {
    let joined = Joined::new(&token(2000), &limits("{}"), 30, now());
    let text = joined.to_json();
    assert_eq!(Joined::parse(text.as_bytes()).unwrap(), joined);
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    for (field, bad) in [
        ("source", serde_json::json!("hand")),
        ("role", serde_json::json!("owner")),
        ("fleet", serde_json::json!("a b")),
        ("endpoint", serde_json::json!("https://x\u{200b}")),
        ("extra", serde_json::json!(1)),
    ] {
        let good = value.get(field).cloned();
        value[field] = bad.clone();
        assert!(
            Joined::parse(value.to_string().as_bytes()).is_err(),
            "{field}: {bad}"
        );
        match good {
            Some(good) => value[field] = good,
            None => {
                value.as_object_mut().unwrap().remove(field);
            }
        }
    }
    assert!(Joined::parse(&vec![b' '; MAX_JOINED_BYTES + 1]).is_err());
}

/// The anchor file holds one public key line and nothing else.
#[test]
fn the_trust_anchor_is_one_public_key() {
    let line = public(1).to_openssh().unwrap();
    assert_eq!(read_anchor(&format!("{line}\n")).unwrap(), public(1));
    for bad in [
        String::new(),
        "not a key".to_owned(),
        format!("{line}\n{line}\n"),
        "x".repeat(MAX_ANCHOR_BYTES + 1),
    ] {
        assert!(read_anchor(&bad).is_err(), "{bad:?}");
    }
}

/// A node rebuilt and enrolled again with a fresh token replaces its own record, so it takes no
/// second slot under `--fleet-max-nodes`.
#[test]
fn a_rejoin_takes_no_extra_slot() {
    let tokens = store("rejoin");
    let rules = Rules {
        max_nodes: Some(1),
        confirm: false,
    };
    let first = tokens
        .create("home", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    tokens
        .consume(&first.secret, 0, &claim("gw-a"), &rules)
        .unwrap();
    let again = tokens
        .create("home", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    tokens
        .consume(&again.secret, 0, &claim("gw-a"), &rules)
        .expect("a re-join replaces the node's own record");
    assert_eq!(tokens.nodes().unwrap().len(), 1);
    let other = tokens
        .create("home", "gw-b", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    assert_eq!(
        tokens
            .consume(&other.secret, 0, &claim("gw-b"), &rules)
            .unwrap_err(),
        Refused::Full
    );
}

/// `revoke` and `accept` act within one fleet: the same node name in another fleet is left
/// alone.
#[test]
fn revoke_and_accept_are_scoped_by_fleet() {
    let tokens = store("scoped");
    let home = tokens
        .create("home", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    let lab = tokens
        .create("lab", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    assert!(tokens.revoke("home", "gw-a").unwrap());
    assert_eq!(tokens.check(&home.secret, 0).unwrap_err(), Refused::Revoked);
    assert!(tokens.check(&lab.secret, 0).is_ok());
    assert!(
        !tokens.revoke("home", &lab.id).unwrap(),
        "an id of another fleet"
    );

    let rules = Rules {
        max_nodes: None,
        confirm: true,
    };
    let home = tokens
        .create("home", "gw-a", JoinRole::Reader, MINUTE, 0)
        .unwrap();
    tokens
        .consume(&home.secret, 0, &claim("gw-a"), &rules)
        .unwrap();
    let in_lab = Claim {
        fleet: "lab".into(),
        ..claim("gw-a")
    };
    tokens.consume(&lab.secret, 0, &in_lab, &rules).unwrap();
    assert!(tokens.accept("lab", "gw-a").unwrap());
    let nodes = tokens.nodes().unwrap();
    let pending = |fleet: &str| nodes.iter().find(|n| n.fleet == fleet).unwrap().pending;
    assert!(pending("home") && !pending("lab"));
}

/// Defence in depth: the node refuses a token that lives longer than 24 hours from now, even
/// signed by its anchor.
#[test]
fn a_token_living_past_a_day_is_refused_by_the_node() {
    let now = 1_000_000;
    let long = token(now + 24 * 3600 + 1);
    let error = long.verify(&public(1), "home", now).unwrap_err();
    assert!(error.contains("24 hours"), "{error}");
    token(now + 24 * 3600)
        .verify(&public(1), "home", now)
        .unwrap();
}

/// The store is read within a byte bound, so a huge file is an error, never parsed.
#[test]
fn the_store_is_read_within_bounds() {
    let tokens = store("store-bytes");
    let mut text = " ".repeat(MAX_STORE_BYTES);
    text.push_str(r#"{"tokens": [], "nodes": []}"#);
    std::fs::write(tokens.path(), text).unwrap();
    match tokens.check("anything", 0) {
        Err(Refused::Store(e)) => assert!(e.contains("bytes"), "{e}"),
        other => panic!("{other:?}"),
    }
}
