//! The fleet bundle (decision 0015 §5, §10): `fixtures/fleet_bundle.json`, whose signatures
//! `ssh-keygen` and `openssl` made, the checks a node makes, and interop with `ssh-keygen -Y`
//! both ways. Every private key here is made at run time.

#[path = "common/sshsig.rs"]
mod sshsig;

use chisel_core::fleet::bundle::{
    self, Applied, Body, Bundle, Error, Expect, MAX_BYTES, MAX_SIGNATURES,
};
use chisel_core::fleet::canonical;
use chisel_core::identities::fingerprint;
use jiff::Timestamp;
use russh::keys::PrivateKey;
use serde_json::{Map, Value, json};
use sshsig::{Scratch, key, print, ssh_keygen, ssh_keygen_verify};

const DOMAIN: &str = "chisel.test";
/// Node ids in the shape OpenSSH prints: `SHA256:` and 43 base64 characters.
const NODE: &str = "SHA256:nodenodenodenodenodenodenodenodenodenodenod";
const OTHER: &str = "SHA256:otherotherotherotherotherotherotherotheroth";
const BASE: &str = "sha256:base";

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/fleet_bundle.json"
    );
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(file["schema"], "chisel-rs/fleet-bundle/v1");
    file
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn time(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn body() -> Body {
    Body {
        fleet: "home".into(),
        target: NODE.into(),
        seq: 8,
        prev: Some(BASE.into()),
        issued: time("2026-12-07T10:00:00Z"),
        not_after: time("2026-12-07T10:15:00Z"),
        config: json!({"vpn": {"allow": ["10.99.0.0/24"]}})
            .as_object()
            .unwrap()
            .clone(),
        overrides: None,
    }
}

fn signed(body: Body, keys: &[&PrivateKey]) -> Bundle {
    let mut bundle = Bundle::new(body);
    for k in keys {
        bundle.sign(k, DOMAIN).unwrap();
    }
    bundle
}

/// What the node of [`body`] expects: it applied `seq` 7 and trusts `signers`.
fn expect(signers: &[String]) -> Expect<'_> {
    Expect {
        node: NODE,
        fleet: Some("home"),
        domain: DOMAIN,
        signers,
        approvals: 1,
        applied: Some(Applied { seq: 7, hash: BASE }),
        now: time("2026-12-07T10:05:00Z"),
    }
}

#[track_caller]
fn refused(bundle: &Bundle, expect: &Expect<'_>, code: &str) -> Error {
    let error = bundle.verify(expect).expect_err("the bundle is refused");
    assert_eq!(error.code(), code, "{error}");
    error
}

#[test]
fn canonical_json_matches_the_fixture() {
    for case in fixture()["canonical"].as_array().unwrap() {
        let (name, input) = (text(&case["name"]), text(&case["input"]));
        let parsed = canonical::parse(input.as_bytes());
        if case["error"] == true {
            assert!(parsed.is_err(), "{name}: accepted {parsed:?}");
            continue;
        }
        let bytes = canonical::encode(&parsed.expect(name)).expect(name);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            text(&case["canonical"]),
            "{name}"
        );
    }
}

#[test]
fn canonical_json_refuses_a_float_value() {
    assert!(canonical::encode(&json!({"a": [1.0]})).is_err());
}

/// The fingerprints and public key lines of the fixture's `names`.
fn fixture_signers(file: &Value, names: &Value) -> Vec<(String, String)> {
    names
        .as_array()
        .unwrap()
        .iter()
        .map(|name| {
            let line = text(&file["keys"][text(name)]);
            let key = russh::keys::PublicKey::from_openssh(line).unwrap();
            (fingerprint(&key), line.to_owned())
        })
        .collect()
}

#[test]
fn fixture_bundles_parse_hash_and_verify() {
    let file = fixture();
    let node = text(&file["node"]);
    for case in file["bundles"].as_array().unwrap() {
        let name = text(&case["name"]);
        let document = serde_json::to_vec_pretty(&case["document"]).unwrap();
        let bundle = Bundle::parse(&document).expect(name);
        let bytes = bundle.signed_bytes().expect(name);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            text(&case["signed_bytes"]),
            "{name}"
        );
        assert_eq!(bundle.hash().expect(name), text(&case["hash"]), "{name}");
        let signers: Vec<String> = fixture_signers(&file, &case["signers"])
            .into_iter()
            .map(|(print, _)| print)
            .collect();
        let applied = bundle
            .body
            .prev
            .clone()
            .map(|hash| (bundle.body.seq - 1, hash));
        let verified = bundle
            .verify(&Expect {
                node,
                fleet: Some("home"),
                domain: text(&file["domain"]),
                signers: &signers,
                approvals: u32::try_from(signers.len()).unwrap(),
                applied: applied
                    .as_ref()
                    .map(|(seq, hash)| Applied { seq: *seq, hash }),
                now: time("2026-12-07T10:05:00Z"),
            })
            .expect(name);
        let mut sorted = signers.clone();
        sorted.sort();
        assert_eq!(verified.signers, sorted, "{name}");
        let again = Bundle::parse(&bundle.to_json().unwrap()).expect(name);
        assert_eq!(again, bundle, "{name}: the document round-trips");
    }
}

#[test]
fn a_signed_bundle_verifies() {
    let admin = key();
    let bundle = signed(body(), &[&admin]);
    let signers = [print(&admin)];
    let verified = bundle.verify(&expect(&signers)).unwrap();
    assert_eq!(verified.signers, signers);
    assert_eq!(verified.hash, bundle.hash().unwrap());
    assert_eq!(verified.node_override, None);
}

#[test]
fn the_namespace_binds_the_domain() {
    assert_eq!(bundle::namespace(DOMAIN), "chisel-fleet-bundle@chisel.test");
    let admin = key();
    let mut bundle = Bundle::new(body());
    bundle.sign(&admin, "other.test").unwrap();
    refused(&bundle, &expect(&[print(&admin)]), "Invalid");
}

#[test]
fn a_changed_body_fails_its_signature() {
    let admin = key();
    let signers = [print(&admin)];
    let mut bundle = signed(body(), &[&admin]);
    bundle.body.config.insert("extensions".into(), json!([]));
    refused(&bundle, &expect(&signers), "Invalid");
}

#[test]
fn a_signature_under_another_keys_name_is_invalid() {
    let (admin, other) = (key(), key());
    let mut bundle = signed(body(), &[&admin]);
    bundle.signatures[0].key = print(&other);
    refused(&bundle, &expect(&[print(&admin), print(&other)]), "Invalid");
}

#[test]
fn a_signer_outside_the_grant_is_denied_without_naming_the_listed_keys() {
    let (admin, stranger) = (key(), key());
    let signers = [print(&admin)];
    let bundle = signed(body(), &[&admin, &stranger]);
    let error = refused(&bundle, &expect(&signers), "Denied");
    assert!(!error.to_string().contains(&signers[0]), "{error}");
}

#[test]
fn an_unsigned_bundle_needs_approvals() {
    let signers = [print(&key())];
    let mut expect = expect(&signers);
    expect.approvals = 0;
    let error = refused(&Bundle::new(body()), &expect, "NeedApprovals");
    assert_eq!(error, Error::NeedApprovals { need: 1, have: 0 });
}

#[test]
fn approvals_count_distinct_signers() {
    let (one, two) = (key(), key());
    let signers = [print(&one), print(&two)];
    let mut two_person = expect(&signers);
    two_person.approvals = 2;
    let twice = signed(body(), &[&one, &one]);
    assert_eq!(
        refused(&twice, &two_person, "NeedApprovals"),
        Error::NeedApprovals { need: 2, have: 1 }
    );
    let both = signed(body(), &[&one, &two, &one]);
    assert_eq!(both.verify(&two_person).unwrap().signers.len(), 2);
}

#[test]
fn a_node_accepts_only_its_own_target() {
    let admin = key();
    let signers = [print(&admin)];
    for target in [OTHER, "*", "fleet", ""] {
        let mut b = body();
        b.target = target.into();
        refused(&signed(b, &[&admin]), &expect(&signers), "Invalid");
    }
}

#[test]
fn a_fleet_target_needs_overrides_and_returns_the_nodes_own() {
    let admin = key();
    let signers = [print(&admin)];
    let mut b = body();
    b.target = "fleet".into();
    b.overrides = json!({NODE: {"vpn": {"allow": []}}, OTHER: {}})
        .as_object()
        .cloned();
    let bundle = signed(b, &[&admin]);
    let verified = bundle.verify(&expect(&signers)).unwrap();
    assert_eq!(verified.node_override, Some(&json!({"vpn": {"allow": []}})));
}

/// [`body`] for the whole fleet, carrying `overrides`.
fn for_the_fleet(overrides: Value) -> Body {
    let mut b = body();
    b.target = "fleet".into();
    b.overrides = overrides.as_object().cloned();
    b
}

/// 0015 §5: the signatures cover every override, so changing, removing or adding another
/// node's entry fails them, though this node's own entry is untouched.
#[test]
fn tampering_with_another_nodes_override_fails_the_signature() {
    let admin = key();
    let signers = [print(&admin)];
    let overrides = json!({NODE: {"vpn": {"allow": []}}, OTHER: {"vpn": {"allow": []}}});
    let good = signed(for_the_fleet(overrides), &[&admin]);
    good.verify(&expect(&signers)).unwrap();
    let as_signed = good.body.overrides.clone().unwrap();
    let mut widened = as_signed.clone();
    widened.insert(OTHER.into(), json!({"vpn": {"allow": ["0.0.0.0/0"]}}));
    let mut removed = as_signed.clone();
    removed.remove(OTHER);
    let mut added = as_signed;
    added.insert(OTHER.replace("other", "third"), json!({}));
    for overrides in [widened, removed, added] {
        let mut bundle = good.clone();
        bundle.body.overrides = Some(overrides);
        let error = refused(&bundle, &expect(&signers), "Invalid");
        assert!(error.to_string().contains("does not verify"), "{error}");
    }
}

/// 0015 §5: a node takes the entry under exactly its own id; one that differs only in case is
/// another node's, and the node applies the shared config.
#[test]
fn only_the_nodes_exact_id_selects_its_override() {
    let admin = key();
    let signers = [print(&admin)];
    let upper = format!("SHA256:{}", NODE["SHA256:".len()..].to_uppercase());
    let bundle = signed(
        for_the_fleet(json!({upper: {"vpn": {"allow": []}}})),
        &[&admin],
    );
    assert_eq!(
        bundle.verify(&expect(&signers)).unwrap().node_override,
        None
    );
}

/// 0015 §5: every key of `overrides` is a node id in the shape OpenSSH prints, and every entry
/// a patch object. Anything else is refused whole, not skipped, so no node silently applies the
/// shared config instead of the entry its signers meant; the refusal echoes no key.
#[test]
fn overrides_are_keyed_by_node_ids_and_hold_patch_objects() {
    let admin = key();
    let good = signed(for_the_fleet(json!({NODE: {}})), &[&admin]);
    let good: Value = serde_json::from_slice(&good.to_json().unwrap()).unwrap();
    Bundle::parse(good.to_string().as_bytes()).unwrap();
    let tail = &NODE["SHA256:".len()..];
    for (key, entry) in [
        (NODE.to_owned(), json!([])),
        (NODE.to_owned(), json!("x")),
        (NODE.to_owned(), json!(null)),
        (NODE.to_owned(), json!(1)),
        (format!("sha256:{tail}"), json!({})),
        (format!("{NODE}\u{200b}"), json!({})),
        (format!("SHA256:\u{ff4e}{}", &tail[1..]), json!({})),
        (format!("SHA256:{}=", &tail[1..]), json!({})),
        (format!("{NODE}A"), json!({})),
        ("SHA256:node".to_owned(), json!({})),
        ("fleet".to_owned(), json!({})),
        ("*".to_owned(), json!({})),
        (String::new(), json!({})),
    ] {
        let mut bad = good.clone();
        bad["overrides"] = json!({ key.clone(): entry.clone() });
        let error = Bundle::parse(bad.to_string().as_bytes()).expect_err(&key);
        assert_eq!(error.code(), "Invalid", "{key:?} = {entry}: {error}");
        let text = error.to_string();
        assert!(
            text.chars().all(|c| c == ' ' || c.is_ascii_graphic()),
            "{text:?}"
        );
        assert!(!text.contains(tail), "the key is not echoed: {text}");
    }
}

/// 0015 §4: the overrides of one bundle are bounded in number as the document is in size: at
/// most 1024 entries, more is `Limit`.
#[test]
fn the_overrides_are_capped_at_1024_entries() {
    let entries = |n: usize| -> Value {
        (0..n)
            .map(|i| (format!("SHA256:{i:0>43}"), json!({})))
            .collect::<Map<_, _>>()
            .into()
    };
    let admin = key();
    let at = signed(for_the_fleet(entries(1024)), &[&admin]);
    Bundle::parse(&at.to_json().unwrap()).unwrap();
    // Nothing signs one over the cap, so the document is written by hand.
    let mut over: Value = serde_json::from_slice(&at.to_json().unwrap()).unwrap();
    over["overrides"] = entries(1025);
    let error = Bundle::parse(over.to_string().as_bytes()).unwrap_err();
    assert_eq!(error.code(), "Limit", "{error}");
}

/// 0015 §5: signing checks `overrides` as a node will, so no library caller signs a bundle
/// that every node then refuses: the signed bytes, and so every signature, need it.
#[test]
fn signing_checks_the_overrides_as_a_node_will() {
    let admin = key();
    let many: Value = (0..1025)
        .map(|i| (format!("SHA256:{i:0>43}"), json!({})))
        .collect::<Map<_, _>>()
        .into();
    for (overrides, code) in [
        (json!({"SHA256:node": {}}), "Invalid"),
        (json!({NODE: []}), "Invalid"),
        (many, "Limit"),
    ] {
        let mut bundle = Bundle::new(for_the_fleet(overrides));
        let error = bundle.sign(&admin, DOMAIN).unwrap_err();
        assert_eq!(error.code(), code, "{error}");
        assert_eq!(bundle.signed_bytes().unwrap_err().code(), code);
        assert!(bundle.signatures.is_empty());
    }
}

#[test]
fn another_fleets_bundle_is_invalid() {
    let admin = key();
    let signers = [print(&admin)];
    let bundle = signed(body(), &[&admin]);
    let mut other = expect(&signers);
    other.fleet = Some("work");
    refused(&bundle, &other, "Invalid");
    other.fleet = None;
    bundle.verify(&other).unwrap();
}

#[test]
fn expiry_seq_and_prev_are_checked() {
    let admin = key();
    let signers = [print(&admin)];
    let bundle = signed(body(), &[&admin]);

    let mut late = expect(&signers);
    late.now = bundle.body.not_after;
    refused(&bundle, &late, "Stale");

    for seq in [8, 9] {
        let mut replayed = expect(&signers);
        replayed.applied = Some(Applied { seq, hash: BASE });
        refused(&bundle, &replayed, "Stale");
    }

    let mut moved = expect(&signers);
    moved.applied = Some(Applied {
        seq: 7,
        hash: "sha256:moved",
    });
    refused(&bundle, &moved, "Conflict");

    let mut fresh = expect(&signers);
    fresh.applied = None;
    refused(&bundle, &fresh, "Conflict");
}

#[test]
fn parse_refuses_malformed_documents() {
    let admin = key();
    let good: Value =
        serde_json::from_slice(&signed(body(), &[&admin]).to_json().unwrap()).unwrap();
    Bundle::parse(good.to_string().as_bytes()).unwrap();
    for (field, value) in [
        ("format", json!(2)),
        ("seq", json!(0)),
        ("seq", json!(-1)),
        ("target", json!(7)),
        ("config", json!([])),
        ("overrides", json!([])),
        ("not_after", json!("soon")),
        ("not_after", json!("2026-12-07T10:00:00Z")),
        // Another spelling of the same instant would not re-encode to the signed bytes.
        ("not_after", json!("2026-12-07T10:15:00+00:00")),
        ("signatures", json!({})),
        ("signatures", json!([{"key": "SHA256:x"}])),
        ("extra", json!(1)),
    ] {
        let mut bad = good.clone();
        bad[field] = value.clone();
        let error = Bundle::parse(bad.to_string().as_bytes()).expect_err(field);
        assert_eq!(error.code(), "Invalid", "{field} = {value}: {error}");
    }
    for field in ["format", "fleet", "prev", "issued", "config", "signatures"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(field);
        let error = Bundle::parse(bad.to_string().as_bytes()).expect_err(field);
        assert_eq!(error.code(), "Invalid", "without {field}: {error}");
    }
}

#[test]
fn size_and_signature_count_are_capped() {
    let huge = vec![b' '; MAX_BYTES + 1];
    assert_eq!(Bundle::parse(&huge).unwrap_err().code(), "Limit");
    let admin = key();
    let mut bundle = signed(body(), &[&admin]);
    bundle.signatures = vec![bundle.signatures[0].clone(); MAX_SIGNATURES + 1];
    refused(&bundle, &expect(&[print(&admin)]), "Limit");
}

#[test]
fn ssh_keygen_verifies_our_signatures() {
    let dir = Scratch::new("fleet-verify");
    let admin = key();
    let bundle = signed(body(), &[&admin]);
    let public = admin.public_key().to_openssh().unwrap();
    let message = bundle.signed_bytes().unwrap();
    let ns = bundle::namespace(DOMAIN);
    ssh_keygen_verify(&dir.0, &public, &ns, &message, &bundle.signatures[0].sig).unwrap();
}

#[test]
fn we_verify_ssh_keygens_signatures() {
    let dir = Scratch::new("fleet-sign");
    ssh_keygen(
        &dir.0,
        &["-q", "-t", "ed25519", "-N", "", "-f", "admin"],
        b"",
    )
    .unwrap();
    let public = std::fs::read_to_string(dir.0.join("admin.pub")).unwrap();
    let signer = fingerprint(&russh::keys::PublicKey::from_openssh(public.trim()).unwrap());
    let mut bundle = Bundle::new(body());
    let ns = bundle::namespace(DOMAIN);
    let armored = ssh_keygen(
        &dir.0,
        &["-Y", "sign", "-f", "admin", "-n", &ns],
        &bundle.signed_bytes().unwrap(),
    )
    .unwrap();
    bundle.add_signature(&armored).unwrap();
    assert_eq!(bundle.signatures[0].key, signer);
    bundle.verify(&expect(&[signer])).unwrap();
}

/// The goldens are only as good as OpenSSH's agreement with them.
#[test]
fn ssh_keygen_verifies_the_fixture_signatures() {
    let dir = Scratch::new("fleet-fixture");
    let file = fixture();
    for case in file["bundles"].as_array().unwrap() {
        let signers = fixture_signers(&file, &case["signers"]);
        for (i, (_, public)) in signers.iter().enumerate() {
            ssh_keygen_verify(
                &dir.0,
                public,
                &bundle::namespace(text(&file["domain"])),
                text(&case["signed_bytes"]).as_bytes(),
                text(&case["document"]["signatures"][i]["sig"]),
            )
            .unwrap_or_else(|e| panic!("{}: {e}", text(&case["name"])));
        }
    }
}

/// A hardware key's signature without the user-presence flag means nobody touched the token:
/// the maths holds, and it still must not count.
#[test]
fn an_sk_signature_without_user_presence_is_invalid() {
    let file = fixture();
    let untouched = &file["untouched"];
    let public = russh::keys::PublicKey::from_openssh(text(&untouched["public_key"])).unwrap();
    let bundle = Bundle::parse(untouched["document"].to_string().as_bytes()).unwrap();
    let signers = [fingerprint(&public)];
    let expect = Expect {
        node: text(&file["node"]),
        domain: text(&file["domain"]),
        applied: Some(Applied {
            seq: bundle.body.seq - 1,
            hash: bundle.body.prev.as_deref().unwrap(),
        }),
        ..expect(&signers)
    };
    let error = refused(&bundle, &expect, "Invalid");
    assert!(error.to_string().contains("user presence"), "{error}");
}
