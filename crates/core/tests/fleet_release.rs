//! The fleet release (decision 0021 §4): one signed header over a Merkle root of per-node
//! leaves. `fixtures/fleet_release.json` (written by `scripts/fleet-release-fixtures`, an
//! implementation of its own in Python) pins the leaves, roots and proofs; `ssh-keygen -Y`
//! checks the header signature both ways; and every check a node makes is refused with its code.
//! Every private key here is made at run time.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chisel_core::fleet::bundle::{self, Bundle, Error, MAX_SIGNATURES};
use chisel_core::fleet::release::{
    self, Accepted, Change, Digest, Expect, Header, MAX_PROOF, Own, Part, Rollout, Side, Step, View,
};
use chisel_core::identities::fingerprint;
use jiff::Timestamp;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use serde_json::{Map, Value, json};

const DOMAIN: &str = "chisel.test";
const NODE: &str = "SHA256:node-b";
const LIMIT: usize = 1 << 20;

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/fleet_release.json"
    );
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(file["schema"], "chisel-rs/fleet-release/v1");
    file
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string")
}

fn time(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn digest(v: &Value) -> Digest {
    Digest::parse(text(v)).expect("a sha256: digest")
}

fn salt(v: &Value) -> [u8; 32] {
    let hex = text(v);
    let mut salt = [0u8; 32];
    for (i, byte) in salt.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    salt
}

fn object(v: &Value) -> Map<String, Value> {
    v.as_object().expect("an object").clone()
}

fn view_of(v: &Value) -> View {
    assert_eq!(v["format"], 2);
    View {
        fleet: text(&v["fleet"]).into(),
        target: text(&v["target"]).into(),
        config: object(&v["config"]),
    }
}

fn rollout_of(v: &Value) -> Rollout {
    Rollout {
        wave: v["wave"].as_u64().unwrap(),
        not_before: time(text(&v["not_before"])),
    }
}

fn proof_of(v: &Value) -> Vec<Step> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|step| Step {
            side: match text(&step["side"]) {
                "left" => Side::Left,
                "right" => Side::Right,
                other => panic!("side {other}"),
            },
            hash: digest(&step["hash"]),
        })
        .collect()
}

/// The leaf of every fixture node, its view's hash and its proof's walk to the root, and the
/// header's canonical bytes, all as the Python generator computed them.
#[test]
fn leaves_roots_and_proofs_match_the_fixture() {
    for tree in fixture()["trees"].as_array().unwrap() {
        let name = text(&tree["name"]);
        let root = digest(&tree["root"]);
        let mut leaves = Vec::new();
        for node in tree["nodes"].as_array().unwrap() {
            let view = view_of(&node["view"]);
            assert_eq!(view.hash().unwrap(), text(&node["view_hash"]), "{name}");
            let leaf =
                release::leaf(&salt(&node["salt"]), &view, &rollout_of(&node["rollout"])).unwrap();
            assert_eq!(leaf, digest(&node["leaf"]), "{name}");
            assert_eq!(leaf.to_string(), text(&node["leaf"]), "{name}");
            let proof = proof_of(&node["proof"]);
            assert_eq!(release::root_of(&leaf, &proof), root, "{name}");
            leaves.push((leaf, proof));
        }
        let only: Vec<Digest> = leaves.iter().map(|(leaf, _)| *leaf).collect();
        let (built, proofs) = release::tree(&only).unwrap();
        assert_eq!(built, root, "{name}: the builder's root");
        let expected: Vec<Vec<Step>> = leaves.into_iter().map(|(_, proof)| proof).collect();
        assert_eq!(proofs, expected, "{name}: the builder's proofs");

        let header = Header::from_value(tree["header"].clone()).unwrap();
        assert_eq!(header.root, root);
        assert_eq!(
            String::from_utf8(header.signed_bytes().unwrap()).unwrap(),
            text(&tree["signed_bytes"]),
            "{name}"
        );
    }
}

#[test]
fn the_tree_of_no_leaves_is_none() {
    assert!(release::tree(&[]).is_none());
}

fn key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("system randomness");
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

fn print(key: &PrivateKey) -> String {
    fingerprint(key.public_key())
}

/// A release of 128 for `home`, issued at 10:00 for a week, over three nodes: `NODE` and two
/// neighbours, each with a salt of its own.
struct Release {
    header: Header,
    owns: Vec<Own>,
    proofs: Vec<Vec<Step>>,
}

const NODES: [&str; 3] = ["SHA256:node-a", NODE, "SHA256:node-c"];

fn own(node: &str, net: &str, salt: u8) -> Own {
    Own {
        view: View {
            fleet: "home".into(),
            target: node.into(),
            config: object(&json!({"vpn": {"allow": [net]}})),
        },
        salt: [salt; 32],
        rollout: Rollout {
            wave: 0,
            not_before: time("2026-12-12T10:00:00Z"),
        },
    }
}

fn release_of(number: u64, owns: Vec<Own>, keys: &[&PrivateKey]) -> Release {
    let leaves: Vec<Digest> = owns
        .iter()
        .map(|o| release::leaf(&o.salt, &o.view, &o.rollout).unwrap())
        .collect();
    let (root, proofs) = release::tree(&leaves).unwrap();
    let mut header = Header {
        fleet: "home".into(),
        release: number,
        model: "sha256:model".into(),
        root,
        issued: time("2026-12-12T10:00:00Z"),
        not_after: time("2026-12-19T10:00:00Z"),
        signatures: Vec::new(),
    };
    for k in keys {
        header.sign(k, DOMAIN).unwrap();
    }
    Release {
        header,
        owns,
        proofs,
    }
}

fn three(number: u64, keys: &[&PrivateKey]) -> Release {
    let owns = NODES
        .iter()
        .zip(1u8..)
        .map(|(node, i)| own(node, &format!("10.99.{i}.0/24"), i))
        .collect();
    release_of(number, owns, keys)
}

impl Release {
    /// Node `i`'s part, with its view.
    fn part(&self, i: usize) -> Part {
        Part {
            header: self.header.clone(),
            own: Some(self.owns[i].clone()),
            proof: self.proofs[i].clone(),
        }
    }

    /// Node `i`'s part for an unchanged view: the header and the proof alone.
    fn bare(&self, i: usize) -> Part {
        Part {
            own: None,
            ..self.part(i)
        }
    }

    fn leaf(&self, i: usize) -> Digest {
        let o = &self.owns[i];
        release::leaf(&o.salt, &o.view, &o.rollout).unwrap()
    }
}

/// What `NODE` expects at noon on the 12th: it trusts `signers` and accepted nothing yet.
fn expect(signers: &[String]) -> Expect<'_> {
    Expect {
        node: NODE,
        domain: DOMAIN,
        signers,
        approvals: 1,
        accepted: None,
        max_release_days: 7,
        now: time("2026-12-12T12:00:00Z"),
    }
}

#[track_caller]
fn refused(part: &Part, expect: &Expect<'_>, code: &str) -> Error {
    let error = part.verify(expect).expect_err("the part is refused");
    assert_eq!(error.code(), code, "{error}");
    error
}

#[test]
fn a_signed_part_verifies_and_hands_over_its_view() {
    let admin = key();
    let release = three(128, &[&admin]);
    let signers = [print(&admin)];
    let part = release.part(1);
    let verified = part.verify(&expect(&signers)).unwrap();
    assert_eq!(verified.signers, signers);
    assert_eq!(verified.release, 128);
    assert_eq!(verified.root, release.header.root);
    assert_eq!(verified.leaf, release.leaf(1));
    match verified.change {
        Change::View(view) => assert_eq!(view, &release.owns[1].view),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_part_survives_its_document() {
    let admin = key();
    let part = three(128, &[&admin]).part(1);
    let document = part.to_json().unwrap();
    assert_eq!(Part::parse(&document, LIMIT).unwrap(), part);
    let bare = three(128, &[&admin]).bare(1);
    assert_eq!(Part::parse(&bare.to_json().unwrap(), LIMIT).unwrap(), bare);
}

/// 0021 §4: the namespace is the release's own, so a release signature is no bundle signature
/// and the other way round.
#[test]
fn the_namespace_is_the_releases_own() {
    assert_eq!(
        release::namespace("chisel.test"),
        "chisel-fleet-release@chisel.test"
    );
    assert_ne!(release::namespace(DOMAIN), bundle::namespace(DOMAIN));
    let admin = key();
    let signers = [print(&admin)];
    let mut part = three(128, &[]).part(1);
    let armored = admin
        .sign(
            &bundle::namespace(DOMAIN),
            russh::keys::HashAlg::Sha512,
            &part.header.signed_bytes().unwrap(),
        )
        .unwrap()
        .to_pem(russh::keys::ssh_key::LineEnding::LF)
        .unwrap();
    part.header.add_signature(&armored).unwrap();
    let error = refused(&part, &expect(&signers), "Invalid");
    assert!(error.to_string().contains("does not verify"), "{error}");
    let other = Expect {
        domain: "other.test",
        ..expect(&signers)
    };
    refused(&three(128, &[&admin]).part(1), &other, "Invalid");
}

#[test]
fn a_changed_header_fails_its_signature() {
    let admin = key();
    let mut part = three(128, &[&admin]).part(1);
    part.header.not_after = time("2026-12-18T10:00:00Z");
    refused(&part, &expect(&[print(&admin)]), "Invalid");
}

/// 0021 §4 check 1: every signer in the node's grant, and enough of them.
#[test]
fn an_unknown_signer_is_denied_and_too_few_need_approvals() {
    let (admin, stranger, second) = (key(), key(), key());
    let error = refused(
        &three(128, &[&stranger]).part(1),
        &expect(&[print(&admin)]),
        "Denied",
    );
    assert!(error.to_string().contains(&print(&stranger)), "{error}");
    refused(&three(128, &[]).part(1), &expect(&[]), "NeedApprovals");
    let both = [print(&admin), print(&second)];
    let two = Expect {
        approvals: 2,
        ..expect(&both)
    };
    let error = refused(
        &three(128, &[&admin, &admin]).part(1),
        &two,
        "NeedApprovals",
    );
    assert_eq!(
        error,
        Error::NeedApprovals { need: 2, have: 1 },
        "one key twice is one signer"
    );
    three(128, &[&admin, &second]).part(1).verify(&two).unwrap();
}

#[test]
fn signatures_are_capped() {
    let admin = key();
    let mut part = three(128, &[&admin]).part(1);
    part.header.signatures = vec![part.header.signatures[0].clone(); MAX_SIGNATURES + 1];
    refused(&part, &expect(&[print(&admin)]), "Limit");
}

/// 0021 §4 check 4: a proof that does not hash up to the root, this node's view under another
/// node's proof, and a wrong salt are each refused.
#[test]
fn a_wrong_proof_another_nodes_proof_and_a_wrong_salt_are_refused() {
    let admin = key();
    let signers = [print(&admin)];
    let release = three(128, &[&admin]);

    let mut tampered = release.part(1);
    tampered.proof[0].hash = Digest::parse(&format!("sha256:{}", "0".repeat(64))).unwrap();
    let error = refused(&tampered, &expect(&signers), "Invalid");
    assert!(error.to_string().contains("root"), "{error}");

    let mut flipped = release.part(1);
    flipped.proof[0].side = match flipped.proof[0].side {
        Side::Left => Side::Right,
        Side::Right => Side::Left,
    };
    refused(&flipped, &expect(&signers), "Invalid");

    let mut short = release.part(1);
    short.proof.pop();
    refused(&short, &expect(&signers), "Invalid");

    let mut borrowed = release.part(1);
    borrowed.proof = release.proofs[0].clone();
    refused(&borrowed, &expect(&signers), "Invalid");

    let mut salted = release.part(1);
    salted.own.as_mut().unwrap().salt[0] ^= 1;
    refused(&salted, &expect(&signers), "Invalid");

    let mut changed = release.part(1);
    changed.own.as_mut().unwrap().view.config = object(&json!({"vpn": {"allow": ["0.0.0.0/0"]}}));
    refused(&changed, &expect(&signers), "Invalid");

    let mut early = release.part(1);
    early.own.as_mut().unwrap().rollout.wave = 1;
    refused(&early, &expect(&signers), "Invalid");
}

/// 0021 §4 check 5: another node's part, proof and all, is not this node's.
#[test]
fn another_nodes_part_is_refused() {
    let admin = key();
    let error = refused(
        &three(128, &[&admin]).part(0),
        &expect(&[print(&admin)]),
        "Invalid",
    );
    assert!(error.to_string().contains("another node"), "{error}");
}

/// A view of another fleet than the header's is refused, even with a proof that holds.
#[test]
fn a_view_of_another_fleet_is_refused() {
    let admin = key();
    let mut owns: Vec<Own> = NODES
        .iter()
        .zip(1u8..)
        .map(|(n, i)| own(n, "10.99.0.0/24", i))
        .collect();
    owns[1].view.fleet = "work".into();
    let release = release_of(128, owns, &[&admin]);
    refused(&release.part(1), &expect(&[print(&admin)]), "Invalid");
}

fn accepted(release: &Release, i: usize) -> Accepted<'static> {
    Accepted {
        fleet: "home",
        release: release.header.release,
        root: release.header.root,
        leaf: release.leaf(i),
    }
}

/// 0021 §4 check 2: a lower release is `Stale`, an equal one is current (a no-op), and an
/// equal number over another root is a conflict, never a quiet no-op.
#[test]
fn release_numbers_only_go_up() {
    let admin = key();
    let signers = [print(&admin)];
    let old = three(127, &[&admin]);
    let now = three(128, &[&admin]);
    let at = |release: &Release| Expect {
        accepted: Some(accepted(release, 1)),
        ..expect(&signers)
    };
    refused(&old.part(1), &at(&now), "Stale");
    let part = now.part(1);
    let same = part.verify(&at(&now)).unwrap();
    assert!(matches!(same.change, Change::Current), "{:?}", same.change);
    let mut owns = now.owns.clone();
    owns[0].view.config = object(&json!({}));
    let forked = release_of(128, owns, &[&admin]);
    refused(&forked.part(1), &at(&now), "Conflict");
    let next = three(129, &[&admin]);
    assert!(matches!(
        next.part(1).verify(&at(&now)).unwrap().change,
        Change::View(_)
    ));
}

#[test]
fn another_fleets_release_is_refused() {
    let admin = key();
    let signers = [print(&admin)];
    let release = three(128, &[&admin]);
    let expect = Expect {
        accepted: Some(Accepted {
            fleet: "work",
            ..accepted(&three(1, &[]), 1)
        }),
        ..expect(&signers)
    };
    refused(&release.part(1), &expect, "Invalid");
}

/// 0021 §4 check 3: `not_after` against the node's clock, and no later than `issued` plus the
/// node's `max_release_days`.
#[test]
fn expiry_and_max_release_days_are_checked() {
    let admin = key();
    let signers = [print(&admin)];
    let part = three(128, &[&admin]).part(1);
    let late = Expect {
        now: time("2026-12-19T10:00:00Z"),
        ..expect(&signers)
    };
    let error = refused(&part, &late, "Stale");
    assert!(error.to_string().contains("expired"), "{error}");
    let short = Expect {
        max_release_days: 6,
        ..expect(&signers)
    };
    let error = refused(&part, &short, "Limit");
    assert!(error.to_string().contains("max_release_days"), "{error}");
    part.verify(&expect(&signers)).unwrap();
}

/// 0021 §4 check 6: the rollout entry's `not_before` must have passed.
#[test]
fn a_part_before_its_not_before_is_refused() {
    let admin = key();
    let signers = [print(&admin)];
    let mut owns: Vec<Own> = NODES
        .iter()
        .zip(1u8..)
        .map(|(n, i)| own(n, "10.99.0.0/24", i))
        .collect();
    owns[1].rollout.not_before = time("2026-12-12T13:00:00Z");
    let release = release_of(128, owns, &[&admin]);
    let error = refused(&release.part(1), &expect(&signers), "Conflict");
    assert!(error.to_string().contains("not before"), "{error}");
}

/// 0021 §4 "Unchanged nodes": the header and a proof for the leaf the node already holds; it
/// learns of the new release and applies nothing. Without an earlier leaf there is nothing to
/// prove.
#[test]
fn an_unchanged_node_gets_the_header_and_its_proof_alone() {
    let admin = key();
    let signers = [print(&admin)];
    let before = three(128, &[&admin]);
    let after = three(129, &[&admin]);
    let at = Expect {
        accepted: Some(accepted(&before, 1)),
        ..expect(&signers)
    };
    let bare = after.bare(1);
    let verified = bare.verify(&at).unwrap();
    assert!(
        matches!(verified.change, Change::Unchanged),
        "{:?}",
        verified.change
    );
    assert_eq!(verified.release, 129);
    assert_eq!(verified.leaf, before.leaf(1));
    let error = refused(&after.bare(1), &expect(&signers), "Invalid");
    assert!(error.to_string().contains("no view"), "{error}");
    let mut moved = before.owns.clone();
    moved[1].view.config = object(&json!({}));
    let changed = release_of(129, moved, &[&admin]);
    refused(&changed.bare(1), &at, "Invalid");
}

fn document(part: &Part) -> Value {
    serde_json::from_slice(&part.to_json().unwrap()).unwrap()
}

/// One way to spoil a good document.
type Spoil = Box<dyn Fn(&mut Value)>;

fn parse(value: &Value) -> Result<Part, Error> {
    Part::parse(value.to_string().as_bytes(), LIMIT)
}

#[test]
fn parse_refuses_malformed_documents() {
    let admin = key();
    let good = document(&three(128, &[&admin]).part(1));
    parse(&good).unwrap();
    let upper = format!("sha256:{}", "AB".repeat(32));
    let cases: Vec<(&str, Spoil)> = vec![
        ("format 1", Box::new(|d| d["format"] = 1.into())),
        ("another kind", Box::new(|d| d["kind"] = "bundle".into())),
        ("an unknown field", Box::new(|d| d["extra"] = 1.into())),
        (
            "an unknown header field",
            Box::new(|d| d["header"]["extra"] = 1.into()),
        ),
        (
            "a header of format 1",
            Box::new(|d| d["header"]["format"] = 1.into()),
        ),
        (
            "a header of another kind",
            Box::new(|d| d["header"]["kind"] = "part".into()),
        ),
        ("release 0", Box::new(|d| d["header"]["release"] = 0.into())),
        (
            "a root that is no digest",
            Box::new(|d| d["header"]["root"] = "sha256:00".into()),
        ),
        (
            "an upper-case root",
            Box::new(move |d| d["header"]["root"] = upper.clone().into()),
        ),
        (
            "a time with an offset",
            Box::new(|d| d["header"]["issued"] = "2026-12-12T11:00:00+01:00".into()),
        ),
        (
            "not_after before issued",
            Box::new(|d| d["header"]["not_after"] = "2026-12-11T10:00:00Z".into()),
        ),
        ("a short salt", Box::new(|d| d["salt"] = "00".into())),
        (
            "an upper-case salt",
            Box::new(|d| d["salt"] = "AB".repeat(32).into()),
        ),
        (
            "a salt that is not hex",
            Box::new(|d| d["salt"] = "zz".repeat(32).into()),
        ),
        (
            "a view of format 1",
            Box::new(|d| d["view"]["format"] = 1.into()),
        ),
        (
            "a view with an unknown field",
            Box::new(|d| d["view"]["seq"] = 1.into()),
        ),
        (
            "a rollout with an unknown field",
            Box::new(|d| d["rollout"]["stop"] = true.into()),
        ),
        (
            "a proof step with an unknown side",
            Box::new(|d| d["proof"][0]["side"] = "up".into()),
        ),
        (
            "a proof that is not a list",
            Box::new(|d| d["proof"] = json!({})),
        ),
        (
            "a view without its salt",
            Box::new(|d| {
                d.as_object_mut().unwrap().remove("salt");
            }),
        ),
        (
            "a salt without its view",
            Box::new(|d| {
                d.as_object_mut().unwrap().remove("view");
            }),
        ),
    ];
    for (name, change) in cases {
        let mut bad = good.clone();
        change(&mut bad);
        let error = parse(&bad).expect_err(name);
        assert_eq!(error.code(), "Invalid", "{name}: {error}");
    }
    for field in ["header", "proof"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert_eq!(
            parse(&bad).unwrap_err().code(),
            "Invalid",
            "without {field}"
        );
    }
    let duplicate = br#"{"format":2,"format":2}"#;
    assert_eq!(Part::parse(duplicate, LIMIT).unwrap_err().code(), "Invalid");
}

/// Every size is bounded before any work is done on it: the document, the proof's length and
/// the signatures.
#[test]
fn size_and_proof_length_are_capped() {
    let huge = vec![b' '; 4097];
    assert_eq!(Part::parse(&huge, 4096).unwrap_err().code(), "Limit");
    let admin = key();
    let mut part = three(128, &[&admin]).part(1);
    let step = part.proof[0].clone();
    part.proof = vec![step; MAX_PROOF + 1];
    let document = part.to_json().unwrap();
    assert_eq!(Part::parse(&document, LIMIT).unwrap_err().code(), "Limit");
}

/// A release part is no bundle, and a bundle no release part: neither reader takes the other.
#[test]
fn the_two_forms_never_read_as_each_other() {
    let admin = key();
    let part = three(128, &[&admin]).part(1).to_json().unwrap();
    assert_eq!(Bundle::parse(&part).unwrap_err().code(), "Invalid");
    let mut bundle = Bundle::new(bundle::Body {
        fleet: "home".into(),
        target: NODE.into(),
        seq: 1,
        prev: None,
        issued: time("2026-12-12T10:00:00Z"),
        not_after: time("2026-12-12T10:15:00Z"),
        config: Map::new(),
        overrides: None,
    });
    bundle.sign(&admin, DOMAIN).unwrap();
    let document = bundle.to_json().unwrap();
    assert_eq!(Part::parse(&document, LIMIT).unwrap_err().code(), "Invalid");
    assert_eq!(release::form(&document), Some(release::Form::Bundle));
    assert_eq!(release::form(&part), Some(release::Form::Release));
    assert_eq!(release::form(b"{}"), None);
    assert_eq!(release::form(b"\xff"), None);
}

/// A directory for one test's `ssh-keygen` files, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `ssh-keygen` with `input` on stdin; its stdout, or its stderr as the error.
fn ssh_keygen(dir: &Path, args: &[&str], input: &[u8]) -> Result<String, String> {
    use std::io::Write;
    let mut child = Command::new("ssh-keygen")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("OpenSSH's ssh-keygen is on PATH");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// `ssh-keygen -Y verify` of `armored` over `message` for the key line `public`, in `ns`.
fn ssh_keygen_verify(
    dir: &Path,
    public: &str,
    ns: &str,
    message: &[u8],
    armored: &str,
) -> Result<String, String> {
    let key: Vec<&str> = public.split_whitespace().take(2).collect();
    std::fs::write(dir.join("allowed"), format!("admin {}\n", key.join(" "))).unwrap();
    std::fs::write(dir.join("message.sig"), armored).unwrap();
    ssh_keygen(
        dir,
        &[
            "-Y",
            "verify",
            "-f",
            "allowed",
            "-I",
            "admin",
            "-n",
            ns,
            "-s",
            "message.sig",
        ],
        message,
    )
}

/// `ssh-keygen -Y verify` takes the header signature in the release namespace, and refuses it
/// in the bundle namespace.
#[test]
fn ssh_keygen_verifies_our_header_signature_only_in_its_namespace() {
    let dir = Scratch::new("release-verify");
    let admin = key();
    let header = three(128, &[&admin]).header;
    let public = admin.public_key().to_openssh().unwrap();
    let message = header.signed_bytes().unwrap();
    let sig = &header.signatures[0].sig;
    ssh_keygen_verify(&dir.0, &public, &release::namespace(DOMAIN), &message, sig).unwrap();
    ssh_keygen_verify(&dir.0, &public, &bundle::namespace(DOMAIN), &message, sig)
        .expect_err("a release signature is no bundle signature");
}

/// A header signed by `ssh-keygen -Y sign` verifies; one it signed in the bundle namespace
/// does not.
#[test]
fn we_verify_ssh_keygens_header_signature_only_in_its_namespace() {
    let dir = Scratch::new("release-sign");
    ssh_keygen(
        &dir.0,
        &["-q", "-t", "ed25519", "-N", "", "-f", "admin"],
        b"",
    )
    .unwrap();
    let public = std::fs::read_to_string(dir.0.join("admin.pub")).unwrap();
    let signer = fingerprint(&russh::keys::PublicKey::from_openssh(public.trim()).unwrap());
    let signers = [signer.clone()];
    let release = three(128, &[]);
    let message = release.header.signed_bytes().unwrap();
    for (ns, ok) in [
        (release::namespace(DOMAIN), true),
        (bundle::namespace(DOMAIN), false),
    ] {
        let armored =
            ssh_keygen(&dir.0, &["-Y", "sign", "-f", "admin", "-n", &ns], &message).unwrap();
        let mut part = release.part(1);
        part.header.add_signature(&armored).unwrap();
        assert_eq!(part.header.signatures[0].key, signer);
        let verified = part.verify(&expect(&signers));
        assert_eq!(verified.is_ok(), ok, "{ns}: {verified:?}");
    }
}
