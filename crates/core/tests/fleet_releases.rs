//! Release tooling on the admin's side (decision 0021 §4 and §8, slice D3, crs-rdqf.13): a
//! release compiled from the model, its header signed once whatever the fleet's size, every
//! signature (the first and each co-signature) made only after an independent recompile gives
//! the same root, the changed-node guard, the signers a group names, and the archive that
//! answers what a node was told and proves it against the signed root. Every private key here
//! is made at run time.

// Only the run-time keys and the scratch directory of the shared helpers are used here.
#[path = "common/sshsig.rs"]
#[allow(dead_code)]
mod sshsig;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use chisel_core::fleet::bundle::Bundle;
use chisel_core::fleet::model::{Bounds, Model};
use chisel_core::fleet::push::{KeySigner, SignFuture, SignReleaseFuture, Signer};
use chisel_core::fleet::release::{Accepted, Change, Expect, Header, Part};
use chisel_core::fleet::releases::{
    Archive, Error, Options, Record, build, check_proof, sign, verify,
};
use jiff::{SignedDuration, Timestamp};
use russh::keys::PrivateKey;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sshsig::{Scratch, key, print};

const DOMAIN: &str = "chisel.test";

/// The id of node `i`: a fingerprint of the form OpenSSH prints.
fn id(i: usize) -> String {
    let hash = Sha256::digest(format!("node {i}").as_bytes());
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash)
    )
}

/// A fleet of a hub and `n` edge nodes, half in `site/a` and half in `site/b`, each site
/// signed for by its own key; every edge node dials the hub.
fn files(n: usize, a: &str, b: &str) -> BTreeMap<String, Value> {
    let mut files = BTreeMap::new();
    files.insert("fleet.json".into(), json!({"fleet": "home"}));
    files.insert("groups/site/a.json".into(), json!({"signers": [a]}));
    files.insert("groups/site/b.json".into(), json!({"signers": [b]}));
    files.insert("groups/core.json".into(), json!({"signers": [a, b]}));
    files.insert(
        "nodes/hub.json".into(),
        json!({"fingerprint": id(100_000), "url": "https://hub.example", "group": "core"}),
    );
    for i in 0..n {
        let site = if i % 2 == 0 { "site/a" } else { "site/b" };
        files.insert(
            format!("nodes/n{i}.json"),
            json!({"fingerprint": id(i), "url": format!("https://n{i}.example"), "group": site}),
        );
    }
    files.insert(
        "relations/edges.json".into(),
        json!({"kind": "link", "from": ["group:site"], "to": ["node:hub"],
               "remotes": ["^R:0.0.0.0:80$"]}),
    );
    files
}

fn model(files: &BTreeMap<String, Value>) -> Model {
    let bytes = files
        .iter()
        .map(|(path, value)| (path.clone(), value.to_string().into_bytes()))
        .collect();
    Model::from_files(&bytes, &Bounds::default()).expect("the model loads")
}

/// `files` with node `i`'s view changed by an override.
fn change(files: &mut BTreeMap<String, Value>, i: usize, tag: u32) {
    let node = files.get_mut(&format!("nodes/n{i}.json")).unwrap();
    node["override"] = json!({"policy": {"deny": [format!("10.{tag}.0.0/16")]}});
}

fn issued() -> Timestamp {
    Timestamp::now() - SignedDuration::from_mins(1)
}

fn options(max_changed: usize, signers: &[&PrivateKey]) -> Options {
    Options::new(
        issued(),
        max_changed,
        signers.iter().map(|k| print(k)).collect(),
    )
}

/// A signer that counts how often it is asked.
struct Counting {
    inner: KeySigner,
    calls: AtomicUsize,
}

impl Counting {
    fn new(key: &PrivateKey) -> Arc<Counting> {
        Arc::new(Counting {
            inner: KeySigner::new(key.clone()),
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Signer for Counting {
    fn sign(&self, bundle: Bundle, domain: &str) -> SignFuture {
        self.inner.sign(bundle, domain)
    }

    fn sign_release(&self, header: Header, domain: &str) -> SignReleaseFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.sign_release(header, domain)
    }
}

/// What node `id` checks a part against, trusting `signers` for `approvals`.
fn expect<'a>(id: &'a str, signers: &'a [String], approvals: u32) -> Expect<'a> {
    Expect {
        node: id,
        domain: DOMAIN,
        signers,
        approvals,
        accepted: None,
        max_release_days: 7,
        now: Timestamp::now(),
    }
}

/// The first release of `files`, signed by `key`.
async fn first(files: &BTreeMap<String, Value>, key: &PrivateKey) -> Record {
    let model = model(files);
    let mut record = build(&model, None, 1, &options(usize::MAX, &[key])).unwrap();
    let signer = KeySigner::new(key.clone());
    sign(&mut record, &model, None, usize::MAX, &signer, DOMAIN)
        .await
        .unwrap();
    record
}

#[tokio::test]
async fn one_signature_covers_a_release_of_any_size() {
    let (a, b) = (key(), key());
    // One key that every group names: the fleet's admin.
    let mut files = files(400, &print(&a), &print(&b));
    for group in ["groups/site/a.json", "groups/site/b.json"] {
        files.insert(group.into(), json!({"signers": [print(&a), print(&b)]}));
    }
    let model = model(&files);
    let mut record = build(&model, None, 1, &options(usize::MAX, &[&a])).unwrap();
    assert_eq!(record.header.signatures.len(), 0, "built unsigned");
    let signer = Counting::new(&a);
    sign(&mut record, &model, None, usize::MAX, &*signer, DOMAIN)
        .await
        .unwrap();
    assert_eq!(signer.calls(), 1, "one touch of the key");
    assert_eq!(record.header.signatures.len(), 1);
    assert_eq!(record.nodes.len(), 401);

    let trusted = [print(&a)];
    for i in [0, 1, 199, 399, 100_000] {
        let part = record.prove(&model, &id(i)).unwrap();
        let verified = part.verify(&expect(&id(i), &trusted, 1)).unwrap();
        assert!(matches!(verified.change, Change::View(_)), "node {i}");
        assert_eq!(verified.root, record.header.root);
    }
}

#[tokio::test]
async fn a_cosigner_whose_recompile_differs_cannot_sign() {
    let (a, b) = (key(), key());
    let files = files(6, &print(&a), &print(&b));
    let model = model(&files);
    let mut record = build(&model, None, 1, &options(usize::MAX, &[&a, &b])).unwrap();
    let cosigner = Counting::new(&b);

    // Another model revision: a different hash, so nothing to compare.
    let mut other = files.clone();
    change(&mut other, 1, 9);
    let other = self::model(&other);
    let refused = sign(&mut record, &other, None, usize::MAX, &*cosigner, DOMAIN).await;
    assert!(
        matches!(refused, Err(Error::ModelMismatch { .. })),
        "{refused:?}"
    );

    // The same model, but a header whose root the co-signer's compile does not give.
    let mut forged = record.clone();
    forged.header.root = record.prove(&model, &id(2)).unwrap().proof[0].hash;
    let refused = sign(&mut forged, &model, None, usize::MAX, &*cosigner, DOMAIN).await;
    assert!(
        matches!(refused, Err(Error::RootMismatch { .. })),
        "{refused:?}"
    );

    // A salt swapped: the stated leaves no longer hash up to the header's root.
    let mut swapped = record.clone();
    swapped.nodes.get_mut(&id(3)).unwrap().salt[0] ^= 1;
    let refused = sign(&mut swapped, &model, None, usize::MAX, &*cosigner, DOMAIN).await;
    assert!(
        matches!(refused, Err(Error::RootMismatch { .. })),
        "{refused:?}"
    );

    assert_eq!(
        cosigner.calls(),
        0,
        "nobody signs a root they did not compute"
    );
    assert!(record.header.signatures.is_empty());

    // The same model: the co-signer signs.
    sign(&mut record, &model, None, usize::MAX, &*cosigner, DOMAIN)
        .await
        .unwrap();
    assert_eq!(cosigner.calls(), 1);
}

#[tokio::test]
async fn two_signers_each_recompile_and_the_node_counts_both() {
    let (a, b) = (key(), key());
    let mut files = files(4, &print(&a), &print(&b));
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": [print(&a), print(&b)], "approvals": 2}),
    );
    let model = model(&files);
    let mut record = build(&model, None, 1, &options(usize::MAX, &[&a, &b])).unwrap();
    let summary = sign(
        &mut record,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(a.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    assert!(
        summary
            .waiting
            .iter()
            .any(|w| w.node == "n0" && w.need == 2 && w.have == 1),
        "{:?}",
        summary.waiting
    );
    let summary = sign(
        &mut record,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    assert!(summary.waiting.is_empty(), "{:?}", summary.waiting);

    // The same key twice adds nothing.
    let again = sign(
        &mut record,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await;
    assert!(matches!(again, Err(Error::AlreadySigned(_))), "{again:?}");

    let trusted = [print(&a), print(&b)];
    let part = record.prove(&model, &id(0)).unwrap();
    part.verify(&expect(&id(0), &trusted, 2)).unwrap();
}

#[tokio::test]
async fn a_release_that_changes_a_node_no_present_signer_can_sign_for_is_refused() {
    let (a, b, stranger) = (key(), key(), key());
    let mut files = files(6, &print(&a), &print(&b));
    let mut both = model(&files);
    let mut base = build(&both, None, 1, &options(usize::MAX, &[&a, &b])).unwrap();
    for k in [&a, &b] {
        sign(
            &mut base,
            &both,
            None,
            usize::MAX,
            &KeySigner::new(k.clone()),
            DOMAIN,
        )
        .await
        .unwrap();
    }

    // n1 sits in site/b, which only b signs for.
    change(&mut files, 1, 1);
    both = model(&files);
    let refused = build(&both, Some(&base), 2, &options(usize::MAX, &[&a]));
    match refused {
        Err(Error::Unsignable { node, .. }) => assert_eq!(node, "n1"),
        other => panic!("expected Unsignable, got {other:?}"),
    }
    let mut record = build(&both, Some(&base), 2, &options(usize::MAX, &[&b])).unwrap();

    // A key the release did not plan for is not a present signer.
    let refused = sign(
        &mut record,
        &both,
        Some(&base),
        usize::MAX,
        &KeySigner::new(stranger.clone()),
        DOMAIN,
    )
    .await;
    assert!(matches!(refused, Err(Error::NotPlanned(_))), "{refused:?}");
    sign(
        &mut record,
        &both,
        Some(&base),
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();

    // A site that asks for two approvals cannot be changed by one present signer.
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": [print(&a), print(&b)], "approvals": 2}),
    );
    change(&mut files, 0, 2);
    let refused = build(
        &model(&files),
        Some(&record),
        3,
        &options(usize::MAX, &[&a]),
    );
    assert!(
        matches!(refused, Err(Error::Unsignable { .. })),
        "{refused:?}"
    );

    // A node no group names a signer for cannot be changed at all.
    files.insert(
        "nodes/unsigned.json".into(),
        json!({"fingerprint": id(5000), "url": "https://unsigned.example"}),
    );
    let refused = build(
        &model(&files),
        Some(&record),
        3,
        &options(usize::MAX, &[&a, &b]),
    );
    match refused {
        Err(Error::Unsignable { node, .. }) => assert_eq!(node, "unsigned"),
        other => panic!("expected Unsignable, got {other:?}"),
    }
}

#[tokio::test]
async fn the_changed_node_guard_refuses_a_release_wider_than_confirmed() {
    let a = key();
    let mut files = files(8, &print(&a), &print(&a));
    let base = first(&files, &a).await;
    for (i, tag) in [(0, 1), (2, 2)] {
        change(&mut files, i, tag);
    }
    files.remove("nodes/n4.json");
    let next = model(&files);
    // Two changed, one removed, and the hub, whose view names every edge node: four.
    let refused = build(&next, Some(&base), 2, &options(3, &[&a]));
    match refused {
        Err(Error::TooWide { changed, confirmed }) => assert_eq!((changed, confirmed), (4, 3)),
        other => panic!("expected TooWide, got {other:?}"),
    }
    let mut record = build(&next, Some(&base), 2, &options(4, &[&a])).unwrap();
    assert_eq!(record.removed, vec![id(4)]);

    // Each signer confirms the width on their own recompile.
    let signer = KeySigner::new(a.clone());
    let refused = sign(&mut record, &next, Some(&base), 3, &signer, DOMAIN).await;
    assert!(matches!(refused, Err(Error::TooWide { .. })), "{refused:?}");
    let summary = sign(&mut record, &next, Some(&base), 4, &signer, DOMAIN)
        .await
        .unwrap();
    assert_eq!(summary.changed, vec!["hub", "n0", "n2"]);
    assert_eq!(summary.removed.len(), 1);

    // A record that calls a changed node unchanged is caught by the recompile.
    let mut lying = record.clone();
    lying.nodes.get_mut(&id(0)).unwrap().changed = false;
    let refused = verify(&lying, &next, Some(&base), usize::MAX);
    assert!(refused.is_err(), "{refused:?}");
}

#[tokio::test]
async fn an_unchanged_node_keeps_its_salt_and_leaf() {
    let a = key();
    let mut files = files(4, &print(&a), &print(&a));
    let base = first(&files, &a).await;
    change(&mut files, 0, 1);
    let next = model(&files);
    let mut record = build(&next, Some(&base), 2, &options(1, &[&a])).unwrap();
    sign(
        &mut record,
        &next,
        Some(&base),
        1,
        &KeySigner::new(a.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    for i in [1, 2, 3, 100_000] {
        let (old, new) = (&base.nodes[&id(i)], &record.nodes[&id(i)]);
        assert_eq!((old.salt, old.leaf), (new.salt, new.leaf), "node {i}");
        assert!(!new.changed);
    }
    let (old, new) = (&base.nodes[&id(0)], &record.nodes[&id(0)]);
    assert!(new.changed);
    assert_ne!(old.salt, new.salt, "a changed node gets a fresh salt");

    // The unchanged node's bare part: the header and its proof, nothing to apply.
    let trusted = [print(&a)];
    let mut part = record.prove(&next, &id(1)).unwrap();
    part.own = None;
    let node = id(1);
    let mut held = expect(&node, &trusted, 1);
    held.accepted = Some(Accepted {
        fleet: "home",
        release: 1,
        root: base.header.root,
        leaf: base.nodes[&id(1)].leaf,
    });
    let verified = part.verify(&held).unwrap();
    assert!(matches!(verified.change, Change::Unchanged));
}

#[tokio::test]
async fn the_archive_answers_what_a_node_was_told_and_proves_it_alone() {
    let a = key();
    let files = files(6, &print(&a), &print(&a));
    let model = model(&files);
    let record = first(&files, &a).await;
    let dir = Scratch::new("releases-archive");
    Archive::open(&dir.0).write(&record).unwrap();

    // A fresh reader, as a later process would be.
    let archive = Archive::open(&dir.0);
    assert_eq!(archive.list().unwrap(), vec![1]);
    let read = archive.read(1).unwrap();
    assert_eq!(read, record);
    let told = read.told(&id(2)).expect("node 2 is in release 1");
    assert_eq!(told.release, 1);
    assert_eq!(told.model, model.hash());
    assert_eq!(told.signers, vec![print(&a)]);
    assert!(told.changed);

    // The proof shows node 2's view, salt and siblings, and no other node's view.
    let part = read.prove(&model, &id(2)).unwrap();
    let bytes = String::from_utf8(part.to_json().unwrap()).unwrap();
    for other in [0, 1, 3, 4, 5] {
        assert!(!bytes.contains(&id(other)), "node {other} is named");
        assert!(!bytes.contains(&format!("n{other}.example")));
    }
    let shown = Part::parse(bytes.as_bytes(), 1 << 20).unwrap();
    assert_eq!(
        check_proof(&shown, DOMAIN, &[print(&a)], &id(2)).unwrap(),
        vec![print(&a)]
    );

    // Another node's view under this proof, or a key nobody trusts, proves nothing.
    let mut wrong = shown.clone();
    wrong.own.as_mut().unwrap().view = read.prove(&model, &id(3)).unwrap().own.unwrap().view;
    assert!(check_proof(&wrong, DOMAIN, &[print(&a)], &id(2)).is_err());
    assert!(check_proof(&shown, DOMAIN, &[print(&key())], &id(2)).is_err());
    // A valid proof of node 2 proves nothing about node 3.
    assert!(check_proof(&shown, DOMAIN, &[print(&a)], &id(3)).is_err());

    // A model at another revision is not what the node was told.
    let mut moved = files.clone();
    change(&mut moved, 2, 4);
    let refused = read.prove(&self::model(&moved), &id(2));
    assert!(
        matches!(refused, Err(Error::ModelMismatch { .. })),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_archive_is_private_strict_and_fails_closed() {
    let a = key();
    let files = files(4, &print(&a), &print(&a));
    let record = first(&files, &a).await;
    let dir = Scratch::new("releases-strict");
    let archive = Archive::open(&dir.0);
    archive.write(&record).unwrap();
    let path = archive.path(1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let good = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&good).contains("PRIVATE KEY"));

    let mut value: Value = serde_json::from_slice(&good).unwrap();
    let corrupt = |value: &Value| {
        std::fs::write(&path, value.to_string()).unwrap();
        archive.read(1)
    };
    // A leaf that no longer hashes up to the root.
    let node = id(1);
    let leaf = value["nodes"][&node]["leaf"].as_str().unwrap().to_owned();
    let flipped = format!(
        "{}{}",
        &leaf[..leaf.len() - 1],
        if leaf.ends_with('0') { '1' } else { '0' }
    );
    value["nodes"][&node]["leaf"] = json!(flipped);
    assert!(corrupt(&value).is_err(), "a leaf off the root");
    value["nodes"][&node]["leaf"] = json!(leaf);
    assert!(corrupt(&value).is_ok(), "restored");

    // A signature that does not verify.
    let sig = value["header"]["signatures"][0]["sig"]
        .as_str()
        .unwrap()
        .to_owned();
    value["header"]["signatures"][0]["sig"] = json!(sig.replacen('A', "B", 1));
    assert!(corrupt(&value).is_err(), "a broken signature");
    value["header"]["signatures"][0]["sig"] = json!(sig);

    // An unknown field, a salt not of 32 bytes, a node id of another form.
    value["extra"] = json!(1);
    assert!(corrupt(&value).is_err(), "an unknown field");
    value.as_object_mut().unwrap().remove("extra");
    value["nodes"][&node]["salt"] = json!("00");
    assert!(corrupt(&value).is_err(), "a short salt");
    value = serde_json::from_slice(&good).unwrap();
    let entry = value["nodes"]
        .as_object_mut()
        .unwrap()
        .remove(&node)
        .unwrap();
    value["nodes"]["not-an-id"] = entry;
    assert!(corrupt(&value).is_err(), "a node id of another form");

    // Truncated, and a file named for one release holding another.
    std::fs::write(&path, &good[..good.len() / 2]).unwrap();
    assert!(archive.read(1).is_err(), "truncated");
    std::fs::write(archive.path(2), &good).unwrap();
    assert!(archive.read(2).is_err(), "release 1 under the name of 2");

    // The writer refuses to put another release over a number already kept.
    std::fs::write(&path, &good).unwrap();
    let mut other = record.clone();
    other.header.root = other.nodes[&id(0)].leaf;
    assert!(
        archive.write(&other).is_err(),
        "another root under release 1"
    );
}

#[tokio::test]
async fn signers_in_the_model_are_checked() {
    let mut files = files(2, &print(&key()), &print(&key()));
    let bytes = |files: &BTreeMap<String, Value>| -> BTreeMap<String, Vec<u8>> {
        files
            .iter()
            .map(|(p, v)| (p.clone(), v.to_string().into_bytes()))
            .collect()
    };
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": ["not-a-key"]}),
    );
    let refused = Model::from_files(&bytes(&files), &Bounds::default()).unwrap_err();
    assert!(refused.contains("groups/site/a.json"), "{refused}");
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": [print(&key())], "approvals": 0}),
    );
    let refused = Model::from_files(&bytes(&files), &Bounds::default()).unwrap_err();
    assert!(refused.contains("approvals"), "{refused}");
}

/// Release `files` on `base` as release `n`, planned for `planned`, signed by `signers`, and kept.
async fn release(
    archive: &Archive,
    files: &BTreeMap<String, Value>,
    n: u64,
    planned: &[&PrivateKey],
    signers: &[&PrivateKey],
) -> Record {
    let model = model(files);
    let base = archive.base().unwrap();
    let mut record = build(&model, base.as_ref(), n, &options(usize::MAX, planned)).unwrap();
    for k in signers {
        sign(
            &mut record,
            &model,
            base.as_ref(),
            usize::MAX,
            &KeySigner::new((*k).clone()),
            DOMAIN,
        )
        .await
        .unwrap();
    }
    archive.write(&record).unwrap();
    record
}

#[tokio::test]
async fn a_partly_approved_release_is_not_a_base() {
    // Review of PR 462: A builds R2 changing X (which needs two approvals) and signs it alone,
    // then builds R3 with a small change to Y. Were R2 the base, X would look unchanged in R3,
    // and B's signature on R3 would complete X's change without B ever seeing it.
    let (a, b) = (key(), key());
    let mut files = files(4, &print(&a), &print(&b));
    let both = json!({"signers": [print(&a), print(&b)], "approvals": 2});
    files.insert("groups/site/a.json".into(), both);
    files.insert("groups/site/b.json".into(), json!({"signers": [print(&a)]}));
    files.insert("groups/core.json".into(), json!({"signers": [print(&a)]}));
    let dir = Scratch::new("releases-partial");
    let archive = Archive::open(&dir.0);
    release(&archive, &files, 1, &[&a, &b], &[&a, &b]).await;

    change(&mut files, 0, 1); // X = n0, in site/a
    release(&archive, &files, 2, &[&a, &b], &[&a]).await;
    assert_eq!(
        archive.base().unwrap().unwrap().header.release,
        1,
        "R2 lacks X's approvals"
    );

    change(&mut files, 1, 2); // Y = n1, in site/b
    let next = model(&files);
    let base = archive.base().unwrap();
    let mut record = build(&next, base.as_ref(), 3, &options(usize::MAX, &[&a, &b])).unwrap();
    let summary = sign(
        &mut record,
        &next,
        base.as_ref(),
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    assert!(
        summary.changed.contains(&"n0".to_owned()),
        "{:?}",
        summary.changed
    );
    assert!(
        summary
            .waiting
            .iter()
            .any(|w| w.node == "n0" && w.have == 1 && w.need == 2),
        "{:?}",
        summary.waiting
    );
    // And the guard counts it: one change confirmed is too few.
    let refused = build(&next, base.as_ref(), 3, &options(1, &[&a, &b]));
    assert!(matches!(refused, Err(Error::TooWide { .. })), "{refused:?}");
}

#[tokio::test]
async fn a_change_to_who_signs_needs_the_signers_it_replaces() {
    let (a, b) = (key(), key());
    let mut files = files(4, &print(&a), &print(&b));
    let dir = Scratch::new("releases-authority");
    let archive = Archive::open(&dir.0);
    release(&archive, &files, 1, &[&a, &b], &[&a, &b]).await;

    // A adds their own key to site/b, which only b signed for, in the same change as n1's.
    files.insert(
        "groups/site/b.json".into(),
        json!({"signers": [print(&a), print(&b)]}),
    );
    change(&mut files, 1, 1);
    let next = model(&files);
    let base = archive.base().unwrap();
    let refused = build(&next, base.as_ref(), 2, &options(usize::MAX, &[&a]));
    match refused {
        Err(Error::Unsignable { node, why }) => {
            assert_eq!(node, "n1");
            assert!(why.contains("signers"), "{why}");
        }
        other => panic!("expected Unsignable, got {other:?}"),
    }
    // Every node of site/b changes hands, view or not, and the summary says so.
    let mut record = build(&next, base.as_ref(), 2, &options(usize::MAX, &[&a, &b])).unwrap();
    let summary = sign(
        &mut record,
        &next,
        base.as_ref(),
        usize::MAX,
        &KeySigner::new(a.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    assert_eq!(summary.authority, vec!["n1", "n3"], "{summary:?}");
    assert!(
        summary.waiting.iter().any(|w| w.node == "n3"),
        "{:?}",
        summary.waiting
    );
    let summary = sign(
        &mut record,
        &next,
        base.as_ref(),
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    assert!(summary.waiting.is_empty(), "{:?}", summary.waiting);

    // Lowering approvals needs the approvals it lowers.
    archive.write(&record).unwrap();
    let mut files = files.clone();
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": [print(&a), print(&b)], "approvals": 2}),
    );
    let raised = model(&files);
    let base = archive.base().unwrap();
    let mut r3 = build(&raised, base.as_ref(), 3, &options(usize::MAX, &[&a, &b])).unwrap();
    for k in [&a, &b] {
        sign(
            &mut r3,
            &raised,
            base.as_ref(),
            usize::MAX,
            &KeySigner::new(k.clone()),
            DOMAIN,
        )
        .await
        .unwrap();
    }
    archive.write(&r3).unwrap();
    files.insert(
        "groups/site/a.json".into(),
        json!({"signers": [print(&a), print(&b)]}),
    );
    let lowered = model(&files);
    let base = archive.base().unwrap();
    let refused = build(&lowered, base.as_ref(), 4, &options(usize::MAX, &[&a]));
    assert!(
        matches!(refused, Err(Error::Unsignable { .. })),
        "{refused:?}"
    );
}

#[tokio::test]
async fn two_signers_at_once_lose_no_signature() {
    let (a, b) = (key(), key());
    let files = files(4, &print(&a), &print(&b));
    let model = model(&files);
    let dir = Scratch::new("releases-race");
    let archive = Archive::open(&dir.0);
    let record = build(&model, None, 1, &options(usize::MAX, &[&a, &b])).unwrap();
    archive.write(&record).unwrap();

    // Both read the release before either writes.
    let (mut first, mut second) = (archive.read(1).unwrap(), archive.read(1).unwrap());
    sign(
        &mut first,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(a.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    sign(
        &mut second,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    archive.write(&first).unwrap();
    let refused = archive.write(&second);
    match refused {
        Err(Error::Archive(why)) => assert!(why.contains("read it again"), "{why}"),
        other => panic!("expected the second write refused, got {other:?}"),
    }
    assert_eq!(archive.read(1).unwrap().signed(), vec![print(&a)]);

    // Signed again on what is kept, both stay.
    let mut again = archive.read(1).unwrap();
    sign(
        &mut again,
        &model,
        None,
        usize::MAX,
        &KeySigner::new(b.clone()),
        DOMAIN,
    )
    .await
    .unwrap();
    archive.write(&again).unwrap();
    assert_eq!(archive.read(1).unwrap().signed().len(), 2);

    // Nothing but signatures may change in a kept release: not its base, nor what it removes.
    let mut moved = archive.read(1).unwrap();
    moved.removed = vec![id(9)];
    assert!(archive.write(&moved).is_err(), "another removed list");
}

#[test]
fn the_archive_takes_one_writer_at_a_time() {
    let dir = Scratch::new("releases-lock");
    let archive = Archive::open(&dir.0);
    let held = archive.lock().unwrap();
    assert!(
        archive.try_lock().unwrap().is_none(),
        "a second writer waits"
    );
    drop(held);
    assert!(archive.try_lock().unwrap().is_some());
}
