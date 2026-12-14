//! The fleet model and its compiler (decision 0021 §3 and §12, crs-rdqf.11): text files read
//! strictly and boundedly, compiled into one minimal pushable view per node, deterministic to
//! the byte, with a canonical tree hash and an index that the app core and a service share.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_core::fleet::compile::{Compiled, compile};
use chisel_core::fleet::index::Index;
use chisel_core::fleet::model::{Bounds, Model, Workspace};
use chisel_core::fleet::topology::FleetFile;
use serde_json::{Value, json};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn fp(n: u8) -> String {
    let c = (b'A' + n) as char;
    format!("SHA256:{}", c.to_string().repeat(43))
}

fn golden() -> Model {
    Model::load(&fixtures().join("fleet_model")).expect("the fixture model loads")
}

fn files(entries: &[(&str, Value)]) -> BTreeMap<String, Vec<u8>> {
    entries
        .iter()
        .map(|(path, value)| (path.to_string(), value.to_string().into_bytes()))
        .collect()
}

fn model(entries: &[(&str, Value)]) -> Result<Model, String> {
    Model::from_files(&files(entries), &Bounds::default())
}

fn small() -> Vec<(&'static str, Value)> {
    vec![
        ("fleet.json", json!({"fleet": "f"})),
        (
            "nodes/hub.json",
            json!({"fingerprint": fp(0), "url": "https://hub.example", "group": "g/hub"}),
        ),
        (
            "nodes/a.json",
            json!({"fingerprint": fp(1), "via": "hub", "group": "g/edge", "labels": ["edge"]}),
        ),
        (
            "nodes/b.json",
            json!({"fingerprint": fp(2), "url": "https://b.example", "group": "g/edge", "labels": ["edge"]}),
        ),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example", "group": "other"}),
        ),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["label:edge"], "to": ["node:hub"], "remotes": ["x"]}),
        ),
    ]
}

fn with(
    mut entries: Vec<(&'static str, Value)>,
    extra: (&'static str, Value),
) -> Vec<(&'static str, Value)> {
    entries.retain(|(p, _)| *p != extra.0);
    entries.push(extra);
    entries
}

fn err(entries: &[(&str, Value)]) -> String {
    match model(entries).and_then(|m| compile(&m)) {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

/// The views by node name, for comparing two compiles of related models.
fn by_name(model: &Model, compiled: &Compiled) -> BTreeMap<String, Vec<u8>> {
    let file = model.fleet_file();
    file.nodes
        .iter()
        .map(|(name, entry)| {
            let view = &compiled.views[&entry.fingerprint];
            (name.clone(), view.canonical().expect("canonical"))
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Golden output and determinism

#[test]
fn the_fixture_model_compiles_to_the_golden_views_byte_for_byte() {
    let compiled = compile(&golden()).expect("compiles");
    let want = std::fs::read(fixtures().join("fleet_model_views.json")).unwrap();
    let mut got = compiled.canonical().expect("canonical");
    got.push(b'\n');
    assert_eq!(
        String::from_utf8(got).unwrap(),
        String::from_utf8(want).unwrap(),
        "scripts/fleet-model-fixtures worked the views out by hand"
    );
}

#[test]
fn the_tree_hash_is_the_independent_scripts() {
    let want: Value =
        serde_json::from_slice(&std::fs::read(fixtures().join("fleet_model_views.json")).unwrap())
            .unwrap();
    assert_eq!(golden().hash(), want["model"].as_str().unwrap());
}

#[test]
fn compiling_twice_and_loading_from_the_written_layout_give_the_same_bytes() {
    let one = golden();
    let first = compile(&one).unwrap().canonical().unwrap();
    assert_eq!(compile(&golden()).unwrap().canonical().unwrap(), first);

    let scratch = Scratch::new("layout");
    for (path, text) in one.files() {
        let at = scratch.0.join(&path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    let again = Model::load(&scratch.0).expect("the written layout loads");
    assert_eq!(again.hash(), one.hash());
    assert_eq!(compile(&again).unwrap().canonical().unwrap(), first);
}

/// One object per file, one field per line, sorted keys, two-space indent, a final newline: the
/// form that keeps merges line-sized (0021 §12).
#[test]
fn the_layout_is_one_field_per_line_with_sorted_keys() {
    let files = golden().files();
    assert_eq!(
        files["nodes/edge-n1.json"],
        format!(
            "{{\n  \"fingerprint\": \"{}\",\n  \"group\": \"amer/nyc/edge\",\n  \"labels\": [\n    \"edge\"\n  ],\n  \"override\": {{\n    \"policy\": {{\n      \"allow\": [\n        \"10.20.0.0/16\"\n      ]\n    }}\n  }},\n  \"url\": \"https://edge-n1.example:443\"\n}}\n",
            fp(4)
        )
    );
    // The fleet file's inline node is a file of its own in the layout.
    assert_eq!(files["fleet.json"], "{\n  \"fleet\": \"acme\"\n}\n");
    assert!(files.contains_key("nodes/lab.json"));
}

#[test]
fn the_tree_hash_ignores_formatting_and_follows_content() {
    let base = small();
    let a = model(&base).unwrap();
    let mut spaced = files(&base);
    spaced.insert(
        "fleet.json".into(),
        b"{\n\n   \"fleet\" :   \"f\"   }\n".to_vec(),
    );
    let b = Model::from_files(&spaced, &Bounds::default()).unwrap();
    assert_eq!(a.hash(), b.hash());
    let c = model(&with(base, ("fleet.json", json!({"fleet": "g"})))).unwrap();
    assert_ne!(a.hash(), c.hash());
}

// ---------------------------------------------------------------------------------------------
// The fleet file is a model

#[test]
fn a_fleet_file_alone_is_a_valid_model() {
    let scratch = Scratch::new("alone");
    let path = scratch.0.join("fleet.json");
    let text = format!(
        r#"{{"fleet":"home","nodes":{{"gw":{{"url":"https://gw.example","fingerprint":"{}"}},"laptop":{{"fingerprint":"{}","via":"gw"}}}}}}"#,
        fp(0),
        fp(1)
    );
    std::fs::write(&path, &text).unwrap();
    let model = Model::load(&path).expect("a fleet file is a model");
    assert_eq!(
        model.fleet_file(),
        FleetFile::parse(text.as_bytes()).unwrap()
    );
    let compiled = compile(&model).expect("compiles");
    assert_eq!(compiled.views.len(), 2);
    for (id, view) in &compiled.views {
        assert_eq!(&view.target, id);
        assert_eq!(view.fleet, "home");
        assert!(
            view.config.is_empty(),
            "no relation, nothing to tell a node"
        );
    }
}

/// Role symmetry (0017 §3.8): a node reached only `via` another, a client behind NAT, is a node
/// of the model like any other: it gets a view and can be on either side of a relation.
#[test]
fn a_client_only_node_is_on_either_side_of_a_relation() {
    let entries = with(
        small(),
        (
            "relations/back.json",
            json!({"kind": "link", "from": ["node:c"], "to": ["node:a"], "remotes": ["y"]}),
        ),
    );
    let m = model(&entries).unwrap();
    let compiled = compile(&m).unwrap();
    let a = &compiled.views[&fp(1)].config;
    assert_eq!(a["identities"]["c"], json!({"remotes": ["y"]}));
    let hub = &compiled.views[&fp(0)].config;
    assert_eq!(hub["identities"]["a"], json!({"remotes": ["x"]}));
}

#[test]
fn a_node_in_the_fleet_file_and_in_a_node_file_is_refused() {
    let e = err(&with(
        small(),
        (
            "fleet.json",
            json!({"fleet": "f", "nodes": {"a": {"fingerprint": fp(9), "url": "https://x.example"}}}),
        ),
    ));
    assert!(e.contains("a"), "{e}");
    assert!(e.contains("twice"), "{e}");
}

// ---------------------------------------------------------------------------------------------
// Selectors, sharing, overrides

#[test]
fn a_selector_that_covers_no_node_is_an_error() {
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["label:nobody"], "to": ["node:hub"], "remotes": []}),
        ),
    ));
    assert!(e.contains("relations/edges.json"), "{e}");
    assert!(e.contains("label:nobody"), "{e}");
    assert!(e.contains("covers no node"), "{e}");
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["group:nowhere"], "to": ["node:hub"], "remotes": []}),
        ),
    ));
    assert!(e.contains("covers no node"), "{e}");
}

#[test]
fn a_reach_to_an_unknown_network_or_owner_is_an_error() {
    let e = err(&with(
        small(),
        (
            "relations/r.json",
            json!({"kind": "reach", "from": ["node:a"], "networks": ["lan"]}),
        ),
    ));
    assert!(e.contains("lan"), "{e}");
    let e = err(&with(
        small(),
        (
            "networks/lan.json",
            json!({"cidr": "10.0.0.0/8", "owner": "ghost"}),
        ),
    ));
    assert!(e.contains("ghost"), "{e}");
    let e = err(&with(
        small(),
        (
            "networks/lan.json",
            json!({"cidr": "10.0.0.0/33", "owner": "hub"}),
        ),
    ));
    assert!(e.contains("cidr"), "{e}");
}

/// `share: "members"` gives each member of exactly that group (its subgroups included) every
/// other member's name, and changes no view outside it (0021 §3).
#[test]
fn sharing_members_widens_exactly_that_group() {
    let base = with(
        small(),
        (
            "nodes/d.json",
            json!({"fingerprint": fp(4), "url": "https://d.example", "group": "g/edge/deep"}),
        ),
    );
    let before_model = model(&base).unwrap();
    let before = by_name(&before_model, &compile(&before_model).unwrap());
    let shared = with(base, ("groups/g/edge.json", json!({"share": "members"})));
    let after_model = model(&shared).unwrap();
    let compiled = compile(&after_model).unwrap();
    let after = by_name(&after_model, &compiled);
    let changed: BTreeSet<&str> = before
        .keys()
        .filter(|n| before[*n] != after[*n])
        .map(String::as_str)
        .collect();
    assert_eq!(changed, BTreeSet::from(["a", "b", "d"]));
    let names = |id: &str| -> BTreeSet<String> {
        compiled.views[id].config["identities"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(names(&fp(1)), BTreeSet::from(["b".into(), "d".into()]));
    assert_eq!(names(&fp(4)), BTreeSet::from(["a".into(), "b".into()]));
}

#[test]
fn a_group_policy_is_inherited_from_the_nearest_group_and_an_override_wins() {
    let entries = with(
        with(
            with(
                small(),
                (
                    "groups/g.json",
                    json!({"policy": {"deny": ["10.1.0.0/16"]}}),
                ),
            ),
            (
                "groups/g/edge.json",
                json!({"policy": {"deny": ["10.2.0.0/16"]}}),
            ),
        ),
        (
            "nodes/b.json",
            json!({"fingerprint": fp(2), "url": "https://b.example", "group": "g/edge",
                   "labels": ["edge"], "override": {"policy": {"deny": ["10.3.0.0/16"]}}}),
        ),
    );
    let m = model(&entries).unwrap();
    let c = compile(&m).unwrap();
    assert_eq!(
        c.views[&fp(0)].config["policy"],
        json!({"deny": ["10.1.0.0/16"]})
    );
    assert_eq!(
        c.views[&fp(1)].config["policy"],
        json!({"deny": ["10.2.0.0/16"]})
    );
    assert_eq!(
        c.views[&fp(2)].config["policy"],
        json!({"deny": ["10.3.0.0/16"]})
    );
    assert!(c.views[&fp(3)].config.get("policy").is_none());
}

#[test]
fn an_override_that_is_not_pushable_is_refused() {
    let e = err(&with(
        small(),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example", "override": {"vpn": {}}}),
        ),
    ));
    assert!(e.contains("nodes/c.json"), "{e}");
    assert!(e.contains("pushable"), "{e}");
}

#[test]
fn rollout_defaults_are_read_and_checked() {
    let m = model(&with(
        small(),
        ("rollout.json", json!({"waves": "1,3,rest"})),
    ))
    .unwrap();
    assert_eq!(m.rollout(), Some("1,3,rest"));
    let e = err(&with(small(), ("rollout.json", json!({"waves": "zero"}))));
    assert!(e.contains("rollout.json"), "{e}");
}

// ---------------------------------------------------------------------------------------------
// The model holds no secret

#[test]
fn the_model_holds_no_secret() {
    // No file has a field for one, and every file is read strictly.
    let e = err(&with(
        small(),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example", "password": "hunter2"}),
        ),
    ));
    assert!(e.contains("password"), "{e}");
    // An override is pushable config, which never carries keys (0015 §6).
    let e = err(&with(
        small(),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example",
                   "override": {"identities": {"x": {"keys": ["ssh-ed25519 AAAA"]}}}}),
        ),
    ));
    assert!(e.contains("local only"), "{e}");
    // And a private key pasted into any string is refused wherever it is.
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["label:edge"], "to": ["node:hub"],
                   "remotes": ["-----BEGIN OPENSSH PRIVATE KEY-----"]}),
        ),
    ));
    assert!(e.contains("private key"), "{e}");
    assert!(
        !e.contains("BEGIN"),
        "the refusal does not repeat the secret: {e}"
    );
}

// ---------------------------------------------------------------------------------------------
// Untrusted input

#[test]
fn unknown_fields_and_unknown_files_are_refused() {
    let e = err(&with(small(), ("groups/g.json", json!({"color": "red"}))));
    assert!(e.contains("color"), "{e}");
    let e = err(&with(small(), ("notes.json", json!({}))));
    assert!(e.contains("notes.json"), "{e}");
    let e = err(&with(
        small(),
        (
            "nodes/bad name.json",
            json!({"fingerprint": fp(7), "url": "https://x.example"}),
        ),
    ));
    assert!(e.contains("bad name"), "{e}");
    let e = err(&with(
        small(),
        (
            "relations/x.json",
            json!({"kind": "teleport", "from": ["node:a"], "to": ["node:b"]}),
        ),
    ));
    assert!(e.contains("teleport"), "{e}");
}

#[test]
fn paths_stay_inside_the_model_root() {
    for path in [
        "../fleet.json",
        "nodes/../../x.json",
        "/etc/x.json",
        "nodes/./a.json",
    ] {
        let e = err(&with(small(), (path, json!({}))));
        assert!(e.contains("path"), "{path}: {e}");
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_in_the_model_is_refused() {
    let scratch = Scratch::new("symlink");
    for (path, text) in golden().files() {
        let at = scratch.0.join(&path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    let outside = Scratch::new("symlink-outside");
    std::fs::write(
        outside.0.join("x.json"),
        json!({"fingerprint": fp(20), "url": "https://x.example"}).to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.0.join("x.json"), scratch.0.join("nodes/x.json")).unwrap();
    let e = Model::load(&scratch.0).expect_err("a symlink is refused");
    assert!(e.contains("symlink"), "{e}");
}

#[test]
fn hidden_entries_such_as_a_version_control_directory_are_skipped() {
    let scratch = Scratch::new("hidden");
    for (path, text) in golden().files() {
        let at = scratch.0.join(&path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    std::fs::create_dir_all(scratch.0.join(".git/objects")).unwrap();
    std::fs::write(scratch.0.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let m = Model::load(&scratch.0).expect("loads");
    assert_eq!(m.hash(), golden().hash());
}

#[test]
fn every_size_is_bounded() {
    let tight = Bounds {
        max_files: 3,
        ..Bounds::default()
    };
    let e = Model::from_files(&files(&small()), &tight).err().unwrap();
    assert!(e.contains("files"), "{e}");

    let tight = Bounds {
        max_file_bytes: 16,
        ..Bounds::default()
    };
    let e = Model::from_files(&files(&small()), &tight).err().unwrap();
    assert!(e.contains("bytes"), "{e}");

    let deep = "a/b/c/d/e/f/g/h/i";
    let e = err(&with(
        small(),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example", "group": deep}),
        ),
    ));
    assert!(e.contains("deep"), "{e}");

    let many: Vec<String> = (0..65).map(|_| "node:a".to_string()).collect();
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": many, "to": ["node:hub"], "remotes": []}),
        ),
    ));
    assert!(e.contains("selectors"), "{e}");

    let labels = format!("label:{}", ["edge"; 9].join("+"));
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": [labels], "to": ["node:hub"], "remotes": []}),
        ),
    ));
    assert!(e.contains("labels"), "{e}");
}

/// Model text reaches the operator's terminal only through the safe-text path, so a hostile
/// model file cannot draw or hide a line.
#[test]
fn error_text_naming_a_model_value_is_made_safe() {
    let e = err(&with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["label:\u{202e}evil\u{1b}[2J"], "to": ["node:hub"], "remotes": []}),
        ),
    ));
    assert!(!e.contains('\u{202e}') && !e.contains('\u{1b}'), "{e:?}");
    assert!(e.contains('?'), "{e:?}");
}

// ---------------------------------------------------------------------------------------------
// The index

#[test]
fn the_index_resolves_selectors_groups_and_neighbours() {
    let m = golden();
    let index = Index::new(&m);
    let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    assert_eq!(
        index.select("label:hub").unwrap(),
        set(&["hub-nyc", "hub-paris"])
    );
    assert_eq!(
        index.select("group:emea").unwrap(),
        set(&["edge-p1", "edge-p2", "hub-paris"])
    );
    assert_eq!(
        index.select("group:emea/paris/edge").unwrap(),
        set(&["edge-p1", "edge-p2"])
    );
    assert_eq!(index.select("node:lab").unwrap(), set(&["lab"]));
    assert_eq!(index.select("label:edge+hub").unwrap(), set(&[]));
    assert!(index.select("bogus").is_err());
    assert_eq!(
        index.neighbours("hub-paris"),
        set(&["edge-n1", "edge-p1", "edge-p2"])
    );
    assert_eq!(index.neighbours("edge-p1"), set(&["edge-p2", "hub-paris"]));
    assert_eq!(index.neighbours("lab"), set(&[]));
}

// ---------------------------------------------------------------------------------------------
// Live reload

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_model_that_changes_is_read_again_and_a_bad_one_keeps_the_last() {
    let scratch = Scratch::new("reload");
    for (path, text) in golden().files() {
        let at = scratch.0.join(&path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    let workspace = Workspace::load(&scratch.0).expect("loads");
    let first = workspace.model().hash();
    let outcomes = Arc::new(Mutex::new(Vec::<Result<(), String>>::new()));
    let seen = outcomes.clone();
    let watcher = tokio::spawn(workspace.watch(move |r| seen.lock().unwrap().push(r)));

    // A file added in a new directory is seen as well as an edit.
    std::fs::create_dir_all(scratch.0.join("networks")).unwrap();
    std::fs::write(
        scratch.0.join("networks/nyc-lan.json"),
        json!({"cidr": "10.11.0.0/16", "owner": "hub-nyc"}).to_string(),
    )
    .unwrap();
    eventually("the new file", || workspace.model().hash() != first).await;
    let second = workspace.model().hash();
    // The model is swapped before the callback runs, so wait for the outcome too.
    eventually("a reload's outcome", || {
        outcomes.lock().unwrap().iter().any(Result::is_ok)
    })
    .await;

    std::fs::write(scratch.0.join("groups/emea.json"), "{ broken").unwrap();
    eventually("a refused reload", || {
        outcomes.lock().unwrap().iter().any(Result::is_err)
    })
    .await;
    assert_eq!(
        workspace.model().hash(),
        second,
        "a bad model keeps the last good one"
    );
    watcher.abort();
}

// ---------------------------------------------------------------------------------------------
// The PR 457 review

/// An override is pushable config, but it cannot name a node the relations do not connect: the
/// neighbour rule holds for the whole view, override included.
#[test]
fn an_override_naming_a_node_no_relation_connects_is_refused() {
    let e = err(&with(
        small(),
        (
            "nodes/c.json",
            json!({"fingerprint": fp(3), "url": "https://c.example",
                   "override": {"identities": {"a": {"remotes": ["z"]}}}}),
        ),
    ));
    assert!(e.contains("nodes/c.json"), "{e}");
    assert!(e.contains("'a'"), "{e}");
    assert!(e.contains("no relation"), "{e}");

    // The accepting side may override what a relation gives a peer it does connect.
    let m = model(&with(
        small(),
        (
            "nodes/hub.json",
            json!({"fingerprint": fp(0), "url": "https://hub.example", "group": "g/hub",
                   "override": {"identities": {"a": {"remotes": ["z"]}}}}),
        ),
    ))
    .unwrap();
    let c = compile(&m).expect("an override for a connected peer compiles");
    assert_eq!(
        c.views[&fp(0)].config["identities"]["a"],
        json!({"remotes": ["z"]})
    );
}

/// Two names that differ only in case are two files on Linux and one on a case-insensitive file
/// system, where one node would silently vanish: refused wherever the names come from.
#[test]
fn names_that_differ_only_in_case_are_refused() {
    let e = err(&with(
        small(),
        (
            "nodes/A.json",
            json!({"fingerprint": fp(9), "url": "https://x.example"}),
        ),
    ));
    assert!(e.contains("only in case"), "{e}");
    let e = err(&with(
        small(),
        (
            "fleet.json",
            json!({"fleet": "f", "nodes": {"Hub": {"fingerprint": fp(9), "url": "https://x.example"}}}),
        ),
    ));
    assert!(e.contains("only in case"), "{e}");
    let e = err(&with(
        with(small(), ("groups/G.json", json!({"share": "members"}))),
        ("groups/g.json", json!({"share": "members"})),
    ));
    assert!(e.contains("only in case"), "{e}");
}

/// The hash is over the normal form: lists that are sets (labels, selectors, remotes, networks)
/// are sorted, and an empty group file is no group file, so neither changes the revision.
#[test]
fn set_order_and_empty_group_files_do_not_change_the_hash() {
    let base = with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": ["label:edge", "node:c"], "to": ["node:hub"], "remotes": ["x", "y"]}),
        ),
    );
    let a = model(&base).unwrap();
    let shuffled = with(
        with(
            base.clone(),
            (
                "relations/edges.json",
                json!({"kind": "link", "from": ["node:c", "label:edge"], "to": ["node:hub"], "remotes": ["y", "x"]}),
            ),
        ),
        (
            "nodes/b.json",
            json!({"fingerprint": fp(2), "url": "https://b.example", "group": "g/edge", "labels": ["zz", "edge"]}),
        ),
    );
    let relabelled = with(
        base.clone(),
        (
            "nodes/b.json",
            json!({"fingerprint": fp(2), "url": "https://b.example", "group": "g/edge", "labels": ["edge", "zz"]}),
        ),
    );
    assert_eq!(
        model(&shuffled).unwrap().hash(),
        model(&relabelled).unwrap().hash()
    );
    let empty = model(&with(base, ("groups/g.json", json!({})))).unwrap();
    assert_eq!(empty.hash(), a.hash());
}

/// The model's own bounds hold everywhere it is read again, not the defaults.
#[test]
fn the_compiler_and_the_index_use_the_models_bounds() {
    let wide = Bounds {
        max_selector_labels: 9,
        ..Bounds::default()
    };
    let labels = format!("label:{}", ["edge"; 9].join("+"));
    let entries = with(
        small(),
        (
            "relations/edges.json",
            json!({"kind": "link", "from": [labels], "to": ["node:hub"], "remotes": ["x"]}),
        ),
    );
    let m = Model::from_files(&files(&entries), &wide).expect("within the model's bounds");
    let c = compile(&m).expect("compiles within the model's bounds");
    assert_eq!(
        c.views[&fp(0)].config["identities"]["a"],
        json!({"remotes": ["x"]})
    );
    assert_eq!(Index::new(&m).select(&labels).unwrap().len(), 2);
}

/// Loading runs `f` on another thread: a file that blocks an open must fail the test, not hang it.
#[cfg(unix)]
fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{what} did not return"))
}

#[cfg(unix)]
fn written(tag: &str) -> Scratch {
    let scratch = Scratch::new(tag);
    for (path, text) in golden().files() {
        let at = scratch.0.join(&path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    scratch
}

#[cfg(unix)]
#[test]
fn a_fifo_in_the_model_is_refused_without_hanging() {
    let scratch = written("fifo");
    let fifo = scratch.0.join("nodes/pipe.json");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let root = scratch.0.clone();
    let e = within("loading a model with a FIFO", move || Model::load(&root))
        .expect_err("a FIFO is refused");
    assert!(e.contains("not a regular file"), "{e}");
}

#[cfg(unix)]
#[test]
fn a_hard_link_in_the_model_is_refused() {
    let scratch = written("hardlink");
    let outside = Scratch::new("hardlink-outside");
    let target = outside.0.join("x.json");
    std::fs::write(
        &target,
        json!({"fingerprint": fp(20), "url": "https://x.example"}).to_string(),
    )
    .unwrap();
    std::fs::hard_link(&target, scratch.0.join("nodes/x.json")).unwrap();
    let e = Model::load(&scratch.0).expect_err("a hard link is refused");
    assert!(e.contains("hard link"), "{e}");
}

// ---------------------------------------------------------------------------------------------
// Property tests on generated models (no proptest in the tree: a seeded generator)

/// xorshift64*: the cases are the same on every run and every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

const GROUPS: [&str; 4] = ["a", "a/b", "a/b/c", "d"];
const LABELS: [&str; 3] = ["x", "y", "z"];

#[derive(Clone, Debug)]
struct GenNode {
    name: String,
    fp: String,
    url: Option<String>,
    via: Option<String>,
    group: Option<&'static str>,
    labels: Vec<&'static str>,
    /// An override: a policy of its own, or an identity entry for any other node.
    overrides: Option<Value>,
    /// Written inline in fleet.json when it has nothing a fleet file cannot hold.
    inline: bool,
}

#[derive(Clone, Debug)]
enum GenRelation {
    Link {
        from: Vec<String>,
        to: Vec<String>,
        remotes: Vec<String>,
    },
    Reach {
        from: Vec<String>,
        networks: Vec<String>,
    },
}

#[derive(Clone, Debug)]
struct Generated {
    nodes: Vec<GenNode>,
    shared: Vec<&'static str>,
    policies: Vec<&'static str>,
    networks: Vec<(String, String, String)>, // name, cidr, owner
    relations: Vec<GenRelation>,
}

impl Generated {
    fn new(rng: &mut Rng, seed: u64) -> Generated {
        let count = 2 + rng.below(7);
        let mut nodes: Vec<GenNode> = Vec::new();
        for i in 0..count {
            // A route only to an earlier node, so there is never a cycle.
            let via = (i > 0 && rng.chance(30)).then(|| format!("n{}", rng.below(i)));
            let url =
                (via.is_none() || rng.chance(50)).then(|| format!("https://n{i}-{seed}.example"));
            let overrides = match rng.below(10) {
                0 => Some(json!({"policy": {"deny": ["198.51.100.0/24"]}})),
                1 => {
                    let other = rng.below(count);
                    (other != i)
                        .then(|| json!({"identities": {format!("n{other}"): {"remotes": ["o"]}}}))
                }
                _ => None,
            };
            nodes.push(GenNode {
                name: format!("n{i}"),
                fp: format!("SHA256:{:0>43}", format!("{seed}x{i}")),
                url,
                via,
                group: rng.chance(80).then(|| GROUPS[rng.below(GROUPS.len())]),
                labels: LABELS.iter().copied().filter(|_| rng.chance(40)).collect(),
                overrides,
                inline: rng.chance(30),
            });
        }
        let shared = GROUPS.iter().copied().filter(|_| rng.chance(25)).collect();
        let policies = GROUPS.iter().copied().filter(|_| rng.chance(25)).collect();
        let networks = (0..rng.below(3))
            .map(|i| {
                (
                    format!("net{i}"),
                    format!("10.{}.0.0/16", 100 + i),
                    nodes[rng.below(nodes.len())].name.clone(),
                )
            })
            .collect::<Vec<_>>();
        let mut relations = Vec::new();
        for _ in 0..rng.below(5) {
            let side = |rng: &mut Rng| -> Vec<String> {
                (0..1 + rng.below(2))
                    .map(|_| match rng.below(3) {
                        0 => format!("node:{}", nodes[rng.below(nodes.len())].name),
                        1 => format!("group:{}", GROUPS[rng.below(GROUPS.len())]),
                        _ => {
                            let mut labels: Vec<&str> =
                                LABELS.iter().copied().filter(|_| rng.chance(50)).collect();
                            if labels.is_empty() {
                                labels.push(LABELS[rng.below(LABELS.len())]);
                            }
                            format!("label:{}", labels.join("+"))
                        }
                    })
                    .collect()
            };
            if !networks.is_empty() && rng.chance(30) {
                let from = side(rng);
                let mut reached: Vec<String> = networks
                    .iter()
                    .filter(|_| rng.chance(60))
                    .map(|n| n.0.clone())
                    .collect();
                if reached.is_empty() {
                    reached.push(networks[rng.below(networks.len())].0.clone());
                }
                relations.push(GenRelation::Reach {
                    from,
                    networks: reached,
                });
            } else {
                let from = side(rng);
                let to = side(rng);
                let remotes = vec![format!("r{}", rng.below(3))];
                relations.push(GenRelation::Link { from, to, remotes });
            }
        }
        Generated {
            nodes,
            shared,
            policies,
            networks,
            relations,
        }
    }

    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut put = |path: String, value: Value| {
            out.insert(path, value.to_string().into_bytes());
        };
        let mut inline = serde_json::Map::new();
        for n in &self.nodes {
            let mut node = json!({"fingerprint": n.fp});
            if let Some(url) = &n.url {
                node["url"] = json!(url);
            }
            if let Some(via) = &n.via {
                node["via"] = json!(via);
            }
            let plain = n.group.is_none() && n.labels.is_empty() && n.overrides.is_none();
            if n.inline && plain {
                inline.insert(n.name.clone(), node);
                continue;
            }
            if let Some(g) = n.group {
                node["group"] = json!(g);
            }
            if !n.labels.is_empty() {
                node["labels"] = json!(n.labels);
            }
            if let Some(o) = &n.overrides {
                node["override"] = o.clone();
            }
            put(format!("nodes/{}.json", n.name), node);
        }
        put(
            "fleet.json".into(),
            json!({"fleet": "gen", "nodes": inline}),
        );
        for g in GROUPS {
            let mut group = serde_json::Map::new();
            if self.shared.contains(&g) {
                group.insert("share".into(), json!("members"));
            }
            if self.policies.contains(&g) {
                group.insert("policy".into(), json!({"deny": ["192.0.2.0/24"]}));
            }
            if !group.is_empty() {
                put(format!("groups/{g}.json"), group.into());
            }
        }
        for (name, cidr, owner) in &self.networks {
            put(
                format!("networks/{name}.json"),
                json!({"cidr": cidr, "owner": owner}),
            );
        }
        for (i, r) in self.relations.iter().enumerate() {
            let value = match r {
                GenRelation::Link { from, to, remotes } => {
                    json!({"kind": "link", "from": from, "to": to, "remotes": remotes})
                }
                GenRelation::Reach { from, networks } => {
                    json!({"kind": "reach", "from": from, "networks": networks})
                }
            };
            put(format!("relations/r{i}.json"), value);
        }
        out
    }

    /// The neighbour rule, worked out here apart from the crate: who may name whom, and which
    /// networks each node may name.
    fn select(&self, selector: &str) -> BTreeSet<String> {
        let (kind, arg) = selector.split_once(':').unwrap();
        self.nodes
            .iter()
            .filter(|n| match kind {
                "node" => n.name == arg,
                "group" => n
                    .group
                    .is_some_and(|g| g == arg || g.starts_with(&format!("{arg}/"))),
                _ => arg.split('+').all(|l| n.labels.contains(&l)),
            })
            .map(|n| n.name.clone())
            .collect()
    }

    fn side(&self, selectors: &[String]) -> BTreeSet<String> {
        selectors.iter().flat_map(|s| self.select(s)).collect()
    }

    fn neighbours(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = self
            .nodes
            .iter()
            .map(|n| (n.name.clone(), BTreeSet::new()))
            .collect();
        let mut pair = |a: &String, b: &String| {
            if a != b {
                out.get_mut(a).unwrap().insert(b.clone());
                out.get_mut(b).unwrap().insert(a.clone());
            }
        };
        for r in &self.relations {
            match r {
                GenRelation::Link { from, to, .. } => {
                    for a in self.side(from) {
                        for b in self.side(to) {
                            pair(&a, &b);
                        }
                    }
                }
                GenRelation::Reach { from, networks } => {
                    for (name, _, owner) in &self.networks {
                        if networks.contains(name) {
                            for a in self.side(from) {
                                pair(&a, owner);
                            }
                        }
                    }
                }
            }
        }
        for g in &self.shared {
            let members = self.select(&format!("group:{g}"));
            for a in &members {
                for b in &members {
                    pair(a, b);
                }
            }
        }
        out
    }

    /// The neighbour rule as the compiler applies it, directed: the names each node's view may
    /// hold. A link's `to` side names its `from` side and never the reverse; a network's owner
    /// names who may reach it; a shared group's members name each other.
    fn accepts(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = self
            .nodes
            .iter()
            .map(|n| (n.name.clone(), BTreeSet::new()))
            .collect();
        let mut name = |accepts: &String, peer: &String| {
            if accepts != peer {
                out.get_mut(accepts).unwrap().insert(peer.clone());
            }
        };
        for r in &self.relations {
            match r {
                GenRelation::Link { from, to, .. } => {
                    for t in self.side(to) {
                        for f in self.side(from) {
                            name(&t, &f);
                        }
                    }
                }
                GenRelation::Reach { from, networks } => {
                    for (net, _, owner) in &self.networks {
                        if networks.contains(net) {
                            for f in self.side(from) {
                                name(owner, &f);
                            }
                        }
                    }
                }
            }
        }
        for g in &self.shared {
            let members = self.select(&format!("group:{g}"));
            for a in &members {
                for b in &members {
                    name(a, b);
                }
            }
        }
        out
    }

    /// The networks node `name` may name: those it owns that some relation lets a node reach.
    fn networks_of(&self, name: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for r in &self.relations {
            if let GenRelation::Reach { from, networks } = r {
                for (net, cidr, owner) in &self.networks {
                    if owner == name
                        && networks.contains(net)
                        && self.side(from).iter().any(|f| f != name)
                    {
                        out.insert(cidr.clone());
                    }
                }
            }
        }
        out
    }
}

fn compiled(g: &Generated) -> Option<(Model, Compiled)> {
    let model = Model::from_files(&g.files(), &Bounds::default()).ok()?;
    let compiled = compile(&model).ok()?;
    Some((model, compiled))
}

const CASES: u64 = 300;

/// No view names a node, key, address or network that the neighbour rule does not justify.
#[test]
fn no_view_names_a_stranger() {
    let mut checked = 0;
    for seed in 1..=CASES {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let g = Generated::new(&mut rng, seed);
        let Some((_, compiled)) = compiled(&g) else {
            continue;
        };
        checked += 1;
        let accepts = g.accepts();
        for node in &g.nodes {
            let view = &compiled.views[&node.fp];
            let text = String::from_utf8(view.canonical().unwrap()).unwrap();
            for other in &g.nodes {
                if other.name == node.name {
                    continue;
                }
                assert!(
                    !text.contains(&other.fp),
                    "seed {seed}: {} names {}'s key",
                    node.name,
                    other.name
                );
                if let Some(url) = &other.url {
                    assert!(
                        !text.contains(url.as_str()),
                        "seed {seed}: {} names {}'s address",
                        node.name,
                        other.name
                    );
                }
            }
            let named: BTreeSet<String> = view
                .config
                .get("identities")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            assert!(
                named.is_subset(&accepts[&node.name]),
                "seed {seed}: {} names {:?}, but the relations justify only {:?}",
                node.name,
                named,
                accepts[&node.name]
            );
            let allowed = g.networks_of(&node.name);
            for (_, cidr, _) in &g.networks {
                if text.contains(cidr.as_str()) {
                    assert!(
                        allowed.contains(cidr),
                        "seed {seed}: {} names network {cidr}",
                        node.name
                    );
                }
            }
            for word in GROUPS.iter().chain(LABELS.iter()) {
                assert!(
                    !text.contains(&format!("\"{word}\"")),
                    "seed {seed}: {} learns group or label {word}",
                    node.name
                );
            }
        }
    }
    assert!(
        checked > CASES / 3,
        "only {checked} of {CASES} generated models compiled"
    );
}

/// Changing a node changes only its own view and its neighbours' (before or after the change).
#[test]
fn changing_a_node_changes_only_its_own_and_its_neighbours_views() {
    let mut checked = 0;
    for seed in 1..=CASES {
        let mut rng = Rng(seed.wrapping_mul(0xd1b5_4a32_d192_ed03));
        let g = Generated::new(&mut rng, seed);
        let Some((model, before)) = compiled(&g) else {
            continue;
        };
        let i = rng.below(g.nodes.len());
        let mut h = g.clone();
        let target = h.nodes[i].name.clone();
        match rng.below(4) {
            0 => h.nodes[i].url = Some(format!("https://moved-{seed}.example")),
            1 => h.nodes[i].fp = format!("SHA256:{:0>43}", format!("{seed}moved")),
            2 => {
                let label = LABELS[rng.below(LABELS.len())];
                if let Some(at) = h.nodes[i].labels.iter().position(|l| *l == label) {
                    h.nodes[i].labels.remove(at);
                } else {
                    h.nodes[i].labels.push(label);
                }
            }
            _ => h.nodes[i].group = rng.chance(80).then(|| GROUPS[rng.below(GROUPS.len())]),
        }
        let Some((changed_model, after)) = compiled(&h) else {
            continue;
        };
        checked += 1;
        let (old, new) = (g.neighbours(), h.neighbours());
        let allowed: BTreeSet<&String> = old[&target]
            .iter()
            .chain(new[&target].iter())
            .chain(std::iter::once(&target))
            .collect();
        let (a, b) = (by_name(&model, &before), by_name(&changed_model, &after));
        for name in a.keys() {
            if a[name] != b[name] {
                assert!(
                    allowed.contains(name),
                    "seed {seed}: changing {target} changed {name}'s view, outside {allowed:?}"
                );
            }
        }
    }
    assert!(
        checked > CASES / 4,
        "only {checked} of {CASES} generated pairs compiled"
    );
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("chisel-model-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
