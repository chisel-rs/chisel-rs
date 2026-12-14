//! `chisel admin` (decision 0015 §12, crs-rdqf.6.4): the fleet admin's CLI over real nodes
//! (`chisel server --extended --admin`), its exit codes, and its control-socket mirror.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chisel_test_keys::{self as test_keys, TempFile};
use common::{Proc, TempDir};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_chisel");
const DOMAIN: &str = "jlcodesource.github.io";

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A node an operator key may push to, and the admin's fleet file, key and desired file.
struct World {
    _node: Proc,
    dir: TempDir,
    fleet: PathBuf,
    key: TempFile,
    _ids: TempFile,
}

impl World {
    fn new(tag: &str) -> World {
        let admin = test_keys::ed25519();
        let bob = test_keys::ed25519();
        let signer = admin
            .public_key()
            .fingerprint(Default::default())
            .to_string();
        let ids = json!({
            "ops": {
                "keys": [admin.public_key().to_openssh().unwrap()],
                "admin": {"role": "operator", "scopes": ["identities", "policy"],
                          "not_after": "2099-01-01T00:00:00Z", "signers": [signer]},
            },
            "bob": {"keys": [bob.public_key().to_openssh().unwrap()]},
        });
        let ids = TempFile::new("identities.json", &ids.to_string());
        let (node, port) = common::start_server(
            BIN,
            &[
                "--extended",
                "--extension-domain",
                DOMAIN,
                "--identities",
                ids.path(),
                "--admin",
                "--admin-name",
                tag,
                // The grant runs to 2099, so no clock is read here.
                "--admin-max-grant",
                "30000",
            ],
            &[],
        );
        let pin = node
            .logs()
            .lines()
            .find_map(|l| {
                l.split("Fingerprint ")
                    .nth(1)
                    .map(str::trim)
                    .map(str::to_owned)
            })
            .expect("the node prints its fingerprint");
        let dir = TempDir::new(tag);
        let fleet = dir.join("fleet.json");
        let file = json!({"fleet": "lab", "nodes": {"gw": {
            "url": format!("http://127.0.0.1:{port}"),
            "fingerprint": format!("SHA256:{}", pin.trim_end_matches('=')),
        }}});
        std::fs::write(&fleet, file.to_string()).unwrap();
        let key = TempFile::new("id_ed25519", &test_keys::openssh(&admin));
        World {
            _node: node,
            dir,
            fleet,
            key,
            _ids: ids,
        }
    }

    /// A desired file giving bob `max` mappings on gw.
    fn desired(&self, max: u32) -> PathBuf {
        let path = self.dir.join(format!("desired-{max}.json"));
        let desired = json!({"gw": {"identities": {"bob": {"mappings": {"max": max}}}}});
        std::fs::write(&path, desired.to_string()).unwrap();
        path
    }

    /// `chisel admin --extended …` with this world's fleet file and key.
    fn admin(&self, args: &[&str]) -> Output {
        let mut all = vec![
            "admin",
            "--extended",
            "--extension-domain",
            DOMAIN,
            "--fleet",
            self.fleet.to_str().unwrap(),
            "--key",
            self.key.path(),
        ];
        all.extend_from_slice(args);
        Command::new(BIN).args(&all).output().expect("run chisel")
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("an exit code")
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn admin_without_extended_is_a_usage_error() {
    let o = Command::new(BIN)
        .args(["admin", "--fleet", "f.json", "describe"])
        .output()
        .unwrap();
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(
        err(&o).contains("Error:\n    command admin requires --extended"),
        "{}",
        err(&o)
    );
}

#[test]
fn plan_push_drift_adopt_and_rollback_against_a_real_node() {
    let w = World::new("plan-push");
    let two = w.desired(2);
    let three = w.desired(3);

    let o = w.admin(&["plan", "--desired", path(&two)]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("identities.bob.mappings"), "{}", out(&o));
    assert!(out(&o).contains("drift: unknown"), "{}", out(&o));
    assert!(out(&o).contains("wave 1: gw"), "{}", out(&o));

    let o = w.admin(&["push", "--desired", path(&two)]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("gw: applied generation 1"), "{}", out(&o));
    assert!(
        w.dir.join("fleet.json.drift").exists(),
        "drift is tracked by default in the CLI"
    );

    let o = w.admin(&["plan", "--desired", path(&three), "--json"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let reply: Value = serde_json::from_str(out(&o).lines().last().unwrap()).unwrap();
    assert_eq!(reply["cmd"], "fleet.plan", "{reply}");
    assert_eq!(
        reply["result"]["nodes"][0]["drift"]["drift"], "in-sync",
        "{reply}"
    );

    let o = w.admin(&["push", "--desired", path(&three)]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    let o = w.admin(&["rollback", "gw"]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(
        out(&o).contains("gw: rolled back to generation 1, as generation 3"),
        "{}",
        out(&o)
    );
    assert!(out(&o).contains("gw: now DRIFTED"), "{}", out(&o));

    // The rollback moved the bundle in force behind the drift record: drifted, refused.
    let o = w.admin(&["push", "--desired", path(&three)]);
    assert_eq!(code(&o), 4, "{}{}", out(&o), err(&o));
    assert!(err(&o).contains("drifted"), "{}", err(&o));

    let o = w.admin(&["adopt", "gw", "--desired", path(&three)]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(
        out(&o).contains("identities.bob.mappings.max"),
        "{}",
        out(&o)
    );
    assert!(out(&o).contains("unverified"), "{}", out(&o));
    assert!(out(&o).contains("not adopted"), "{}", out(&o));
    let o = w.admin(&["push", "--desired", path(&three)]);
    assert_eq!(
        code(&o),
        4,
        "an adopt without --yes records nothing: {}",
        out(&o)
    );

    let o = w.admin(&["adopt", "gw", "--desired", path(&three), "--yes"]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    let o = w.admin(&["push", "--desired", path(&three)]);
    assert_eq!(code(&o), 0, "after adopt: {}{}", out(&o), err(&o));

    // Without drift tracking nothing guards the push and nothing is recorded.
    let o = w.admin(&["--no-drift", "plan", "--desired", path(&two)]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(!out(&o).contains("drift:"), "{}", out(&o));
}

#[test]
fn a_refused_push_exits_4_and_a_name_outside_the_fleet_file_exits_1() {
    let w = World::new("refused");
    let bad = w.dir.join("bad.json");
    std::fs::write(
        &bad,
        json!({"gw": {"identities": {"stranger": {"mappings": {"max": 2}}}}}).to_string(),
    )
    .unwrap();
    let o = w.admin(&["push", "--desired", path(&bad)]);
    assert_eq!(code(&o), 4, "{}{}", out(&o), err(&o));
    assert!(err(&o).contains("gw: refused"), "{}", err(&o));

    let stranger = w.dir.join("stranger.json");
    std::fs::write(&stranger, json!({"nas": {}}).to_string()).unwrap();
    let o = w.admin(&["push", "--desired", path(&stranger)]);
    assert_eq!(code(&o), 1, "{}{}", out(&o), err(&o));
    assert!(err(&o).contains("nas"), "{}", err(&o));
}

#[test]
fn serve_and_control_answer_as_the_cli_does() {
    let w = World::new("serve");
    let socket = w.dir.join("admin.sock");
    let serve = Proc::start(
        BIN,
        &[
            "admin",
            "--extended",
            "--extension-domain",
            DOMAIN,
            "--fleet",
            path(&w.fleet),
            "--key",
            w.key.path(),
            "--control",
            path(&socket),
            "serve",
        ],
        &[],
    );
    serve.wait_log("serving fleet admin");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "the socket is the user's alone");

    let two = w.desired(2);
    let o = Command::new(BIN)
        .args([
            "admin",
            "--extended",
            "--control",
            path(&socket),
            "push",
            "--desired",
            path(&two),
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("gw: applied generation 1"), "{}", out(&o));

    let o = Command::new(BIN)
        .args([
            "admin",
            "--extended",
            "--control",
            path(&socket),
            "describe",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", err(&o));
    let reply: Value = serde_json::from_str(out(&o).lines().last().unwrap()).unwrap();
    assert_eq!(
        reply["result"]["topology"]["nodes"][0]["name"], "gw",
        "{reply}"
    );
}

/// `chisel admin release` (decision 0021 §4 and §8, crs-rdqf.13): build, sign and prove a
/// release from a model directory into an archive, offline, with no fleet file or node.
#[test]
fn release_build_sign_and_prove_from_the_command_line() {
    let dir = TempDir::new("admin-release");
    let admin = test_keys::ed25519();
    let key = TempFile::new("admin_key", &test_keys::openssh(&admin));
    let print = admin
        .public_key()
        .fingerprint(Default::default())
        .to_string();
    let model = dir.join("model");
    let put = |file: &str, value: Value| {
        let path = model.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value.to_string()).unwrap();
    };
    put("fleet.json", json!({"fleet": "lab"}));
    put("groups/site.json", json!({"signers": [print]}));
    let id = |c: char| format!("SHA256:{}", c.to_string().repeat(43));
    put(
        "nodes/hub.json",
        json!({"fingerprint": id('H'), "url": "https://hub.example", "group": "site"}),
    );
    put(
        "nodes/edge.json",
        json!({"fingerprint": id('E'), "url": "https://edge.example", "group": "site"}),
    );
    put(
        "relations/edges.json",
        json!({"kind": "link", "from": ["node:edge"], "to": ["node:hub"]}),
    );
    let archive = dir.join("releases");
    let release = |args: &[&str]| {
        let mut all = vec![
            "admin",
            "--extended",
            "--extension-domain",
            DOMAIN,
            "--key",
            key.path(),
            "--model",
            path(&model),
            "--archive",
            path(&archive),
            "release",
        ];
        all.extend_from_slice(args);
        Command::new(BIN).args(&all).output().expect("run chisel")
    };

    let o = release(&["build", "--max-changed", "1"]);
    assert_eq!(code(&o), 1, "{}{}", out(&o), err(&o));
    assert!(err(&o).contains("too_wide"), "{}", err(&o));
    let o = release(&["build", "--max-changed", "2"]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("built release 1"), "{}", out(&o));
    let o = release(&["sign", "1", "--max-changed", "2"]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    let o = release(&["--json", "list"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let reply: Value = serde_json::from_str(out(&o).trim()).unwrap();
    assert_eq!(reply["result"]["releases"][0]["signatures"], 1, "{reply}");

    let evidence = dir.join("edge.part.json");
    let o = release(&["prove", "1", "--node", "edge", "--out", path(&evidence)]);
    assert_eq!(code(&o), 0, "{}{}", out(&o), err(&o));
    let part: Value = serde_json::from_slice(&std::fs::read(&evidence).unwrap()).unwrap();
    assert_eq!(part["kind"], "release-part");
    assert_eq!(part["view"]["target"], id('E'));
    // The edge dials the hub; its view, and so its proof, names no other node.
    assert!(!part.to_string().contains(&id('H')), "{part}");
}
