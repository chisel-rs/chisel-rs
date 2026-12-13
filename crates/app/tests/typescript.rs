//! The frontend's control API types and typed fixtures are generated from this crate, and the
//! checked-in files must be what it generates now (decision 0010 §14). After a change, rewrite
//! them with `CHISEL_WRITE_GENERATED=1 cargo test -p chisel-rs-app --test typescript`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use chisel_app::api::{Command, EventKind};
use chisel_app::typescript;

const WRITE: &str = "CHISEL_WRITE_GENERATED";

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

/// The checked-in file at `path` is `want`, byte for byte; with `CHISEL_WRITE_GENERATED` set,
/// it is rewritten instead.
fn generated(path: &str, want: &str) {
    let file = repo(path);
    if std::env::var_os(WRITE).is_some() {
        std::fs::write(&file, want).unwrap();
        return;
    }
    let have = std::fs::read_to_string(&file).unwrap_or_default();
    // Regenerating does not help a file that differs only by its line endings.
    assert!(
        have.replace("\r\n", "\n") == want,
        "{path} is stale: run `{WRITE}=1 cargo test -p chisel-rs-app --test typescript`"
    );
    assert!(
        have == want,
        "{path} has CRLF line endings: pin it to eol=lf in .gitattributes"
    );
}

#[test]
fn the_frontend_types_are_generated_from_the_rust_types() {
    generated(
        "apps/gui/src/lib/api/control.generated.ts",
        &typescript::types(),
    );
}

#[test]
fn the_frontend_fixtures_are_generated_from_the_golden_json() {
    let golden = std::fs::read_to_string(repo("fixtures/control_api.json")).unwrap();
    generated(
        "apps/gui/src/lib/api/fixtures.generated.ts",
        &typescript::fixtures(&golden).unwrap(),
    );
}

/// The string literals that follow `"tag": ` in TypeScript text.
fn tags(text: &str, tag: &str) -> BTreeSet<String> {
    let key = format!("\"{tag}\":");
    text.match_indices(&key)
        .filter_map(|(at, _)| {
            let rest = text[at + key.len()..].trim_start().strip_prefix('"')?;
            Some(rest[..rest.find('"')?].to_owned())
        })
        .collect()
}

#[test]
fn the_name_lists_are_the_types_variants() {
    let types = typescript::types();
    let commands: BTreeSet<String> = Command::NAMES.iter().map(|&n| n.to_owned()).collect();
    assert_eq!(tags(&types, "cmd"), commands);
    let events: BTreeSet<String> = EventKind::NAMES.iter().map(|&n| n.to_owned()).collect();
    assert_eq!(tags(&types, "event"), events);
}

#[test]
fn a_fixture_file_of_another_schema_is_refused() {
    let other = r#"{"schema":"chisel-rs/control-api/v2","requests":[],"responses":[],"events":[]}"#;
    assert!(typescript::fixtures(other).is_err());
}

/// The files the drift tests compare byte for byte are checked out with LF on every OS: a
/// Windows checkout's CRLF would make them differ from what the generator writes.
#[test]
fn the_compared_files_are_checked_out_with_lf_everywhere() {
    let files = [
        "apps/gui/src/lib/api/control.generated.ts",
        "apps/gui/src/lib/api/fixtures.generated.ts",
        "fixtures/control_api.json",
    ];
    let out = std::process::Command::new("git")
        .current_dir(repo(""))
        .args(["check-attr", "eol", "--"])
        .args(files)
        .output()
        .expect("git runs");
    let out = String::from_utf8(out.stdout).unwrap();
    let unpinned: Vec<&str> = out
        .lines()
        .filter(|line| !line.ends_with(": eol: lf"))
        .collect();
    assert_eq!(
        unpinned,
        Vec::<&str>::new(),
        "pin these to eol=lf in .gitattributes"
    );
}
