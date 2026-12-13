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
    assert!(
        have == want,
        "{path} is stale: run `{WRITE}=1 cargo test -p chisel-rs-app --test typescript`"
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
