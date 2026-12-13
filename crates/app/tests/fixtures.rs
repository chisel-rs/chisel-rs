//! The control API against its golden JSON (fixtures/control_api.json), which the frontend tests
//! against too: every request, response and event in its exact form, and how a request is decoded
//! or refused.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use chisel_app::api::{
    self, ApiError, Command, ErrorCode, Event, EventKind, Reply, Request, Response, decode_request,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The golden file, parsed once.
static GOLDEN: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../fixtures/control_api.json"))
        .expect("fixtures/control_api.json parses")
});

/// One section's cases: `(name, json)`, or the whole case for `decoding`.
fn section(section: &str) -> &'static [Value] {
    GOLDEN[section]
        .as_array()
        .unwrap_or_else(|| panic!("no section {section:?}"))
}

fn cases(name: &str) -> impl Iterator<Item = (&'static str, &'static Value)> {
    section(name)
        .iter()
        .map(|case| (case["name"].as_str().unwrap(), &case["json"]))
}

/// The case `name` of a section.
fn find(section: &str, name: &str) -> &'static Value {
    cases(section)
        .find(|&(n, _)| n == name)
        .unwrap_or_else(|| panic!("no {section} case {name:?}"))
        .1
}

/// Each case parses as `T` and serializes back to exactly its golden JSON.
fn round_trips<T: DeserializeOwned + Serialize>(section: &str) {
    for (name, json) in cases(section) {
        let parsed = T::deserialize(json)
            .unwrap_or_else(|e| panic!("{section} {name:?} does not parse: {e}"));
        assert_eq!(
            serde_json::to_value(&parsed).unwrap(),
            *json,
            "{section} {name:?}"
        );
    }
}

/// The names under `tag` across one section's cases (`ok.cmd` for a response).
fn names(section: &str, tag: impl Fn(&Value) -> Option<&Value>) -> BTreeSet<&'static str> {
    cases(section)
        .filter_map(|(_, json)| tag(json)?.as_str())
        .collect()
}

/// A name list, as a set.
fn set(names: &[&'static str]) -> BTreeSet<&'static str> {
    names.iter().copied().collect()
}

#[test]
fn the_file_is_this_versions() {
    let golden = &*GOLDEN;
    assert_eq!(golden["schema"], "chisel-rs/control-api/v1");
    assert_eq!(golden["version"], api::VERSION);
    assert!(api::VERSIONS.contains(&api::VERSION));
}

#[test]
fn every_request_round_trips() {
    round_trips::<Request>("requests");
}

#[test]
fn every_response_round_trips() {
    round_trips::<Response>("responses");
}

#[test]
fn every_event_round_trips() {
    round_trips::<Event>("events");
}

#[test]
fn every_command_has_a_request_and_a_reply() {
    assert_eq!(names("requests", |j| j.get("cmd")), set(Command::NAMES));
    assert_eq!(
        names("responses", |j| j.get("ok")?.get("cmd")),
        set(Command::NAMES)
    );
}

#[test]
fn every_event_kind_has_a_case() {
    assert_eq!(names("events", |j| j.get("event")), set(EventKind::NAMES));
}

#[test]
fn requests_decode_or_are_refused_with_their_id() {
    for case in section("decoding") {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        match (decode_request(input.as_bytes()), case.get("request")) {
            (Ok(request), Some(want)) => {
                assert_eq!(serde_json::to_value(&request).unwrap(), *want, "{name:?}");
            }
            (Err(refusal), None) => {
                let got = serde_json::to_value(&refusal).unwrap();
                assert_eq!(got["v"], api::VERSION, "{name:?}");
                assert_eq!(got["id"], case["error"]["id"], "{name:?}");
                assert_eq!(got["error"]["code"], case["error"]["code"], "{name:?}");
                assert!(
                    got["error"]["text"].as_str().is_some_and(|t| !t.is_empty()),
                    "{name:?}"
                );
            }
            (got, _) => panic!("{name:?}: decoded as {got:?}"),
        }
    }
}

#[test]
fn a_refused_version_names_the_versions_spoken() {
    let refusal = decode_request(br#"{"v":2,"id":1,"cmd":"hello"}"#).unwrap_err();
    let text = serde_json::to_value(&refusal).unwrap()["error"]["text"].clone();
    assert!(text.as_str().unwrap().contains("1"), "{text}");
}

#[test]
fn responses_and_events_are_stamped_with_this_version() {
    let watch = Response::ok(5, Reply::Watch);
    assert_eq!(
        serde_json::to_value(&watch).unwrap(),
        *find("responses", "watch")
    );
    let refusal = Response::error(7, ApiError::new(ErrorCode::NotFound, "not found"));
    assert_eq!(
        serde_json::to_value(&refusal).unwrap(),
        *find("responses", "a refusal")
    );
    let status = find("events", "status");
    let event = Event::deserialize(status).unwrap();
    assert_eq!(
        serde_json::to_value(Event::new(event.event)).unwrap(),
        *status
    );
}
