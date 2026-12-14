//! `ctx.log()` (decision 0016 §7; crs-toa6): an extension's lines go through the session's
//! logger, so `config.log` gets them stamped with the role, the session and the extension's
//! name, at info, warn and debug, and debug only when verbose. There is no way to write an
//! unprefixed line: a line break in the message does not start one.
#![cfg(feature = "ext")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chisel_core::log::LogSink;
use chisel_server::Config;
use common::{DOMAIN, configure, connect, echo, failed, start};
use serde_json::json;

/// A server running the example, logging to the returned list, verbose or not.
async fn serve(verbose: bool) -> (chisel_server::Server, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    let mut config = Config::default();
    config.extended = true;
    config.extension_domain = DOMAIN.into();
    config.verbose = verbose;
    config.log = Some(LogSink::new(move |record| {
        seen.lock().unwrap().push(record.line());
    }));
    chisel_ext_example::register(&mut config);
    config.enabled_extensions = vec!["example".into()];
    (start(config).await, lines)
}

/// Ask the example to log `hello\nforged` at each level (its debug line reads `detail: …`), and
/// wait for its info line.
async fn log_through_the_example(
    server: &chisel_server::Server,
    lines: &Arc<Mutex<Vec<String>>>,
) -> Vec<String> {
    let handle = connect(server).await;
    let answer = configure(&handle, json!({"example": [1]})).await;
    assert_eq!(answer["Accept"], json!({"example": 1}));
    let reply = echo(
        &handle,
        &format!("example-echo@{DOMAIN}"),
        b"log:hello\nforged",
    )
    .await;
    assert!(!failed(&reply), "{reply:?}");
    let started = Instant::now();
    loop {
        let now = lines.lock().unwrap().clone();
        if now.iter().any(|l| l.contains("extension example: hello")) {
            return now;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "no extension line: {now:#?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The line of `lines` that holds `wanted`, which must also carry the session prefix.
fn line_with<'a>(lines: &'a [String], wanted: &str) -> Option<&'a String> {
    lines.iter().find(|l| l.contains(wanted))
}

#[tokio::test]
async fn an_extensions_lines_reach_config_log_prefixed_at_each_level() {
    let (server, lines) = serve(true).await;
    let lines = log_through_the_example(&server, &lines).await;
    for wanted in [
        "extension example: hello?forged",
        "extension example: warning: hello?forged",
        "extension example: detail: hello?forged",
    ] {
        let line = line_with(&lines, wanted).unwrap_or_else(|| panic!("{wanted}: {lines:#?}"));
        assert!(
            line.starts_with("server: session#") && line.ends_with(wanted),
            "{line}"
        );
    }
    assert!(
        lines
            .iter()
            .all(|l| !l.contains('\n') && !l.starts_with("forged")),
        "a line break starts no line of its own: {lines:#?}"
    );
    server.close();
}

#[tokio::test]
async fn an_extensions_debug_line_needs_verbose() {
    let (server, lines) = serve(false).await;
    let lines = log_through_the_example(&server, &lines).await;
    assert!(line_with(&lines, "extension example: warning: hello").is_some());
    assert!(
        line_with(&lines, "extension example: detail:").is_none(),
        "{lines:#?}"
    );
    server.close();
}
