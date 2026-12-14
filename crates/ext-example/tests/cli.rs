//! `chisel-ext-example`, the example extension's binary (decision 0016 §10): the stock CLI
//! with the example registered through `chisel_rs::cli::run_with` (crs-rzpq), so
//! `--extension example` and `--extension-settings` reach the library on both commands.
#![cfg(feature = "ext")]

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn example(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chisel-ext-example"))
        .args(args)
        .output()
        .expect("run chisel-ext-example")
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A file under the temp dir, unique to this test process and `name`.
fn temp_file(name: &str, content: &str) -> String {
    let path =
        std::env::temp_dir().join(format!("chisel-ext-example-{}-{name}", std::process::id()));
    std::fs::write(&path, content).expect("write the temp file");
    path.to_string_lossy().into_owned()
}

/// `server <flags>` and `client <flags> <server> <remote>`, each run to its end.
fn both(flags: &[&str]) -> [(&'static str, Output); 2] {
    let mut server = vec!["server"];
    server.extend_from_slice(flags);
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("a free port")
        .port()
        .to_string();
    let mut client = vec!["client", "--max-retry-count", "0"];
    client.extend_from_slice(flags);
    client.extend_from_slice(&["http://127.0.0.1:1", &port]);
    [("server", example(&server)), ("client", example(&client))]
}

// The example is registered: enabling it is not "no such extension" but the library's
// next check, the server's domain for its wire names (0016 amendment A1).
#[test]
fn the_binary_registers_the_example() {
    let o = example(&["server", "--extended", "--extension", "example"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.contains(r#"extension "example": it has wire names, which need extension_domain"#),
        "{e}"
    );
}

// Settings reach the library on both commands: a name the binary does not register is
// refused there, by name.
#[test]
fn settings_reach_the_library_on_both_commands() {
    let path = temp_file("unregistered.json", r#"{"example": {}, "nope": {}}"#);
    for (cmd, o) in both(&["--extended", "--extension-settings", &path]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(r#"extension "nope": settings for an extension that is not registered"#),
            "{cmd}: {e}"
        );
    }
    let _ = std::fs::remove_file(path);
}

// Enabled, with its settings and a domain, the server starts and listens.
#[test]
fn the_server_starts_with_the_example_enabled() {
    let path = temp_file("good.json", r#"{"example": {"decline": "not today"}}"#);
    let mut child = Command::new(env!("CARGO_BIN_EXE_chisel-ext-example"))
        .args([
            "server",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--extended",
            "--extension-domain",
            "example.org",
            "--extension",
            "example",
            "--extension-settings",
            &path,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run chisel-ext-example");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(line) => {
                let listening = line.contains("Listening on");
                seen.push(line);
                if listening {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(path);
    assert!(seen.iter().any(|l| l.contains("Listening on")), "{seen:#?}");
    assert!(!seen.iter().any(|l| l.contains("not today")), "{seen:#?}");
}

// crs-ljgs: the example's own flag reaches it on both commands, through the settings object
// `init` reads, and wins over the settings file: a `decline` that is not text fails the start,
// unless `--example-decline` replaces it. Its help lists it.
#[test]
fn the_examples_own_flag_reaches_it_and_wins_over_the_settings_file() {
    let path = temp_file("bad-decline.json", r#"{"example": {"decline": 5}}"#);
    let flags = [
        "--extended",
        "--extension-domain",
        "example.org",
        "--extension",
        "example",
        "--extension-settings",
        &path,
    ];
    let with = |extra: &[&'static str]| -> (Vec<String>, String) {
        let mut flags: Vec<&str> = flags.to_vec();
        flags.extend_from_slice(extra);
        let mut server = vec!["server", "--host", "127.0.0.1", "--port", "0"];
        server.extend_from_slice(&flags);
        let mut client = vec!["client", "--max-retry-count", "0"];
        client.extend_from_slice(&flags);
        client.extend_from_slice(&["http://127.0.0.1:1", "3000"]);
        (server_log_until_listening(&server), err(&example(&client)))
    };
    let refused = |text: &str| {
        text.contains(r#"extension "example": init failed"#)
            && text.contains("decline must be text")
    };
    let (server, client) = with(&[]);
    assert!(server.iter().any(|l| refused(l)), "server: {server:#?}");
    assert!(refused(&client), "client: {client}");
    let (server, client) = with(&["--example-decline", "not today"]);
    assert!(
        server.iter().any(|l| l.contains("Listening on")),
        "server: {server:#?}"
    );
    assert!(
        !refused(&client) && !client.contains("--example-decline"),
        "client: {client}"
    );
    let _ = std::fs::remove_file(path);
    for cmd in ["server", "client"] {
        let help = example(&[cmd, "--help"]);
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(text.contains("--example-decline"), "{cmd}:\n{text}");
    }
}

/// The log lines of `chisel-ext-example <args>` up to "Listening on" (or its end, or 30 s);
/// then it is stopped.
fn server_log_until_listening(args: &[&str]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chisel-ext-example"))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run chisel-ext-example");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(line) => {
                let listening = line.contains("Listening on");
                seen.push(line);
                if listening {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    seen
}
