//! The extension API's flags (decision 0016 §8, crs-rzpq): `--extension NAME` and
//! `--extension-settings FILE`, on `server` and `client` alike. They exist in every build, like
//! `--vpn-tun-fd`; a build without the `ext` feature refuses them with a clear message, and
//! the stock `chisel` registers no extension, so one built with it refuses every name.

mod common;

use std::process::{Command, Output};

fn chisel(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chisel"))
        .args(args)
        .output()
        .expect("run chisel")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// `chisel server <flags>` and `chisel client <flags> <server> <remote>`: what each command
/// says about the same extension flags (decision 0017: both roles take them).
fn both(flags: &[&str]) -> [(String, Output); 2] {
    let port = common::free_port().to_string();
    let mut server = vec!["server"];
    server.extend_from_slice(flags);
    let mut client = vec!["client", "--max-retry-count", "0"];
    client.extend_from_slice(flags);
    client.extend_from_slice(&["http://127.0.0.1:1", &port]);
    [
        ("server".to_string(), chisel(&server)),
        ("client".to_string(), chisel(&client)),
    ]
}

/// A file under the temp dir, unique to this test process and `name`.
#[cfg(feature = "ext")]
fn temp_file(name: &str, content: &[u8]) -> String {
    let path = std::env::temp_dir().join(format!("chisel-ext-cli-{}-{name}", std::process::id()));
    std::fs::write(&path, content).expect("write the temp file");
    path.to_string_lossy().into_owned()
}

// Decision 0016 §8, 0005 §1: like every extension flag, each needs `--extended`, and the
// usage error names it.
#[test]
fn the_extension_flags_need_extended() {
    for (flags, flag) in [
        (&["--extension", "example"][..], "--extension"),
        (
            &["--extension-settings", "ext.json"][..],
            "--extension-settings",
        ),
    ] {
        for (cmd, o) in both(flags) {
            assert_eq!(o.status.code(), Some(1), "{cmd} {flags:?}: {o:?}");
            assert_eq!(out(&o), "", "{cmd} {flags:?}");
            let e = err(&o);
            assert!(
                e.ends_with(&format!(
                    "  Error:\n    flag {flag} requires --extended\n\n"
                )),
                "{cmd} {flags:?}: {e}"
            );
        }
    }
}

// An extension name is a short lowercase identifier (0005 §4). A bad one is a usage error
// that names the flag and shows the value escaped, so a control character cannot reach the
// terminal.
#[test]
fn a_bad_extension_name_names_the_flag_and_shows_the_value_escaped() {
    for (cmd, o) in both(&["--extended", "--extension", "Bad\u{1b}[31m"]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(r#"flag --extension: invalid name "Bad\u{1b}[31m""#),
            "{cmd}: {e}"
        );
        assert!(!e.contains('\u{1b}'), "{cmd}: {e:?}");
    }
}

// The settings path is shown escaped too.
#[test]
fn a_bad_settings_path_names_the_flag_and_shows_the_value_escaped() {
    for (cmd, o) in both(&["--extended", "--extension-settings", "a\nb"]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(r#"flag --extension-settings: invalid path "a\nb""#),
            "{cmd}: {e}"
        );
    }
}

// The help: both commands list both flags in their `chisel-rs extensions:` block, and
// `chisel help extensions` says how a binary registers one.
#[test]
fn the_help_lists_the_extension_flags_and_has_a_topic() {
    for cmd in ["server", "client"] {
        let o = chisel(&[cmd, "--help"]);
        assert!(o.status.success(), "{cmd}: {o:?}");
        let help = out(&o);
        let block = help
            .split("chisel-rs extensions:")
            .nth(1)
            .unwrap_or_else(|| panic!("{cmd}: no extensions block"));
        assert!(block.contains("--extension NAME"), "{cmd}: {block}");
        assert!(
            block.contains("--extension-settings FILE"),
            "{cmd}: {block}"
        );
    }
    let o = chisel(&["help", "extensions"]);
    assert!(o.status.success(), "{o:?}");
    let topic = out(&o);
    assert!(topic.contains("chisel_rs::cli::run_with"), "{topic}");
    assert!(topic.contains("--extension "), "{topic}");
    let root = out(&chisel(&["--help"]));
    assert!(root.contains("chisel help extensions"), "{root}");
}

// Without the `ext` feature the flags parse (the help lists them) but are refused at start,
// with the reason, like `--vpn-tun-fd` without the `vpn` feature.
#[cfg(not(feature = "ext"))]
#[test]
fn without_the_ext_feature_the_flags_are_refused_with_the_reason() {
    for (flags, flag) in [
        (&["--extended", "--extension", "example"][..], "--extension"),
        (
            &["--extended", "--extension-settings", "ext.json"][..],
            "--extension-settings",
        ),
    ] {
        for (cmd, o) in both(flags) {
            assert_eq!(o.status.code(), Some(1), "{cmd} {flags:?}: {o:?}");
            let e = err(&o);
            assert!(
                e.contains(&format!(
                    "flag {flag} needs a chisel built with the ext feature"
                )),
                "{cmd} {flags:?}: {e}"
            );
        }
    }
}

// With the feature, the stock `chisel` still registers none (0016 §9): every name is refused
// by the library, naming the extension.
#[cfg(feature = "ext")]
#[test]
fn the_stock_chisel_registers_no_extension() {
    for (cmd, o) in both(&["--extended", "--extension", "example"]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(r#"extension "example": no such extension compiled into this binary"#),
            "{cmd}: {e}"
        );
    }
}

// The settings file is read once, at start, within a size limit; its errors name the flag
// and the path but never quote the file's content.
#[cfg(feature = "ext")]
#[test]
fn a_bad_settings_file_is_refused_without_quoting_it() {
    let content = "not-a-real-value-xyz";
    let cases = [
        (
            temp_file(
                "syntax.json",
                format!("{{\"example\": {content}}}").as_bytes(),
            ),
            "is not valid JSON",
        ),
        (
            temp_file("string.json", format!("\"{content}\"").as_bytes()),
            "must be a JSON object keyed by extension name",
        ),
        (
            temp_file("large.json", &vec![b' '; (1 << 20) + 1]),
            "is larger than 1048576 bytes",
        ),
    ];
    for (path, why) in &cases {
        for (cmd, o) in both(&["--extended", "--extension-settings", path]) {
            assert_eq!(o.status.code(), Some(1), "{cmd} {why}: {o:?}");
            let e = err(&o);
            assert!(
                e.contains(&format!("flag --extension-settings {path:?} {why}")),
                "{cmd}: {e}"
            );
            assert!(!e.contains(content), "{cmd}: {e}");
        }
        let _ = std::fs::remove_file(path);
    }
    let missing = std::env::temp_dir().join("chisel-ext-cli-no-such-file.json");
    let missing = missing.to_string_lossy();
    for (cmd, o) in both(&["--extended", "--extension-settings", &missing]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(&format!("flag --extension-settings {missing:?}: ")),
            "{cmd}: {e}"
        );
    }
}

// Settings for an extension this binary does not register reach the library, which refuses
// them by name.
#[cfg(feature = "ext")]
#[test]
fn settings_reach_the_library() {
    let path = temp_file("unregistered.json", br#"{"nope": {}}"#);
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

/// `chisel <args>`, killed if still running after `secs`: a hang shows as a failed assertion.
#[cfg(all(feature = "ext", unix))]
fn chisel_within(args: &[&str], secs: u64) -> Output {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let mut child = Command::new(env!("CARGO_BIN_EXE_chisel"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run chisel");
    let deadline = Instant::now() + Duration::from_secs(secs);
    while child.try_wait().expect("poll chisel").is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait_with_output().expect("collect chisel output")
}

// A settings path that is not a regular file is refused at once: a FIFO would block the
// open for good, and with it the start (review of PR 481).
#[cfg(all(feature = "ext", unix))]
#[test]
fn a_settings_path_that_is_not_a_regular_file_is_refused_without_blocking() {
    let fifo = std::env::temp_dir().join(format!("chisel-ext-cli-{}-fifo", std::process::id()));
    let _ = std::fs::remove_file(&fifo);
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo");
    let fifo = fifo.to_string_lossy().into_owned();
    let port = common::free_port().to_string();
    for args in [
        &["server", "--extended", "--extension-settings", &fifo][..],
        &[
            "client",
            "--max-retry-count",
            "0",
            "--extended",
            "--extension-settings",
            &fifo,
            "http://127.0.0.1:1",
            &port,
        ],
    ] {
        let o = chisel_within(args, 10);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(&format!(
                "flag --extension-settings {fifo:?} is not a regular file"
            )),
            "{args:?}: {e}"
        );
    }
    let _ = std::fs::remove_file(&fifo);
}

// Every key of the settings file must be an extension name, checked before the library sees
// it; the refusal does not quote the key, so a control character in it cannot reach the
// terminal (review of PR 481).
#[cfg(feature = "ext")]
#[test]
fn a_settings_key_that_is_not_an_extension_name_is_refused_without_quoting_it() {
    let path = temp_file(
        "bad-key.json",
        "{\"ok\": {}, \"a\\u001b[31mb\": {}}".as_bytes(),
    );
    for (cmd, o) in both(&["--extended", "--extension-settings", &path]) {
        assert_eq!(o.status.code(), Some(1), "{cmd}: {o:?}");
        let e = err(&o);
        assert!(
            e.contains(&format!(
                "flag --extension-settings {path:?} holds a key that is not an extension name"
            )),
            "{cmd}: {e}"
        );
        assert!(!e.contains('\u{1b}') && !e.contains("31mb"), "{cmd}: {e:?}");
    }
    let _ = std::fs::remove_file(path);
}

// A settings file everyone can write is warned about in its own words: it changes what the
// extensions do, not who may connect (review of PR 481).
#[cfg(all(feature = "ext", unix))]
#[test]
fn a_world_writable_settings_file_is_warned_about_in_its_own_words() {
    use std::os::unix::fs::PermissionsExt;
    // Not an object, so the command stops after the warnings.
    let path = temp_file("open.json", b"[]");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let o = chisel(&["server", "--extended", "--extension-settings", &path]);
    let e = err(&o);
    assert!(
        e.contains(&format!(
            "extension settings file {path} is writable by everyone (mode 666); anyone could \
             change what the extensions do: chmod o-w {path}"
        )),
        "{e}"
    );
    assert!(!e.contains("who may connect"), "{e}");
    let _ = std::fs::remove_file(path);
}
