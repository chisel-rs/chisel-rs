mod common;

use std::process::{Command, Output};
use std::time::Duration;

fn chisel(args: &[&str]) -> Output {
    chisel_env(args, &[])
}

/// Like `chisel`, but kills a client that is still running after 60 s (see
/// [`common::run_bounded`]).
fn chisel_bounded(args: &[&str]) -> Output {
    chisel_bounded_env(args, &[])
}

/// [`chisel_bounded`] with `env` added to the environment.
fn chisel_bounded_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    common::run_bounded(
        env!("CARGO_BIN_EXE_chisel"),
        args,
        env,
        Duration::from_secs(60),
    )
}
/// crs-8yvw: a child that writes more than a pipe holds still finishes at once, with all of
/// its output. `run_bounded` read the pipes only after the child exited, so a child blocked
/// writing to a full pipe never exited: the client's usage text (13.6 KiB) hung until the
/// bound killed it whenever the kernel shrank new pipes to 8 KiB.
#[cfg(unix)]
#[test]
fn a_bounded_run_collects_more_than_a_pipe_holds() {
    let started = std::time::Instant::now();
    let o = common::run_bounded(
        "sh",
        &[
            "-c",
            "head -c 200000 /dev/zero >&2; head -c 200000 /dev/zero; echo",
        ],
        &[],
        Duration::from_secs(10),
    );
    assert_eq!(o.status.code(), Some(0), "{:?}", o.status);
    assert_eq!(o.stderr.len(), 200_000);
    assert_eq!(o.stdout.len(), 200_001);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn version_flags_print_bare_build_version_like_go() {
    for flag in ["--version", "-v"] {
        let o = chisel(&[flag]);
        assert!(o.status.success(), "{flag}: {o:?}");
        assert_eq!(out(&o), "0.0.0-src\n", "{flag}");
    }
}

#[test]
fn root_help_lists_both_commands() {
    let o = chisel(&["--help"]);
    assert!(o.status.success());
    let s = out(&o);
    assert!(s.contains("server") && s.contains("client"), "{s}");
}

// Flag names copied from `go run . server --help` / `client --help` at the repo root.
const SERVER_FLAGS: &[&str] = &[
    "--host",
    "--port",
    "--keygen",
    "--key",
    "--keyfile",
    "--authfile",
    "--auth",
    "--backend",
    "--socks5",
    "--reverse",
    "--keepalive",
    "--tls-key",
    "--tls-cert",
    "--tls-domain",
    "--tls-ca",
    "--proxy",
    "--pid",
    "--verbose",
];
const CLIENT_FLAGS: &[&str] = &[
    "--fingerprint",
    "--auth",
    "--keepalive",
    "--max-retry-count",
    "--min-retry-interval",
    "--max-retry-interval",
    "--proxy",
    "--tls-skip-verify",
    "--tls-ca",
    "--tls-cert",
    "--tls-key",
    "--verbose",
    "--header",
    "--hostname",
    "--sni",
    "--pid",
];

fn assert_help_has_flags(mode: &str, flags: &[&str]) {
    let help = out(&chisel(&[mode, "--help"]));
    for f in flags {
        assert!(help.contains(f), "{mode} --help missing {f}:\n{help}");
    }
}

#[test]
fn server_help_has_every_go_flag() {
    assert_help_has_flags("server", SERVER_FLAGS);
}

#[test]
fn client_help_has_every_go_flag() {
    assert_help_has_flags("client", CLIENT_FLAGS);
    let help = out(&chisel(&["client", "--help"]));
    assert!(help.contains("<server>"), "{help}");
}

#[test]
fn short_flags_parse() {
    // Go: --port/-p and --verbose/-v. Parsing succeeds, so the server gets as far as the
    // (missing) key file and exits 1 with Go's message, instead of exit 2 from clap.
    let o = chisel(&[
        "server",
        "-p",
        "9000",
        "-v",
        "--keyfile",
        "/nonexistent/key",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(
        err(&o).contains("Failed to read key file /nonexistent/key"),
        "{}",
        err(&o)
    );
}

#[test]
fn only_one_stdio_remote_is_allowed() {
    let o = chisel(&[
        "client",
        "http://localhost:8080",
        "stdio:localhost:22",
        "stdio:localhost:23",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(err(&o).contains("Only one stdio is allowed"), "{}", err(&o));
}

// Go: client/client.go:155-157 wraps a DecodeRemote error as `Failed to decode remote '%s': %s`.
#[test]
fn undecodable_remote_is_reported_with_its_text_and_reason() {
    for (remote, reason) in [
        ("0", "Missing ports"),
        ("localhost:99999", "Missing ports"),
        ("a:b:c:d:e", "Invalid remote"),
        ("", "Invalid remote"),
    ] {
        let o = chisel(&["client", "http://127.0.0.1:1", remote]);
        assert_eq!(o.status.code(), Some(1), "{remote:?}: {o:?}");
        let want = format!("Failed to decode remote '{remote}': {reason}");
        assert!(err(&o).contains(&want), "{remote:?}: {}", err(&o));
    }
}

// Go: client/client.go:185-187 rejects an --auth without a user, before connecting.
#[test]
fn auth_without_colon_is_fatal_before_connecting() {
    // A fixed port collides with sockets lingering in TIME-WAIT from other test runs.
    let (o, _) = common::with_bindable_port(common::free_port, |port| {
        let remote = format!("127.0.0.1:{port}:127.0.0.1:1");
        chisel_bounded(&["client", "--auth", "nocolon", "http://127.0.0.1:1", &remote])
    });
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.contains("invalid auth string, expected <user>:<pass>"),
        "{e}"
    );
    assert!(!e.contains("Connecting"), "{e}");
}

// A port that is free when picked can be taken before the client binds it (macOS CI, crs-9ijd),
// and the client then says it cannot listen, before it ever checks the auth string. The run is
// repeated on another port, so the test still sees the error it is about.
#[test]
fn a_port_taken_before_the_client_binds_it_is_picked_again() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ports = vec![taken.local_addr().unwrap().port()].into_iter();
    let (o, port) = common::with_bindable_port(
        || ports.next().unwrap_or_else(common::free_port),
        |port| {
            let remote = format!("127.0.0.1:{port}:127.0.0.1:1");
            chisel_bounded(&["client", "--auth", "nocolon", "http://127.0.0.1:1", &remote])
        },
    );
    assert_ne!(port, taken.local_addr().unwrap().port());
    assert!(
        err(&o).contains("invalid auth string, expected <user>:<pass>"),
        "{}",
        err(&o)
    );
}

// Decision 0005 §1: both commands take `--extended`. A run that gets past flag parsing
// shows it was accepted: the server's keygen, and the client's auth check.
#[test]
fn extended_flag_is_accepted_by_server_and_client() {
    let o = chisel_env(
        &["server", "--extended", "--keygen", "-", "--key", "chisel"],
        &[],
    );
    assert!(o.status.success(), "{o:?}");
    assert_eq!(out(&o), CHISEL_KEY);
    let (o, _) = common::with_bindable_port(common::free_port, |port| {
        let remote = format!("127.0.0.1:{port}:127.0.0.1:1");
        chisel_bounded(&[
            "client",
            "--extended",
            "--auth",
            "nocolon",
            "http://127.0.0.1:1",
            &remote,
        ])
    });
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.contains("invalid auth string, expected <user>:<pass>"),
        "{e}"
    );
}

// Decision 0005 §1, §4: `--extension-domain` is an extension flag, so without `--extended`
// it is a usage error that names `--extended`, on both commands.
#[test]
fn extension_domain_without_extended_is_a_usage_error() {
    let port = common::free_port().to_string();
    for args in [
        &["server", "--extension-domain", "jlcodesource.github.io"][..],
        &[
            "client",
            "--extension-domain",
            "jlcodesource.github.io",
            "http://127.0.0.1:1",
            &port,
        ],
    ] {
        let o = chisel_bounded(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        assert_eq!(out(&o), "", "{args:?}");
        let e = err(&o);
        assert!(
            e.contains(&format!("Usage: chisel {}", args[0])),
            "{args:?}: {e}"
        );
        assert!(
            e.ends_with("  Error:\n    flag --extension-domain requires --extended\n\n"),
            "{args:?}: {e}"
        );
    }
}

// Decision 0005 §4: an invalid domain is fatal, with the library's message.
#[test]
fn an_invalid_extension_domain_is_fatal() {
    let o = chisel_bounded(&[
        "server",
        "--extended",
        "--extension-domain",
        "me@jlcodesource.github.io",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(err(&o).contains("invalid extension domain"), "{}", err(&o));
}

use chisel_test_keys as test_keys;

// Decision 0006 §3: `--identity` is an extension flag, so it needs `--extended`.
#[test]
fn identity_flag_requires_extended() {
    // The flag check comes before the key is read, so no file is needed.
    let key = "client.key";
    let o = chisel_bounded(&["client", "--identity", key, "http://127.0.0.1:1", "3000"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(e.contains("flag --identity requires --extended"), "{e}");
    assert!(!e.contains("Connecting"), "{e}");
}

// `CHISEL_IDENTITY` is the same setting as `--identity`, with the same rule.
#[test]
fn identity_env_requires_extended() {
    let key = test_keys::openssh(&test_keys::ed25519());
    let o = chisel_bounded_env(
        &["client", "http://127.0.0.1:1", "3000"],
        &[("CHISEL_IDENTITY", &key)],
    );
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(e.contains("flag --identity requires --extended"), "{e}");
}

// Decision 0006 §1: an encrypted client key fails at start-up, before connecting.
#[test]
fn encrypted_identity_fails_at_start_up() {
    let file = test_keys::TempFile::new(
        "id_ed25519",
        &test_keys::openssh(&test_keys::encrypted_ed25519()),
    );
    let key = file.path();
    let port = common::free_port();
    let remote = format!("127.0.0.1:{port}:127.0.0.1:1");
    let o = chisel_bounded(&[
        "client",
        "--extended",
        "--identity",
        key,
        "http://127.0.0.1:1",
        &remote,
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(e.contains("client key is encrypted: not supported"), "{e}");
    assert!(!e.contains("Connecting"), "{e}");
}

// `CHISEL_IDENTITY` may carry the key itself; a security key is refused by type.
#[test]
fn inline_identity_env_names_an_unsupported_key_type() {
    let key = test_keys::openssh(&test_keys::security_key());
    let port = common::free_port();
    let remote = format!("127.0.0.1:{port}:127.0.0.1:1");
    let o = chisel_bounded_env(
        &["client", "--extended", "http://127.0.0.1:1", &remote],
        &[("CHISEL_IDENTITY", &key)],
    );
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.contains(
            "client key type sk-ssh-ed25519@openssh.com is not supported: use an ed25519 key"
        ),
        "{e}"
    );
}

// The client help lists `--identity` in its extensions block; the server help does not.
#[test]
fn identity_is_in_the_client_extensions_help_only() {
    let client = out(&chisel(&["client", "--help"]));
    let server = out(&chisel(&["server", "--help"]));
    let block = client.split("chisel-rs extensions:").nth(1).expect("block");
    assert!(block.contains("--identity"), "{client}");
    assert!(block.contains("CHISEL_IDENTITY"), "{client}");
    assert!(!server.contains("--identity"), "{server}");
}

// Go: client/client.go:170-173 checks every non-reverse local listener before connecting.
#[test]
fn unbindable_local_listener_is_fatal_before_connecting() {
    let o = chisel_bounded(&[
        "client",
        "http://127.0.0.1:1",
        "203.0.113.1:38333:127.0.0.1:1",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.contains("Client cannot listen on 203.0.113.1:38333=>1"),
        "{e}"
    );
    assert!(!e.contains("Connecting"), "{e}");
}

// Go (jpillora/opts) prints the selected command's help plus an `Error:` block
// to stderr and exits 1 for every usage error (B-007, B-008).
#[test]
fn usage_errors_exit_one_with_help_and_error_on_stderr() {
    let cases: &[(&[&str], &str, Option<&str>)] = &[
        (
            &["server", "--bogus"],
            "Usage: chisel server [options]",
            Some("unknown flag: --bogus"),
        ),
        (
            &["server", "--port"],
            "Usage: chisel server [options]",
            Some("flag needs an argument: --port"),
        ),
        (&["client"], "Usage: chisel client [options]", None),
        (
            &["client", "http://x"],
            "Usage: chisel client [options]",
            None,
        ),
        (
            &["server", "--identities", "ids.json"],
            "Usage: chisel server [options]",
            Some("flag --identities requires --extended"),
        ),
        (
            &["server", "--no-mappings"],
            "Usage: chisel server [options]",
            Some("flag --no-mappings requires --extended"),
        ),
        (
            &["server", "--audit", "audit.jsonl"],
            "Usage: chisel server [options]",
            Some("flag --audit requires --extended"),
        ),
        (
            &["server", "--mappings-audit", "audit.jsonl"],
            "Usage: chisel server [options]",
            Some("flag --mappings-audit requires --extended"),
        ),
        (
            &["server", "--vpn"],
            "Usage: chisel server [options]",
            Some("flag --vpn requires --extended"),
        ),
        (
            &["server", "--extended", "--vpn"],
            "Usage: chisel server [options]",
            Some("flag --vpn requires --extension-domain"),
        ),
        (
            &["server", "--extended", "--mappings-max", "5"],
            "Usage: chisel server [options]",
            Some("flag --mappings-max requires --extension-domain"),
        ),
        (
            &["server", "--extended", "--mappings-allow-privileged"],
            "Usage: chisel server [options]",
            Some("flag --mappings-allow-privileged requires --extension-domain"),
        ),
        (
            &["server", "--extended", "--mappings-audit", "audit.jsonl"],
            "Usage: chisel server [options]",
            Some("flag --mappings-audit requires --extension-domain"),
        ),
        (
            &["server", "--vpn-dns", "10.0.0.53"],
            "Usage: chisel server [options]",
            Some("flag --vpn-dns requires --extended"),
        ),
        (
            &["server", "--extended", "--vpn-pool", "10.9.0.0/16"],
            "Usage: chisel server [options]",
            Some("flag --vpn-pool requires --vpn"),
        ),
        (
            &[
                "client",
                "--max-retry-count",
                "0",
                "--vpn-socks",
                "1080",
                "http://x",
            ],
            "Usage: chisel client [options]",
            Some("flag --vpn-socks requires --extended"),
        ),
        (
            &[
                "client",
                "--max-retry-count",
                "0",
                "--extended",
                "--vpn-route",
                "10.0.0.0/8",
                "http://x",
                "1",
            ],
            "Usage: chisel client [options]",
            Some("flag --vpn-route requires --vpn-socks or --vpn-http"),
        ),
        (
            &[
                "client",
                "--max-retry-count",
                "0",
                "--vpn-http",
                "8118",
                "http://x",
            ],
            "Usage: chisel client [options]",
            Some("flag --vpn-http requires --extended"),
        ),
        (
            &["nope"],
            "Usage: chisel [options] <command>",
            Some("unexpected arguments: nope"),
        ),
        (
            &["version"],
            "Usage: chisel [options] <command>",
            Some("unexpected arguments: version"),
        ),
    ];
    for (args, usage, error) in cases {
        let o = chisel(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        assert_eq!(out(&o), "", "{args:?}");
        let e = err(&o);
        assert!(e.contains(usage), "{args:?}: {e}");
        match error {
            Some(m) => assert!(
                e.contains(&format!("\n  Error:\n    {m}\n")),
                "{args:?}: {e}"
            ),
            None => assert!(!e.contains("Error:"), "{args:?}: {e}"),
        }
    }
}

const CHISEL_KEY: &str = "ck-MHcCAQEEII9dyu5ZIJ50EYlCn9UtcDw6fynSTKSZMxnBrIsvnjGToAoGCCqGSM49AwEHoUQDQgAE+jGmiMU0S2pYKHHQvIJrDdGUOH1iCx5Er4w+OlfK5uoN5ROAAOF9QT9lWt2C1+AHu5XHwb4bUaXM/mfjW1QPPg";

fn chisel_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_chisel"));
    for (k, _) in std::env::vars() {
        if k.starts_with("CHISEL_") {
            c.env_remove(k);
        }
    }
    c.args(args)
        .envs(env.iter().copied())
        .output()
        .expect("run chisel")
}

#[test]
fn keygen_to_stdout_prints_seeded_ck_key_without_newline() {
    let o = chisel_env(&["server", "--keygen", "-", "--key", "chisel"], &[]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(out(&o), CHISEL_KEY);
}

#[test]
fn keygen_ignores_chisel_key_env_like_go() {
    let o = chisel_env(&["server", "--keygen", "-"], &[("CHISEL_KEY", "chisel")]);
    assert!(o.status.success(), "{o:?}");
    let s = out(&o);
    assert!(s.starts_with("ck-") && s.len() == 165, "{s}");
    assert_ne!(s, CHISEL_KEY, "env seed must not be used by --keygen");
}

#[cfg(unix)]
#[test]
fn keygen_to_file_writes_key_with_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::TempDir::new("cli-keygen");
    let path = dir.join("out.key");
    let o = chisel_env(
        &[
            "server",
            "--keygen",
            path.to_str().unwrap(),
            "--key",
            "chisel",
        ],
        &[],
    );
    assert!(o.status.success(), "{o:?}");
    assert_eq!(out(&o), "");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CHISEL_KEY);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

// Golden help screens generated from the Go binary (`chisel [cmd] --help`), with
// the build version line replaced by `{version}`.
fn golden(name: &str) -> String {
    let path = format!("{}/src/help/{name}.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path)
        .expect("golden help")
        .replace("{version}", "0.0.0-src")
}

// The `chisel-rs extensions:` block (decision 0005 §1), printed after all of Go's text.
fn extensions_block() -> String {
    let path = format!("{}/src/help/extensions.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).expect("extensions help")
}

/// Root help is Go's byte for byte as a prefix, followed only by the short `chisel-rs
/// extensions` block (crs-7s0m). `server` and `client` help is Go's byte for byte as a
/// prefix, followed only by the `chisel-rs extensions:` block (decision 0005 §1) and, for
/// each command, its own extension flags (`--identities` and `--identity`, decision 0006 §3;
/// `--chain`, decision 0012), in the same block: the shared lines have no closing blank line, each command's own
/// lines end the block.
#[test]
fn help_screens_match_go_byte_for_byte() {
    let cases: &[(&[&str], &str)] = &[
        (&["--help"], "root"),
        (&["-h"], "root"),
        (&["-help"], "root"),
        (&["--h"], "root"),
        (&[], "root"),
        (&["help"], "root"),
        (&["server", "--help"], "server"),
        (&["server", "-h"], "server"),
        (&["client", "--help"], "client"),
        (&["client", "-h"], "client"),
    ];
    for (args, name) in cases {
        let o = chisel(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {o:?}");
        assert_eq!(err(&o), "", "{args:?}");
        let want = match *name {
            "root" => golden(name) + &golden("root-extensions"),
            "server" => golden(name) + &extensions_block() + &golden("server-extensions"),
            "client" => golden(name) + &extensions_block() + &golden("client-extensions"),
            _ => unreachable!("{name}"),
        };
        assert_eq!(out(&o), want, "{args:?}");
    }
}

// Go's flag package (B-011) accepts `-name` as well as `--name`.
#[test]
fn single_dash_long_flags_match_double_dash() {
    for (single, double) in [
        (
            &["client", "-hostname=x"][..],
            &["client", "--hostname=x"][..],
        ),
        (
            &["client", "-hostname", "x"],
            &["client", "--hostname", "x"],
        ),
        (
            &["client", "-proxy=bad", "-auth=a"],
            &["client", "--proxy=bad", "--auth=a"],
        ),
    ] {
        let (s, d) = (chisel_bounded(single), chisel_bounded(double));
        assert_eq!(s.status.code(), d.status.code(), "{single:?}");
        assert_eq!(err(&s), err(&d), "{single:?}");
        assert!(!err(&s).contains("unknown flag"), "{single:?}: {}", err(&s));
    }
}

#[test]
fn single_dash_unknown_flag_reports_the_flag_as_typed() {
    let o = chisel(&["server", "-nosuch"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("unknown flag: -nosuch"), "{}", err(&o));
}

// Go: server/server.go:99,107 (`server.Errorf` prefixes `server: `), main.go Run returns it
// and log.Fatal prints it, exit 1.
#[test]
fn server_key_file_errors_are_fatal_with_server_prefix() {
    let dir = common::TempDir::new("keyerr");
    let bad = dir.join("bad.pem");
    std::fs::write(&bad, "not a pem\n").unwrap();
    let missing = dir.join("missing.key");
    let cases = [
        (missing.to_str().unwrap(), "server: Failed to read key file"),
        ("ck-garbage", "server: Invalid chisel key"),
        (bad.to_str().unwrap(), "server: Failed to parse key"),
    ];
    for (keyfile, want) in cases {
        let o = chisel(&["server", "--port", "0", "--keyfile", keyfile]);
        assert_eq!(o.status.code(), Some(1), "{keyfile}: {o:?}");
        assert!(err(&o).contains(want), "{keyfile}: {}", err(&o));
    }
}

// Go: main.go:181-184 logs two un-prefixed lines when --key is set (not for $CHISEL_KEY).
#[test]
fn server_key_flag_logs_deprecation() {
    let args = [
        "server",
        "--port",
        "0",
        "--key",
        "abc",
        "--keyfile",
        "/nonexistent/key",
    ];
    let e = err(&chisel(&args));
    assert!(
        e.contains(
            "Option `--key` is deprecated and will be removed in a future version of chisel."
        ),
        "{e}"
    );
    assert!(e.contains("Please use `chisel server --keygen /file/path`, followed by `chisel server --keyfile /file/path` to specify the SSH private key"), "{e}");
    let o = chisel_env(
        &["server", "--port", "0", "--keyfile", "/nonexistent/key"],
        &[("CHISEL_KEY", "abc")],
    );
    assert!(!err(&o).contains("deprecated"), "{}", err(&o));
}

/// The pid file's content once it holds `pid`, or whatever it holds when 30 s run out. The file
/// is created and then written (as Go's `os.WriteFile` does), so under load it exists, empty, for
/// a moment: waiting for the path alone raced that gap and read an empty string.
#[cfg(unix)]
fn wait_for_pid_file(path: &std::path::Path, pid: u32) -> Option<String> {
    use std::time::Instant;
    let want = pid.to_string();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let got = std::fs::read_to_string(path).ok();
        if got.as_deref() == Some(want.as_str()) || Instant::now() >= deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Go: `generatePidFile` writes the decimal pid, no newline, mode 0644, to ./chisel.pid
// (main.go:135) once the server is configured, before listening (main.go:212).
#[cfg(unix)]
#[test]
fn server_pid_writes_chisel_pid_in_cwd_like_go() {
    use std::process::Stdio;
    let dir = common::TempDir::new("pid");
    // Group-writable umask: Go still creates 0644 (mode &~umask); `exec` keeps the pid.
    let mut child = Command::new("sh")
        .args([
            "-c",
            "umask 002; exec \"$0\" server --host 127.0.0.1 --port 0 --pid",
        ])
        .arg(env!("CARGO_BIN_EXE_chisel"))
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run chisel");
    let path = dir.join("chisel.pid");
    let got = wait_for_pid_file(&path, child.id());
    let _ = child.kill();
    child.wait().unwrap();
    assert_eq!(got.as_deref(), Some(child.id().to_string().as_str()));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

// Go logs the fingerprint, then `log.Fatal`s with net.Listen's error (exit 1).
#[test]
fn server_invalid_port_fails_after_fingerprint_like_go() {
    let o = chisel_bounded(&["server", "--port", "99999"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let s = err(&o);
    let fp = s.find("server: Fingerprint ").expect(&s);
    let msg = s.find("listen tcp: address 99999: invalid port").expect(&s);
    assert!(fp < msg, "{s}");
}

// Go: `generatePidFile` writes the decimal pid, no newline, mode 0644, to ./chisel.pid
// (main.go:135); the client does so after building the client, before connecting
// (main.go:356).
#[cfg(unix)]
#[test]
fn client_pid_writes_chisel_pid_in_cwd_like_go() {
    use std::process::Stdio;
    let dir = common::TempDir::new("client-pid");
    // Group-writable umask: Go still creates 0644 (mode &~umask); `exec` keeps the pid.
    let remote = format!("{}:127.0.0.1:9", common::free_port());
    let mut child = Command::new("sh")
        .args([
            "-c",
            "umask 002; exec \"$0\" client --pid 127.0.0.1:1 \"$1\" --max-retry-count 0",
        ])
        .arg(env!("CARGO_BIN_EXE_chisel"))
        .arg(&remote)
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run chisel");
    let path = dir.join("chisel.pid");
    let got = wait_for_pid_file(&path, child.id());
    let _ = child.kill();
    child.wait().unwrap();
    assert_eq!(got.as_deref(), Some(child.id().to_string().as_str()));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

// Decision 0012 §3: `--chain` is an extension flag (maintainer's decision), so without
// `--extended` it is a usage error that names `--extended`.
#[test]
fn chain_without_extended_is_a_usage_error() {
    let port = common::free_port().to_string();
    let o = chisel_bounded(&[
        "client",
        "--chain",
        "127.0.0.1:1",
        "http://127.0.0.1:2",
        &port,
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let e = err(&o);
    assert!(
        e.ends_with("  Error:\n    flag --chain requires --extended\n\n"),
        "{e}"
    );
}

// Decision 0012 §1: a chain file that cannot be read, parsed or used is fatal before
// connecting, and the message names the file and the hop.
#[test]
fn a_bad_chain_file_is_fatal_naming_the_file_and_hop() {
    let dir = common::TempDir::new("chain");
    let unknown = dir.join("unknown.json");
    std::fs::write(&unknown, r#"{"hops":[{"server":"a:1","proxy":"x"}]}"#).unwrap();
    let bad_auth = dir.join("bad-auth.json");
    std::fs::write(&bad_auth, r#"{"hops":[{"server":"a:1","auth":"nocolon"}]}"#).unwrap();
    let missing = dir.join("missing.json");
    let port = common::free_port().to_string();
    for (file, want) in [
        (
            &unknown,
            format!(
                "chain file {}: hop 1: unknown field `proxy`",
                unknown.display()
            ),
        ),
        (
            &bad_auth,
            "chain hop 1: invalid auth string, expected <user>:<pass>".to_string(),
        ),
        (&missing, format!("chain file {}: ", missing.display())),
    ] {
        let chain = format!("@{}", file.display());
        let o = chisel_bounded(&[
            "client",
            "--extended",
            "--chain",
            &chain,
            "http://127.0.0.1:1",
            &port,
        ]);
        assert_eq!(o.status.code(), Some(1), "{file:?}: {o:?}");
        assert!(err(&o).contains(&want), "{file:?}: {}", err(&o));
    }
}

/// Decision 0012 §1: a chain file can hold passwords, so the client warns when group or others
/// can read it (as OpenSSH does for keys), and still runs.
#[cfg(unix)]
#[test]
fn a_chain_file_readable_by_others_is_warned_about() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::TempDir::new("chain-mode");
    let port = common::free_port().to_string();
    for (mode, warned) in [(0o600, false), (0o640, true), (0o604, true)] {
        let file = dir.join(format!("chain-{mode:o}.json"));
        // A bad hop makes the run fail fast, after the file was read.
        std::fs::write(&file, r#"{"hops":[{"server":"a:1","auth":"nocolon"}]}"#).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        let chain = format!("@{}", file.display());
        let o = chisel_bounded(&[
            "client",
            "--extended",
            "--chain",
            &chain,
            "http://127.0.0.1:1",
            &port,
        ]);
        let want = format!(
            "client: chain file {} is readable by group or others (mode {mode:o}); it can hold passwords",
            file.display()
        );
        assert_eq!(
            err(&o).contains(&want),
            warned,
            "mode {mode:o}: {}",
            err(&o)
        );
    }
}

/// crs-7s0m: the `chisel help <topic>` screens, one per extension feature.
const TOPICS: &[&str] = &[
    "setup",
    "mesh",
    "vpn",
    "offers",
    "identities",
    "certs",
    "mappings",
    "chain",
    "quic",
    "pq",
    "discovery",
    "reload",
    "limits",
    "ui",
    "whats-new",
];

fn help_of(args: &[&str]) -> String {
    let o = chisel(args);
    assert_eq!(o.status.code(), Some(0), "{args:?}: {o:?}");
    assert_eq!(err(&o), "", "{args:?}");
    out(&o)
}

#[test]
fn root_help_points_at_every_topic() {
    let root = help_of(&["--help"]);
    for want in ["chisel help <topic>", "--extended", "off by default"] {
        assert!(root.contains(want), "{want:?} is not in:\n{root}");
    }
    for topic in TOPICS {
        assert!(root.contains(topic), "{topic} is not in:\n{root}");
    }
}

#[test]
fn every_help_topic_has_an_example_and_a_docs_link() {
    for topic in TOPICS {
        let text = help_of(&["help", topic]);
        assert!(
            text.contains("\n    chisel "),
            "{topic} has no example:\n{text}"
        );
        assert!(
            text.contains("https://github.com/chisel-rs/chisel-rs"),
            "{topic} has no docs link:\n{text}"
        );
    }
}

#[test]
fn help_before_a_command_prints_that_commands_help() {
    for cmd in ["server", "client"] {
        assert_eq!(help_of(&["help", cmd]), help_of(&[cmd, "--help"]));
        assert!(help_of(&[cmd, "--help"]).contains("chisel help <topic>"));
    }
    assert_eq!(help_of(&["help", "-h"]), help_of(&["-h"]));
}

#[test]
fn unknown_help_topic_is_a_usage_error_that_lists_the_topics() {
    let o = chisel(&["help", "bogus"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(out(&o), "");
    let e = err(&o);
    assert!(
        e.contains("unknown help topic: bogus") && e.contains("vpn") && e.contains("certs"),
        "{e}"
    );
}
