//! The `chisel-ui` binary (crs-jnep.5, decision 0010 §5, option A), which `chisel ui` runs: the
//! node UI on loopback only, with no option to listen anywhere else; the launch URL printed once
//! on stdout, the token nowhere else (not in a log line, an error or the refusal lines); and a
//! build without its frontend refusing to start rather than serving an empty page.
//!
//! The tests that need a running UI need the frontend embedded (`CHISEL_UI_DIST`, as the GUI's
//! CI job and the release build it); without it they check the refusal instead.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_chisel-ui");
const LONG: Duration = Duration::from_secs(20);

fn built_with_frontend() -> bool {
    std::env::var_os("CHISEL_UI_DIST").is_some()
}

/// Whether `test` is skipped, as it needs a build with its frontend (`with`) or without; a skip
/// says so on stderr, past the test harness's capture, rather than passing in silence.
fn skipped(test: &str, with: bool) -> bool {
    if built_with_frontend() == with {
        return false;
    }
    let needs = if with { "with" } else { "without" };
    let _ = writeln!(
        std::io::stderr(),
        "skipped {test}: it needs chisel-ui built {needs} its frontend (CHISEL_UI_DIST)"
    );
    true
}

/// A directory of its own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("chisel-ui-bin-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `chisel-ui args` to its end, within `LONG`.
fn finished(args: &[&str]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let id = child.id();
    std::thread::spawn(move || {
        if rx.recv_timeout(LONG).is_err() {
            let _ = Command::new("kill").arg(id.to_string()).status();
        }
    });
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    let _ = tx.send(());
    Output {
        status,
        stdout,
        stderr,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn help_names_the_flags_and_says_loopback_only() {
    let output = finished(&["--help"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let help = text(&output.stdout);
    for want in ["--port", "--read-only", "--profiles", "127.0.0.1"] {
        assert!(help.contains(want), "{want} in:\n{help}");
    }
}

#[test]
fn version_is_the_build_version() {
    let output = finished(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout).trim(), chisel_core::BUILD_VERSION);
}

#[test]
fn there_is_no_option_to_listen_beyond_loopback() {
    for args in [
        &["--host", "0.0.0.0"][..],
        &["--bind", "0.0.0.0:8080"],
        &["--listen", "[::]:8080"],
        &["--port", "0.0.0.0:8080"],
    ] {
        let output = finished(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn a_bad_argument_is_shown_escaped() {
    let output = finished(&["--port", "\u{1b}[31mred"]);
    assert_eq!(output.status.code(), Some(2));
    let message = text(&output.stderr);
    assert!(!message.contains('\u{1b}'), "{message:?}");
    assert!(message.contains("\\u{1b}[31mred"), "{message}");
}

#[test]
fn a_build_without_its_frontend_refuses_to_start() {
    if skipped("a_build_without_its_frontend_refuses_to_start", false) {
        return;
    }
    let output = finished(&["--port", "0"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let message = text(&output.stderr);
    assert!(message.contains("frontend"), "{message}");
}

/// A running `chisel-ui`, its launch URL read from its stdout; killed when dropped, with what it
/// wrote to stderr kept.
struct Running {
    child: Child,
    url: String,
    stdout: String,
    stderr: std::thread::JoinHandle<String>,
    _dir: Dir,
}

impl Running {
    fn start(extra: &[&str]) -> Running {
        let dir = Dir::new("run");
        let profiles = dir.0.join("profiles.json");
        let mut child = Command::new(BIN)
            .args(["--port", "0", "--profiles", profiles.to_str().unwrap()])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = child.stderr.take().unwrap();
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = err.read_to_string(&mut text);
            text
        });
        let out = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(out).lines();
            let mut seen = String::new();
            for line in lines.by_ref() {
                let line = line.unwrap();
                seen.push_str(&line);
                seen.push('\n');
                if line.starts_with("http://") {
                    let _ = tx.send(seen.clone());
                }
            }
            let _ = tx.send(seen);
        });
        let stdout = rx.recv_timeout(LONG).expect("the launch URL in time");
        let url = stdout
            .lines()
            .find(|l| l.starts_with("http://"))
            .unwrap_or_else(|| panic!("no launch URL in {stdout:?}"))
            .to_string();
        Running {
            child,
            url,
            stdout,
            stderr,
            _dir: dir,
        }
    }

    fn port(&self) -> u16 {
        let rest = self.url.strip_prefix("http://127.0.0.1:").unwrap();
        rest.split('/').next().unwrap().parse().unwrap()
    }

    fn token(&self) -> String {
        self.url.split_once("#token=").unwrap().1.to_string()
    }

    /// One HTTP/1.1 request; the status and body of its answer.
    fn http(&self, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port())).unwrap();
        stream.set_read_timeout(Some(LONG)).unwrap();
        let port = self.port();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(token) = token {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        let status = answer[9..12].parse().unwrap();
        let body = answer
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    /// Stops it; what it wrote to stderr.
    fn stop(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stderr.join().unwrap()
    }
}

#[test]
fn the_launch_url_is_printed_once_and_the_token_nowhere_else() {
    if skipped(
        "the_launch_url_is_printed_once_and_the_token_nowhere_else",
        true,
    ) {
        return;
    }
    let ui = Running::start(&[]);
    let token = ui.token();
    assert_eq!(token.len(), 64, "{}", ui.url);
    assert_eq!(ui.stdout.matches(&token).count(), 1, "{}", ui.stdout);
    let (status, page) = ui.http("GET", "/", None, "");
    assert_eq!(status, 200);
    assert!(page.contains("Content-Security-Policy"), "{page}");
    let wrong = "0".repeat(64);
    let (status, _) = ui.http(
        "POST",
        "/api",
        Some(&wrong),
        r#"{"v":1,"id":1,"cmd":"hello"}"#,
    );
    assert_eq!(status, 403);
    let (status, answer) = ui.http(
        "POST",
        "/api",
        Some(&token),
        r#"{"v":1,"id":1,"cmd":"hello"}"#,
    );
    assert_eq!(status, 200, "{answer}");
    let stderr = ui.stop();
    assert!(!stderr.contains(&token), "{stderr}");
    assert!(stderr.contains("refused"), "refusals are logged: {stderr}");
}

#[test]
fn read_only_serves_views_and_refuses_changes() {
    if skipped("read_only_serves_views_and_refuses_changes", true) {
        return;
    }
    let ui = Running::start(&["--read-only"]);
    let token = ui.token();
    assert!(ui.stdout.contains("read-only"), "{}", ui.stdout);
    let (_, view) = ui.http(
        "POST",
        "/api",
        Some(&token),
        r#"{"v":1,"id":1,"cmd":"profiles.list"}"#,
    );
    assert!(view.contains("\"ok\""), "{view}");
    let (_, change) = ui.http(
        "POST",
        "/api",
        Some(&token),
        r#"{"v":1,"id":2,"cmd":"link.disconnect"}"#,
    );
    assert!(change.contains("forbidden"), "{change}");
    ui.stop();
}
