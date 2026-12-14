//! `chisel ui` (crs-jnep.5, decision 0010 §5, option A): the stock binary runs the `chisel-ui`
//! that sits beside its own, canonical executable, never one found through PATH or beside a
//! symlink to it. It refuses a missing or non-executable file and says where to get one, passes
//! the arguments through unchanged and hands the exit code back.
#![cfg(unix)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A directory of its own, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "chisel-ui-dispatch-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir.canonicalize().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Held while a test has an executable open for writing, and while it starts a process (until
/// that process has exec'd, which `Command::spawn` waits for). A child forked while a file is
/// open for writing inherits the write and keeps it until it execs, and running the file in
/// that window fails with ETXTBSY (crs-reyl). Writing under another name and renaming would
/// not help: the inherited write is to the same file.
static FORKS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn no_forks() -> std::sync::MutexGuard<'static, ()> {
    FORKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Writes an executable file at `path` with `mode`, closed before any test forks again.
fn write_executable(path: &Path, write: impl FnOnce(&Path), mode: u32) {
    let _held = no_forks();
    write(path);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A copy of the `chisel` binary in `dir`, with no `chisel-ui` beside it unless a test puts one.
fn chisel_in(dir: &Dir) -> PathBuf {
    let copy = dir.path("chisel");
    write_executable(
        &copy,
        |to| {
            std::fs::copy(env!("CARGO_BIN_EXE_chisel"), to).unwrap();
        },
        0o755,
    );
    copy
}

/// A stand-in `chisel-ui` at `path`: it writes each argument on a line of `record`, says hello on
/// stdout and exits with `code`.
fn fake_ui(path: &Path, record: &Path, code: i32, mode: u32) {
    let script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{}'\necho 'hello from chisel-ui'\nexit {code}\n",
        record.display()
    );
    write_executable(path, |to| std::fs::write(to, script).unwrap(), mode);
}

fn run(chisel: &Path, args: &[&str], path_env: Option<&Path>) -> Output {
    let mut command = Command::new(chisel);
    command.args(args);
    if let Some(dir) = path_env {
        command.env("PATH", dir);
    }
    // A file another process (of another test binary, say) still holds for writing: tried
    // again, a few times, before the test fails.
    let mut tries = 0;
    let child = loop {
        let spawned = {
            let _held = no_forks();
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
        };
        match spawned {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 5 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            spawned => break spawned.unwrap(),
        }
    };
    child.wait_with_output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_sibling_gets_the_arguments_unchanged_and_its_exit_code_comes_back() {
    let dir = Dir::new("sibling");
    let chisel = chisel_in(&dir);
    let record = dir.path("args");
    fake_ui(&dir.path("chisel-ui"), &record, 7, 0o755);
    let args = [
        "--port",
        "8080",
        "-read-only",
        "two words",
        "--help",
        "",
        "--",
    ];
    let mut typed = vec!["ui"];
    typed.extend(args);
    let output = run(&chisel, &typed, None);
    assert_eq!(output.status.code(), Some(7), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hello from chisel-ui\n"
    );
    let got = std::fs::read_to_string(&record).unwrap();
    let want: String = args.iter().map(|a| format!("{a}\n")).collect();
    assert_eq!(got, want);
}

#[test]
fn a_missing_sibling_says_where_to_get_it() {
    let dir = Dir::new("missing");
    let chisel = chisel_in(&dir);
    let output = run(&chisel, &["ui", "--port", "8080"], None);
    assert_eq!(output.status.code(), Some(1));
    let message = stderr(&output);
    assert!(message.contains("chisel-ui"), "{message}");
    assert!(
        message.contains(&dir.path("chisel-ui").display().to_string()),
        "names where it looked: {message}"
    );
    assert!(
        message.contains("https://github.com/chisel-rs/chisel-rs/releases"),
        "says where to get it: {message}"
    );
}

#[test]
fn a_chisel_ui_on_path_is_never_run() {
    let dir = Dir::new("path");
    let chisel = chisel_in(&dir);
    let planted = Dir::new("planted");
    let record = planted.path("ran");
    fake_ui(&planted.path("chisel-ui"), &record, 0, 0o755);
    let output = run(&chisel, &["ui"], Some(&planted.0));
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(!record.exists(), "the chisel-ui on PATH ran");
}

#[test]
fn a_chisel_ui_beside_a_symlink_to_chisel_is_never_run() {
    let real = Dir::new("real");
    let chisel = chisel_in(&real);
    let linked = Dir::new("linked");
    symlink(&chisel, linked.path("chisel")).unwrap();
    let record = linked.path("ran");
    fake_ui(&linked.path("chisel-ui"), &record, 0, 0o755);
    let output = run(&linked.path("chisel"), &["ui"], None);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(!record.exists(), "the chisel-ui beside the symlink ran");
}

#[test]
fn a_sibling_that_is_not_executable_is_refused() {
    let dir = Dir::new("mode");
    let chisel = chisel_in(&dir);
    let record = dir.path("ran");
    fake_ui(&dir.path("chisel-ui"), &record, 0, 0o644);
    let output = run(&chisel, &["ui"], None);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("not executable"),
        "{}",
        stderr(&output)
    );
    assert!(!record.exists());
}

#[test]
fn a_sibling_that_is_a_directory_is_refused() {
    let dir = Dir::new("dir");
    let chisel = chisel_in(&dir);
    std::fs::create_dir(dir.path("chisel-ui")).unwrap();
    let output = run(&chisel, &["ui"], None);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn the_ui_topic_is_in_the_extensions_section_only() {
    let chisel = Path::new(env!("CARGO_BIN_EXE_chisel"));
    let topic = run(chisel, &["help", "ui"], None);
    assert_eq!(topic.status.code(), Some(0), "{}", stderr(&topic));
    let text = String::from_utf8_lossy(&topic.stdout);
    for want in ["chisel ui", "chisel-ui", "--read-only", "127.0.0.1"] {
        assert!(text.contains(want), "{want} in:\n{text}");
    }
    let root = run(chisel, &["--help"], None);
    let root = String::from_utf8_lossy(&root.stdout);
    let (go, extensions) = root
        .split_once("chisel-rs extensions")
        .expect("the extensions section");
    assert!(!go.contains("chisel ui"), "Go's part is unchanged:\n{go}");
    assert!(extensions.contains("chisel help ui"), "{extensions}");
}

/// crs-reyl: tests write executables and run them while other test threads fork. A child forked
/// while a file is open for writing holds that write until it execs, and running the file in
/// that window fails with ETXTBSY (Text file busy). Many threads writing and running at once
/// must all run.
#[test]
fn executables_written_and_run_in_parallel_all_run() {
    let threads: Vec<_> = (0..8)
        .map(|t| {
            std::thread::spawn(move || {
                let dir = Dir::new(&format!("stress-{t}"));
                for i in 0..40 {
                    let script = dir.path(&format!("run-{i}"));
                    let record = dir.path(&format!("args-{i}"));
                    fake_ui(&script, &record, 3, 0o755);
                    let output = run(&script, &["x"], None);
                    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}
