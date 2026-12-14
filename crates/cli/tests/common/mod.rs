//! Shared process and port helpers for the CLI integration tests.
//!
//! The hazard these exist for: a port picked with [`free_port`] is free only until the next
//! `bind`, and any other listener on it makes a TCP connect probe succeed. So a process is never
//! declared ready by connecting to its port. [`Proc::start_ready`] waits for something only that
//! process can produce (for a chisel server, its `Listening on` line, printed only after a
//! successful bind, by Go and Rust alike: [`Proc::start_server_on`]) and treats a death by a lost
//! port as "pick another port" ([`with_free_ports`]).

#![allow(dead_code)] // each test binary uses a different subset

use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const READY_WITHIN: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(10);

/// Runs `bin` with `args` and `env` added, killing it if it is still running after `within`:
/// an upper bound for a hang, not an expected wait (a healthy run returns as soon as the
/// process exits), so a missing fail-fast check shows up as a failed assertion, not a hang.
pub fn run_bounded(
    bin: impl AsRef<OsStr>,
    args: &[&str],
    env: &[(&str, &str)],
    within: Duration,
) -> Output {
    let mut child = Command::new(bin)
        .args(args)
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the binary");
    // Drained while it runs: a process that writes more than the pipe holds (a usage text,
    // in a pipe the kernel shrank to a page or two once the user's pipes passed
    // pipe-user-pages-soft) would otherwise block on the write until it is killed.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let mut pipe = pipe.expect("a piped stream");
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let deadline = Instant::now() + within;
    while child.try_wait().expect("poll the binary").is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let status = child.wait().expect("reap the binary");
    Output {
        status,
        stdout: stdout.join().expect("read stdout"),
        stderr: stderr.join().expect("read stderr"),
    }
}

/// A port the kernel just handed out and released. Only as good as the next `bind`: whoever
/// uses it must cope with losing it (see [`start_server`]).
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running chisel whose stderr is collected on a background thread; killed on drop.
pub struct Proc {
    child: Child,
    log: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
}

/// Why a server did not come up on the port it was given.
#[derive(Debug)]
pub enum StartError {
    /// Another socket owns the port: retry on a different one.
    AddrInUse(String),
    /// Any other early exit: a real failure, carrying the log.
    Failed(String),
}

impl Proc {
    pub fn start(bin: impl AsRef<OsStr>, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut child = Command::new(bin)
            .args(args)
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run chisel");
        let log = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&log);
        let stderr = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut log = sink.lock().unwrap();
                log.push_str(&line);
                log.push('\n');
            }
        });
        Proc {
            child,
            log,
            reader: Some(reader),
        }
    }

    pub fn logs(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// The process id: for `/proc/<id>/...`, never to signal a process the harness did not start.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Waits until the log contains `needle`; panics with the log after 10 s.
    pub fn wait_log(&self, needle: &str) {
        self.wait_log_count(needle, 1, READY_WITHIN);
    }

    /// Waits until the log has at least `n` occurrences of `needle`; panics with the log after
    /// `within`.
    pub fn wait_log_count(&self, needle: &str, n: usize, within: Duration) {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if self.logs().matches(needle).count() >= n {
                return;
            }
            std::thread::sleep(POLL);
        }
        panic!("no {n}x {needle:?} within {within:?}:\n{}", self.logs());
    }

    /// Sends signal `name` (as `kill -s` spells it) to the process.
    #[cfg(unix)]
    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args(["-s", name, &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success());
    }

    /// Whether the process has not exited.
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Waits for the process to exit and returns its exit code, with its whole log collected;
    /// panics with the log after `within`.
    pub fn wait_exit(&mut self, within: Duration) -> Option<i32> {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.drain_log();
                return status.code();
            }
            std::thread::sleep(POLL);
        }
        panic!("still running after {within:?}:\n{}", self.logs());
    }

    /// Lets the reader collect what an exited process wrote.
    fn drain_log(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Starts `bin args` and returns once `ready` holds for it. A process that exits first lost
    /// its port if `port_taken` says so of its log (retry on another port), and failed otherwise.
    /// Readiness must be something only this process can produce, never a connect probe.
    pub fn start_ready(
        bin: impl AsRef<OsStr>,
        args: &[&str],
        env: &[(&str, &str)],
        ready: impl Fn(&Proc) -> bool,
        port_taken: impl Fn(&str) -> bool,
    ) -> Result<Self, StartError> {
        let mut proc = Proc::start(bin, args, env);
        let deadline = Instant::now() + READY_WITHIN;
        loop {
            if proc.child.try_wait().unwrap().is_some() {
                proc.drain_log();
                let log = proc.logs();
                return Err(if port_taken(&log) {
                    StartError::AddrInUse(log)
                } else {
                    StartError::Failed(log)
                });
            }
            if ready(&proc) {
                return Ok(proc);
            }
            assert!(
                Instant::now() < deadline,
                "never became ready within {READY_WITHIN:?}:\n{}",
                proc.logs()
            );
            std::thread::sleep(POLL);
        }
    }

    /// Starts `bin server --host 127.0.0.1 --port <port> <extra>` and returns once it reports
    /// `Listening on`, which it logs only after binding, so the port is provably its own.
    pub fn start_server_on(
        bin: impl AsRef<OsStr>,
        port: u16,
        extra: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Self, StartError> {
        let port_arg = port.to_string();
        let mut args = vec!["server", "--host", "127.0.0.1", "--port", &port_arg];
        args.extend_from_slice(extra);
        Proc::start_ready(
            bin,
            &args,
            env,
            |server| server.logs().contains("Listening on"),
            address_in_use,
        )
    }
}

/// Whether a log reports a failed bind because the address is taken (Go's and Rust's wording).
pub fn address_in_use(log: &str) -> bool {
    let log = log.to_lowercase();
    log.contains("address already in use") || log.contains("only one usage of each socket")
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Held while a process is being started on just-picked ports.
static STARTING: Mutex<()> = Mutex::new(());

/// Starts a server on a free port, picking another port if it loses the race for this one.
pub fn start_server(bin: impl AsRef<OsStr>, extra: &[&str], env: &[(&str, &str)]) -> (Proc, u16) {
    let (server, [port]) =
        with_free_ports(|[port]| Proc::start_server_on(bin.as_ref(), port, extra, env));
    (server, port)
}

/// Runs `start` on `N` fresh ports until it does not lose one of them to another process (at
/// most 10 tries); returns its result and the ports. Starts are serialised so two of them
/// cannot race for one just-released port.
pub fn with_free_ports<const N: usize, T>(
    mut start: impl FnMut([u16; N]) -> Result<T, StartError>,
) -> (T, [u16; N]) {
    let _one_at_a_time = STARTING.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..10 {
        let ports = std::array::from_fn(|_| free_port());
        match start(ports) {
            Ok(started) => return (started, ports),
            Err(StartError::AddrInUse(_)) => continue,
            Err(StartError::Failed(log)) => panic!("failed to start:\n{log}"),
        }
    }
    panic!("could not find {N} free port(s)");
}

/// Whether the output of a chisel that was given a port says it could not bind it: the client
/// (`Client cannot listen on`), a server, or a mapping (`bind-failed`).
pub fn port_not_bindable(output: &str) -> bool {
    output.contains("cannot listen on") || output.contains("bind-failed") || address_in_use(output)
}

/// Runs `run` with a port from `pick`; if its output says the port could not be bound, runs
/// it again with another (at most 10 tries). A port is free only until the next `bind`, and
/// another process (or test) can take it in between (crs-9ijd). Returns the output and the
/// port it came from.
pub fn with_bindable_port(
    mut pick: impl FnMut() -> u16,
    mut run: impl FnMut(u16) -> std::process::Output,
) -> (std::process::Output, u16) {
    let mut last = None;
    for _ in 0..10 {
        let port = pick();
        let output = run(port);
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        if !port_not_bindable(&text) {
            return (output, port);
        }
        last = Some(text);
    }
    panic!(
        "no port could be bound; the last attempt said:\n{}",
        last.unwrap()
    );
}

/// A fresh scratch directory, `chisel-<tag>-<pid>` under the system temp dir, removed when
/// dropped: also when the test fails, so a failed run leaves nothing behind for the next one.
pub struct TempDir(std::path::PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("chisel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl AsRef<std::path::Path> for TempDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}
