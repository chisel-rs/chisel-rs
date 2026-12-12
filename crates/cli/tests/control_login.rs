//! `chisel control login` against a real control-plane binary (decision 0023 §4, crs-jnep.25).
//!
//! The control plane serves plain HTTP for a TLS-terminating proxy at its `--origin`, so each
//! test puts one in front: [`Front`], a small rustls terminator that keeps `Host` as the CLI sent
//! it (or, playing a hostile service that relays another's challenge, rewrites it). The binary
//! is `$CHISEL_CONTROL_PLANE_BIN`, or built once from `apps/control-plane` (its own workspace and
//! lock file) into this test's target directory.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chisel_test_keys as test_keys;
use common::{Proc, TempDir};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const TENANT: &str = "acme";
const OPERATOR: &str = "alice";

/// The control-plane binary: built once per test run.
fn control_plane_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(bin) = std::env::var_os("CHISEL_CONTROL_PLANE_BIN") {
            return PathBuf::from(bin);
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("control-plane");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .args([
                "build",
                "--locked",
                "--quiet",
                "--bin",
                "chisel-control-plane",
            ])
            .arg("--manifest-path")
            .arg(root.join("apps/control-plane/Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("run cargo");
        assert!(status.success(), "building the control plane failed");
        target.join("debug").join(format!(
            "chisel-control-plane{}",
            std::env::consts::EXE_SUFFIX
        ))
    })
}

/// A plain HTTP/1.1 exchange with the control plane itself (behind the front): status, head,
/// body.
fn http(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> std::io::Result<(u16, String, String)> {
    let mut tcp = TcpStream::connect(("127.0.0.1", port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    tcp.write_all(request.as_bytes())?;
    let mut response = String::new();
    tcp.read_to_string(&mut response)?;
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, head.to_string(), body.to_string()))
}

/// A TLS terminator for `localhost` in front of the control plane, recording each request line.
struct Front {
    port: u16,
    ca: PathBuf,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Front {
    fn start(dir: &Path, backend: u16, rewrite_host: Option<&str>) -> Front {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let ca = dir.join("front-ca.pem");
        std::fs::write(&ca, test_keys::cert_pem(&der)).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let rewrite = rewrite_host.map(str::to_owned);
        std::thread::spawn(move || {
            for tcp in listener.incoming().map_while(Result::ok) {
                let (config, log, rewrite) =
                    (Arc::clone(&config), Arc::clone(&log), rewrite.clone());
                std::thread::spawn(move || {
                    let _ = relay(tcp, config, backend, rewrite.as_deref(), &log);
                });
            }
        });
        Front { port, ca, seen }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// One request through the front: TLS in, plain HTTP to `backend`, the response back.
fn relay(
    tcp: TcpStream,
    config: Arc<rustls::ServerConfig>,
    backend: u16,
    rewrite_host: Option<&str>,
    seen: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let connection = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = rustls::StreamOwned::new(connection, tcp);
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tls.read(&mut byte)? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let mut head = String::from_utf8_lossy(&head).into_owned();
    seen.lock()
        .unwrap()
        .push(head.lines().next().unwrap_or("").to_string());
    let length: usize = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    tls.read_exact(&mut body)?;
    if let Some(host) = rewrite_host {
        head = head
            .lines()
            .map(|l| {
                if l.to_ascii_lowercase().starts_with("host:") {
                    format!("Host: {host}")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        head.push_str("\r\n");
    }
    let mut back = TcpStream::connect(("127.0.0.1", backend))?;
    back.write_all(head.as_bytes())?;
    back.write_all(&body)?;
    let mut response = Vec::new();
    back.read_to_end(&mut response)?;
    tls.write_all(&response)?;
    tls.conn.send_close_notify();
    tls.flush()
}

/// A control plane in a temp directory, listening on `port` for `origin`, with tenant `acme` set
/// up and `alice` its owner, holding `owner`'s key.
struct Service {
    _proc: Proc,
    port: u16,
    host: String,
}

impl Service {
    /// Starts the service, or says why it did not come up on `port`: a port picked with
    /// [`common::free_port`] is only free until the next bind, and a parallel test may take it.
    fn try_start(
        dir: &Path,
        origin: &str,
        owner: &test_keys::PrivateKey,
        ca: &test_keys::PrivateKey,
        port: u16,
    ) -> Result<Service, String> {
        let database = dir.join("control.sqlite");
        let listen = format!("127.0.0.1:{port}");
        let proc = Proc::start(
            control_plane_bin(),
            &[
                "--origin",
                origin,
                "--domain",
                "example.org",
                "--database",
                database.to_str().unwrap(),
                "--listen",
                &listen,
            ],
            &[],
        );
        let host = origin.split_once("://").unwrap().1.to_string();
        let setup_file = dir.join("control.sqlite.setup-url");
        let deadline = Instant::now() + Duration::from_secs(15);
        let token = loop {
            if let Some(token) = std::fs::read_to_string(&setup_file)
                .ok()
                .and_then(|url| url.split_once("#token=").map(|(_, t)| t.trim().to_string()))
            {
                break token;
            }
            if Instant::now() > deadline {
                return Err(format!("no set-up file: {}", proc.logs()));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let public_key = owner.public_key().to_openssh().unwrap();
        let ca = ca.public_key().to_openssh().unwrap();
        let body = serde_json::json!({
            "token": token, "tenant": TENANT, "operator": OPERATOR, "public_key": public_key,
            "ca": ca,
        })
        .to_string();
        loop {
            match http(port, "POST", "/api/v1/setup", &host, &[], &body) {
                Ok((200, _, _)) => break,
                Ok(other) => return Err(format!("set-up refused: {other:?}")),
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => {
                    return Err(format!("not answering: {e}\n{}", proc.logs()));
                }
            }
        }
        Ok(Service {
            _proc: proc,
            port,
            host,
        })
    }
}

/// `attempt` in a fresh subdirectory of `dir`, on fresh ports, until it comes up (five tries).
fn retrying<T>(dir: &Path, mut attempt: impl FnMut(&Path) -> Result<T, String>) -> T {
    let mut why = Vec::new();
    for n in 0..5 {
        let sub = dir.join(format!("service-{n}"));
        std::fs::create_dir_all(&sub).unwrap();
        match attempt(&sub) {
            Ok(up) => return up,
            Err(e) => why.push(e),
        }
    }
    panic!("the control plane did not come up: {why:#?}")
}

/// A test's world: a temp dir (also the CLI's config dir), the owner's key file, the service
/// and its front.
struct World {
    dir: TempDir,
    key: PathBuf,
    owner: test_keys::PrivateKey,
    ca: test_keys::PrivateKey,
    service: Service,
    front: Front,
}

impl World {
    fn new(tag: &str) -> World {
        let dir = TempDir::new(&format!("control-login-{tag}"));
        let owner = test_keys::ed25519();
        let ca = test_keys::ed25519();
        let key = write_key(&dir, "id_owner", &owner);
        // The front's port is the origin's: bind it first, then start the service for it.
        let (front, service) = retrying(&dir, |sub| {
            let backend = common::free_port();
            let front = Front::start(sub, backend, None);
            let service = Service::try_start(sub, &front.url(), &owner, &ca, backend)?;
            Ok((front, service))
        });
        World {
            dir,
            key,
            owner,
            ca,
            service,
            front,
        }
    }

    /// `chisel control login <args>` with this world's config dir, and `stdin`.
    fn chisel(&self, args: &[&str], stdin: &str) -> Output {
        chisel_in(&self.dir, args, stdin)
    }

    fn session_file(&self) -> PathBuf {
        self.dir
            .join("chisel/control")
            .join(format!("localhost_{}.json", self.front.port))
    }

    fn login(&self) -> Output {
        let url = self.front.url();
        self.chisel(
            &[
                "control",
                "login",
                &url,
                "--tenant",
                TENANT,
                "--operator",
                OPERATOR,
                "--key",
                self.key.to_str().unwrap(),
                "--tls-ca",
                self.front.ca.to_str().unwrap(),
            ],
            "",
        )
    }
}

fn write_key(dir: &Path, name: &str, key: &test_keys::PrivateKey) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, test_keys::openssh(key)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// Runs the chisel binary with `dir` as its config directory and `stdin` as its input.
fn chisel_in(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chisel"))
        .args(args)
        .env("XDG_CONFIG_HOME", dir)
        .env("HOME", dir)
        .env("APPDATA", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run chisel");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            // Only the subcommand: the arguments name key and certificate files.
            panic!("chisel {} did not finish", args.first().unwrap_or(&""));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn login_signs_in_through_verified_tls_and_keeps_an_owner_only_session() {
    let world = World::new("ok");
    let o = world.login();
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
    // The origin is shown before anything is signed, with the account and the key.
    let shown = out(&o);
    assert!(shown.contains(&world.front.url()), "{shown}");
    assert!(shown.contains("acme/alice"), "{shown}");
    let fingerprint = world
        .owner
        .public_key()
        .fingerprint(Default::default())
        .to_string();
    assert!(shown.contains(&fingerprint), "{shown}");

    let path = world.session_file();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", path.display());
    }
    let session: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(session["origin"], world.front.url());
    let token = session["token"].as_str().unwrap();
    assert!(!shown.contains(token), "the token was printed");
    // The token is a working session.
    let bearer = format!("Bearer {token}");
    let (status, _, me) = http(
        world.service.port,
        "GET",
        "/api/v1/me",
        &world.service.host,
        &[("Authorization", &bearer)],
        "",
    )
    .unwrap();
    assert_eq!(status, 200, "{me}");
    assert!(me.contains(OPERATOR), "{me}");
}

/// An operator with no registered key signs in with a certificate from the tenant's CA.
#[test]
fn a_certificate_from_the_tenants_ca_signs_in() {
    let world = World::new("certificate");
    let fresh = test_keys::ed25519();
    let key = write_key(&world.dir, "id_fresh", &fresh);
    let cert = world.dir.join("id_fresh-cert.pub");
    std::fs::write(
        &cert,
        test_keys::user_certificate(&world.ca, &fresh, "acme/alice"),
    )
    .unwrap();
    let url = world.front.url();
    let args = [
        "control",
        "login",
        &url,
        "--tenant",
        TENANT,
        "--operator",
        OPERATOR,
        "--key",
        key.to_str().unwrap(),
        "--tls-ca",
        world.front.ca.to_str().unwrap(),
    ];
    let o = world.chisel(&args, "");
    assert_eq!(
        o.status.code(),
        Some(1),
        "without its certificate the key is a stranger"
    );
    let mut with_cert = args.to_vec();
    with_cert.extend(["--certificate", cert.to_str().unwrap()]);
    let o = world.chisel(&with_cert, "");
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
    assert!(world.session_file().exists());
}

/// The phishing guard of the PR 427 review: the operator sees which browser asked, and for
/// what, before it is signed in; anything but yes leaves it out.
#[test]
fn approve_shows_the_browser_and_signs_it_in_only_on_yes() {
    let world = World::new("approve");
    let o = world.login();
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let (status, head, body) = http(
        world.service.port,
        "POST",
        "/api/v1/browser/start",
        &world.service.host,
        &[("User-Agent", "TestBrowser/1.0")],
        "",
    )
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let code = serde_json::from_str::<serde_json::Value>(&body).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let cookie = head
        .lines()
        .find_map(|l| {
            l.strip_prefix("set-cookie: ")
                .or_else(|| l.strip_prefix("Set-Cookie: "))
        })
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string();
    let origin = world.front.url();
    let complete = || {
        http(
            world.service.port,
            "POST",
            "/api/v1/browser/complete",
            &world.service.host,
            // A browser names its origin on every state-changing request; the service's
            // CSRF guard refuses one with cookies and no Origin.
            &[("Cookie", &cookie), ("Origin", &origin)],
            "",
        )
        .unwrap()
        .0
    };
    let url = world.front.url();
    let ca = world.front.ca.to_str().unwrap();
    let approve = ["control", "login", &url, "--approve", &code, "--tls-ca", ca];

    let o = world.chisel(&approve, "n\n");
    assert_eq!(o.status.code(), Some(1), "{}{}", out(&o), err(&o));
    let shown = out(&o);
    for what in [
        "TestBrowser/1.0",
        "127.0.0.1",
        "sign in",
        &url,
        "acme/alice",
    ] {
        assert!(shown.contains(what), "{what:?} not shown: {shown}");
    }
    assert!(err(&o).contains("not approved"), "{}", err(&o));
    assert_eq!(complete(), 202, "a browser was signed in without a yes");

    let o = world.chisel(&approve, "y\n");
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
    assert_eq!(complete(), 200, "the approved browser was not signed in");
}

#[test]
fn approve_without_a_session_says_to_sign_in() {
    let world = World::new("approve-first");
    let url = world.front.url();
    let ca = world.front.ca.to_str().unwrap();
    let o = world.chisel(
        &[
            "control",
            "login",
            &url,
            "--approve",
            "ABCD-EFGH",
            "--tls-ca",
            ca,
        ],
        "y\n",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("chisel control login"), "{}", err(&o));
}

#[test]
fn an_unregistered_key_is_refused_with_the_likely_causes() {
    let world = World::new("refused");
    let stranger = write_key(&world.dir, "id_stranger", &test_keys::ed25519());
    let url = world.front.url();
    let o = world.chisel(
        &[
            "control",
            "login",
            &url,
            "--tenant",
            TENANT,
            "--operator",
            OPERATOR,
            "--key",
            stranger.to_str().unwrap(),
            "--tls-ca",
            world.front.ca.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    let e = err(&o);
    for what in ["refused", "acme/alice", "registered", "certificate"] {
        assert!(e.contains(what), "{what:?} not in: {e}");
    }
    assert!(!world.session_file().exists());
}

/// The phishing guard: a hostile service at the operator's URL relays the real service's
/// challenge (rewriting `Host`, so the real one answers). The challenge names the real origin,
/// not the one the operator typed, so the CLI never signs it.
#[test]
fn a_challenge_relayed_from_another_service_is_never_signed() {
    let dir = TempDir::new("control-login-relay");
    let owner = test_keys::ed25519();
    let key = write_key(&dir, "id_owner", &owner);
    let real = "https://control.example";
    let ca = test_keys::ed25519();
    let service = retrying(&dir, |sub| {
        Service::try_start(sub, real, &owner, &ca, common::free_port())
    });
    let hostile = Front::start(&dir, service.port, Some("control.example"));
    let url = hostile.url();
    let o = chisel_in(
        &dir,
        &[
            "control",
            "login",
            &url,
            "--tenant",
            TENANT,
            "--operator",
            OPERATOR,
            "--key",
            key.to_str().unwrap(),
            "--tls-ca",
            hostile.ca.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}{}", out(&o), err(&o));
    let e = err(&o);
    assert!(e.contains(&url) && e.contains(real), "{e}");
    let seen = hostile.seen();
    assert!(
        seen.iter()
            .any(|l| l.starts_with("POST /api/v1/login/challenge ")),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|l| l.starts_with("POST /api/v1/login ")),
        "a signature was sent: {seen:?}"
    );
}

#[test]
fn the_services_certificate_is_verified_and_there_is_no_way_to_skip_it() {
    let world = World::new("tls");
    let url = world.front.url();
    let key = world.key.to_str().unwrap();
    let base = [
        "control",
        "login",
        &url,
        "--tenant",
        TENANT,
        "--operator",
        OPERATOR,
        "--key",
        key,
    ];
    let o = world.chisel(&base, "");
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("certificate"), "{}", err(&o));
    assert!(world.front.seen().is_empty(), "{:?}", world.front.seen());

    let mut skip = base.to_vec();
    skip.push("--tls-skip-verify");
    let o = world.chisel(&skip, "");
    assert_ne!(o.status.code(), Some(0), "{}", err(&o));
    assert!(!world.session_file().exists());
}

#[test]
fn an_encrypted_key_or_a_plain_http_url_is_refused_before_connecting() {
    let dir = TempDir::new("control-login-local");
    let locked = write_key(&dir, "id_locked", &test_keys::encrypted_ed25519());
    let o = chisel_in(
        &dir,
        &[
            "control",
            "login",
            "https://127.0.0.1:1",
            "--tenant",
            TENANT,
            "--operator",
            OPERATOR,
            "--key",
            locked.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("encrypted"), "{}", err(&o));

    let plain = write_key(&dir, "id_plain", &test_keys::ed25519());
    let o = chisel_in(
        &dir,
        &[
            "control",
            "login",
            "http://localhost:1",
            "--tenant",
            TENANT,
            "--operator",
            OPERATOR,
            "--key",
            plain.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("https"), "{}", err(&o));
}
