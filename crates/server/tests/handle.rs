//! The embedding API's server handle (decision 0004): `Server::new`, `start`, `wait`,
//! `shutdown`, `close`, typed errors. Mirrors Go's `server.NewServer`/`Start`/`Wait`/`Close`
//! (`server/server.go:56-196`).

use std::sync::Arc;
use std::time::Duration;

use chisel_server::{Config, Error, Server, User};
use tokio::net::TcpStream;
use tokio::time::timeout;

fn config() -> Config {
    let mut config = Config::default();
    config.key_seed = "handle-test-seed".into();
    config
}

/// Nothing accepts on `addr`. A blocking connect never yields to the runtime, so a listener
/// that a not-yet-polled task still owns is caught on every platform, not only when the
/// scheduler happens to run that task first.
fn not_listening(addr: std::net::SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err()
}

async fn started() -> Server {
    let server = Server::new(config()).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    server
}

#[test]
fn default_config_matches_the_cli_defaults() {
    let config = Config::default();
    assert_eq!(config.keepalive, Duration::from_secs(25));
    assert!(!config.reverse && !config.socks5 && !config.verbose);
    assert!(config.auth.is_empty() && config.key_file.is_empty());
}

/// Decision 0005 §7: extension mode is opt-in; the default config is plain Go chisel.
#[test]
fn extension_mode_is_off_by_default() {
    assert!(!Config::default().extended);
}

/// Decision 0005 §4: the wire-name domain must be a hostname.
#[test]
fn an_invalid_extension_domain_is_an_extension_error() {
    let mut config = config();
    config.extended = true;
    config.extension_domain = "me@jlcodesource.github.io".into();
    match Server::new(config) {
        Err(Error::Extension(m)) => assert!(m.contains("invalid extension domain"), "{m}"),
        other => panic!("{other:?}"),
    }
    let mut config = self::config();
    config.extended = true;
    config.extension_domain = "jlcodesource.github.io".into();
    assert!(Server::new(config).is_ok());
}

/// Decision 0005 §7: an extension setting without `extended` is a config error.
#[test]
fn an_extension_domain_needs_extended() {
    let mut config = config();
    config.extension_domain = "jlcodesource.github.io".into();
    match Server::new(config) {
        Err(Error::Extension(m)) => assert_eq!(m, "extension_domain requires extended"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_fingerprint_is_fixed_by_the_seed() {
    let a = Server::new(config()).unwrap();
    let b = Server::new(config()).unwrap();
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert_eq!(a.fingerprint().len(), 44, "{}", a.fingerprint());
    let mut other = config();
    other.key_seed = "another-seed".into();
    assert_ne!(Server::new(other).unwrap().fingerprint(), a.fingerprint());
}

#[test]
fn an_invalid_auth_string_is_an_auth_error_with_gos_text() {
    let mut config = config();
    config.auth = "no-colon".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Auth(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "server: invalid auth string, expected <user>:<pass>"
    );
}

#[test]
fn a_missing_authfile_is_an_authfile_error() {
    let mut config = config();
    config.auth_file = "/nonexistent/users.json".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::AuthFile(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("Failed to read auth file"),
        "{err}"
    );
}

#[test]
fn an_unreadable_key_file_is_a_key_error() {
    let mut config = config();
    config.key_file = "/nonexistent/key.pem".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Key(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("server: Failed to read key file /nonexistent/key.pem"),
        "{err}"
    );
}

/// Decision 0006 §7: an identities file is an extension setting, refused without `extended`
/// by the same check as every extension setting (decision 0005 §7).
#[test]
fn identities_without_extension_mode_is_an_extension_error() {
    let mut config = config();
    config.identities = "/nonexistent/ids.json".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
    assert_eq!(err.to_string(), "identities requires extended");
}

/// Decision 0007 §2.4: VPN mode is an extension setting.
#[test]
fn vpn_without_extension_mode_is_an_extension_error() {
    let mut config = config();
    config.vpn = true;
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
    assert_eq!(err.to_string(), "vpn requires extended");
}

/// Decision 0005 §4, 0007 §2.4: `vpn` has wire names, so it is agreed only with an
/// extension domain; `vpn` without one would never be offered, so it is a config error.
#[test]
fn vpn_without_an_extension_domain_is_an_extension_error() {
    let mut config = config();
    config.extended = true;
    config.vpn = true;
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Extension(_)), "{err:?}");
    assert_eq!(err.to_string(), "vpn requires extension_domain");
}

/// Decision 0005 §4, 0011 §2 (crs-sdgr): an explicit mappings setting without an extension
/// domain would never take effect, so each is a config error, like `vpn`.
#[test]
fn mappings_settings_without_an_extension_domain_are_extension_errors() {
    type Set = fn(&mut Config);
    let settings: [(&str, Set); 3] = [
        ("mappings_max", |c| c.mappings_max = 5),
        ("mappings_allow_privileged", |c| {
            c.mappings_allow_privileged = true
        }),
        ("mappings_audit", |c| {
            c.mappings_audit = "audit.jsonl".into()
        }),
    ];
    for (name, set) in settings {
        let mut config = config();
        config.extended = true;
        set(&mut config);
        let err = Server::new(config).unwrap_err();
        assert!(matches!(err, Error::Extension(_)), "{name}: {err:?}");
        assert_eq!(err.to_string(), format!("{name} requires extension_domain"));
    }
}

/// An identities file whose one identity does (or does not) grant `mappings`.
fn identities_file(tag: &str, mappings: bool) -> chisel_test_keys::TempFile {
    let key = chisel_test_keys::ed25519()
        .public_key()
        .to_openssh()
        .unwrap();
    let mut alice = serde_json::json!({"keys": [key]});
    if mappings {
        alice["mappings"] = serde_json::json!(
            {"max": 1, "forward": [{"to": "10.0.0.0/8", "ports": "22"}]}
        );
    }
    chisel_test_keys::TempFile::new(
        &format!("sdgr-{tag}.json"),
        &serde_json::json!({"alice": alice}).to_string(),
    )
}

/// The log lines a server built from `config` writes while loading.
fn load_lines(mut config: Config) -> Vec<String> {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = lines.clone();
    config.log = Some(chisel_core::log::LogSink::new(move |r| {
        sink.lock().unwrap().push(r.line())
    }));
    Server::new(config).unwrap();
    // The server (and its copy of the sink) is dropped, so `lines` is the only owner.
    Arc::try_unwrap(lines).unwrap().into_inner().unwrap()
}

const NO_DOMAIN_WARNING: &str = "server: identities grant mappings, but dynamic mappings are not \
offered without --extension-domain";

/// Identity-only servers stay valid (crs-sdgr), but one whose identities grant mappings and
/// has no extension domain says, at start-up, that mappings are off and which setting fixes it.
#[test]
fn identities_granting_mappings_without_a_domain_log_a_warning() {
    let file = identities_file("warn", true);
    let mut config = config();
    config.extended = true;
    config.identities = file.path().into();
    assert!(
        load_lines(config)
            .iter()
            .any(|l| l.contains(NO_DOMAIN_WARNING))
    );
}

#[test]
fn no_warning_with_a_domain_without_mappings_grants_or_with_no_mappings() {
    let granting = identities_file("quiet-grant", true);
    let plain = identities_file("quiet-plain", false);
    let cases = [
        (granting.path(), "example.org", false),
        (plain.path(), "", false),
        (granting.path(), "", true),
    ];
    for (path, domain, no_mappings) in cases {
        let mut config = config();
        config.extended = true;
        config.identities = path.into();
        config.extension_domain = domain.into();
        config.no_mappings = no_mappings;
        let lines = load_lines(config);
        assert!(
            !lines.iter().any(|l| l.contains("--extension-domain")),
            "{domain:?} {no_mappings}: {lines:?}"
        );
    }
}

#[test]
fn a_missing_identities_file_is_an_identities_error() {
    let mut config = config();
    config.extended = true;
    config.identities = "/nonexistent/ids.json".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Identities(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("Failed to read identities file: /nonexistent/ids.json"),
        "{err}"
    );
}

#[test]
fn a_backend_without_a_scheme_is_a_backend_error() {
    let mut config = config();
    config.backend = "example.com".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Backend(_)), "{err:?}");
}

#[test]
fn tls_domains_and_a_key_pair_are_exclusive() {
    let mut config = config();
    config.tls.domains = vec!["example.com".into()];
    config.tls.key = "key.pem".into();
    config.tls.cert = "cert.pem".into();
    let err = Server::new(config).unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err:?}");
    assert_eq!(err.to_string(), "cannot use key/cert and domains");
}

#[test]
fn add_user_rejects_a_bad_pattern_and_reset_users_too() {
    let server = Server::new(config()).unwrap();
    let err = server.add_user("u", "p", &["*"]).unwrap_err();
    assert!(matches!(err, Error::UserPattern { .. }), "{err:?}");
    let err = server
        .reset_users(vec![User::new("u", "p", ["("])])
        .unwrap_err();
    assert!(matches!(err, Error::UserPattern { .. }), "{err:?}");
}

#[tokio::test]
async fn start_listens_and_shutdown_ends_wait() {
    let server = started().await;
    let addr = server.local_addr().expect("bound");
    assert_ne!(addr.port(), 0);
    drop(TcpStream::connect(addr).await.unwrap());
    server.shutdown();
    timeout(Duration::from_secs(10), server.wait())
        .await
        .expect("wait returns after shutdown")
        .unwrap();
    assert!(not_listening(addr), "still listening after wait returned");
}

#[tokio::test]
async fn close_ends_wait_at_once() {
    let server = started().await;
    let addr = server.local_addr().unwrap();
    let _idle = TcpStream::connect(addr).await.unwrap();
    server.close();
    timeout(Duration::from_secs(2), server.wait())
        .await
        .expect("close does not wait for the grace period")
        .unwrap();
    assert!(not_listening(addr), "still listening after wait returned");
}

#[tokio::test]
async fn several_tasks_can_wait() {
    let server = Arc::new(started().await);
    let waiters: Vec<_> = (0..2)
        .map(|_| {
            let server = server.clone();
            tokio::spawn(async move { server.wait().await })
        })
        .collect();
    server.shutdown();
    for waiter in waiters {
        timeout(Duration::from_secs(10), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn wait_before_start_is_not_started() {
    let server = Server::new(config()).unwrap();
    assert!(server.local_addr().is_none());
    let err = server.wait().await.unwrap_err();
    assert!(matches!(err, Error::NotStarted), "{err:?}");
}

#[tokio::test]
async fn starting_twice_is_an_error() {
    let server = started().await;
    let err = server.start("127.0.0.1", "0").await.unwrap_err();
    assert!(matches!(err, Error::AlreadyStarted), "{err:?}");
}

#[tokio::test]
async fn a_port_out_of_range_is_a_listen_error_with_gos_text() {
    let server = Server::new(config()).unwrap();
    let err = server.start("127.0.0.1", "70000").await.unwrap_err();
    assert!(matches!(err, Error::Listen(_)), "{err:?}");
    assert_eq!(err.to_string(), "listen tcp: address 70000: invalid port");
}

#[tokio::test]
async fn dropping_a_running_server_closes_its_listener() {
    let server = started().await;
    let addr = server.local_addr().unwrap();
    drop(server);
    // Drop cannot wait, so the listener goes once the runtime runs the stopped task.
    let released = async {
        while !not_listening(addr) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(5), released)
        .await
        .expect("the listener outlived the dropped server");
}

// ---- client certificates bound to identities: where the trust comes from (crs-d222) --------

/// A server certificate and key as files, and an identities file with the given `certs`.
struct CertServer {
    cert: chisel_test_keys::TempFile,
    key: chisel_test_keys::TempFile,
    ca: chisel_test_keys::TempFile,
    ids: chisel_test_keys::TempFile,
}

impl CertServer {
    fn new(tag: &str, certs: serde_json::Value) -> CertServer {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        CertServer {
            cert: chisel_test_keys::TempFile::new(&format!("{tag}-cert.pem"), &cert.pem()),
            key: chisel_test_keys::TempFile::new(&format!("{tag}-key.pem"), &key.serialize_pem()),
            // Any certificate does as a CA bundle for these start-up checks.
            ca: chisel_test_keys::TempFile::new(&format!("{tag}-ca.pem"), &cert.pem()),
            ids: chisel_test_keys::TempFile::new(
                &format!("{tag}-ids.json"),
                &serde_json::json!({"alice": {"certs": certs}}).to_string(),
            ),
        }
    }

    fn config(&self) -> Config {
        let mut config = config();
        config.extended = true;
        config.identities = self.ids.path().into();
        config.tls.key = self.key.path().into();
        config.tls.cert = self.cert.path().into();
        config
    }
}

const SAN: &str = r#"[{"uri": "spiffe://example.org/alice"}]"#;
const PIN: &str = r#"[{"fingerprint": "SHA256:abc"}]"#;

fn certs(json: &str) -> serde_json::Value {
    serde_json::from_str(json).unwrap()
}

/// §11.2: SAN bindings with no CA refuse to start, naming the flag that fixes it.
#[test]
fn san_bindings_without_a_ca_refuse_to_start() {
    let s = CertServer::new("san-noca", certs(SAN));
    let err = Server::new(s.config()).unwrap_err();
    assert!(matches!(err, Error::Tls(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "identities file binds certificates by SAN but no CA is configured (--tls-ca)"
    );
    // No TLS at all is the same refusal: a SAN is never trusted unverified.
    let mut config = s.config();
    config.tls = Default::default();
    assert!(Server::new(config).is_err());
}

#[test]
fn san_bindings_start_with_a_ca() {
    let s = CertServer::new("san-ca", certs(SAN));
    let mut config = s.config();
    config.tls.ca = s.ca.path().into();
    assert!(Server::new(config).is_ok());
}

/// §11.6b: a fingerprint pin needs no CA.
#[test]
fn pinned_certificates_start_without_a_ca() {
    let s = CertServer::new("pin", certs(PIN));
    assert!(Server::new(s.config()).is_ok());
}

/// §11.6a: `--tls-client-roots system` is the opt-in; it warns on every start.
#[test]
fn system_client_roots_stand_in_for_the_ca_and_warn() {
    let s = CertServer::new("system", certs(SAN));
    let mut config = s.config();
    config.tls.client_roots = "system".into();
    let lines = load_lines(config);
    assert!(
        lines.iter().any(|l| l
            == "server: --tls-client-roots system: any certificate chaining to a public CA is \
                verified; only identities with an exact URI or DNS SAN can match"),
        "{lines:?}"
    );
}

#[test]
fn client_roots_rules() {
    let s = CertServer::new("roots-rules", certs(SAN));
    let tls_err = |mut config: Config, roots: &str| {
        config.tls.client_roots = roots.into();
        Server::new(config).unwrap_err().to_string()
    };
    assert_eq!(
        tls_err(s.config(), "bundle"),
        "--tls-client-roots must be system, not \"bundle\""
    );
    let mut with_ca = s.config();
    with_ca.tls.ca = s.ca.path().into();
    assert_eq!(
        tls_err(with_ca, "system"),
        "--tls-client-roots system cannot be combined with --tls-ca"
    );
    // No identity binds a certificate: nothing could ever match.
    let keys_only = identities_file("roots-keys", false);
    let mut config = s.config();
    config.identities = keys_only.path().into();
    assert_eq!(
        tls_err(config, "system"),
        "--tls-client-roots system: no identity in the identities file binds a certificate"
    );
}

/// Decision 0010 §4, slice G0, by symmetry with the client (0017): a server's status now and
/// as a stream of changes: idle, listening on its address, stopped.
#[tokio::test]
async fn a_server_reports_its_status_now_and_as_it_changes() {
    use chisel_server::Status;
    let server = Server::new(config()).unwrap();
    assert_eq!(server.status(), Status::Idle);
    let mut changes = server.status_changes();
    assert_eq!(
        changes.next().await,
        Some(Status::Idle),
        "the status now first"
    );
    server.start("127.0.0.1", "0").await.unwrap();
    let addr = server.local_addr().unwrap();
    assert_eq!(server.status(), Status::Listening { addr });
    assert_eq!(
        timeout(Duration::from_secs(10), changes.next())
            .await
            .unwrap(),
        Some(Status::Listening { addr })
    );
    server.close();
    server.wait().await.unwrap();
    assert_eq!(server.status(), Status::Stopped { error: None });
}

/// A server that cannot listen stops with the error `start` returns.
#[tokio::test]
async fn a_server_that_cannot_listen_stops_with_the_error() {
    use chisel_server::Status;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let server = Server::new(config()).unwrap();
    let error = server
        .start("127.0.0.1", &port)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(server.status(), Status::Stopped { error: Some(error) });
}

/// A server with no client has no sessions.
#[tokio::test]
async fn a_new_server_has_no_sessions() {
    let server = started().await;
    assert!(server.sessions().is_empty());
}
