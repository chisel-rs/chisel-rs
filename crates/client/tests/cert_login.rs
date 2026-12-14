//! A client signs in by its TLS certificate (decision 0006 §11.2, crs-d222): with `--tls-cert`
//! and `--tls-key` and no key it tries SSH `none` first, and a server whose identities bind the
//! certificate lets it in; with a key as well both factors are used; an unbound certificate
//! falls back to the password as before.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chisel_client::{Client, Config};
use chisel_core::identities::PeerCert;
use chisel_core::log::LogSink;
use chisel_test_keys::TempFile;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use tokio::time::timeout;

const LONG: Duration = Duration::from_secs(10);
type Lines = Arc<Mutex<Vec<String>>>;

fn capture() -> (LogSink, Lines) {
    let lines: Lines = Arc::default();
    let to = lines.clone();
    (
        LogSink::new(move |r| to.lock().unwrap().push(r.line())),
        lines,
    )
}

fn said(lines: &Lines, text: &str) -> bool {
    lines.lock().unwrap().iter().any(|l| l.contains(text))
}

/// A CA, a server certificate for `localhost`, and client certificates the CA issues.
struct Pki {
    ca: TempFile,
    issuer: Issuer<'static, KeyPair>,
    server_cert: TempFile,
    server_key: TempFile,
}

struct Leaf {
    pem: TempFile,
    key: TempFile,
    fingerprint: String,
}

impl Pki {
    fn new() -> Pki {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = p.self_signed(&key).unwrap().der().clone();
        let issuer = Issuer::new(p, key);
        let skey = KeyPair::generate().unwrap();
        let server = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&skey)
            .unwrap();
        Pki {
            ca: TempFile::new("cl-pki-ca.pem", &chisel_test_keys::cert_pem(&ca)),
            issuer,
            server_cert: TempFile::new("cl-pki-server.pem", &server.pem()),
            server_key: TempFile::new("cl-pki-server-key.pem", &skey.serialize_pem()),
        }
    }

    fn leaf(&self, dns: &str) -> Leaf {
        let mut p = CertificateParams::new(vec![dns.into()]).unwrap();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let der = p.signed_by(&key, &self.issuer).unwrap().der().clone();
        Leaf {
            fingerprint: PeerCert::from_der(&der).unwrap().fingerprint,
            pem: TempFile::new("cl-leaf.pem", &chisel_test_keys::cert_pem(&der)),
            key: TempFile::new("cl-leaf-key.pem", &key.serialize_pem()),
        }
    }
}

struct Pair {
    client: Client,
    client_log: Lines,
    _server: chisel_server::Server,
}

/// A connected extended client holding `leaf` (and `identity`, `auth`) and a server with these
/// identities and `auth`; the connection fails the test if it does not come up.
async fn connected(
    pki: &Pki,
    identities: serde_json::Value,
    leaf: &Leaf,
    identity: Option<&str>,
    auth: Option<&str>,
) -> Pair {
    let ids = TempFile::new("cl-identities.json", &identities.to_string());
    let (client_sink, client_log) = capture();
    let mut sconfig = chisel_server::Config::default();
    sconfig.key_seed = "cert-login".into();
    sconfig.extended = true;
    sconfig.identities = ids.path().into();
    sconfig.tls.cert = pki.server_cert.path().into();
    sconfig.tls.key = pki.server_key.path().into();
    sconfig.tls.ca = pki.ca.path().into();
    if let Some(auth) = auth {
        sconfig.auth = auth.into();
    }
    let server = chisel_server::Server::new(sconfig).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let mut config = Config::default();
    config.server = format!("https://localhost:{port}");
    config.extended = true;
    config.log = Some(client_sink);
    config.max_retry_count = Some(0);
    config.fingerprint = server.fingerprint().to_owned();
    config.tls.ca = pki.server_cert.path().into();
    config.tls.cert = leaf.pem.path().into();
    config.tls.key = leaf.key.path().into();
    if let Some(identity) = identity {
        config.identity = identity.into();
    }
    if let Some(auth) = auth {
        config.auth = auth.into();
    }
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.unwrap());
    Pair {
        client,
        client_log,
        _server: server,
    }
}

#[tokio::test]
async fn a_client_with_a_bound_certificate_signs_in_with_no_key_or_password() {
    let pki = Pki::new();
    let leaf = pki.leaf("alice.example.org");
    let p = connected(
        &pki,
        serde_json::json!({"alice": {"certs": [{"dns": "alice.example.org"}], "remotes": ["*"]}}),
        &leaf,
        None,
        None,
    )
    .await;
    assert!(said(
        &p.client_log,
        &format!(
            "Authenticated as identity alice (certificate {})",
            leaf.fingerprint
        )
    ));
    assert!(said(&p.client_log, "Extensions: identity/2"));
    p.client.close();
}

#[tokio::test]
async fn a_client_with_a_certificate_and_a_key_uses_both_factors() {
    let pki = Pki::new();
    let leaf = pki.leaf("alice.example.org");
    let key = chisel_test_keys::ed25519();
    let line = key.public_key().to_openssh().unwrap();
    let p = connected(
        &pki,
        serde_json::json!({"alice": {
            "keys": [line], "certs": [{"dns": "alice.example.org"}], "remotes": ["*"]}}),
        &leaf,
        Some(&chisel_test_keys::openssh(&key)),
        None,
    )
    .await;
    let key_fp = chisel_core::identities::fingerprint(key.public_key());
    assert!(said(
        &p.client_log,
        &format!(
            "Authenticated as identity alice (key {key_fp}, certificate {})",
            leaf.fingerprint
        )
    ));
    p.client.close();
}

/// A certificate no identity lists is only the outer gate: the `--auth` password still works.
#[tokio::test]
async fn an_unbound_certificate_falls_back_to_the_password() {
    let pki = Pki::new();
    let leaf = pki.leaf("mallory.example.org");
    let auth = format!("bob:{}", chisel_test_keys::password());
    let p = connected(
        &pki,
        serde_json::json!({"alice": {"certs": [{"dns": "alice.example.org"}]}}),
        &leaf,
        None,
        Some(&auth),
    )
    .await;
    assert!(!said(&p.client_log, "Authenticated as identity"));
    p.client.close();
}

/// crs-rdqf.9.5 (0015 §2): a certificate-only identity signs in on the main listener, but the
/// node's own admin listener takes only an identity with a live admin grant, and admins are
/// keys: it refuses the certificate at sign-in and audits the refusal.
#[tokio::test]
async fn a_certificate_only_login_is_refused_on_the_admin_listener() {
    let pki = Pki::new();
    let leaf = pki.leaf("alice.example.org");
    let ops = chisel_test_keys::ed25519();
    let ids = TempFile::new(
        "cl-identities.json",
        &serde_json::json!({
            "alice": {"certs": [{"dns": "alice.example.org"}], "remotes": ["*"]},
            "ops": {"keys": [ops.public_key().to_openssh().unwrap()], "admin": {"role": "reader"}},
        })
        .to_string(),
    );
    let (server_sink, server_log) = capture();
    let mut sconfig = chisel_server::Config::default();
    sconfig.key_seed = "cert-login-admin-listen".into();
    sconfig.extended = true;
    sconfig.extension_domain = "jlcodesource.github.io".into();
    sconfig.identities = ids.path().into();
    sconfig.admin = true;
    sconfig.admin_listen = "127.0.0.1:0".into();
    sconfig.log = Some(server_sink);
    sconfig.tls.cert = pki.server_cert.path().into();
    sconfig.tls.key = pki.server_key.path().into();
    sconfig.tls.ca = pki.ca.path().into();
    let server = chisel_server::Server::new(sconfig).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let main = server.local_addr().unwrap().port();
    let own = server.admin_local_addr().unwrap().port();
    for (port, signs_in) in [(main, true), (own, false)] {
        let mut config = Config::default();
        config.server = format!("https://localhost:{port}");
        config.extended = true;
        config.max_retry_count = Some(0);
        config.fingerprint = server.fingerprint().to_owned();
        config.tls.ca = pki.server_cert.path().into();
        config.tls.cert = leaf.pem.path().into();
        config.tls.key = leaf.key.path().into();
        let client = Client::new(config).unwrap();
        client.start().await.unwrap();
        assert_eq!(
            timeout(LONG, client.ready()).await.unwrap(),
            signs_in,
            "{port}"
        );
        client.close();
    }
    assert!(
        said(&server_log, "Login refused for identity \"alice\"")
            && said(&server_log, "the admin listener takes admins only"),
        "{:?}",
        server_log.lock().unwrap()
    );
    let audit =
        std::fs::read_to_string(format!("{}.admin-audit.jsonl", ids.path())).unwrap_or_default();
    let login = audit
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|e| e["op"] == "login")
        .expect("the refusal is audited");
    assert_eq!(login["identity"], "alice", "{login}");
    assert_eq!(login["listener"], "admin", "{login}");
    assert_eq!(
        login["reason"], "the session did not sign in by key",
        "{login}"
    );
    server.close();
}
