//! The management files reload live (crs-3j2z, docs/reload.md): the server's TLS material
//! (`--tls-cert`, `--tls-key`, `--tls-ca`) is re-read on change, new handshakes use it, and
//! sessions that are already up carry on.

use std::time::Duration;

use chisel_client::{Client, Config};
use chisel_test_keys::TempFile;
use tokio::time::timeout;

#[allow(dead_code)]
mod common;
use common::{LONG, Lines, capture};

/// A self-signed certificate for `localhost`: its PEM, and its key's.
fn self_signed() -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.pem(), key.serialize_pem())
}

/// A CA and a client leaf it signs: the CA's PEM, the leaf's PEM and its key's.
fn ca_and_leaf() -> (String, String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["client".into()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    (ca.pem(), leaf.pem(), leaf_key.serialize_pem())
}

fn server_with(
    cert: &TempFile,
    key: &TempFile,
    ca: Option<&TempFile>,
) -> (chisel_server::Config, Lines) {
    let (sink, lines) = capture();
    let mut config = chisel_server::Config::default();
    config.key_seed = "reload-test".into();
    config.extended = true;
    config.log = Some(sink);
    config.tls.cert = cert.path().into();
    config.tls.key = key.path().into();
    if let Some(ca) = ca {
        config.tls.ca = ca.path().into();
    }
    (config, lines)
}

/// A client that trusts only `trusted` (PEM), optionally with a client certificate.
async fn connect(
    server: &chisel_server::Server,
    trusted: &str,
    client_cert: Option<(&str, &str)>,
) -> Option<Client> {
    let trust = TempFile::new("trust.pem", trusted);
    let port = server.local_addr().unwrap().port();
    let mut config = Config::default();
    config.server = format!("https://localhost:{port}");
    config.extended = true;
    config.max_retry_count = Some(0);
    config.fingerprint = server.fingerprint().to_owned();
    config.tls.ca = trust.path().into();
    let own;
    if let Some((cert, key)) = client_cert {
        own = (
            TempFile::new("client.pem", cert),
            TempFile::new("client-key.pem", key),
        );
        config.tls.cert = own.0.path().into();
        config.tls.key = own.1.path().into();
    }
    let client = Client::new(config).unwrap();
    client.start().await.ok()?;
    match timeout(LONG, client.ready()).await {
        Ok(true) => Some(client),
        _ => {
            client.close();
            None
        }
    }
}

/// Retry `attempt` until it holds or `LONG` passes.
async fn eventually<F: std::future::Future<Output = bool>>(mut attempt: impl FnMut() -> F) {
    timeout(LONG, async {
        while !attempt().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the file was reloaded");
}

/// B-391: a new certificate and key on disk serve the next handshake; a session already up
/// carries on, and a pair that does not load changes nothing and is logged.
#[tokio::test]
async fn the_servers_certificate_and_key_reload_live() {
    let (cert_a, key_a) = self_signed();
    let (cert_b, key_b) = self_signed();
    let (cert, key) = (
        TempFile::new("cert.pem", &cert_a),
        TempFile::new("key.pem", &key_a),
    );
    let (config, lines) = server_with(&cert, &key, None);
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let first = connect(&server, &cert_a, None).await.expect("A serves A");
    assert!(connect(&server, &cert_b, None).await.is_none(), "not B yet");
    // A pair that does not load keeps A.
    std::fs::write(cert.path(), "not a certificate").unwrap();
    eventually(|| async {
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("Failed to reload the TLS"))
    })
    .await;
    assert!(connect(&server, &cert_a, None).await.is_some(), "kept A");
    // Both files change, in turn: the pair is B's once both are.
    std::fs::write(key.path(), &key_b).unwrap();
    std::fs::write(cert.path(), &cert_b).unwrap();
    eventually(|| async { connect(&server, &cert_b, None).await.is_some() }).await;
    assert!(
        connect(&server, &cert_a, None).await.is_none(),
        "no longer A"
    );
    first.close();
}

/// B-391: the client-certificate CA reloads too: the next handshake accepts what the new
/// bundle signed, and refuses what only the old one did.
#[tokio::test]
async fn the_servers_client_ca_reloads_live() {
    let (cert_s, key_s) = self_signed();
    let (ca1, leaf1, leaf1_key) = ca_and_leaf();
    let (ca2, leaf2, leaf2_key) = ca_and_leaf();
    let (cert, key, ca) = (
        TempFile::new("cert.pem", &cert_s),
        TempFile::new("key.pem", &key_s),
        TempFile::new("ca.pem", &ca1),
    );
    let (config, _) = server_with(&cert, &key, Some(&ca));
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let one = connect(&server, &cert_s, Some((&leaf1, &leaf1_key))).await;
    assert!(one.is_some(), "CA1 signed leaf 1");
    assert!(
        connect(&server, &cert_s, Some((&leaf2, &leaf2_key)))
            .await
            .is_none()
    );
    std::fs::write(ca.path(), &ca2).unwrap();
    eventually(|| async {
        connect(&server, &cert_s, Some((&leaf2, &leaf2_key)))
            .await
            .is_some()
    })
    .await;
    assert!(
        connect(&server, &cert_s, Some((&leaf1, &leaf1_key)))
            .await
            .is_none(),
        "CA2 did not sign leaf 1"
    );
    one.unwrap().close();
}

/// B-392: the client's `--tls-ca` is read again for every connection attempt: a client that
/// cannot trust the server yet connects on its retry once the file holds the right CA.
#[tokio::test]
async fn the_clients_tls_files_are_re_read_for_each_connection() {
    let (cert_s, key_s) = self_signed();
    let (cert_other, _) = self_signed();
    let (cert, key) = (
        TempFile::new("cert.pem", &cert_s),
        TempFile::new("key.pem", &key_s),
    );
    let (config, _) = server_with(&cert, &key, None);
    let server = chisel_server::Server::new(config).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let trust = TempFile::new("trust.pem", &cert_other);
    let (sink, lines) = capture();
    let mut config = Config::default();
    config.server = format!("https://localhost:{}", server.local_addr().unwrap().port());
    config.extended = true;
    config.min_retry_interval = Duration::from_millis(100);
    config.max_retry_interval = Duration::from_millis(200);
    config.fingerprint = server.fingerprint().to_owned();
    config.tls.ca = trust.path().into();
    config.log = Some(sink);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(client.extensions().is_none(), "the wrong CA is not trusted");
    std::fs::write(trust.path(), &cert_s).unwrap();
    assert!(
        timeout(LONG, client.ready()).await.unwrap(),
        "the next attempt trusts the new CA; the client said: {:?}",
        lines.lock().unwrap()
    );
    client.close();
}

/// B-392: the client's `--identity` key file is read again when it reconnects: after the file
/// holds another identity's key, a dropped session comes back as that identity.
#[tokio::test]
async fn the_clients_identity_key_is_re_read_when_it_reconnects() {
    use chisel_test_keys as test_keys;
    let (key_a, key_b) = (test_keys::ed25519(), test_keys::ed25519());
    let line = |k: &test_keys::PrivateKey| k.public_key().to_openssh().unwrap();
    let identities = |with_alice: bool| {
        let mut all = serde_json::json!({"bob": {"keys": [line(&key_b)], "remotes": ["*"]}});
        if with_alice {
            all["alice"] = serde_json::json!({"keys": [line(&key_a)], "remotes": ["*"]});
        }
        all.to_string()
    };
    let file = TempFile::new("identities.json", &identities(true));
    let (server_sink, _) = capture();
    let mut sconfig = chisel_server::Config::default();
    sconfig.key_seed = "reload-identity".into();
    sconfig.extended = true;
    sconfig.identities = file.path().into();
    sconfig.log = Some(server_sink);
    let server = chisel_server::Server::new(sconfig).unwrap();
    server.start("127.0.0.1", "0").await.unwrap();
    let key_file = TempFile::new("id_ed25519", &test_keys::openssh(&key_a));
    let (sink, lines) = capture();
    let mut config = Config::default();
    config.server = format!("http://127.0.0.1:{}", server.local_addr().unwrap().port());
    config.extended = true;
    config.identity = key_file.path().into();
    config.min_retry_interval = Duration::from_millis(100);
    config.max_retry_interval = Duration::from_millis(200);
    config.fingerprint = server.fingerprint().to_owned();
    config.log = Some(sink);
    let client = Client::new(config).unwrap();
    client.start().await.unwrap();
    assert!(timeout(LONG, client.ready()).await.unwrap());
    let said = |text: &str| lines.lock().unwrap().iter().any(|l| l.contains(text));
    assert!(said("Authenticated as identity alice"));
    // The key file now holds bob's; alice is revoked, so the server ends her session.
    std::fs::write(key_file.path(), test_keys::openssh(&key_b)).unwrap();
    std::fs::write(file.path(), identities(false)).unwrap();
    eventually(|| async { said("Authenticated as identity bob") }).await;
    client.close();
}

/// A test whose assert prints its captured log panics while holding it, which poisons the lock;
/// the log must still be readable, so that test's own failure is the one reported rather than a
/// second panic in the harness (crs-gq3r, seen in crs-gna0 and crs-smj3).
#[test]
fn a_log_poisoned_by_a_panicking_test_can_still_be_read() {
    let (_sink, lines) = capture();
    lines.lock().unwrap().push("before the panic".into());
    let held = lines.clone();
    let panicked = std::thread::spawn(move || {
        let _log = held.lock().unwrap();
        panic!("an assert that prints its log");
    })
    .join();
    assert!(panicked.is_err() && lines.is_poisoned());
    assert!(common::said(&lines, "before the panic"));
}
