//! Decision 0015 §14.3, credential 2: auto-join by fleet CA certificate, both sides, in
//! process. The accepting side over a real SSH session, the node side with a dial that hands
//! its certificate and request to the accepting side directly, and the joined node's admin
//! login by the CA's user certificate over a real session.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chisel_core::fleet::cert::{Certificate, credential_id};
use chisel_core::fleet::enrol::{JOINED_FILE, JoinRole, Tokens};
use chisel_core::join::JOIN_USER;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::server::GlobalRequestReply;
use serde_json::{Value, json};

use super::*;
use crate::session::tests::connect_ssh;

/// A fleet CA, made afresh: chisel never holds one, so only tests do.
fn fleet_ca() -> &'static PrivateKey {
    static KEY: std::sync::OnceLock<PrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(chisel_test_keys::ed25519)
}

/// Another CA, which no side pins.
fn other_ca() -> &'static PrivateKey {
    static KEY: std::sync::OnceLock<PrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(chisel_test_keys::ed25519)
}

fn line(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// The accepting server's host key in these tests (`connect_ssh`'s).
fn acceptor_key() -> russh::keys::PublicKey {
    chisel_core::keys::PrivateKey::from_seed(b"config-first")
        .host_key()
        .ssh_key()
        .public_key()
        .clone()
}

fn unix_now() -> u64 {
    now()
}

/// A certificate for `subject` by `ca`, of `kind`, naming `principals`, valid from a minute ago
/// for `hours`.
fn certify(
    ca: &PrivateKey,
    subject: &russh::keys::PublicKey,
    kind: CertType,
    principals: &[&str],
    serial: u64,
    hours: u64,
) -> Certificate {
    let start = unix_now() - 60;
    let mut builder = Builder::new(
        [serial as u8; 16],
        subject.key_data().clone(),
        start,
        start + hours * 3600,
    )
    .unwrap();
    builder.cert_type(kind).unwrap().serial(serial).unwrap();
    builder.key_id(format!("test-{serial}")).unwrap();
    for principal in principals {
        builder.valid_principal(*principal).unwrap();
    }
    builder.sign(ca).unwrap()
}

/// `phone`'s node certificate for `home/<node>`.
fn node_cert(node: &str, serial: u64) -> Certificate {
    certify(
        fleet_ca(),
        phone().public(),
        CertType::Host,
        &[&format!("home/{node}")],
        serial,
        24,
    )
}

/// The accepting side's own host certificate: principal `home`, for its host key.
fn acceptor_cert(ca: &PrivateKey) -> Certificate {
    certify(ca, &acceptor_key(), CertType::Host, &["home"], 1000, 24)
}

/// Settings of an accepting side that takes certificates (and tokens), with the CA, its own
/// host certificate and, if given, a KRL.
fn cert_settings(dir: &Dir, krl: Option<&[u8]>) -> AcceptSettings {
    std::fs::write(dir.path("ca.pub"), line(fleet_ca())).unwrap();
    std::fs::write(
        dir.path("host-cert.pub"),
        acceptor_cert(fleet_ca()).to_openssh().unwrap(),
    )
    .unwrap();
    if let Some(krl) = krl {
        std::fs::write(dir.path("fleet.krl"), krl).unwrap();
    }
    AcceptSettings {
        credentials: Credentials::parse(&["token,cert".to_owned()]).unwrap(),
        ca: dir.path("ca.pub"),
        host_cert: dir.path("host-cert.pub"),
        krl: krl.map(|_| dir.path("fleet.krl")).unwrap_or_default(),
        host_key: acceptor_key().to_openssh().unwrap(),
        ..settings(dir, true)
    }
}

/// An OpenSSH KRL revoking `serials` of the fleet CA.
fn krl_revoking(serials: &[u64]) -> Vec<u8> {
    let string = |b: &[u8]| {
        let mut out = (b.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(b);
        out
    };
    let mut out = b"SSHKRL\n\0".to_vec();
    out.extend(1u32.to_be_bytes());
    out.extend(1u64.to_be_bytes());
    out.extend(0u64.to_be_bytes());
    out.extend(0u64.to_be_bytes());
    out.extend(string(b""));
    out.extend(string(b""));
    let mut section = string(&fleet_ca().public_key().to_bytes().unwrap());
    section.extend(string(b""));
    section.push(0x20);
    section.extend(string(
        &serials
            .iter()
            .flat_map(|s| s.to_be_bytes())
            .collect::<Vec<_>>(),
    ));
    out.push(1);
    out.extend(string(&section));
    out
}

fn join_request(node: &str) -> Vec<u8> {
    request(node)
}

type Session = (
    russh::client::Handle<crate::session::tests::Client>,
    tokio::sync::oneshot::Sender<()>,
);

/// Signs in as the reserved user with `cert` for `phone`'s key over a real session; whether it
/// was accepted, and the session with what stops its server.
async fn cert_sign_in(accept: &Arc<Accept>, cert: &Certificate) -> (bool, Session) {
    let (mut handle, stop) = connect_ssh(fleet_options(accept)).await;
    let auth = handle
        .authenticate_openssh_cert(JOIN_USER, phone().private.clone(), cert.clone())
        .await
        .unwrap();
    (auth.success(), (handle, stop))
}

/// §14.3 credential 2 over a session: the node signs in as the reserved user with its host
/// certificate from the fleet CA, proving its key, and sends one `fleet-join@D`. It is recorded
/// with its key pinned (T-FLEET-2) and no token; the answer carries the accepting side's own
/// host certificate, by which the node checks it; the join is audited with the certificate's
/// id.
#[tokio::test]
async fn a_certificate_joins_over_a_session() {
    let dir = Dir::new("cert-session");
    let accept = Arc::new(Accept::new(cert_settings(&dir, None)).unwrap());
    let cert = node_cert("gw-b", 7);
    let (accepted, (handle, _stop)) = cert_sign_in(&accept, &cert).await;
    assert!(accepted);
    let name = format!("fleet-join@{DOMAIN}");
    let answer = match handle
        .global_request(&name, &join_request("gw-b"))
        .await
        .unwrap()
    {
        GlobalRequestReply::Success(payload) => serde_json::from_slice::<Value>(&payload).unwrap(),
        other => panic!("join refused: {other:?}"),
    };
    assert_eq!(answer["state"], "joined");
    assert_eq!(answer["node"], "gw-b");
    // The certificate on disk, not a fresh one: a rebuilt certificate's window starts at the
    // second it is built.
    let host_cert = std::fs::read_to_string(dir.path("host-cert.pub")).unwrap();
    assert_eq!(answer["cert"], host_cert.trim());
    let nodes = Tokens::new(dir.path("tokens.json")).nodes().unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].key, phone().fingerprint);
    assert_eq!(nodes[0].token, credential_id(&cert));

    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    let joined = entries.iter().find(|e| e["result"] == "ok").unwrap();
    assert_eq!(joined["credential"], "cert");
    assert_eq!(joined["certificate"], credential_id(&cert));
    assert_eq!(joined["node"], "gw-b");
    assert_eq!(joined["key"], phone().fingerprint);
}

/// A request for another node than the certificate names, or with another key than the one
/// that signed in, is refused; the peer is told only that it was refused, and the reason goes
/// to the audit.
#[tokio::test]
async fn a_certificate_joins_only_as_what_it_names() {
    let dir = Dir::new("cert-names");
    let accept = Arc::new(Accept::new(cert_settings(&dir, None)).unwrap());
    let join = accept
        .certificate_sign_in(&node_cert("gw-b", 7), PEER)
        .unwrap();
    let other_node = accept
        .redeem_certificate(&join, &join_request("gw-c"), PEER)
        .unwrap_err();
    let other_key = json!({"fleet": "home", "node": "gw-b", "key": &alice().line});
    let other_key = accept
        .redeem_certificate(&join, other_key.to_string().as_bytes(), PEER)
        .unwrap_err();
    for told in [&other_node, &other_key] {
        assert_eq!(told, "the enrolment was refused");
    }
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    let refused: Vec<_> = entries
        .iter()
        .filter(|e| e["result"] == "refused")
        .collect();
    assert_eq!(refused.len(), 2, "{entries:?}");
    assert!(refused.iter().all(|e| e["credential"] == "cert"));
    assert_eq!(refused[0]["code"], "mismatch");
    assert_eq!(refused[1]["code"], "key");
    assert!(
        Tokens::new(dir.path("tokens.json"))
            .nodes()
            .unwrap()
            .is_empty()
    );
}

/// Every certificate check, at sign-in, refused and audited, never with a fallback: another
/// CA, a user certificate, a fleet the accepting side does not serve, an expired one, and the
/// credential type not accepted.
#[tokio::test]
async fn certificates_are_refused_at_sign_in_and_audited() {
    let dir = Dir::new("cert-refused");
    let accept = Accept::new(cert_settings(&dir, None)).unwrap();
    let start = unix_now() - 7200;
    let mut expired = Builder::new(
        [9u8; 16],
        phone().public().key_data().clone(),
        start,
        start + 3600,
    )
    .unwrap();
    expired.cert_type(CertType::Host).unwrap();
    expired.valid_principal("home/gw-b").unwrap();
    let cases = [
        (
            "ca",
            certify(
                other_ca(),
                phone().public(),
                CertType::Host,
                &["home/gw-b"],
                7,
                24,
            ),
        ),
        (
            "certificate",
            certify(
                fleet_ca(),
                phone().public(),
                CertType::User,
                &["home/gw-b"],
                7,
                24,
            ),
        ),
        (
            "certificate",
            certify(
                fleet_ca(),
                phone().public(),
                CertType::Host,
                &["work/gw-b"],
                7,
                24,
            ),
        ),
        ("certificate", expired.sign(fleet_ca()).unwrap()),
    ];
    for (i, (code, cert)) in cases.iter().enumerate() {
        let peer = format!("198.51.100.{}:1", i + 1);
        assert!(accept.certificate_sign_in(cert, &peer).is_none(), "{code}");
        let entries = audit(&dir.path("fleet-join-audit.jsonl"));
        let last = entries.last().unwrap();
        assert_eq!(last["result"], "refused", "{last}");
        assert_eq!(last["credential"], "cert", "{last}");
        assert_eq!(last["code"], *code, "{last}");
    }

    let tokens_only = Accept::new(AcceptSettings {
        credentials: Credentials::default(),
        ..cert_settings(&dir, None)
    })
    .unwrap();
    assert!(
        tokens_only
            .certificate_sign_in(&node_cert("gw-b", 7), PEER)
            .is_none()
    );
    let entries = audit(&dir.path("fleet-join-audit.jsonl"));
    assert_eq!(entries.last().unwrap()["code"], "credentials");
}

/// The KRL: an entry refuses the certificate; the file is read at every attempt, so a change
/// is live; and one that cannot be read or does not parse refuses every certificate join (and
/// says so in the audit) rather than being ignored.
#[tokio::test]
async fn the_krl_refuses_is_live_and_fails_closed() {
    let dir = Dir::new("cert-krl");
    let accept = Arc::new(Accept::new(cert_settings(&dir, Some(&krl_revoking(&[9])))).unwrap());
    assert!(
        accept
            .certificate_sign_in(&node_cert("gw-b", 7), PEER)
            .is_some()
    );
    let peer = "198.51.100.20:1";
    assert!(
        accept
            .certificate_sign_in(&node_cert("gw-c", 9), peer)
            .is_none()
    );
    let last = audit(&dir.path("fleet-join-audit.jsonl")).pop().unwrap();
    assert_eq!(last["code"], "revoked", "{last}");

    std::fs::write(dir.path("fleet.krl"), krl_revoking(&[7, 9])).unwrap();
    let peer = "198.51.100.21:1";
    assert!(
        accept
            .certificate_sign_in(&node_cert("gw-b", 7), peer)
            .is_none()
    );

    for damage in [&b"SSHKRL\n\0 broken"[..], b""] {
        std::fs::write(dir.path("fleet.krl"), damage).unwrap();
        let peer = "198.51.100.22:1";
        assert!(
            accept
                .certificate_sign_in(&node_cert("gw-d", 11), peer)
                .is_none()
        );
        let last = audit(&dir.path("fleet-join-audit.jsonl")).pop().unwrap();
        assert_eq!(last["code"], "krl", "{last}");
    }
    std::fs::remove_file(dir.path("fleet.krl")).unwrap();
    assert!(
        accept
            .certificate_sign_in(&node_cert("gw-d", 11), "198.51.100.23:1")
            .is_none(),
        "a KRL that went missing is not an empty one"
    );
}

/// Rate limiting, `--fleet-max-nodes` (the node's own record excluded) and
/// `--fleet-join-confirm` bound certificate joins exactly as they bound token joins.
#[tokio::test]
async fn certificate_joins_have_the_token_joins_bounds() {
    let dir = Dir::new("cert-bounds");
    let accept = Accept::new(AcceptSettings {
        max_nodes: Some(1),
        confirm: true,
        ..cert_settings(&dir, None)
    })
    .unwrap();
    let a = accept
        .certificate_sign_in(&node_cert("gw-a", 1), PEER)
        .unwrap();
    let answer: Value = serde_json::from_slice(
        &accept
            .redeem_certificate(&a, &join_request("gw-a"), PEER)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer["state"], "pending");
    let again = accept
        .redeem_certificate(&a, &join_request("gw-a"), PEER)
        .unwrap();
    assert!(!again.is_empty(), "a re-join takes no extra slot");
    let b = accept
        .certificate_sign_in(&node_cert("gw-b", 2), "198.51.100.30:1")
        .unwrap();
    assert!(
        accept
            .redeem_certificate(&b, &join_request("gw-b"), "198.51.100.30:1")
            .is_err()
    );
    let last = audit(&dir.path("fleet-join-audit.jsonl")).pop().unwrap();
    assert_eq!(last["code"], "max-nodes");

    let accept = Accept::new(cert_settings(&dir, None)).unwrap();
    let peer = "203.0.113.1:1";
    for _ in 0..ATTEMPTS_PER_MINUTE {
        accept.certificate_sign_in(&node_cert("gw-c", 3), peer);
    }
    assert!(
        accept
            .certificate_sign_in(&node_cert("gw-c", 3), peer)
            .is_none()
    );
    let last = audit(&dir.path("fleet-join-audit.jsonl")).pop().unwrap();
    assert_eq!(last["code"], "rate-limited");
}

/// A node with the fleet CA as its anchor, its certificate for `home/gw-b`, and the accepting
/// node's URL.
fn ca_node(tag: &str, limits: &Value) -> Node {
    ca_node_with(tag, limits, None)
}

/// [`ca_node`], with the node's own `--fleet-krl` at `krl` in its directory, if given.
fn ca_node_with(tag: &str, limits: &Value, krl: Option<&str>) -> Node {
    let node = node_with(tag, alice(), limits, krl);
    std::fs::write(
        node.dir.path("anchor.pub"),
        format!("cert-authority {}", line(fleet_ca())),
    )
    .unwrap();
    std::fs::write(
        node.dir.path("node-cert.pub"),
        node_cert("gw-b", 7).to_openssh().unwrap(),
    )
    .unwrap();
    node
}

impl Node {
    fn cert_join(&self) -> NodeJoin {
        NodeJoin {
            cert: self.dir.path("node-cert.pub"),
            url: "https://admin.example.com".into(),
            domain: DOMAIN.into(),
            ..self.join()
        }
    }
}

/// Enrol `node` by its certificate, the dial handing it to `accept` from [`PEER`] and saying
/// the accepting side's host key is `seen`; whether the dial was made.
async fn enrol_cert(
    node: &Node,
    accept: &Accept,
    seen: &russh::keys::PublicKey,
) -> (Result<Joined, String>, bool) {
    let dialled = AtomicBool::new(false);
    let seen = chisel_core::identities::fingerprint(seen);
    let result = node
        .cert_join()
        .enrol_by_certificate(|dial: Dial| {
            dialled.store(true, Ordering::Release);
            assert!(
                dial.secret().is_empty(),
                "a certificate join sends no secret"
            );
            assert_eq!(dial.url, "https://admin.example.com");
            let cert = Certificate::from_openssh(dial.certificate.as_deref().unwrap()).unwrap();
            let out = match accept.certificate_sign_in(&cert, PEER) {
                Some(join) => accept
                    .redeem_certificate(&join, &dial.payload, PEER)
                    .map(|reply| (reply, seen.clone())),
                None => Err("refused at sign-in".into()),
            };
            async move { out }
        })
        .await;
    (result, dialled.load(Ordering::Acquire))
}

/// §14.4 and §14.6 with a CA anchor: the node checks its own certificate, joins, checks the
/// accepting side's host certificate against the CA and the key it reached, and writes a grant
/// for the CA's admin principal within its own limits, with no signers. The join is audited on
/// the node; a restart keeps the grant without dialling.
#[tokio::test]
async fn a_certificate_enrols_the_node_within_its_limits() {
    let admin = Dir::new("cert-admin-ok");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-ok", &json!({}));
    let (joined, dialled) = enrol_cert(&node, &accept, &acceptor_key()).await;
    let joined = joined.unwrap();
    assert!(dialled);
    assert!(joined.ca);
    assert_eq!(joined.node, "gw-b");
    assert_eq!(joined.role, JoinRole::Reader);
    node.ids.reload().unwrap();
    let grant = node.ids.get("fleet-home").unwrap().admin.unwrap();
    assert_eq!(grant.role.as_deref(), Some("reader"));
    assert!(grant.signers.is_empty(), "{:?}", grant.signers);
    let entry = node
        .audit()
        .into_iter()
        .find(|e| e["op"] == "join")
        .unwrap();
    assert_eq!(entry["result"], "ok");
    assert_eq!(entry["credential"], "cert");
    assert_eq!(entry["certificate"], credential_id(&node_cert("gw-b", 7)));
    assert_eq!(
        entry["anchor"],
        chisel_core::identities::fingerprint(fleet_ca().public_key())
    );

    let (again, dialled) = enrol_cert(&node, &accept, &acceptor_key()).await;
    assert_eq!(again.unwrap(), joined);
    assert!(!dialled, "a joined node does not enrol again");
}

/// The node never joins an admin side it cannot verify: an accepting side whose host
/// certificate is from another CA, or that is not the key the node reached, gives no grant, and
/// the node audits why.
#[tokio::test]
async fn the_node_refuses_an_accepting_side_it_cannot_verify() {
    let admin = Dir::new("cert-admin-impostor");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-impostor", &json!({}));
    let (refused, dialled) = enrol_cert(&node, &accept, alice().public()).await;
    assert!(dialled);
    assert!(refused.unwrap_err().contains("host certificate"));
    assert!(!std::path::Path::new(&node.joined_file()).exists());

    std::fs::write(
        admin.path("host-cert.pub"),
        acceptor_cert(other_ca()).to_openssh().unwrap(),
    )
    .unwrap();
    let (refused, _) = enrol_cert(&node, &accept, &acceptor_key()).await;
    assert!(refused.is_err());
    assert!(!std::path::Path::new(&node.joined_file()).exists());
    let entry = node
        .audit()
        .into_iter()
        .rev()
        .find(|e| e["op"] == "join")
        .unwrap();
    assert_eq!(entry["result"], "refused");
    assert_eq!(entry["credential"], "cert");
}

/// The node refuses a node certificate offered as the accepting side's host certificate: one
/// from the fleet CA, for the key the node reached, but naming `<fleet>/<node>` rather than
/// `<fleet>`, so one node cannot stand in for the accepting side.
#[tokio::test]
async fn the_node_refuses_a_node_certificate_as_the_accepting_side() {
    let node = ca_node("cert-node-as-hub", &json!({}));
    let posing = certify(
        fleet_ca(),
        &acceptor_key(),
        CertType::Host,
        &["home/hub"],
        77,
        24,
    );
    let reached = chisel_core::identities::fingerprint(&acceptor_key());
    let answer = json!({
        "fleet": "home",
        "node": "gw-b",
        "state": "joined",
        "cert": posing.to_openssh().unwrap(),
    });
    let refused = node
        .cert_join()
        .enrol_by_certificate(|_: Dial| async move {
            Ok((serde_json::to_vec(&answer).unwrap(), reached))
        })
        .await
        .unwrap_err();
    assert!(refused.contains("host certificate"), "{refused}");
    assert!(!std::path::Path::new(&node.joined_file()).exists());
}

/// The node checks its own certificate before it sends anything: one from another CA, for
/// another fleet, or not for its own host key is refused without a dial. A token anchor takes
/// no certificate, and a CA anchor no token.
#[tokio::test]
async fn the_node_checks_its_own_certificate_before_dialling() {
    let admin = Dir::new("cert-admin-own");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-own", &json!({}));
    for cert in [
        certify(
            other_ca(),
            phone().public(),
            CertType::Host,
            &["home/gw-b"],
            7,
            24,
        ),
        certify(
            fleet_ca(),
            phone().public(),
            CertType::Host,
            &["work/gw-b"],
            7,
            24,
        ),
        certify(
            fleet_ca(),
            alice().public(),
            CertType::Host,
            &["home/gw-b"],
            7,
            24,
        ),
    ] {
        std::fs::write(node.dir.path("node-cert.pub"), cert.to_openssh().unwrap()).unwrap();
        let (refused, dialled) = enrol_cert(&node, &accept, &acceptor_key()).await;
        assert!(refused.is_err());
        assert!(!dialled);
    }
    std::fs::write(node.dir.path("anchor.pub"), &alice().line).unwrap();
    let (refused, dialled) = enrol_cert(&node, &accept, &acceptor_key()).await;
    assert!(refused.unwrap_err().contains("fleet CA"));
    assert!(!dialled);
}

/// The admin signs in to a joined node by a user certificate from the CA, for the principal
/// `<fleet>`; the CA key itself never signs in as a plain key, a host certificate never logs
/// in, and another CA's certificate is refused.
#[tokio::test]
async fn the_admin_logs_in_to_a_joined_node_by_certificate_only() {
    let admin = Dir::new("cert-admin-login");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-login", &json!({}));
    enrol_cert(&node, &accept, &acceptor_key()).await.0.unwrap();
    node.ids.reload().unwrap();
    let login = certify(
        fleet_ca(),
        alice().public(),
        CertType::User,
        &["home"],
        50,
        1,
    );
    let principal = node.ids.certificate_login(&login).unwrap();
    assert_eq!(principal.name, "fleet-home");
    assert!(node.hub.grant(Some(&principal)).is_ok());

    for bad in [
        certify(
            other_ca(),
            alice().public(),
            CertType::User,
            &["home"],
            50,
            1,
        ),
        certify(
            fleet_ca(),
            alice().public(),
            CertType::Host,
            &["home"],
            50,
            1,
        ),
        certify(
            fleet_ca(),
            alice().public(),
            CertType::User,
            &["home/gw-b"],
            50,
            1,
        ),
    ] {
        assert!(node.ids.certificate_login(&bad).is_err());
    }

    let options = crate::session::Options {
        identities: Some(node.ids.clone()),
        extensions: Some(chisel_core::extensions::Negotiation {
            capabilities: vec![
                chisel_core::identities::CAPABILITY,
                chisel_core::admin::CAPABILITY,
            ],
            domain: Some(DOMAIN.into()),
        }),
        admin: Some(node.hub.clone()),
        ..crate::session::Options::default()
    };
    let (mut handle, _stop) = connect_ssh(options.clone()).await;
    let auth = handle
        .authenticate_openssh_cert("", alice().private.clone(), login.clone())
        .await
        .unwrap();
    assert!(auth.success(), "the CA's user certificate logs in");

    let ca_key = Arc::new(fleet_ca().clone());
    let (mut handle, _stop) = connect_ssh(options).await;
    let auth = handle
        .authenticate_publickey("", russh::keys::PrivateKeyWithHashAlg::new(ca_key, None))
        .await
        .unwrap();
    assert!(!auth.success(), "the CA key is no login key");
}

/// §14.6, §17: a leaked admin user certificate is revoked on the node itself by its own
/// `--fleet-krl`, read at every login, so a change is live; a KRL that cannot be read (damaged
/// or gone) refuses every certificate login (fail closed); a refusal is audited on the node,
/// with the certificate's id and the reason, and the peer is told nothing more.
#[tokio::test]
async fn the_node_krl_refuses_admin_certificates_and_fails_closed() {
    let admin = Dir::new("cert-admin-krl");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node_with("cert-login-krl", &json!({}), Some("fleet.krl"));
    std::fs::write(node.dir.path("fleet.krl"), krl_revoking(&[60])).unwrap();
    enrol_cert(&node, &accept, &acceptor_key()).await.0.unwrap();
    node.ids.reload().unwrap();
    let login = |serial| {
        certify(
            fleet_ca(),
            alice().public(),
            CertType::User,
            &["home"],
            serial,
            1,
        )
    };
    assert!(node.ids.certificate_login(&login(50)).is_ok());
    let revoked = node.ids.certificate_login(&login(60)).unwrap_err();
    assert!(revoked.contains("revoked"), "{revoked}");

    std::fs::write(node.dir.path("fleet.krl"), krl_revoking(&[50, 60])).unwrap();
    assert!(node.ids.certificate_login(&login(50)).is_err(), "live");

    for damage in [&b"SSHKRL\n\0 broken"[..], b""] {
        std::fs::write(node.dir.path("fleet.krl"), damage).unwrap();
        let why = node.ids.certificate_login(&login(70)).unwrap_err();
        assert!(why.contains("KRL"), "{why}");
    }
    std::fs::remove_file(node.dir.path("fleet.krl")).unwrap();
    assert!(
        node.ids.certificate_login(&login(70)).is_err(),
        "a KRL that went missing is not an empty one"
    );

    std::fs::write(node.dir.path("fleet.krl"), krl_revoking(&[60])).unwrap();
    let options = crate::session::Options {
        identities: Some(node.ids.clone()),
        extensions: Some(chisel_core::extensions::Negotiation {
            capabilities: vec![
                chisel_core::identities::CAPABILITY,
                chisel_core::admin::CAPABILITY,
            ],
            domain: Some(DOMAIN.into()),
        }),
        admin: Some(node.hub.clone()),
        ..crate::session::Options::default()
    };
    let (mut handle, _stop) = connect_ssh(options).await;
    let auth = handle
        .authenticate_openssh_cert("", alice().private.clone(), login(60))
        .await
        .unwrap();
    assert!(!auth.success(), "a revoked certificate does not log in");
    let entry = audit(&node.dir.path("admin-audit.jsonl"))
        .into_iter()
        .rfind(|e| e["op"] == "login")
        .expect("the refused login is audited");
    assert_eq!(entry["result"], "denied", "{entry}");
    assert_eq!(entry["credential"], "cert", "{entry}");
    assert_eq!(entry["certificate"], credential_id(&login(60)), "{entry}");
    assert!(
        entry["reason"].as_str().unwrap().contains("revoked"),
        "{entry}"
    );
}

/// §14.6, the fleet CA key stolen: it mints a node certificate and an admin certificate, and
/// gets no more than the node's own settings give a join (`join_role`, `join_max_days`, the §7
/// scopes), never owner, and no bundle signature: a bundle the CA key signs is refused.
#[tokio::test]
async fn a_stolen_fleet_ca_is_bounded_by_the_node() {
    let admin = Dir::new("cert-admin-stolen");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node(
        "cert-stolen",
        &json!({"join_role": "operator", "join_max_days": 2, "scopes": ["policy"]}),
    );
    enrol_cert(&node, &accept, &acceptor_key()).await.0.unwrap();
    node.ids.reload().unwrap();
    let login = certify(
        fleet_ca(),
        alice().public(),
        CertType::User,
        &["home"],
        51,
        1,
    );
    let principal = node.ids.certificate_login(&login).unwrap();
    let grant = node.hub.grant(Some(&principal)).unwrap();
    assert_eq!(grant.role.as_deref(), Some("operator"));
    assert_eq!(grant.scopes, ["policy"]);
    assert!(grant.signers.is_empty());
    let two_days = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(2 * 24 + 1);
    assert!(grant.not_after.unwrap() < two_days);

    // The CA key signs a bundle for this node: it is no signer.
    use chisel_core::fleet::bundle::{Body, Bundle};
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).unwrap();
    let mut bundle = Bundle::new(Body {
        fleet: "home".into(),
        target: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
        seq: 1,
        prev: None,
        issued: now - jiff::SignedDuration::from_mins(1),
        not_after: now + jiff::SignedDuration::from_mins(15),
        config: json!({"policy": {}}).as_object().unwrap().clone(),
        overrides: None,
    });
    bundle.sign(fleet_ca(), DOMAIN).unwrap();
    let document = String::from_utf8(bundle.to_json().unwrap()).unwrap();
    let options = crate::session::Options {
        identities: Some(node.ids.clone()),
        extensions: Some(chisel_core::extensions::Negotiation {
            capabilities: vec![
                chisel_core::identities::CAPABILITY,
                chisel_core::admin::CAPABILITY,
            ],
            domain: Some(DOMAIN.into()),
        }),
        admin: Some(node.hub.clone()),
        ..crate::session::Options::default()
    };
    let (mut handle, _stop) = connect_ssh(options).await;
    assert!(
        handle
            .authenticate_openssh_cert("", alice().private.clone(), login)
            .await
            .unwrap()
            .success()
    );
    let reply = admin_call(&handle, json!({"id": 1, "op": "apply", "bundle": document})).await;
    let text = reply["error"]["Text"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(text.contains("not a listed signer"), "{reply}");
}

/// A certificate admin session does not outlive its certificate: once it is past
/// `valid_before`, its open `admin@D` channel ends and a new one is refused, whatever the
/// joined grant's own end.
#[tokio::test]
async fn a_certificate_admin_session_ends_with_its_certificate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let admin = Dir::new("cert-admin-ends");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-ends", &json!({}));
    enrol_cert(&node, &accept, &acceptor_key()).await.0.unwrap();
    node.ids.reload().unwrap();
    let start = unix_now() - 60;
    let end = unix_now() + 3;
    let mut builder =
        Builder::new([5u8; 16], alice().public().key_data().clone(), start, end).unwrap();
    builder
        .cert_type(CertType::User)
        .unwrap()
        .serial(55)
        .unwrap();
    builder.key_id("short").unwrap();
    builder.valid_principal("home").unwrap();
    let login = builder.sign(fleet_ca()).unwrap();
    let options = crate::session::Options {
        identities: Some(node.ids.clone()),
        extensions: Some(chisel_core::extensions::Negotiation {
            capabilities: vec![
                chisel_core::identities::CAPABILITY,
                chisel_core::admin::CAPABILITY,
            ],
            domain: Some(DOMAIN.into()),
        }),
        admin: Some(node.hub.clone()),
        ..crate::session::Options::default()
    };
    let (mut handle, _stop) = connect_ssh(options).await;
    let auth = handle
        .authenticate_openssh_cert("", alice().private.clone(), login)
        .await
        .unwrap();
    assert!(auth.success());
    let offer = br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"admin":[1]}}}"#;
    assert!(matches!(
        handle.global_request("config", offer).await.unwrap(),
        GlobalRequestReply::Success(_)
    ));
    let channel = handle
        .channel_open_custom(&format!("admin@{DOMAIN}"), &[])
        .await
        .unwrap();
    let mut stream = channel.into_stream();
    let ask = |id: u32| serde_json::to_vec(&json!({"id": id, "op": "describe"})).unwrap();
    let body = ask(1);
    stream.write_u32(body.len() as u32).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();
    let len = stream.read_u32().await.unwrap();
    let mut reply = vec![0; len as usize];
    stream.read_exact(&mut reply).await.unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert!(reply.get("error").is_none(), "{reply}");

    tokio::time::sleep(std::time::Duration::from_secs(end + 1 - unix_now())).await;
    let body = ask(2);
    let _ = stream.write_u32(body.len() as u32).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
    let answered = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_u32())
        .await
        .expect("the channel ends rather than hangs");
    assert!(answered.is_err(), "no answer after the certificate's end");
    assert!(
        handle
            .channel_open_custom(&format!("admin@{DOMAIN}"), &[])
            .await
            .is_err(),
        "no new admin channel after the certificate's end"
    );
}

/// Sends `config` offering `identity` and `admin`, then one request on an `admin@D` channel.
async fn admin_call(
    handle: &russh::client::Handle<crate::session::tests::Client>,
    request: Value,
) -> Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let offer = br#"{"Version":"v","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"admin":[1]}}}"#;
    match handle.global_request("config", offer).await.unwrap() {
        GlobalRequestReply::Success(_) => {}
        other => panic!("config refused: {other:?}"),
    }
    let channel = handle
        .channel_open_custom(&format!("admin@{DOMAIN}"), &[])
        .await
        .unwrap();
    let mut stream = channel.into_stream();
    let body = serde_json::to_vec(&request).unwrap();
    stream.write_u32(body.len() as u32).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();
    let len = stream.read_u32().await.unwrap();
    let mut reply = vec![0; len as usize];
    stream.read_exact(&mut reply).await.unwrap();
    serde_json::from_slice(&reply).unwrap()
}

/// The joined grant of a CA anchor is not loaded under a key anchor of the same key, nor the
/// other way round: the file says which anchor it is for.
#[tokio::test]
async fn a_ca_grant_loads_only_under_a_ca_anchor() {
    let admin = Dir::new("cert-admin-kind");
    let accept = Accept::new(cert_settings(&admin, None)).unwrap();
    let node = ca_node("cert-kind", &json!({}));
    enrol_cert(&node, &accept, &acceptor_key()).await.0.unwrap();
    node.ids.reload().unwrap();
    assert!(node.ids.get("fleet-home").is_some());
    std::fs::write(node.dir.path("anchor.pub"), line(fleet_ca())).unwrap();
    node.ids.reload().unwrap();
    assert!(node.ids.get("fleet-home").is_none());
    assert!(std::path::Path::new(&format!("{}/{JOINED_FILE}", node.dir.path("fleet.d"))).exists());
}
