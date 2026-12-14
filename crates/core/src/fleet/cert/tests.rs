//! Decision 0015 §14.3, credential 2: a node certificate from the fleet CA, checked exactly.

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKey};

use super::*;

/// 2026-12-15 12:00 UTC: inside the fixture certificates' window.
const NOW: u64 = 1_797_336_000;
const DAY: u64 = 24 * 60 * 60;

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn ca() -> PrivateKey {
    key(40)
}

/// A certificate for `subject`, signed by `ca`, of `kind`, naming `principals`, valid from
/// `after` to `before`, with `critical` options.
fn certificate(
    ca: &PrivateKey,
    subject: &PublicKey,
    kind: CertType,
    principals: &[&str],
    (after, before): (u64, u64),
    critical: &[(&str, &str)],
) -> Certificate {
    let mut builder = Builder::new([7u8; 16], subject.key_data().clone(), after, before).unwrap();
    builder.cert_type(kind).unwrap().serial(7).unwrap();
    builder.key_id("gw-b-2026").unwrap();
    for principal in principals {
        builder.valid_principal(*principal).unwrap();
    }
    if principals.is_empty() {
        builder.all_principals_valid().unwrap();
    }
    for (name, value) in critical {
        builder.critical_option(*name, *value).unwrap();
    }
    builder.sign(ca).unwrap()
}

fn node_certificate(principals: &[&str]) -> Certificate {
    certificate(
        &ca(),
        key(1).public_key(),
        CertType::Host,
        principals,
        (NOW - DAY, NOW + 6 * DAY),
        &[],
    )
}

/// A node certificate signed by the pinned CA, of the host type, naming the node's principal
/// and in its window, is accepted.
#[test]
fn a_node_certificate_from_the_pinned_ca_is_accepted() {
    let cert = node_certificate(&["home/gw-b"]);
    let ca = ca().public_key().clone();
    assert_eq!(check(&cert, &ca, CertType::Host, "home/gw-b", NOW), Ok(()));
    assert_eq!(node_principal("home", "gw-b"), "home/gw-b");
    assert_eq!(
        node_of(&cert, "home"),
        Ok(("home".to_owned(), "gw-b".to_owned()))
    );
}

/// Only the pinned CA: a certificate from another CA is refused, whatever else it says, and
/// there is no fallback.
#[test]
fn another_ca_is_refused() {
    let cert = certificate(
        &key(41),
        key(1).public_key(),
        CertType::Host,
        &["home/gw-b"],
        (NOW - DAY, NOW + DAY),
        &[],
    );
    let err = check(&cert, ca().public_key(), CertType::Host, "home/gw-b", NOW).unwrap_err();
    assert!(err.contains("fleet CA"), "{err}");
}

/// The principal is matched exactly: another node's, a prefix, a wider one or none at all
/// (which OpenSSH reads as any principal) are refused.
#[test]
fn the_principal_is_matched_exactly() {
    let ca = ca().public_key().clone();
    for principals in [
        &["home/gw-c"][..],
        &["home/gw-"],
        &["home/gw-b2"],
        &["home"],
        &["HOME/gw-b"],
        &[],
    ] {
        let cert = node_certificate(principals);
        let err = check(&cert, &ca, CertType::Host, "home/gw-b", NOW).unwrap_err();
        assert!(err.contains("principal"), "{principals:?}: {err}");
    }
    // One more principal beside the right one is the CA's to give.
    let cert = node_certificate(&["home/gw-b", "home/gw-b.alias"]);
    assert!(check(&cert, &ca, CertType::Host, "home/gw-b", NOW).is_ok());
}

/// The node's name comes from its one `<fleet>/<node>` principal for its own fleet, in the
/// safe name charset: two for the fleet, none, or a name outside the rule are refused.
#[test]
fn the_node_name_is_its_one_principal_for_the_fleet() {
    for principals in [
        &["home/gw-a", "home/gw-b"][..],
        &["work/gw-b"],
        &["home/GW B"],
        &["home/gw-b/x"],
        &["home/"],
        &[],
    ] {
        let cert = node_certificate(principals);
        let err = node_of(&cert, "home").unwrap_err();
        assert!(err.contains("principal"), "{principals:?}: {err}");
    }
    let cert = node_certificate(&["work/gw-x", "home/gw-b"]);
    assert_eq!(node_of(&cert, "home").unwrap().1, "gw-b");
}

/// The certificate type is its key usage: a user certificate (the admin's login) never enrols
/// a node, and a host certificate never logs in as the admin.
#[test]
fn the_certificate_type_is_checked() {
    let pinned = ca().public_key().clone();
    let user = certificate(
        &ca(),
        key(1).public_key(),
        CertType::User,
        &["home/gw-b"],
        (NOW - DAY, NOW + DAY),
        &[],
    );
    let err = check(&user, &pinned, CertType::Host, "home/gw-b", NOW).unwrap_err();
    assert!(err.contains("host certificate"), "{err}");
    let host = node_certificate(&["home"]);
    let err = check(&host, &pinned, CertType::User, "home", NOW).unwrap_err();
    assert!(err.contains("user certificate"), "{err}");
}

/// The validity window, with [`CLOCK_SKEW`] at most for a certificate not valid yet, none for
/// one that has ended, and a window no longer than [`MAX_VALIDITY`].
#[test]
fn the_validity_window_is_checked_with_a_small_skew() {
    let pinned = ca().public_key().clone();
    let window = |after, before| {
        certificate(
            &ca(),
            key(1).public_key(),
            CertType::Host,
            &["home/gw-b"],
            (after, before),
            &[],
        )
    };
    let check_at = |cert: &Certificate, now| check(cert, &pinned, CertType::Host, "home/gw-b", now);
    let ended = window(NOW - 2 * DAY, NOW);
    assert!(check_at(&ended, NOW).unwrap_err().contains("expired"));
    assert!(check_at(&ended, NOW - 1).is_ok());
    let early = window(NOW + CLOCK_SKEW, NOW + DAY);
    assert!(check_at(&early, NOW).is_ok(), "within the skew");
    let too_early = window(NOW + CLOCK_SKEW + 1, NOW + DAY);
    assert!(
        check_at(&too_early, NOW)
            .unwrap_err()
            .contains("not valid yet")
    );
    let long = window(NOW - DAY, NOW - DAY + MAX_VALIDITY + 1);
    assert!(check_at(&long, NOW).unwrap_err().contains("days"));
    let forever = window(0, u64::MAX);
    assert!(check_at(&forever, NOW).unwrap_err().contains("days"));
}

/// A critical option this side does not act on (OpenSSH's `force-command`, `source-address`
/// or any other) refuses the certificate rather than being ignored.
#[test]
fn a_critical_option_refuses_the_certificate() {
    let cert = certificate(
        &ca(),
        key(1).public_key(),
        CertType::Host,
        &["home/gw-b"],
        (NOW - DAY, NOW + DAY),
        &[("source-address", "10.0.0.0/8")],
    );
    let err = check(&cert, ca().public_key(), CertType::Host, "home/gw-b", NOW).unwrap_err();
    assert!(err.contains("critical option"), "{err}");
}

/// A certificate with serial 0 is refused, whatever it is for: a KRL revokes nothing by serial
/// 0, and `ssh-keygen -s` issues it unless told `-z`, so the message says how to issue one.
#[test]
fn a_certificate_without_a_serial_is_refused() {
    for (kind, principal) in [(CertType::Host, "home/gw-b"), (CertType::User, "home")] {
        let mut builder = Builder::new(
            [7u8; 16],
            key(1).public_key().key_data().clone(),
            NOW - DAY,
            NOW + DAY,
        )
        .unwrap();
        builder.cert_type(kind).unwrap().serial(0).unwrap();
        builder.key_id("gw-b-2026").unwrap();
        builder.valid_principal(principal).unwrap();
        let cert = builder.sign(&ca()).unwrap();
        let err = check(&cert, ca().public_key(), kind, principal, NOW).unwrap_err();
        assert!(err.contains("serial 0"), "{err}");
        assert!(err.contains("-z"), "{err}");
    }
}

/// A certificate's text is read strictly: one OpenSSH certificate line, bounded, without
/// hidden text; a plain key or a damaged one is refused.
#[test]
fn a_certificate_is_read_strictly() {
    let cert = node_certificate(&["home/gw-b"]);
    let line = cert.to_openssh().unwrap();
    assert_eq!(parse_certificate(&format!("{line}\n")).unwrap(), cert);
    assert!(parse_certificate(&key(1).public_key().to_openssh().unwrap()).is_err());
    assert!(parse_certificate(&format!("{line}\n{line}")).is_err());
    assert!(parse_certificate(&format!("{line}\u{202e}")).is_err());
    assert!(parse_certificate(&"A".repeat(MAX_CERTIFICATE_BYTES + 1)).is_err());
    assert!(parse_certificate("").is_err());
}

/// The trust anchor (`--fleet-trust`) is the admin's key, or a fleet CA marked as OpenSSH
/// marks one (`cert-authority`); anything else on the line, or a second line, is refused.
#[test]
fn the_trust_anchor_is_a_key_or_a_marked_ca() {
    let line = ca().public_key().to_openssh().unwrap();
    let plain = read_trust(&line).unwrap();
    assert!(!plain.is_ca());
    let marked = read_trust(&format!("cert-authority {line}\n")).unwrap();
    assert!(marked.is_ca());
    assert_eq!(marked.key(), ca().public_key());
    assert_eq!(marked.fingerprint(), plain.fingerprint());
    for bad in [
        format!("cert-authority,principals=\"x\" {line}"),
        format!("@cert-authority * {line}"),
        format!("{line}\n{line}"),
        "cert-authority".to_owned(),
        String::new(),
    ] {
        assert!(read_trust(&bad).is_err(), "{bad:?}");
    }
    // The accepting side's `--fleet-join-ca` is a CA by its flag: either form names it.
    assert_eq!(&read_ca(&line).unwrap(), ca().public_key());
    assert_eq!(
        &read_ca(&format!("cert-authority {line}")).unwrap(),
        ca().public_key()
    );
}

/// A CA must be an ed25519 key, as an anchor is.
#[test]
fn a_ca_is_an_ed25519_key() {
    let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEK1oTk7Q2vB+3yiOdVt8pS0tc0bCSKWmfY7gDmlj0kjiBVKsjVoi7wCZhxIpgOtPDtE0YLeobsJmAgw2Bk7iTk=";
    assert!(read_trust(&format!("cert-authority {ecdsa}")).is_err());
    assert!(read_ca(ecdsa).is_err());
}

/// What the audit records of a certificate: its serial, key id and CA, the key id through the
/// safe-text path.
#[test]
fn a_certificate_is_described_for_the_audit_without_hidden_text() {
    let mut builder = Builder::new(
        [7u8; 16],
        key(1).public_key().key_data().clone(),
        NOW,
        NOW + DAY,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .serial(9)
        .unwrap();
    builder.key_id("gw\u{1b}[31m-b").unwrap();
    builder.valid_principal("home/gw-b").unwrap();
    let cert = builder.sign(&ca()).unwrap();
    let id = credential_id(&cert);
    assert!(id.starts_with("cert serial 9"), "{id}");
    assert!(!id.contains('\u{1b}'), "{id}");
}

/// Certificates made by OpenSSH's own `ssh-keygen -s` (the fixture) are read and checked the
/// same way.
#[test]
fn certificates_from_ssh_keygen_are_checked() {
    let fixture = super::super::krl::tests::fixture();
    let ca = read_ca(fixture["ca"].as_str().unwrap()).unwrap();
    let text = |name: &str| fixture["certificates"][name].as_str().unwrap().to_owned();
    let node = parse_certificate(&text("gw-a")).unwrap();
    assert_eq!(check(&node, &ca, CertType::Host, "home/gw-a", NOW), Ok(()));
    assert_eq!(node_of(&node, "home").unwrap().1, "gw-a");
    let admin = parse_certificate(&text("admin")).unwrap();
    assert_eq!(check(&admin, &ca, CertType::User, "home", NOW), Ok(()));
    let other = parse_certificate(&text("gw-g")).unwrap();
    assert!(check(&other, &ca, CertType::Host, "home/gw-g", NOW).is_err());
    let forever = parse_certificate(&text("forever")).unwrap();
    assert!(check(&forever, &ca, CertType::Host, "home/gw-a", NOW).is_err());
}
