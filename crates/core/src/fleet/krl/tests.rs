//! Decision 0015 §14.3 and §14.5: the admin side's key revocation list, OpenSSH's format, read
//! strictly and within bounds.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{HashAlg, PrivateKey};
use serde_json::Value;

use super::*;

/// `fixtures/fleet_krl.json`: certificates and KRLs made by `ssh-keygen`, and what
/// `ssh-keygen -Q` says of each.
pub(crate) fn fixture() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/fleet_krl.json");
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(fixture["schema"], "chisel-rs/fleet-krl/v1");
    fixture
}

/// Every KRL `ssh-keygen -k` wrote (by serial, serial range, key id, explicit key and SHA-256
/// fingerprint) revokes exactly the certificates `ssh-keygen -Q` says it revokes.
#[test]
fn krls_from_ssh_keygen_revoke_what_openssh_revokes() {
    let fixture = fixture();
    for case in fixture["cases"].as_array().unwrap() {
        let krl = case["krl"].as_str().unwrap();
        let bytes = STANDARD
            .decode(fixture["krls"][krl].as_str().unwrap())
            .unwrap();
        let list = Krl::parse(&bytes).unwrap();
        let name = case["certificate"].as_str().unwrap();
        let cert =
            Certificate::from_openssh(fixture["certificates"][name].as_str().unwrap()).unwrap();
        assert_eq!(
            list.revokes(&cert),
            case["revoked"].as_bool().unwrap(),
            "{krl} {name}"
        );
    }
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn cert(ca: &PrivateKey, subject: u8, serial: u64, id: &str) -> Certificate {
    let mut builder = Builder::new(
        [1u8; 16],
        key(subject).public_key().key_data().clone(),
        0,
        100,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .serial(serial)
        .unwrap();
    builder.key_id(id).unwrap();
    builder.valid_principal("home/gw-b").unwrap();
    builder.sign(ca).unwrap()
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// A KRL of `sections` (type, body), as OpenSSH's PROTOCOL.krl lays it out.
fn krl(sections: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"SSHKRL\n\0".to_vec();
    out.extend(1u32.to_be_bytes());
    out.extend(5u64.to_be_bytes()); // krl version
    out.extend(1_797_336_000u64.to_be_bytes()); // generated
    out.extend(0u64.to_be_bytes()); // flags
    out.extend(string(b"")); // reserved
    out.extend(string(b"made by a test"));
    for (kind, body) in sections {
        out.push(*kind);
        out.extend(string(body));
    }
    out
}

/// A certificates section for `ca` (empty: any CA) holding `subsections`.
fn certificates(ca: Option<&PrivateKey>, subsections: &[(u8, Vec<u8>)]) -> (u8, Vec<u8>) {
    let blob = ca
        .map(|k| k.public_key().to_bytes().unwrap())
        .unwrap_or_default();
    let mut body = string(&blob);
    body.extend(string(b""));
    for (kind, data) in subsections {
        body.push(*kind);
        body.extend(string(data));
    }
    (1, body)
}

fn serials(list: &[u64]) -> (u8, Vec<u8>) {
    (0x20, list.iter().flat_map(|s| s.to_be_bytes()).collect())
}

/// Serial lists, ranges and bitmaps revoke by serial under their CA only, and never serial 0
/// (OpenSSH's rule: a certificate without a serial is revoked by key id or key).
#[test]
fn serials_revoke_under_their_ca_only() {
    let (ca, other) = (key(40), key(41));
    let mut range = 20u64.to_be_bytes().to_vec();
    range.extend(29u64.to_be_bytes());
    // Offset 64, bits 0 and 9 set: serials 64 and 73.
    let mut bitmap = 64u64.to_be_bytes().to_vec();
    bitmap.extend(string(&[0x02, 0x01]));
    let list = Krl::parse(&krl(&[certificates(
        Some(&ca),
        &[serials(&[0, 7]), (0x21, range), (0x22, bitmap)],
    )]))
    .unwrap();
    for serial in [7, 20, 25, 29, 64, 73] {
        assert!(list.revokes(&cert(&ca, 1, serial, "x")), "{serial}");
    }
    for serial in [0, 6, 8, 19, 30, 63, 65, 72, 74] {
        assert!(!list.revokes(&cert(&ca, 1, serial, "x")), "{serial}");
    }
    assert!(
        !list.revokes(&cert(&other, 1, 7, "x")),
        "another CA's serial 7"
    );
}

/// Key ids revoke under their CA, or under any CA when the section names none.
#[test]
fn key_ids_revoke_under_their_ca_or_any() {
    let (ca, other) = (key(40), key(41));
    let ids = |list: &[&str]| {
        (
            0x23,
            list.iter().flat_map(|i| string(i.as_bytes())).collect(),
        )
    };
    let list = Krl::parse(&krl(&[
        certificates(Some(&ca), &[ids(&["lost-laptop"])]),
        certificates(None, &[ids(&["stolen"])]),
    ]))
    .unwrap();
    assert!(list.revokes(&cert(&ca, 1, 0, "lost-laptop")));
    assert!(!list.revokes(&cert(&other, 1, 0, "lost-laptop")));
    assert!(list.revokes(&cert(&other, 1, 0, "stolen")));
    assert!(!list.revokes(&cert(&ca, 1, 0, "lost-laptop2")));
}

/// Explicit keys and SHA-1 or SHA-256 fingerprints revoke the certified key, and the CA key
/// itself (retiring a CA revokes everything it signed).
#[test]
fn keys_and_fingerprints_revoke_the_subject_or_the_ca() {
    let (ca, retired) = (key(40), key(42));
    let blob = |seed: u8| key(seed).public_key().to_bytes().unwrap();
    let sha256 = |seed: u8| {
        let fp = key(seed).public_key().fingerprint(HashAlg::Sha256);
        fp.as_bytes().to_vec()
    };
    let sha1 = |seed: u8| {
        ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &blob(seed))
            .as_ref()
            .to_vec()
    };
    let list = Krl::parse(&krl(&[
        (2, string(&blob(1))),
        (3, string(&sha1(2))),
        (5, string(&sha256(3))),
        (2, string(&retired.public_key().to_bytes().unwrap())),
    ]))
    .unwrap();
    for subject in [1, 2, 3] {
        assert!(list.revokes(&cert(&ca, subject, 5, "x")), "{subject}");
    }
    assert!(!list.revokes(&cert(&ca, 4, 5, "x")));
    assert!(list.revokes(&cert(&retired, 4, 5, "x")), "the CA's own key");
}

/// The empty list (a KRL that revokes nothing) is a valid KRL.
#[test]
fn an_empty_krl_revokes_nothing() {
    let list = Krl::parse(&krl(&[])).unwrap();
    assert!(!list.revokes(&cert(&key(40), 1, 7, "x")));
}

/// Read strictly: the magic and format version, every length within the data, nothing left
/// over in a section or after the last, no unknown section, an ordered serial range, a
/// non-negative minimal bitmap, and a size bound. A signed KRL is refused rather than read
/// with its signature unchecked.
#[test]
fn a_krl_is_read_strictly_and_within_bounds() {
    let good = krl(&[certificates(Some(&key(40)), &[serials(&[7])])]);
    assert!(Krl::parse(&good).is_ok());
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    let mut bad_version = good.clone();
    bad_version[11] = 2;
    let mut trailing = good.clone();
    trailing.push(0);
    let truncated = good[..good.len() - 3].to_vec();
    let mut backwards = 9u64.to_be_bytes().to_vec();
    backwards.extend(8u64.to_be_bytes());
    let mut negative = 0u64.to_be_bytes().to_vec();
    negative.extend(string(&[0x80]));
    let mut padded = 0u64.to_be_bytes().to_vec();
    padded.extend(string(&[0x00, 0x01]));
    let odd_serials = (0x20, vec![0u8; 7]);
    let mut spare = serials(&[7]);
    spare.1.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("magic", bad_magic),
        ("version", bad_version),
        ("trailing", trailing),
        ("truncated", truncated),
        ("unknown section", krl(&[(9, Vec::new())])),
        (
            "unknown subsection",
            krl(&[certificates(None, &[(0x30, Vec::new())])]),
        ),
        ("signature", krl(&[(4, string(b"key").repeat(2))])),
        (
            "backwards range",
            krl(&[certificates(None, &[(0x21, backwards)])]),
        ),
        (
            "negative bitmap",
            krl(&[certificates(None, &[(0x22, negative)])]),
        ),
        (
            "padded bitmap",
            krl(&[certificates(None, &[(0x22, padded)])]),
        ),
        (
            "odd serial list",
            krl(&[certificates(None, &[odd_serials])]),
        ),
        ("spare bytes", krl(&[certificates(None, &[spare])])),
        ("empty", Vec::new()),
    ];
    for (what, bytes) in cases {
        assert!(Krl::parse(&bytes).is_err(), "{what}");
    }
    let mut huge = good.clone();
    huge.resize(MAX_KRL_BYTES + 1, 0);
    let err = Krl::parse(&huge).unwrap_err();
    assert!(err.contains("bytes"), "{err}");
}

/// The file is read within its bound, and a missing or unreadable one is an error the caller
/// fails closed on.
#[test]
fn a_krl_file_is_loaded_within_its_bound() {
    let dir = std::env::temp_dir().join(format!("chisel-krl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fleet.krl");
    std::fs::write(&path, krl(&[serials_only()])).unwrap();
    assert!(Krl::load(&path).is_ok());
    std::fs::write(&path, vec![0u8; MAX_KRL_BYTES + 1]).unwrap();
    assert!(Krl::load(&path).unwrap_err().contains("bytes"));
    assert!(Krl::load(&dir.join("missing.krl")).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn serials_only() -> (u8, Vec<u8>) {
    certificates(None, &[serials(&[1])])
}
