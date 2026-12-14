//! `chisel admin token create|revoke|list|accept` (decision 0015 §14.3): the token goes to a
//! private file and never to stdout, it is signed by the admin's key for the fleet file's fleet,
//! and the store holds only its hash.

use chisel_core::fleet::enrol::{Token, Tokens, read_anchor};
use chisel_test_keys::TempFile;

use super::super::{AdminArgs, AdminOp, TokenOp};

const DOMAIN: &str = "chisel.test";
const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Setup {
    dir: std::path::PathBuf,
    fleet: TempFile,
    key: TempFile,
    /// The admin's public key line: a node's `--fleet-trust`.
    anchor: String,
}

impl Setup {
    fn new(tag: &str) -> Setup {
        let dir = std::env::temp_dir().join(format!("chisel-token-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = chisel_test_keys::ed25519();
        Setup {
            dir,
            fleet: TempFile::new(
                &format!("token-{tag}-fleet.json"),
                r#"{"fleet": "home", "nodes": {}}"#,
            ),
            key: TempFile::new(
                &format!("token-{tag}-key"),
                &chisel_test_keys::openssh(&key),
            ),
            anchor: key.public_key().to_openssh().unwrap(),
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    fn args(&self, op: TokenOp) -> AdminArgs {
        AdminArgs {
            extended: true,
            extension_domain: Some(DOMAIN.into()),
            fleet: Some(self.fleet.path().into()),
            key: Some(self.key.path().into()),
            no_drift: false,
            json: false,
            timeout: None,
            ceiling: None,
            control: None,
            model: None,
            archive: None,
            op: AdminOp::Token { op },
        }
    }

    fn create(&self, node: &str, role: Option<&str>, ttl: Option<&str>) -> Result<String, String> {
        let mut out = Vec::new();
        super::run(
            &self.args(TokenOp::Create {
                node: node.into(),
                role: role.map(Into::into),
                ttl: ttl.map(Into::into),
                tokens: self.path("tokens.json"),
                url: "https://hub.example:8443".into(),
                fingerprint: FP.into(),
                out: self.path(&format!("{node}.token")),
            }),
            &mut out,
        )?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn run(&self, op: TokenOp) -> Result<(u8, String), String> {
        let mut out = Vec::new();
        let code = super::run(&self.args(op), &mut out)?;
        Ok((code, String::from_utf8(out).unwrap()))
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn create_writes_a_signed_token_to_a_private_file_and_never_to_stdout() {
    let setup = Setup::new("create");
    let shown = setup
        .create("edge-1", Some("operator"), Some("30m"))
        .unwrap();
    let text = std::fs::read_to_string(setup.path("edge-1.token")).unwrap();
    let token = Token::parse(text.trim()).unwrap();
    assert!(!shown.contains(token.secret()), "the secret is never shown");
    assert!(shown.contains(&token.id()), "the id is shown: {shown}");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    token
        .verify(&read_anchor(&setup.anchor).unwrap(), "home", now)
        .unwrap();
    assert_eq!(
        (token.node.as_str(), token.role.as_str()),
        ("edge-1", "operator")
    );
    assert_eq!(
        (token.domain.as_str(), token.fingerprint.as_str()),
        (DOMAIN, FP)
    );
    assert!(token.expires <= now + 30 * 60 && token.expires > now + 29 * 60);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["edge-1.token", "tokens.json"] {
            let mode = std::fs::metadata(setup.path(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{file} is private");
        }
    }
    let store = std::fs::read_to_string(setup.path("tokens.json")).unwrap();
    assert!(
        !store.contains(token.secret()),
        "the store holds only a hash"
    );
    let offer = Tokens::new(setup.path("tokens.json"))
        .check(token.secret(), now)
        .unwrap();
    assert_eq!(
        (offer.fleet.as_str(), offer.node.as_str()),
        ("home", "edge-1")
    );
}

#[test]
fn create_defaults_to_reader_for_15_minutes_and_refuses_owner_and_long_ttls() {
    let setup = Setup::new("defaults");
    setup.create("edge-1", None, None).unwrap();
    let token = Token::parse(
        std::fs::read_to_string(setup.path("edge-1.token"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert_eq!(token.role.as_str(), "reader");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(token.expires <= now + 15 * 60 && token.expires > now + 14 * 60);
    let owner = setup.create("edge-2", Some("owner"), None).unwrap_err();
    assert!(owner.contains("never"), "{owner}");
    let long = setup.create("edge-3", None, Some("25h")).unwrap_err();
    assert!(long.contains("24 hours"), "{long}");
    let bad = setup.create("bad name!", None, None).unwrap_err();
    assert!(bad.contains("node name"), "{bad}");
    assert!(
        !std::path::Path::new(&setup.path("edge-2.token")).exists(),
        "a refused token is never written"
    );
}

#[test]
fn list_revoke_and_accept_manage_the_store_without_secrets() {
    let setup = Setup::new("manage");
    setup.create("edge-1", None, None).unwrap();
    setup.create("edge-2", None, None).unwrap();
    let tokens = setup.path("tokens.json");
    let (code, listed) = setup
        .run(TokenOp::List {
            tokens: tokens.clone(),
        })
        .unwrap();
    assert_eq!(code, 0);
    assert!(
        listed.contains("edge-1") && listed.contains("edge-2"),
        "{listed}"
    );
    assert!(listed.contains("pending"), "{listed}");
    let store: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&tokens).unwrap()).unwrap();
    for entry in store["tokens"].as_array().unwrap() {
        let hash = entry["sha256"].as_str().unwrap();
        assert!(!listed.contains(hash), "no hash is shown: {listed}");
    }
    let (code, _) = setup
        .run(TokenOp::Revoke {
            target: "edge-1".into(),
            tokens: tokens.clone(),
        })
        .unwrap();
    assert_eq!(code, 0);
    let (_, listed) = setup
        .run(TokenOp::List {
            tokens: tokens.clone(),
        })
        .unwrap();
    assert!(listed.contains("revoked"), "{listed}");
    let (code, _) = setup
        .run(TokenOp::Revoke {
            target: "nobody".into(),
            tokens: tokens.clone(),
        })
        .unwrap();
    assert_eq!(code, 4, "nothing to revoke");
    let (code, _) = setup
        .run(TokenOp::Accept {
            node: "edge-2".into(),
            tokens,
        })
        .unwrap();
    assert_eq!(code, 4, "no pending node to accept");
}

#[test]
fn create_needs_the_fleet_file_the_key_and_the_domain() {
    let setup = Setup::new("needs");
    let op = || TokenOp::Create {
        node: "edge-1".into(),
        role: None,
        ttl: None,
        tokens: setup.path("tokens.json"),
        url: "https://hub.example:8443".into(),
        fingerprint: FP.into(),
        out: setup.path("edge-1.token"),
    };
    for (flag, args) in [
        (
            "--fleet",
            AdminArgs {
                fleet: None,
                ..setup.args(op())
            },
        ),
        (
            "--key",
            AdminArgs {
                key: None,
                ..setup.args(op())
            },
        ),
        (
            "--extension-domain",
            AdminArgs {
                extension_domain: None,
                ..setup.args(op())
            },
        ),
    ] {
        let e = super::run(&args, &mut Vec::new()).unwrap_err();
        assert!(e.contains(flag), "{flag}: {e}");
    }
}
