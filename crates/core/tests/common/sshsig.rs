//! What the fleet bundle and release tests share: run-time keys, and `ssh-keygen -Y` as the
//! independent reference for SSH signatures. Included by `#[path]`, so not a test target.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chisel_core::identities::fingerprint;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;

/// A fresh ed25519 key, made at run time and thrown away.
pub fn key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("system randomness");
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

/// `key`'s `SHA256:` fingerprint.
pub fn print(key: &PrivateKey) -> String {
    fingerprint(key.public_key())
}

/// A directory for one test's `ssh-keygen` files, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `ssh-keygen` with `input` on stdin; its stdout, or its stderr as the error.
pub fn ssh_keygen(dir: &Path, args: &[&str], input: &[u8]) -> Result<String, String> {
    use std::io::Write;
    let mut child = Command::new("ssh-keygen")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("OpenSSH's ssh-keygen is on PATH");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// `ssh-keygen -Y verify` of `armored` over `message` in namespace `ns`, for the key line
/// `public`.
pub fn ssh_keygen_verify(
    dir: &Path,
    public: &str,
    ns: &str,
    message: &[u8],
    armored: &str,
) -> Result<String, String> {
    let key: Vec<&str> = public.split_whitespace().take(2).collect();
    std::fs::write(dir.join("allowed"), format!("admin {}\n", key.join(" "))).unwrap();
    std::fs::write(dir.join("message.sig"), armored).unwrap();
    ssh_keygen(
        dir,
        &[
            "-Y",
            "verify",
            "-f",
            "allowed",
            "-I",
            "admin",
            "-n",
            ns,
            "-s",
            "message.sig",
        ],
        message,
    )
}
