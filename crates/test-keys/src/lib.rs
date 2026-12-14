//! Keys and passwords made up at run time, for chisel-rs's own tests: no key material or
//! credential is written into the source. Never published (`publish = false`).
#![forbid(unsafe_code)]

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData, SkEd25519};
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding, public};
pub use russh::keys::ssh_key::{PrivateKey, PublicKey};

/// A fresh unencrypted ed25519 key, the kind `--identity` takes.
pub fn ed25519() -> PrivateKey {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&random_bytes()));
    key.set_comment("chisel-rs test key");
    key
}

/// `key` in the OpenSSH private key format, as a file or `CHISEL_IDENTITY` holds it.
pub fn openssh(key: &PrivateKey) -> String {
    key.to_openssh(LineEnding::LF).expect("encodes").to_string()
}

/// A fresh ed25519 key encrypted with a made-up passphrase, which `--identity` refuses.
pub fn encrypted_ed25519() -> PrivateKey {
    let kdf = Kdf::Bcrypt {
        salt: random_bytes().to_vec(),
        // The fewest rounds: the test only needs the key to be encrypted.
        rounds: 1,
    };
    ed25519()
        .encrypt_with(Cipher::Aes256Ctr, kdf, 0, password())
        .expect("encrypts")
}

/// A fresh FIDO security key (`sk-ssh-ed25519@openssh.com`): a type `--identity` refuses.
pub fn security_key() -> PrivateKey {
    let public = *ed25519()
        .public_key()
        .key_data()
        .ed25519()
        .expect("ed25519");
    let sk = SkEd25519::new(public::SkEd25519::new(public, "ssh:"), 0, random_bytes())
        .expect("a short key handle");
    PrivateKey::new(KeypairData::SkEd25519(sk), "chisel-rs test key").expect("a key")
}

/// An OpenSSH user certificate (its one-line form) for `subject`, signed by `ca`, naming
/// `principal` and valid from a minute ago for an hour.
pub fn user_certificate(ca: &PrivateKey, subject: &PrivateKey, principal: &str) -> String {
    certificate(ca, subject.public_key(), CertType::User, principal)
}

/// An OpenSSH host certificate (its one-line form) for the key `subject`, signed by `ca`, naming
/// `principal` and valid from a minute ago for an hour: a fleet node's (decision 0015 §14.3).
pub fn host_certificate(ca: &PrivateKey, subject: &PublicKey, principal: &str) -> String {
    certificate(ca, subject, CertType::Host, principal)
}

/// A certificate of `kind` for `subject`, by `ca`, naming `principal`, with a random non-zero
/// serial, valid from a minute ago for an hour.
fn certificate(ca: &PrivateKey, subject: &PublicKey, kind: CertType, principal: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let mut builder = Builder::new(
        random_bytes(),
        subject.key_data().clone(),
        now - 60,
        now + 3600,
    )
    .expect("a builder");
    builder
        .cert_type(kind)
        // A serial, as a KRL revokes none by serial 0 and a fleet refuses it (0015 §14.10).
        .and_then(|b| b.serial(u64::from_le_bytes(random_bytes()[..8].try_into().unwrap()) | 1))
        .and_then(|b| b.key_id("chisel-rs test certificate"))
        .and_then(|b| b.valid_principal(principal))
        .expect("certificate fields");
    builder
        .sign(ca)
        .expect("signs")
        .to_openssh()
        .expect("encodes")
}

/// `contents` in a new file private to its owner, as a real key file is.
fn write_private(path: &std::path::Path, contents: &str) {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(contents.as_bytes()))
        .expect("temporary file");
}

/// A file in a fresh directory under the temporary directory, removed with its directory
/// when dropped.
pub struct TempFile(std::path::PathBuf);

impl TempFile {
    /// `contents` in a file called `name`.
    pub fn new(name: &str, contents: &str) -> TempFile {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chisel-rs-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let path = dir.join(name);
        write_private(&path, contents);
        TempFile(path)
    }

    /// The file's path.
    pub fn path(&self) -> &str {
        self.0.to_str().expect("a UTF-8 temporary path")
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(dir) = self.0.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A password made up at run time, different on every call.
pub fn password() -> String {
    random_bytes().iter().map(u8::to_string).collect()
}

/// 32 bytes from std's randomly keyed hasher: enough for a test key, with no extra
/// dependency.
fn random_bytes() -> [u8; 32] {
    use std::hash::BuildHasher;
    let state = std::collections::hash_map::RandomState::new();
    let mut bytes = [0u8; 32];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&state.hash_one(i).to_le_bytes());
    }
    bytes
}

/// A whole TLS handshake between `client` and `server`, in memory: the key-exchange group
/// agreed, or the first error either side reported. The server name is `localhost`.
pub fn tls_handshake(
    client: std::sync::Arc<rustls::ClientConfig>,
    server: std::sync::Arc<rustls::ServerConfig>,
) -> Result<rustls::NamedGroup, String> {
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("a valid name");
    let mut client = rustls::ClientConnection::new(client, name).expect("a client connection");
    let mut server = rustls::ServerConnection::new(server).expect("a server connection");
    for _ in 0..20 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).expect("writes to memory");
        }
        let mut input = &buf[..];
        while !input.is_empty() {
            server.read_tls(&mut input).expect("reads from memory");
            server.process_new_packets().map_err(|e| e.to_string())?;
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).expect("writes to memory");
        }
        let mut input = &buf[..];
        while !input.is_empty() {
            client.read_tls(&mut input).expect("reads from memory");
            client.process_new_packets().map_err(|e| e.to_string())?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(client
                .negotiated_key_exchange_group()
                .expect("a group")
                .name());
        }
    }
    Err("the handshake did not finish".into())
}

/// A DER certificate as a PEM file's text (`-----BEGIN CERTIFICATE-----`, 64-column base64).
pub fn cert_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}
