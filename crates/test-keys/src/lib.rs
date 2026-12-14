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

/// A port that is free on TCP and UDP, that no other call of this test process has been
/// given, that no other test process holds, and that lies below the OS's ephemeral range.
/// Windows hands a just-closed ephemeral port out again at once, so two parallel tests asking
/// for one got the same number; a test that frees its port and rebinds it later (a reconnect)
/// lost it to another test's `bind(0)` (crs-k0bj, crs-3m9r); Windows reserves port ranges per
/// protocol, so a port free on TCP may be forbidden on UDP (crs-xr0u); and nextest runs each
/// test in a process of its own, so a port is reserved across processes too, by a lock on
/// `<temp>/chisel-test-ports/<port>.lock` held until this process exits (crs-pl8a). Nothing
/// draws from below that range but this function.
pub fn free_port() -> u16 {
    const LOWEST: u16 = 10_000;
    // Each port given, with its lock file (kept open, so the lock is held) when there is one.
    static GIVEN: std::sync::Mutex<Vec<(u16, Option<std::fs::File>)>> =
        std::sync::Mutex::new(Vec::new());
    let span = ephemeral_start() - LOWEST;
    loop {
        // The OS's own random port, folded into the range, spreads the tests of other
        // processes apart too.
        let seed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port = LOWEST + seed % span;
        let mut given = GIVEN.lock().unwrap();
        if given.iter().any(|(p, _)| *p == port) {
            continue;
        }
        let lock = match lock_port(port) {
            PortLock::Held => continue,
            PortLock::Ours(file) => Some(file),
            PortLock::Unavailable => None,
        };
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            given.push((port, lock));
            return port;
        }
    }
}

/// Whether this process now holds a port's cross-process lock.
enum PortLock {
    /// Locked by this process: keep the file open to keep the lock.
    Ours(std::fs::File),
    /// Another process holds it: the port is that process's.
    Held,
    /// No lock file can be made here (no writable temp dir): only the in-process memory
    /// guards the port.
    Unavailable,
}

/// The directory of the ports' lock files, made once per process; `None` if it cannot be.
fn port_locks() -> Option<&'static std::path::Path> {
    static DIR: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join("chisel-test-ports");
        std::fs::create_dir_all(&dir).ok().map(|()| dir)
    })
    .as_deref()
}

/// Takes `port`'s lock without waiting. The OS drops it when the process exits, however it
/// exits, so a crashed test leaves no port taken.
fn lock_port(port: u16) -> PortLock {
    let Some(dir) = port_locks() else {
        return PortLock::Unavailable;
    };
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("{port}.lock")))
    else {
        return PortLock::Unavailable;
    };
    match file.try_lock() {
        Ok(()) => PortLock::Ours(file),
        Err(std::fs::TryLockError::WouldBlock) => PortLock::Held,
        Err(std::fs::TryLockError::Error(_)) => PortLock::Unavailable,
    }
}

/// The first port the OS may hand to a `bind(0)`: Linux reads its configured range, the
/// others use the IANA one.
pub fn ephemeral_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .unwrap_or(49152)
}

#[cfg(test)]
mod port_tests {
    use super::*;

    /// crs-k0bj: a port a test frees and then expects to rebind must not be one an unrelated
    /// `bind(0)` (an echo server, a relay) can draw in between, so `free_port` stays out of
    /// the OS's ephemeral range; and it is never handed out twice.
    #[test]
    fn a_test_port_is_never_one_the_os_hands_out_nor_given_twice() {
        let start = ephemeral_start();
        let mut seen = Vec::new();
        for _ in 0..50 {
            let port = free_port();
            assert!(
                port < start,
                "{port} is inside the ephemeral range {start}.."
            );
            assert!(!seen.contains(&port), "{port} given twice");
            seen.push(port);
        }
    }
    /// Set in a child this test binary starts: how many ports `port_picker_child` takes.
    const CHILD: &str = "CHISEL_TEST_PORTS_CHILD";

    /// crs-pl8a: nextest runs every test in a process of its own, so a port this process holds
    /// must be refused to the others too, not only to its own later calls (crs-k0bj). Two
    /// processes asking at once, each keeping 400 ports, never get the same one (picked at
    /// random from the ~22 800 below Linux's ephemeral range, they would share about seven).
    #[cfg(target_os = "linux")]
    #[test]
    fn two_processes_asking_at_once_never_get_the_same_port() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        use std::time::Duration;
        let start = || {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["port_tests::port_picker_child", "--exact", "--nocapture"])
                .env(CHILD, "400")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for line in stdout.lines().map_while(Result::ok) {
                    if let Some(ports) = line.strip_prefix("PORTS ") {
                        let _ = tx.send(ports.to_string());
                    }
                }
            });
            (child, rx)
        };
        let (mut a, from_a) = start();
        let (mut b, from_b) = start();
        let ports = |rx: &std::sync::mpsc::Receiver<String>| -> Vec<u16> {
            rx.recv_timeout(Duration::from_secs(60))
                .expect("the child's ports")
                .split(' ')
                .map(|p| p.parse().unwrap())
                .collect()
        };
        let (of_a, of_b) = (ports(&from_a), ports(&from_b));
        // Both still hold theirs: their stdin is open until here.
        drop(a.stdin.take());
        drop(b.stdin.take());
        let _ = (a.wait(), b.wait());
        assert_eq!((of_a.len(), of_b.len()), (400, 400));
        let shared: Vec<u16> = of_a.iter().copied().filter(|p| of_b.contains(p)).collect();
        assert!(shared.is_empty(), "both processes got {shared:?}");
    }

    /// The child side of the test above: takes the ports, prints them, and holds them until
    /// its stdin closes. Without the variable it does nothing.
    #[test]
    fn port_picker_child() {
        let Some(count) = std::env::var_os(CHILD) else {
            return;
        };
        let count: usize = count.to_str().unwrap().parse().unwrap();
        let ports: Vec<String> = (0..count).map(|_| free_port().to_string()).collect();
        println!("PORTS {}", ports.join(" "));
        let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
    }
}
