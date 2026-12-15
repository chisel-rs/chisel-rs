//! crs-javd: L3 end to end through the TUN helper, as the release binary runs it. Each end is
//! in a network namespace of its own, the two joined by a veth pair; a `chisel-tun-helper` in
//! each opens and configures that end's TUN, and both chisel ends run with no capability at all
//! (`setpriv` empties the bounding set), so chisel never needs root. A ping crosses from the
//! client's namespace to an address only the server's namespace holds, through both TUNs.
//!
//! Needs root (real, or in a user namespace: `unshare -rn cargo test ...`), `/dev/net/tun`,
//! `unshare`, `nsenter`, `setpriv`, `ip` and `ping`, and `CHISEL_TUN_HELPER_BIN` naming a
//! built `chisel-tun-helper`. It skips, saying why, without them (CI runs it under sudo, where
//! a skip fails the job).

#![cfg(all(target_os = "linux", feature = "vpn"))]

mod common;

use chisel_test_keys::{TempFile, ed25519, openssh};
use common::{Proc, TempDir, run_bounded};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

const CHISEL: &str = env!("CARGO_BIN_EXE_chisel");
const DOMAIN: &str = "l3.example";
/// The bound on every wait: a hang fails the test here.
const WITHIN: Duration = Duration::from_secs(30);
/// The server's end of the veth pair, where the client connects.
const SERVER: &str = "192.0.2.1";
/// An address only the server's namespace holds: what the client pings through the VPN.
const BEHIND: &str = "198.51.100.1";

fn skip_reason() -> Option<String> {
    if std::fs::metadata("/proc/self").map(|m| m.uid()).ok() != Some(0) {
        return Some("not root (run it under sudo, or in `unshare -rn`)".into());
    }
    if !Path::new("/dev/net/tun").exists() {
        return Some("no /dev/net/tun".into());
    }
    match std::env::var("CHISEL_TUN_HELPER_BIN") {
        Ok(path) if Path::new(&path).is_file() => {}
        _ => return Some("CHISEL_TUN_HELPER_BIN does not name a chisel-tun-helper".into()),
    }
    for tool in ["unshare", "nsenter", "setpriv", "ip", "ping"] {
        if run_bounded("sh", &["-c", &format!("command -v {tool}")], &[], WITHIN)
            .status
            .code()
            != Some(0)
        {
            return Some(format!("{tool} is not installed"));
        }
    }
    None
}

/// A network namespace, held by the TUN helper that serves it: the helper runs in it from the
/// start (`unshare -n`), and the namespace goes when the helper is killed.
struct End {
    helper: Proc,
    socket: String,
}

impl End {
    fn start(dir: &Path, name: &str) -> End {
        // The helper's state file, which it creates: in `dir`, which only root may write.
        let state = dir.join(format!("{name}.state"));
        let socket = dir.join(format!("{name}.sock")).display().to_string();
        let helper_bin = std::env::var("CHISEL_TUN_HELPER_BIN").unwrap();
        let helper = Proc::start(
            "unshare",
            &[
                "-n",
                &helper_bin,
                "--allow-uid",
                "0",
                "--socket",
                &socket,
                "--state",
                &state.display().to_string(),
            ],
            &[],
        );
        helper.wait_log_count("serving", 1, WITHIN);
        End { helper, socket }
    }

    /// `--net=/proc/<helper>/ns/net`, for `nsenter`.
    fn net(&self) -> String {
        format!("--net=/proc/{}/ns/net", self.helper.id())
    }

    /// Runs `program args` in this namespace, as root; panics with its output if it fails.
    fn run(&self, program: &str, args: &[&str]) -> String {
        let mut all = vec![self.net(), program.to_string()];
        all.extend(args.iter().map(|a| a.to_string()));
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let out = run_bounded("nsenter", &all, &[], WITHIN);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(0), "{program} {args:?}: {text}");
        text
    }

    /// Starts `chisel args` in this namespace with no capability: an unprivileged chisel.
    fn chisel(&self, args: &[&str]) -> Proc {
        let net = self.net();
        let mut all = vec![
            net.as_str(),
            "setpriv",
            "--no-new-privs",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            CHISEL,
        ];
        all.extend_from_slice(args);
        Proc::start("nsenter", &all, &[])
    }
}

#[test]
fn a_ping_crosses_both_ends_tuns_opened_through_the_helper() {
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED real_l3: {why}");
        return;
    }
    let dir = TempDir::new("real-l3");
    // The helper refuses a state directory anyone else could swap.
    std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let server_end = End::start(&dir, "server");
    let client_end = End::start(&dir, "client");

    // The wire between the two namespaces, and the server's network behind it.
    let client_pid = client_end.helper.id().to_string();
    server_end.run(
        "ip",
        &[
            "link",
            "add",
            "chl3s",
            "type",
            "veth",
            "peer",
            "name",
            "chl3c",
            "netns",
            &client_pid,
        ],
    );
    for (end, dev, addr) in [
        (&server_end, "chl3s", "192.0.2.1/24"),
        (&client_end, "chl3c", "192.0.2.2/24"),
    ] {
        end.run("ip", &["link", "set", "lo", "up"]);
        end.run("ip", &["addr", "add", addr, "dev", dev]);
        end.run("ip", &["link", "set", dev, "up"]);
    }
    server_end.run("ip", &["link", "add", "chl3net", "type", "dummy"]);
    server_end.run("ip", &["addr", "add", "198.51.100.1/24", "dev", "chl3net"]);
    server_end.run("ip", &["link", "set", "chl3net", "up"]);

    // alice may reach the address behind the server, and the server's own network, in L3.
    let key = ed25519();
    let key_file = TempFile::new("id_ed25519", &openssh(&key));
    let public = key.public_key().to_openssh().unwrap();
    let identities = TempFile::new(
        "identities.json",
        &serde_json::json!({"alice": {"keys": [public], "vpn": {
            "allow": ["198.51.100.1/32", "192.0.2.0/24"], "l3": true}}})
        .to_string(),
    );
    let server = server_end.chisel(&[
        "server",
        "--host",
        SERVER,
        "--port",
        "8080",
        "--extended",
        "--extension-domain",
        DOMAIN,
        "--quic",
        "--vpn",
        "--vpn-l3",
        "--identities",
        identities.path(),
        "--vpn-pool",
        "100.64.0.0/16",
        "--vpn-pool",
        "fd64::/64",
        "--vpn-helper",
        &server_end.socket,
    ]);
    server.wait_log_count("Listening on", 1, WITHIN);

    // The client asks for the server's own network too: the route into its TUN must leave the
    // server's address out, or the session would carry itself.
    let client = client_end.chisel(&[
        "client",
        "--extended",
        "--extension-domain",
        DOMAIN,
        "--quic",
        "--vpn-l3",
        "strict",
        "--identity",
        key_file.path(),
        "--vpn-helper",
        &client_end.socket,
        "--vpn-route",
        "198.51.100.1/32",
        "--vpn-route",
        "192.0.2.0/24",
        &format!("http://{SERVER}:8080"),
    ]);
    client.wait_log_count("TUN chisel-vpn: addresses", 1, WITHIN);

    let to_server = client_end.run("ip", &["-o", "route", "get", SERVER]);
    assert!(to_server.contains("dev chl3c"), "{to_server}");
    let beside = client_end.run("ip", &["-o", "route", "get", "192.0.2.7"]);
    assert!(beside.contains("dev chisel-vpn"), "{beside}");

    let ping = client_end.run("ping", &["-c", "3", "-W", "5", BEHIND]);
    assert!(ping.contains(" 0% packet loss"), "{ping}");
    assert!(
        client
            .logs()
            .contains("carrying IP packets over a QUIC datagram lane"),
        "the ping took the L3 mode: {}",
        client.logs()
    );
    drop((client, server));
}
