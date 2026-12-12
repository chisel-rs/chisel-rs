//! `chisel-tun-helper`: owns the VPN's TUN for an unprivileged chisel-rs client.
//!
//! ```text
//! chisel-tun-helper --allow-user alice [--allow-uid N]... [--socket PATH] [--tun-prefix chisel]
//!     [--allow-nat PREFIX... --nat-out IFACE...] [--state PATH]
//! ```

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::run(std::env::args().skip(1).collect()) {
        eprintln!("chisel-tun-helper: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("chisel-tun-helper: only Linux is supported for now");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use chisel_tun_helper::linux::Linux;
    use chisel_tun_helper::nat::Host;
    use chisel_tun_helper::protocol::{parse_cidr, valid_iface};
    use chisel_tun_helper::server::{Policy, serve_connection};
    use std::ffi::CString;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const DEFAULT_SOCKET: &str = "/run/chisel-tun-helper/helper.sock";
    /// Connections served at once; more wait in the listen backlog.
    const MAX_CONNECTIONS: usize = 16;

    const DEFAULT_STATE: &str = "/run/chisel-tun-helper/nat-state";

    const USAGE: &str = "usage: chisel-tun-helper (--allow-user NAME | --allow-uid UID)... \
[--socket PATH] [--tun-prefix PREFIX] [--allow-nat PREFIX... --nat-out IFACE...] [--state PATH]";

    fn uid_of(user: &str) -> Result<u32, String> {
        let name = CString::new(user).map_err(|_| format!("bad user name {user:?}"))?;
        // SAFETY: `name` is a valid NUL-terminated string, and the result is checked for null below.
        let entry = unsafe { libc::getpwnam(name.as_ptr()) };
        if entry.is_null() {
            return Err(format!("no such user {user:?}"));
        }
        // SAFETY: `entry` is non-null (checked above), and its uid is copied out before another call can reuse libc's record.
        Ok(unsafe { (*entry).pw_uid })
    }

    pub fn run(args: Vec<String>) -> Result<(), String> {
        let mut socket = PathBuf::from(DEFAULT_SOCKET);
        let mut uids = Vec::new();
        let mut prefix = String::from("chisel");
        let (mut allow_nat, mut nat_out) = (Vec::new(), Vec::new());
        let mut state = PathBuf::from(DEFAULT_STATE);
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))
            };
            match flag.as_str() {
                "--socket" => socket = value()?.into(),
                "--allow-uid" => {
                    let v = value()?;
                    uids.push(v.parse().map_err(|_| format!("bad uid {v:?}"))?);
                }
                "--allow-user" => uids.push(uid_of(&value()?)?),
                "--tun-prefix" => prefix = value()?,
                "--allow-nat" => {
                    let cidr = parse_cidr(&value()?).map_err(|e| e.to_string())?;
                    if !cidr.addr.is_ipv4() {
                        return Err(format!("--allow-nat takes IPv4 prefixes, not {cidr}"));
                    }
                    allow_nat.push(cidr);
                }
                "--nat-out" => {
                    let iface = value()?;
                    valid_iface(&iface).map_err(|e| format!("--nat-out: {e}"))?;
                    nat_out.push(iface);
                }
                "--state" => state = value()?.into(),
                "-h" | "--help" => {
                    println!("{USAGE}");
                    return Ok(());
                }
                other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
            }
        }
        if uids.is_empty() {
            return Err(format!(
                "name at least one allowed user: the helper serves nobody by default\n{USAGE}"
            ));
        }
        match (allow_nat.is_empty(), nat_out.is_empty()) {
            (false, true) => {
                return Err(format!("--allow-nat needs at least one --nat-out\n{USAGE}"));
            }
            (true, false) => return Err(format!("--nat-out needs --allow-nat\n{USAGE}")),
            _ => {}
        }
        let mut policy = Policy::new(uids);
        policy.allow_nat = allow_nat;
        policy.nat_out = nat_out;
        chisel_tun_helper::protocol::valid_name(&format!("{prefix}0"), &prefix)
            .map_err(|e| e.to_string())?;
        policy.name_prefix = prefix;

        // Undo what an earlier run that did not end cleanly left: the forwarding it switched on
        // and its table.
        let host = Arc::new(Host::new(Some(state)));
        let skipped = host
            .cleanup(&policy, &mut Linux)
            .map_err(|e| format!("undoing an earlier run's NAT: {e}"))?;
        for note in skipped {
            eprintln!("chisel-tun-helper: undoing an earlier run's NAT: {note}");
        }

        // Replace a stale socket of an earlier run, and only a socket.
        if let Ok(meta) = std::fs::symlink_metadata(&socket) {
            if !meta.file_type().is_socket() {
                return Err(format!("{} exists and is not a socket", socket.display()));
            }
            std::fs::remove_file(&socket).map_err(|e| e.to_string())?;
        }
        let listener =
            UnixListener::bind(&socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        // The peer's uid, not the socket's mode, decides who is served; the directory's mode
        // (systemd's RuntimeDirectoryMode) can narrow who can even connect.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))
            .map_err(|e| e.to_string())?;
        eprintln!("chisel-tun-helper: serving {}", socket.display());

        let policy = Arc::new(policy);
        let live = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                live.fetch_sub(1, Ordering::SeqCst);
                continue; // dropped: the client sees the connection close
            }
            let (policy, live, host) = (policy.clone(), live.clone(), host.clone());
            std::thread::spawn(move || {
                if let Err(e) = serve_connection(stream, &policy, &host, &mut Linux) {
                    eprintln!("chisel-tun-helper: connection ended: {e}");
                }
                live.fetch_sub(1, Ordering::SeqCst);
            });
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::{run, uid_of};

        fn refused(args: &[&str]) -> String {
            run(args.iter().map(|a| a.to_string()).collect()).unwrap_err()
        }

        /// Decision 0019 §4: NAT is off unless started with `--allow-nat`, which needs at least
        /// one `--nat-out`; both take only plain values.
        #[test]
        fn allow_nat_takes_ipv4_prefixes_and_needs_an_outgoing_interface() {
            let base = ["--allow-uid", "0", "--socket", "/nonexistent/helper.sock"];
            let with = |extra: &[&str]| {
                let mut args = base.to_vec();
                args.extend_from_slice(extra);
                refused(&args)
            };
            let alone = with(&["--allow-nat", "100.64.0.0/10"]);
            assert!(alone.contains("--nat-out"), "{alone}");
            let v6 = with(&["--allow-nat", "fd00::/8", "--nat-out", "eth0"]);
            assert!(v6.contains("IPv4"), "{v6}");
            let bad = with(&["--allow-nat", "100.64.0.0/10", "--nat-out", "eth*"]);
            assert!(bad.contains("interface"), "{bad}");
            let out_alone = with(&["--nat-out", "eth0"]);
            assert!(out_alone.contains("--allow-nat"), "{out_alone}");
        }

        #[test]
        fn a_user_name_is_its_uid_and_an_unknown_one_is_an_error() {
            assert_eq!(uid_of("root"), Ok(0));
            assert!(uid_of("no-such-user-chisel").is_err());
        }
    }
}
