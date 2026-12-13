//! Forwarding and the helper's nftables table through the Linux backend (decision 0019 §4).
//! Needs `CAP_NET_ADMIN` and `nft`: it skips, saying why, without them (CI runs it under sudo,
//! like real_tun.rs; `unshare -rn cargo test` runs it in a namespace of its own).

#![cfg(target_os = "linux")]

use chisel_tun_helper::linux::Linux;
use chisel_tun_helper::nat::{Entry, Rules, TABLE};
use chisel_tun_helper::server::Backend;
use std::process::Command;

fn skip_reason() -> Option<&'static str> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Some("not root (CAP_NET_ADMIN is needed for nftables and forwarding)");
    }
    if Command::new("nft").arg("--version").output().is_err() {
        return Some("nft is not installed");
    }
    None
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().expect(program);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A dummy interface for the test, removed when dropped.
struct Dummy(&'static str);

impl Dummy {
    fn new(name: &'static str) -> Dummy {
        run("ip", &["link", "add", name, "type", "dummy"]);
        Dummy(name)
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        run("ip", &["link", "del", self.0]);
    }
}

#[test]
fn the_table_and_forwarding_are_set_and_removed() {
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED real_nat: {why}");
        return;
    }
    let out = Dummy::new("chiseltestout0");
    let mut linux = Linux;
    linux.set_forwarding(out.0, false).unwrap();
    assert!(!linux.forwarding(out.0).unwrap());
    linux.set_forwarding(out.0, true).unwrap();
    assert!(linux.forwarding(out.0).unwrap());

    let rules = Rules {
        entries: vec![Entry {
            tun: "chiseltest0".into(),
            prefix: "100.99.0.0/16".parse().unwrap(),
            oif: out.0.into(),
        }],
        guarded: vec![out.0.into()],
        forwarded: vec!["chiseltest0".into()],
    };
    linux.apply_nat(&rules).unwrap();
    // Applying the same rules again replaces the table rather than adding to it.
    linux.apply_nat(&rules).unwrap();
    let table = run("nft", &["list", "table", "ip", TABLE]);
    assert_eq!(table.matches("masquerade").count(), 1, "{table}");
    assert!(
        table.contains(
            "iifname \"chiseltest0\" ip saddr 100.99.0.0/16 oifname \"chiseltestout0\" masquerade"
        ),
        "{table}"
    );
    // A forwarded TUN sends only its prefix out of its interface, and nothing else.
    assert!(
        table.contains(
            "iifname \"chiseltest0\" ip saddr 100.99.0.0/16 oifname \"chiseltestout0\" accept"
        ),
        "{table}"
    );
    assert!(table.contains("iifname \"chiseltest0\" drop"), "{table}");
    // Only replies reach the TUN, from any interface.
    assert!(table.contains("oifname \"chiseltest0\" drop"), "{table}");
    assert!(
        table.contains("ct state established,related accept"),
        "{table}"
    );

    linux.apply_nat(&Rules::default()).unwrap();
    assert!(!run("nft", &["list", "tables"]).contains(TABLE));
    // And again with no table: still no error.
    linux.apply_nat(&Rules::default()).unwrap();
    linux.set_forwarding(out.0, false).unwrap();
    assert!(!linux.forwarding(out.0).unwrap());
}
