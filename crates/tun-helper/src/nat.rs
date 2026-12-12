//! Forwarding and masquerade for a TUN the helper opened (decision 0019 §4, slice L4).
//!
//! Off unless the helper was started with `--allow-nat PREFIX` and `--nat-out IFACE`: a `nat`
//! names a prefix inside an allowed one and an allowed outgoing interface, nothing else. Every
//! rule lives in one nftables table the helper owns ([`TABLE`]), rebuilt whole from [`Host`]'s
//! entries on each change, so what is in the kernel is always exactly what live connections asked
//! for. An outgoing interface whose IPv4 forwarding the helper had to switch on is noted in a state
//! file before it is switched, and switched back when its last entry goes; a helper that starts
//! after a crash removes the table and switches back what the file names ([`Host::cleanup`]).

use std::io;
use std::path::PathBuf;

use crate::protocol::Cidr;
use crate::server::Backend;

/// The nftables table (family `ip`) that holds every rule the helper adds.
pub const TABLE: &str = "chisel_tun_helper";

/// One masquerade: traffic from `prefix` that came in on the TUN leaves through `oif`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub tun: String,
    pub prefix: Cidr,
    pub oif: String,
}

/// Every rule the table holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    pub entries: Vec<Entry>,
    /// Outgoing interfaces whose forwarding the helper switched on: forwarded traffic arriving on
    /// them may only go to the TUNs that masquerade through them.
    pub guarded: Vec<String>,
}

/// The `nft -f` script that makes the table hold `rules` and nothing else, in one transaction.
pub fn script(_rules: &Rules) -> String {
    String::new()
}

/// The helper's NAT entries across all its connections, and the forwarding it switched on.
#[derive(Debug, Default)]
pub struct Host {
    _state: Option<PathBuf>,
}

impl Host {
    /// A host whose switched-on interfaces are noted in `state` (none: not noted, for tests).
    pub fn new(state: Option<PathBuf>) -> Host {
        Host { _state: state }
    }

    /// At startup: remove the table, and switch back the forwarding a run that ended without
    /// cleaning up had switched on.
    pub fn cleanup(&self, _backend: &mut dyn Backend) -> io::Result<()> {
        Ok(())
    }

    /// A new connection's id.
    pub(crate) fn connection(&self) -> u64 {
        0
    }

    /// Add `entry` for connection `conn`.
    pub(crate) fn add(
        &self,
        _conn: u64,
        _entry: Entry,
        _backend: &mut dyn Backend,
    ) -> Result<(), String> {
        Err("unknown command".into())
    }

    /// Remove connection `conn`'s entries (only those of `tun`, when given).
    pub(crate) fn release(&self, _conn: u64, _tun: Option<&str>, _backend: &mut dyn Backend) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tun: &str, prefix: &str, oif: &str) -> Entry {
        Entry {
            tun: tun.into(),
            prefix: prefix.parse().unwrap(),
            oif: oif.into(),
        }
    }

    #[test]
    fn no_entries_is_no_table() {
        assert_eq!(
            script(&Rules::default()),
            "add table ip chisel_tun_helper\ndelete table ip chisel_tun_helper\n"
        );
    }

    /// The table is replaced whole in one transaction: a masquerade for each entry, forwarded
    /// traffic from the outgoing interface to the TUN only for flows that already exist, and on an
    /// interface the helper switched forwarding on for, nothing forwarded but to its TUNs.
    #[test]
    fn the_table_holds_each_entry_and_the_guards() {
        let rules = Rules {
            entries: vec![
                entry("chisel-l3", "100.64.0.0/16", "eth0"),
                entry("chisel-l3", "100.65.0.0/16", "eth0"),
                entry("chisel1", "100.66.0.0/16", "eth0"),
            ],
            guarded: vec!["eth0".into()],
        };
        let expected = "\
add table ip chisel_tun_helper
delete table ip chisel_tun_helper
add table ip chisel_tun_helper
add chain ip chisel_tun_helper postrouting { type nat hook postrouting priority srcnat; policy accept; }
add chain ip chisel_tun_helper forward { type filter hook forward priority filter; policy accept; }
add rule ip chisel_tun_helper postrouting ip saddr 100.64.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper postrouting ip saddr 100.65.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper postrouting ip saddr 100.66.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel-l3\" ct state established,related accept
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel-l3\" drop
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel1\" ct state established,related accept
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel1\" drop
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname != { \"chisel-l3\", \"chisel1\" } drop
";
        assert_eq!(script(&rules), expected);
    }
}
