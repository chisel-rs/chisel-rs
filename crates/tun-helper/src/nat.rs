//! Forwarding and masquerade for a TUN the helper opened (decision 0019 §4, slice L4).
//!
//! Off unless the helper was started with `--allow-nat PREFIX` and `--nat-out IFACE`: a `nat`
//! names a prefix inside an allowed one and an allowed outgoing interface, nothing else. Every
//! rule lives in one nftables table the helper owns ([`TABLE`]), rebuilt whole from [`Host`]'s
//! entries on each change, so what is in the kernel is always exactly what live connections asked
//! for. An outgoing interface whose IPv4 forwarding the helper had to switch on is noted in a state
//! file before it is switched, and switched back when its last entry goes; a helper that starts
//! after a crash removes the table and switches back what the file names ([`Host::cleanup`]).

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::protocol::{self, Cidr};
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
    /// TUNs whose forwarding the helper switched on: what they send is forwarded only from their
    /// masquerades' prefixes out of their interfaces, and anything else from them is dropped.
    pub forwarded: Vec<String>,
}

/// The `nft -f` script that makes the table hold `rules` and nothing else, in one transaction.
/// Every name in it has passed [`protocol::valid_name`] or [`protocol::valid_iface`], and every
/// prefix was parsed, so nothing in it is a word of nft's own.
pub fn script(rules: &Rules) -> String {
    let t = TABLE;
    // Adding the table first makes the delete succeed when there is none.
    let mut s = format!("add table ip {t}\ndelete table ip {t}\n");
    if rules.entries.is_empty() && rules.forwarded.is_empty() {
        return s;
    }
    let mut line = |text: String| {
        s.push_str(&text);
        s.push('\n');
    };
    line(format!("add table ip {t}"));
    line(format!(
        "add chain ip {t} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}"
    ));
    line(format!(
        "add chain ip {t} forward {{ type filter hook forward priority filter; policy accept; }}"
    ));
    for e in &rules.entries {
        line(format!(
            "add rule ip {t} postrouting iifname \"{}\" ip saddr {} oifname \"{}\" masquerade",
            e.tun, e.prefix, e.oif
        ));
    }
    for tun in &rules.forwarded {
        for e in rules.entries.iter().filter(|e| &e.tun == tun) {
            line(format!(
                "add rule ip {t} forward iifname \"{tun}\" ip saddr {} oifname \"{}\" accept",
                e.prefix, e.oif
            ));
        }
        line(format!("add rule ip {t} forward iifname \"{tun}\" drop"));
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for e in &rules.entries {
        if !pairs.contains(&(e.oif.as_str(), e.tun.as_str())) {
            pairs.push((&e.oif, &e.tun));
        }
    }
    for (oif, tun) in &pairs {
        let from = format!("add rule ip {t} forward iifname \"{oif}\" oifname \"{tun}\"");
        line(format!("{from} ct state established,related accept"));
        line(format!("{from} drop"));
    }
    for oif in &rules.guarded {
        let tuns: Vec<String> = pairs
            .iter()
            .filter(|(o, _)| o == oif)
            .map(|(_, tun)| format!("\"{tun}\""))
            .collect();
        if !tuns.is_empty() {
            line(format!(
                "add rule ip {t} forward iifname \"{oif}\" oifname != {{ {} }} drop",
                tuns.join(", ")
            ));
        }
    }
    s
}

/// The helper's NAT entries across all its connections, and the forwarding it switched on.
#[derive(Debug, Default)]
pub struct Host {
    /// Where the switched-on interfaces are noted, one name a line.
    state: Option<PathBuf>,
    next: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Each entry with the connection that added it.
    entries: Vec<(u64, Entry)>,
    guarded: BTreeSet<String>,
    /// Each TUN whose forwarding is on, with the connection that switched it.
    forwarded: Vec<(u64, String)>,
}

impl Inner {
    fn rules(&self) -> Rules {
        Rules {
            entries: self.entries.iter().map(|(_, e)| e.clone()).collect(),
            guarded: self.guarded.iter().cloned().collect(),
            forwarded: self.forwarded.iter().map(|(_, t)| t.clone()).collect(),
        }
    }

    fn uses(&self, oif: &str) -> bool {
        self.entries.iter().any(|(_, e)| e.oif == oif)
    }
}

impl Host {
    /// A host whose switched-on interfaces are noted in `state` (none: not noted, for tests).
    pub fn new(state: Option<PathBuf>) -> Host {
        Host {
            state,
            ..Host::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// At startup: remove the table, and switch back the forwarding a run that ended without
    /// cleaning up had switched on.
    pub fn cleanup(&self, backend: &mut dyn Backend) -> io::Result<()> {
        backend.apply_nat(&Rules::default())?;
        let Some(path) = &self.state else {
            return Ok(());
        };
        let text = match std::fs::read_to_string(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        // The file is the helper's own; a line that is not an interface name is never used.
        for name in text.lines().filter(|n| protocol::valid_iface(n).is_ok()) {
            backend.set_forwarding(name, false)?;
        }
        std::fs::remove_file(path)
    }

    /// Note the switched-on interfaces before they are switched, so a crash cannot lose them.
    fn note(&self, guarded: &BTreeSet<String>) -> io::Result<()> {
        let Some(path) = &self.state else {
            return Ok(());
        };
        if guarded.is_empty() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            };
        }
        let text: String = guarded.iter().map(|n| format!("{n}\n")).collect();
        let fresh = path.with_extension("new");
        std::fs::write(&fresh, text)?;
        std::fs::rename(fresh, path)
    }

    /// A new connection's id.
    pub(crate) fn connection(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// How many entries connection `conn` has.
    pub(crate) fn count(&self, conn: u64) -> usize {
        self.lock()
            .entries
            .iter()
            .filter(|(c, _)| *c == conn)
            .count()
    }

    /// Add `entry` for connection `conn`: its rules first (with the guard, if its interface must be
    /// switched on), then the interface's forwarding. A failure undoes what was done.
    pub(crate) fn add(
        &self,
        conn: u64,
        entry: Entry,
        backend: &mut dyn Backend,
    ) -> Result<(), String> {
        let mut inner = self.lock();
        if inner.entries.iter().any(|(_, e)| *e == entry) {
            return Err(format!(
                "{} is already masqueraded out of {}",
                entry.prefix, entry.oif
            ));
        }
        let oif = entry.oif.clone();
        let switch = !inner.uses(&oif)
            && !backend
                .forwarding(&oif)
                .map_err(|e| format!("{oif}: {e}"))?;
        if switch {
            inner.guarded.insert(oif.clone());
            if let Err(e) = self.note(&inner.guarded) {
                inner.guarded.remove(&oif);
                return Err(format!("the state file: {e}"));
            }
        }
        inner.entries.push((conn, entry));
        let applied = backend.apply_nat(&inner.rules()).and_then(|()| {
            if switch {
                backend.set_forwarding(&oif, true)
            } else {
                Ok(())
            }
        });
        if let Err(e) = applied {
            inner.entries.pop();
            self.settle(&mut inner, backend);
            return Err(e.to_string());
        }
        Ok(())
    }

    /// Switch connection `conn`'s TUN `tun` forwarding on or off. On, the table first holds it to
    /// its masquerades (T-L3-5); off, it is switched off before the table lets go of it.
    pub(crate) fn forward(
        &self,
        conn: u64,
        tun: &str,
        on: bool,
        backend: &mut dyn Backend,
    ) -> Result<(), String> {
        let mut inner = self.lock();
        let held = inner.forwarded.iter().any(|(c, t)| *c == conn && t == tun);
        if !on {
            backend
                .set_forwarding(tun, false)
                .map_err(|e| e.to_string())?;
            if held {
                inner.forwarded.retain(|(c, t)| *c != conn || t != tun);
                self.settle(&mut inner, backend);
            }
            return Ok(());
        }
        if !held {
            inner.forwarded.push((conn, tun.to_string()));
            if let Err(e) = backend.apply_nat(&inner.rules()) {
                inner.forwarded.pop();
                self.settle(&mut inner, backend);
                return Err(e.to_string());
            }
        }
        if let Err(e) = backend.set_forwarding(tun, true) {
            if !held {
                inner.forwarded.pop();
                self.settle(&mut inner, backend);
            }
            return Err(e.to_string());
        }
        Ok(())
    }

    /// Remove connection `conn`'s entries and forwarding (only those of `tun`, when given): its
    /// TUNs' forwarding is switched off first (best effort: the device goes with its last
    /// descriptor), then the table lets go of them.
    pub(crate) fn release(&self, conn: u64, tun: Option<&str>, backend: &mut dyn Backend) {
        let mut inner = self.lock();
        let mine = |c: &u64, name: &str| *c == conn && tun.is_none_or(|t| name == t);
        let before = inner.entries.len() + inner.forwarded.len();
        for (_, name) in inner.forwarded.iter().filter(|(c, n)| mine(c, n)) {
            let _ = backend.set_forwarding(name, false);
        }
        inner.forwarded.retain(|(c, n)| !mine(c, n));
        inner.entries.retain(|(c, e)| !mine(c, &e.tun));
        if inner.entries.len() + inner.forwarded.len() != before {
            self.settle(&mut inner, backend);
        }
    }

    /// Switch back the interfaces no entry uses any more, then apply what is left (best effort:
    /// what fails stays noted for the next start).
    fn settle(&self, inner: &mut Inner, backend: &mut dyn Backend) {
        let unused: Vec<String> = inner
            .guarded
            .iter()
            .filter(|oif| !inner.uses(oif))
            .cloned()
            .collect();
        for oif in unused {
            if backend.set_forwarding(&oif, false).is_ok() {
                inner.guarded.remove(&oif);
            }
        }
        let _ = backend.apply_nat(&inner.rules());
        let _ = self.note(&inner.guarded);
    }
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

    /// The table is replaced whole in one transaction: a masquerade for each entry, of what came
    /// in on its TUN only (crs-rqvn review), forwarded traffic from the outgoing interface to the
    /// TUN only for flows that already exist, and on an interface the helper switched forwarding
    /// on for, nothing forwarded but to its TUNs.
    #[test]
    fn the_table_holds_each_entry_and_the_guards() {
        let rules = Rules {
            entries: vec![
                entry("chisel-l3", "100.64.0.0/16", "eth0"),
                entry("chisel-l3", "100.65.0.0/16", "eth0"),
                entry("chisel1", "100.66.0.0/16", "eth0"),
            ],
            guarded: vec!["eth0".into()],
            forwarded: Vec::new(),
        };
        let expected = "\
add table ip chisel_tun_helper
delete table ip chisel_tun_helper
add table ip chisel_tun_helper
add chain ip chisel_tun_helper postrouting { type nat hook postrouting priority srcnat; policy accept; }
add chain ip chisel_tun_helper forward { type filter hook forward priority filter; policy accept; }
add rule ip chisel_tun_helper postrouting iifname \"chisel-l3\" ip saddr 100.64.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper postrouting iifname \"chisel-l3\" ip saddr 100.65.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper postrouting iifname \"chisel1\" ip saddr 100.66.0.0/16 oifname \"eth0\" masquerade
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel-l3\" ct state established,related accept
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel-l3\" drop
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel1\" ct state established,related accept
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname \"chisel1\" drop
add rule ip chisel_tun_helper forward iifname \"eth0\" oifname != { \"chisel-l3\", \"chisel1\" } drop
";
        assert_eq!(script(&rules), expected);
    }

    /// T-L3-5 (crs-rqvn review): a TUN the helper forwards may send only its own prefixes, and
    /// only out of the interfaces they are masqueraded through; anything else from it is dropped
    /// (another interface, another TUN, a source outside its prefixes).
    #[test]
    fn a_forwarded_tun_sends_only_its_prefixes_out_of_their_interfaces() {
        let rules = Rules {
            entries: vec![
                entry("chisel-l3", "100.64.0.0/16", "eth0"),
                entry("chisel-l3", "100.65.0.0/16", "wg0"),
                entry("chisel1", "100.66.0.0/16", "eth0"),
            ],
            guarded: Vec::new(),
            forwarded: vec!["chisel-l3".into(), "chisel1".into()],
        };
        let script = script(&rules);
        let forward: Vec<&str> = script
            .lines()
            .filter(|l| l.contains(" forward iifname \"chisel"))
            .collect();
        assert_eq!(
            forward,
            [
                "add rule ip chisel_tun_helper forward iifname \"chisel-l3\" ip saddr 100.64.0.0/16 oifname \"eth0\" accept",
                "add rule ip chisel_tun_helper forward iifname \"chisel-l3\" ip saddr 100.65.0.0/16 oifname \"wg0\" accept",
                "add rule ip chisel_tun_helper forward iifname \"chisel-l3\" drop",
                "add rule ip chisel_tun_helper forward iifname \"chisel1\" ip saddr 100.66.0.0/16 oifname \"eth0\" accept",
                "add rule ip chisel_tun_helper forward iifname \"chisel1\" drop",
            ],
            "{script}"
        );
    }

    /// A TUN forwarded before (or without) a masquerade forwards nothing: the table holds its
    /// drop alone.
    #[test]
    fn a_forwarded_tun_without_masquerades_forwards_nothing() {
        let rules = Rules {
            forwarded: vec!["chisel0".into()],
            ..Rules::default()
        };
        let script = script(&rules);
        assert!(
            script.ends_with("add rule ip chisel_tun_helper forward iifname \"chisel0\" drop\n"),
            "{script}"
        );
        assert!(!script.contains("masquerade"), "{script}");
    }
}
