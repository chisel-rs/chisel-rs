//! Forwarding and masquerade for a TUN the helper opened (decision 0019 §4, slice L4).
//!
//! Off unless the helper was started with `--allow-nat PREFIX` and `--nat-out IFACE`: a `nat`
//! names a prefix inside an allowed one and an allowed outgoing interface, nothing else. Every
//! rule lives in one nftables table the helper owns ([`TABLE`]), rebuilt whole from [`Host`]'s
//! entries on each change, so what is in the kernel is always exactly what live connections asked
//! for. An outgoing interface whose IPv4 forwarding the helper had to switch on, and a TUN it
//! forwards, is noted in a state file before it is switched, and switched back when its last
//! entry goes; a helper that starts after a crash switches back what the file names, then removes
//! the table ([`Host::cleanup`]).

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::protocol::{self, Cidr};
use crate::server::{Backend, Policy};
use crate::statedir::StateDir;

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
    if *rules == Rules::default() {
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
    // Only replies reach a TUN the helper masquerades or forwards, from any interface: no
    // destination, on the LAN or a bridge that already forwards, can reach the clients (0007).
    let mut tuns: Vec<&str> = pairs.iter().map(|(_, tun)| *tun).collect();
    tuns.extend(rules.forwarded.iter().map(String::as_str));
    let mut seen = BTreeSet::new();
    for tun in tuns.into_iter().filter(|tun| seen.insert(*tun)) {
        let to = format!("add rule ip {t} forward oifname \"{tun}\"");
        line(format!("{to} ct state established,related accept"));
        line(format!("{to} drop"));
    }
    for oif in &rules.guarded {
        let tuns: Vec<String> = pairs
            .iter()
            .filter(|(o, _)| o == oif)
            .map(|(_, tun)| format!("\"{tun}\""))
            .collect();
        // No masquerade left (its forwarding would not switch back): nothing is forwarded from it.
        match tuns.is_empty() {
            true => line(format!("add rule ip {t} forward iifname \"{oif}\" drop")),
            false => line(format!(
                "add rule ip {t} forward iifname \"{oif}\" oifname != {{ {} }} drop",
                tuns.join(", ")
            )),
        }
    }
    s
}

/// The helper's NAT entries across all its connections, and the forwarding it switched on.
#[derive(Debug, Default)]
pub struct Host {
    /// Where the switched-on interfaces are noted, one a line: `out NAME` for an outgoing
    /// interface, `tun NAME` for a TUN.
    state: Option<PathBuf>,
    /// The state file's directory, once opened and checked.
    dir: OnceLock<StateDir>,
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

    /// The state file's text: every interface and TUN whose forwarding the helper switched on.
    fn state(&self) -> String {
        let tuns: BTreeSet<&String> = self.forwarded.iter().map(|(_, t)| t).collect();
        let outs = self.guarded.iter().map(|n| format!("out {n}\n"));
        outs.chain(tuns.iter().map(|t| format!("tun {t}\n")))
            .collect()
    }
}

/// Whether `e` says the interface is gone: there is nothing left to switch back.
fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENODEV))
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

    /// The state file's directory, opened and checked once (created when `create`); `None` when
    /// there is no state file, or its directory is not there and not to be created.
    fn state_dir(&self, create: bool) -> io::Result<Option<&StateDir>> {
        if let Some(dir) = self.dir.get() {
            return Ok(Some(dir));
        }
        let Some(path) = &self.state else {
            return Ok(None);
        };
        Ok(StateDir::open(path, create)?.map(|dir| self.dir.get_or_init(|| dir)))
    }

    /// At startup: switch back the forwarding a run that ended without cleaning up had switched
    /// on, then remove the table. Without `--allow-nat` there is nothing to do unless an earlier
    /// run left a state file (a missing directory is nothing to clean, and is created only with
    /// `--allow-nat`). What it skipped comes back to be logged: a name this helper could not have
    /// written (not an interface name, nor a TUN of its prefix), or an interface that is gone. Any
    /// other failure leaves the table and its names in the file, and is an error.
    pub fn cleanup(&self, policy: &Policy, backend: &mut dyn Backend) -> io::Result<Vec<String>> {
        let nat = !policy.allow_nat.is_empty();
        let mut notes = Vec::new();
        let dir = self.state_dir(nat)?;
        let text = match dir {
            Some(dir) => dir.read()?,
            None => None,
        };
        if text.is_none() && !nat {
            return Ok(notes);
        }
        let mut left = String::new();
        let mut failed = None;
        for line in text.as_deref().unwrap_or_default().lines() {
            let name = match line.split_once(' ') {
                // Whatever --nat-out says now: an earlier run may have had another, or NAT at all.
                Some(("out", n)) if protocol::valid_iface(n).is_ok() => n,
                Some(("tun", n)) if protocol::valid_name(n, &policy.name_prefix).is_ok() => n,
                _ => {
                    notes.push(format!("ignored {line:?} in the state file"));
                    continue;
                }
            };
            match backend.set_forwarding(name, false) {
                Ok(()) => {}
                Err(e) if gone(&e) => {
                    notes.push(format!("{name} is gone: its forwarding went with it"));
                }
                Err(e) => {
                    left.push_str(&format!("{line}\n"));
                    failed.get_or_insert(io::Error::new(e.kind(), format!("{name}: {e}")));
                }
            }
        }
        if let Some(e) = failed {
            if let Some(dir) = dir {
                dir.write(&left)?;
            }
            return Err(e);
        }
        backend.apply_nat(&Rules::default())?;
        if let Some(dir) = dir {
            dir.remove()?;
        }
        Ok(notes)
    }

    /// Note the switched-on interfaces and TUNs before they are switched, so a crash cannot
    /// lose them.
    fn note(&self, inner: &Inner) -> io::Result<()> {
        let Some(dir) = self.state_dir(true)? else {
            return Ok(());
        };
        let text = inner.state();
        match text.is_empty() {
            true => dir.remove(),
            false => dir.write(&text),
        }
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
            if let Err(e) = self.note(&inner) {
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
            if let Err(e) = self.note(&inner) {
                inner.forwarded.pop();
                return Err(format!("the state file: {e}"));
            }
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
    /// TUNs' forwarding is switched off first, then the table lets go of them. A TUN whose
    /// forwarding will not switch off (and is not gone) keeps its drop, noted for the next start.
    pub(crate) fn release(&self, conn: u64, tun: Option<&str>, backend: &mut dyn Backend) {
        let mut inner = self.lock();
        let mine = |c: &u64, name: &str| *c == conn && tun.is_none_or(|t| name == t);
        let before = inner.entries.len() + inner.forwarded.len();
        let mut stuck = false;
        inner.forwarded.retain(|(c, name)| {
            if !mine(c, name) {
                return true;
            }
            match backend.set_forwarding(name, false) {
                Err(e) if !gone(&e) => {
                    eprintln!(
                        "chisel-tun-helper: {name}: forwarding stays on ({e}); its drop stays"
                    );
                    stuck = true;
                    true
                }
                _ => false,
            }
        });
        inner.entries.retain(|(c, e)| !mine(c, &e.tun));
        if inner.entries.len() + inner.forwarded.len() != before || stuck {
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
            match backend.set_forwarding(&oif, false) {
                Err(e) if !gone(&e) => {
                    eprintln!(
                        "chisel-tun-helper: {oif}: forwarding stays on ({e}); its guard stays"
                    );
                }
                _ => {
                    inner.guarded.remove(&oif);
                }
            }
        }
        let _ = backend.apply_nat(&inner.rules());
        let _ = self.note(inner);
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
    /// in on its TUN only (crs-rqvn review), forwarded traffic to the TUN from any interface only
    /// for flows that already exist (0007: destinations cannot reach clients), and on an interface
    /// the helper switched forwarding on for, nothing forwarded but to its TUNs.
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
add rule ip chisel_tun_helper forward oifname \"chisel-l3\" ct state established,related accept
add rule ip chisel_tun_helper forward oifname \"chisel-l3\" drop
add rule ip chisel_tun_helper forward oifname \"chisel1\" ct state established,related accept
add rule ip chisel_tun_helper forward oifname \"chisel1\" drop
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

    /// crs-rqvn review: on a host where other interfaces already forward (a bridge, a LAN), only
    /// replies reach a TUN the helper forwards, as for one it masquerades.
    #[test]
    fn only_replies_reach_a_forwarded_tun() {
        let rules = Rules {
            forwarded: vec!["chisel0".into()],
            ..Rules::default()
        };
        let script = script(&rules);
        assert!(
            script.contains(
                "add rule ip chisel_tun_helper forward oifname \"chisel0\" ct state established,related accept\nadd rule ip chisel_tun_helper forward oifname \"chisel0\" drop\n"
            ),
            "{script}"
        );
    }

    /// crs-rqvn review: an outgoing interface the helper could not switch back, with no
    /// masquerade left, forwards nothing at all rather than everything.
    #[test]
    fn a_guarded_interface_without_masquerades_forwards_nothing() {
        let rules = Rules {
            guarded: vec!["eth0".into()],
            ..Rules::default()
        };
        let script = script(&rules);
        assert!(
            script.ends_with("add rule ip chisel_tun_helper forward iifname \"eth0\" drop\n"),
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
            script.contains("add rule ip chisel_tun_helper forward iifname \"chisel0\" drop\n"),
            "{script}"
        );
        assert!(!script.contains("masquerade"), "{script}");
    }
}
