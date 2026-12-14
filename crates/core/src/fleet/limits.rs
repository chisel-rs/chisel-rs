//! A node's admin limits (decision 0015 §7): the local, un-pushable file that bounds every
//! admin, whatever its grant says. Pure: a server node and a client node read it alike
//! (decision 0017).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::{DEFAULT_SCOPES, SCOPES};
use crate::fleet::enrol::JoinRole;
use crate::fleet::pull::{Pull, RawPull};
use crate::fleet::release::{MAX_PART_BYTES, MIN_PART_BYTES};
use crate::prefix::Prefix;

/// What `--admin-limits` says, or the defaults of a node without the file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The most the node lets any admin change: a grant's scopes are intersected with these.
    pub scopes: Vec<String>,
    pub ceiling: Ceiling,
    /// A floor for the distinct signers a bundle needs, raising whatever the grant asks.
    pub approvals: u32,
    pub apply: Apply,
    /// The longest `not_after` the node accepts on a grant, in days; `None`: the flag's.
    pub max_grant_days: Option<u32>,
    /// The forms of push the node takes (decision 0021 §4).
    pub accept: Accept,
    /// The longest a release may live, from `issued` to `not_after`, in days (0021 §4).
    pub max_release_days: u32,
    /// The largest release part the node reads (0021 §3).
    pub max_bundle_bytes: usize,
    /// The node-side pull (0015 §11); `None`: the node never fetches.
    pub pull: Option<Pull>,
    /// The most a join grants (0015 §14.1): `reader` unless the file says `operator`.
    pub join_role: JoinRole,
    /// The longest grant a join makes, in days; `max_grant_days` lowers it.
    pub join_max_days: u32,
    /// The scopes a join may grant, before the §7 scopes bound them; `None`: the §7 defaults.
    pub join_scopes: Option<Vec<String>>,
}

/// Which forms of push a node takes: under `accept: ["release"]` one stolen key cannot change
/// the node outside the release history with a single bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Accept {
    pub bundle: bool,
    pub release: bool,
}

impl Accept {
    pub const BOTH: Accept = Accept {
        bundle: true,
        release: true,
    };

    fn read(forms: &[String]) -> Result<Accept, String> {
        let mut accept = Accept {
            bundle: false,
            release: false,
        };
        if forms.is_empty() {
            return Err("accept names no form".into());
        }
        for form in forms {
            let taken = match form.as_str() {
                "bundle" => &mut accept.bundle,
                "release" => &mut accept.release,
                other => return Err(format!("accept names an unknown form {other:?}")),
            };
            if std::mem::replace(taken, true) {
                return Err(format!("accept names {form:?} twice"));
            }
        }
        Ok(accept)
    }
}

/// What a node without `join_max_days` takes (0015 §14.1).
const DEFAULT_JOIN_MAX_DAYS: u32 = 7;

/// What a node without `max_release_days` takes (0021, question 6).
const DEFAULT_MAX_RELEASE_DAYS: u32 = 7;

/// Bounds on what a pushed config may grant, checked on the result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ceiling {
    /// Every pushed `vpn.allow` network must lie within one of these; `None`: unbounded.
    pub vpn_allow_within: Option<Vec<Prefix>>,
    /// The addresses a pushed `listen` may bind; empty: none.
    pub listen_within: Vec<Prefix>,
    /// The ports a pushed `listen` may bind, inclusive.
    pub listen_ports: (u16, u16),
    /// A cap on a pushed `mappings.max`.
    pub mappings_max: Option<u16>,
    /// A pushed mapping may not lift the internal-address refusal of 0011.
    pub never_internal: bool,
}

/// What the node does with a verified bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Apply {
    /// Apply it.
    Auto,
    /// Hold it until the local operator accepts it.
    LocalApproval,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            scopes: DEFAULT_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
            ceiling: Ceiling::default(),
            approvals: 1,
            apply: Apply::Auto,
            max_grant_days: None,
            accept: Accept::BOTH,
            max_release_days: DEFAULT_MAX_RELEASE_DAYS,
            max_bundle_bytes: crate::fleet::bundle::MAX_BYTES,
            pull: None,
            join_role: JoinRole::Reader,
            join_max_days: DEFAULT_JOIN_MAX_DAYS,
            join_scopes: None,
        }
    }
}

impl Default for Ceiling {
    fn default() -> Ceiling {
        Ceiling {
            vpn_allow_within: None,
            listen_within: Vec::new(),
            listen_ports: DEFAULT_LISTEN_PORTS,
            mappings_max: None,
            never_internal: true,
        }
    }
}

/// The ports a pushed `listen` may bind when the file names none: the unprivileged ones.
const DEFAULT_LISTEN_PORTS: (u16, u16) = (1024, 65535);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ceiling: RawCeiling,
    approvals: Option<u32>,
    apply: Option<String>,
    max_grant_days: Option<u32>,
    accept: Option<Vec<String>>,
    max_release_days: Option<u32>,
    max_bundle_bytes: Option<usize>,
    /// Read as a value first: serde would take a struct from an array of its fields too.
    pull: Option<Value>,
    join_role: Option<String>,
    join_max_days: Option<u32>,
    join_scopes: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCeiling {
    vpn_allow_within: Option<Vec<String>>,
    #[serde(default)]
    listen_within: Vec<String>,
    listen_ports: Option<String>,
    mappings_max: Option<u16>,
    never_internal: Option<bool>,
}

impl Limits {
    /// Read a limits file's content. Strict, as the identities file is: an unknown key, scope
    /// or value fails the load.
    pub fn parse(text: &str) -> Result<Limits, String> {
        let raw: RawLimits = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let defaults = Limits::default();
        let scopes = raw.scopes.unwrap_or(defaults.scopes);
        let unknown = scopes.iter().chain(raw.join_scopes.iter().flatten());
        if let Some(scope) = unknown.into_iter().find(|s| !SCOPES.contains(&s.as_str())) {
            return Err(format!("unknown scope {scope:?}"));
        }
        let join_role = match raw.join_role.as_deref() {
            None => JoinRole::Reader,
            Some(role) => JoinRole::parse(role).map_err(|e| format!("join_role: {e}"))?,
        };
        if raw.join_max_days == Some(0) {
            return Err("join_max_days must be at least 1".into());
        }
        let approvals = raw.approvals.unwrap_or(1);
        if approvals == 0 {
            return Err("approvals must be at least 1".into());
        }
        let apply = match raw.apply.as_deref() {
            None | Some("auto") => Apply::Auto,
            Some("local-approval") => Apply::LocalApproval,
            Some(other) => {
                return Err(format!(
                    "apply is {other:?}, not \"auto\" or \"local-approval\""
                ));
            }
        };
        if raw.max_grant_days == Some(0) {
            return Err("max_grant_days must be at least 1".into());
        }
        if raw.max_release_days == Some(0) {
            return Err("max_release_days must be at least 1".into());
        }
        let max_bundle_bytes = raw.max_bundle_bytes.unwrap_or(defaults.max_bundle_bytes);
        if !(MIN_PART_BYTES..=MAX_PART_BYTES).contains(&max_bundle_bytes) {
            return Err(format!(
                "max_bundle_bytes must be from {MIN_PART_BYTES} to {MAX_PART_BYTES}"
            ));
        }
        Ok(Limits {
            scopes,
            ceiling: raw.ceiling.read()?,
            approvals,
            apply,
            max_grant_days: raw.max_grant_days,
            accept: match raw.accept {
                Some(forms) => Accept::read(&forms)?,
                None => Accept::BOTH,
            },
            max_release_days: raw.max_release_days.unwrap_or(DEFAULT_MAX_RELEASE_DAYS),
            max_bundle_bytes,
            pull: raw.pull.map(RawPull::from_value).transpose()?,
            join_role,
            join_max_days: raw.join_max_days.unwrap_or(DEFAULT_JOIN_MAX_DAYS),
            join_scopes: raw.join_scopes,
        })
    }

    /// The scopes a join grants here: `join_scopes` (or the §7 defaults) within `scopes`.
    pub fn join_scopes(&self) -> Vec<String> {
        let defaults: Vec<String> = DEFAULT_SCOPES.iter().map(|s| (*s).to_owned()).collect();
        self.scopes_for(self.join_scopes.as_ref().unwrap_or(&defaults))
    }

    /// The longest grant a join makes here, in days: `join_max_days`, lowered by
    /// `max_grant_days`.
    pub fn join_days(&self) -> u32 {
        self.join_max_days
            .min(self.max_grant_days.unwrap_or(u32::MAX))
    }

    /// The scopes an admin whose grant names `grant` may touch on this node: each scope both
    /// cover, in the order of 0015 §15's list, sorted.
    pub fn scopes_for(&self, grant: &[String]) -> Vec<String> {
        let mut scopes: Vec<String> = SCOPES
            .iter()
            .filter(|s| covers(grant, s) && covers(&self.scopes, s))
            .map(|s| (*s).to_owned())
            .collect();
        scopes.sort();
        scopes
    }

    /// The distinct signers a bundle needs for a grant asking for `grant`: the node's floor
    /// raises it.
    pub fn approvals_for(&self, grant: u32) -> u32 {
        grant.max(self.approvals)
    }

    /// The most bytes of a pushed or pulled document the node reads: a single bundle's cap or
    /// `max_bundle_bytes`, whichever is larger.
    pub fn largest_document(&self) -> usize {
        self.max_bundle_bytes.max(crate::fleet::bundle::MAX_BYTES)
    }

    /// What `describe` reports of the limits (0015 §3).
    pub fn describe(&self) -> Value {
        json!({"scopes": self.scopes, "approvals": self.approvals})
    }
}

impl RawCeiling {
    fn read(self) -> Result<Ceiling, String> {
        let prefixes = |name: &str, list: Vec<String>| {
            list.iter()
                .map(|p| Prefix::parse(p).map_err(|e| format!("ceiling {name} {p:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()
        };
        if self.mappings_max == Some(0) {
            return Err("ceiling mappings_max must be at least 1".into());
        }
        Ok(Ceiling {
            vpn_allow_within: self
                .vpn_allow_within
                .map(|list| prefixes("vpn_allow_within", list))
                .transpose()?,
            listen_within: prefixes("listen_within", self.listen_within)?,
            listen_ports: match self.listen_ports {
                Some(range) => port_range(&range).ok_or_else(|| {
                    format!("ceiling listen_ports {range:?} is not a range like 1024-65535")
                })?,
                None => DEFAULT_LISTEN_PORTS,
            },
            mappings_max: self.mappings_max,
            never_internal: self.never_internal.unwrap_or(true),
        })
    }
}

/// `low-high` or a single port, low not above high.
fn port_range(text: &str) -> Option<(u16, u16)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let (low, high) = (low.parse().ok()?, high.parse().ok()?);
    (low <= high).then_some((low, high))
}

/// Whether `scopes` covers `scope`: it names it, or a scope it is part of (`identities`
/// covers `identities.vpn`).
pub fn covers(scopes: &[String], scope: &str) -> bool {
    scopes.iter().any(|s| {
        scope == s
            || scope
                .strip_prefix(s.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| Prefix::parse(p).unwrap()).collect()
    }

    /// 0015 §7: without the file, the default scopes leave out `identities.remotes`,
    /// `listen` and `forwards`, one signer is enough and verified bundles apply.
    #[test]
    fn the_defaults_are_narrow() {
        let limits = Limits::default();
        assert_eq!(
            limits.scopes,
            strings(&["identities.vpn", "identities.mappings", "policy"])
        );
        assert_eq!(limits.approvals, 1);
        assert_eq!(limits.apply, Apply::Auto);
        assert_eq!(limits.max_grant_days, None);
        assert_eq!(limits.ceiling.vpn_allow_within, None);
        assert!(limits.ceiling.listen_within.is_empty());
        assert_eq!(limits.ceiling.listen_ports, (1024, 65535));
        assert!(limits.ceiling.never_internal);
        assert_eq!(Limits::parse("{}").unwrap(), limits);
    }

    /// 0015 §7's example file reads as written.
    #[test]
    fn the_example_file_reads() {
        let limits = Limits::parse(
            &json!({
                "scopes": ["identities.vpn", "identities.mappings", "policy", "listen"],
                "ceiling": {
                    "vpn_allow_within": ["10.0.0.0/8", "192.168.0.0/16"],
                    "listen_within": ["10.0.0.0/8", "127.0.0.0/8"],
                    "listen_ports": "1024-65535",
                    "mappings_max": 20,
                    "never_internal": false
                },
                "approvals": 2,
                "apply": "local-approval",
                "max_grant_days": 7
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(limits.scopes.len(), 4);
        assert_eq!(
            limits.ceiling.vpn_allow_within,
            Some(prefixes(&["10.0.0.0/8", "192.168.0.0/16"]))
        );
        assert_eq!(
            limits.ceiling.listen_within,
            prefixes(&["10.0.0.0/8", "127.0.0.0/8"])
        );
        assert_eq!(limits.ceiling.listen_ports, (1024, 65535));
        assert_eq!(limits.ceiling.mappings_max, Some(20));
        assert!(!limits.ceiling.never_internal);
        assert_eq!(limits.approvals, 2);
        assert_eq!(limits.apply, Apply::LocalApproval);
        assert_eq!(limits.max_grant_days, Some(7));
    }

    /// The file is strict, as the identities file is: a mistake fails the load, never a
    /// silent default. The keys of later slices (`pull`, `join_*`) are read now; their own
    /// tests say what a bad one does.
    #[test]
    fn a_bad_file_fails_the_load() {
        let cases = [
            (json!({"scope": []}), "unknown field `scope`"),
            (json!({"scopes": ["keys"]}), "unknown scope \"keys\""),
            (json!({"approvals": 0}), "approvals must be at least 1"),
            (json!({"apply": "always"}), "apply is \"always\""),
            (
                json!({"max_grant_days": 0}),
                "max_grant_days must be at least 1",
            ),
            (json!({"ceiling": {"cap": 1}}), "unknown field `cap`"),
            (
                json!({"ceiling": {"vpn_allow_within": ["10.0.0.0/33"]}}),
                "vpn_allow_within",
            ),
            (
                json!({"ceiling": {"listen_ports": "9000-80"}}),
                "listen_ports \"9000-80\"",
            ),
            (
                json!({"ceiling": {"listen_ports": "http"}}),
                "listen_ports \"http\"",
            ),
            (json!({"ceiling": {"mappings_max": 0}}), "mappings_max"),
        ];
        for (file, expected) in cases {
            let err = Limits::parse(&file.to_string()).unwrap_err();
            assert!(err.contains(expected), "{file}: {err}");
        }
        assert!(Limits::parse("[]").is_err());
        assert!(Limits::parse("{").is_err());
    }

    /// 0015 §7: a grant's scopes are intersected with the node's, where a scope covers the
    /// scopes under it (`identities` covers `identities.vpn`).
    #[test]
    fn scopes_are_the_intersection_with_parents_covering_children() {
        let limits = Limits::default();
        assert_eq!(
            limits.scopes_for(&strings(&["identities"])),
            strings(&["identities.mappings", "identities.vpn"])
        );
        assert_eq!(
            limits.scopes_for(&strings(&["policy", "listen"])),
            strings(&["policy"])
        );
        assert!(limits.scopes_for(&[]).is_empty());
        let wide = Limits::parse(r#"{"scopes": ["identities", "listen"]}"#).unwrap();
        assert_eq!(
            wide.scopes_for(&strings(&["identities", "listen", "policy"])),
            strings(&[
                "identities",
                "identities.mappings",
                "identities.remotes",
                "identities.vpn",
                "listen"
            ])
        );
        assert!(covers(&strings(&["identities"]), "identities.remotes"));
        assert!(!covers(&strings(&["identities.vpn"]), "identities"));
        assert!(!covers(&strings(&["identities.vpn"]), "identities.remotes"));
    }

    /// 0015 §7: the node's `approvals` is a floor, never a ceiling.
    #[test]
    fn approvals_are_the_higher_of_grant_and_floor() {
        let floor = Limits::parse(r#"{"approvals": 2}"#).unwrap();
        assert_eq!(floor.approvals_for(1), 2);
        assert_eq!(floor.approvals_for(3), 3);
        assert_eq!(Limits::default().approvals_for(1), 1);
    }

    /// 0021 §4, §9: without the file, a node takes both forms, a release lives at most seven
    /// days and a part is at most 1 MiB.
    #[test]
    fn the_release_limits_default_to_both_forms_seven_days_and_one_mebibyte() {
        let limits = Limits::default();
        assert_eq!(limits.accept, Accept::BOTH);
        assert!(limits.accept.bundle && limits.accept.release);
        assert_eq!(limits.max_release_days, 7);
        assert_eq!(limits.max_bundle_bytes, 1 << 20);
        assert_eq!(Limits::parse("{}").unwrap(), limits);
    }

    /// 0021 §4: `accept` names the forms the node takes; `max_release_days` and
    /// `max_bundle_bytes` read as written.
    #[test]
    fn the_release_limits_read() {
        let limits = Limits::parse(
            &json!({"accept": ["release"], "max_release_days": 2, "max_bundle_bytes": 4194304})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            limits.accept,
            Accept {
                bundle: false,
                release: true
            }
        );
        assert_eq!(limits.max_release_days, 2);
        assert_eq!(limits.max_bundle_bytes, 4 << 20);
        let both = Limits::parse(r#"{"accept": ["bundle", "release"]}"#).unwrap();
        assert_eq!(both.accept, Accept::BOTH);
    }

    /// Every release limit fails closed: no form at all, an unknown or repeated one, zero days,
    /// and a size below 4 KiB or above the 64 MiB a node will ever hold.
    #[test]
    fn a_bad_release_limit_fails_the_load() {
        let cases = [
            (json!({"accept": []}), "accept names no form"),
            (json!({"accept": ["single"]}), "unknown form \"single\""),
            (
                json!({"accept": ["release", "release"]}),
                "names \"release\" twice",
            ),
            (json!({"accept": "release"}), "invalid type"),
            (
                json!({"max_release_days": 0}),
                "max_release_days must be at least 1",
            ),
            (json!({"max_bundle_bytes": 4095}), "max_bundle_bytes"),
            (json!({"max_bundle_bytes": 67108865}), "max_bundle_bytes"),
        ];
        for (file, expected) in cases {
            let err = Limits::parse(&file.to_string()).unwrap_err();
            assert!(err.contains(expected), "{file}: {err}");
        }
        Limits::parse(r#"{"max_bundle_bytes": 4096}"#).unwrap();
        Limits::parse(r#"{"max_bundle_bytes": 67108864}"#).unwrap();
    }

    fn fingerprint() -> String {
        format!("SHA256:{}", "A".repeat(43))
    }

    fn pull(extra: Value) -> Value {
        let mut pull = json!({
            "endpoint": "admin.example.net:443",
            "fingerprint": fingerprint(),
            "fleet": "home",
            "identity": "fleet-admin",
        });
        for (key, value) in extra.as_object().unwrap() {
            match value {
                Value::Null => pull.as_object_mut().unwrap().remove(key),
                _ => pull
                    .as_object_mut()
                    .unwrap()
                    .insert(key.clone(), value.clone()),
            };
        }
        json!({ "pull": pull })
    }

    /// 0015 §11 (question 6): without `pull` the node never fetches; with it, the file names
    /// the endpoint and its pinned host key, the fleet, the identity whose grant a pulled
    /// document is checked under, and the interval: five minutes unless it says otherwise.
    #[test]
    fn the_pull_setting_reads_with_a_five_minute_default() {
        assert_eq!(Limits::default().pull, None);
        let limits = Limits::parse(&pull(json!({})).to_string()).unwrap();
        assert_eq!(
            limits.pull,
            Some(Pull {
                endpoint: "admin.example.net:443".into(),
                fingerprint: fingerprint(),
                every: std::time::Duration::from_secs(300),
                fleet: "home".into(),
                identity: "fleet-admin".into(),
            })
        );
        let every = Limits::parse(&pull(json!({"every": "30s"})).to_string()).unwrap();
        assert_eq!(
            every.pull.unwrap().every,
            std::time::Duration::from_secs(30)
        );
        let day = Limits::parse(&pull(json!({"every": "24h"})).to_string()).unwrap();
        assert_eq!(
            day.pull.unwrap().every,
            std::time::Duration::from_secs(86_400)
        );
    }

    /// The pull setting fails closed: every key but `every` is required, an interval under 30
    /// seconds or over a day is refused, the pin is a key fingerprint, and every string is
    /// bounded and printable, since a log line or the audit may show it.
    #[test]
    fn a_bad_pull_setting_fails_the_load() {
        let long = "a".repeat(257);
        let cases = [
            (pull(json!({"endpoint": null})), "missing field `endpoint`"),
            (
                pull(json!({"fingerprint": null})),
                "missing field `fingerprint`",
            ),
            (pull(json!({"fleet": null})), "missing field `fleet`"),
            (pull(json!({"identity": null})), "missing field `identity`"),
            (pull(json!({"store": "x"})), "unknown field `store`"),
            (
                pull(json!({"every": "29s"})),
                "pull every must be from 30s to 24h",
            ),
            (
                pull(json!({"every": "25h"})),
                "pull every must be from 30s to 24h",
            ),
            (pull(json!({"every": "soon"})), "pull every"),
            (pull(json!({"every": 300})), "invalid type"),
            (pull(json!({"fingerprint": "MD5:aa"})), "pull fingerprint"),
            (
                pull(json!({"fingerprint": format!("SHA256:{}", "A".repeat(42))})),
                "pull fingerprint",
            ),
            (
                pull(json!({"fingerprint": format!("SHA256:{}!", "A".repeat(42))})),
                "pull fingerprint",
            ),
            (pull(json!({"endpoint": ""})), "pull endpoint"),
            (pull(json!({"endpoint": long})), "pull endpoint"),
            (pull(json!({"endpoint": "a\nb"})), "pull endpoint"),
            (pull(json!({"fleet": ""})), "pull fleet"),
            (pull(json!({"fleet": "home\u{1b}[31m"})), "pull fleet"),
            (pull(json!({"identity": ""})), "pull identity"),
            (pull(json!({"identity": "a:b"})), "pull identity"),
            (pull(json!({"identity": "ali\u{202e}ce"})), "pull identity"),
            (pull(json!({"endpoint": "a\u{200b}b"})), "pull endpoint"),
            (pull(json!({"fleet": "ho\u{2028}me"})), "pull fleet"),
            (pull(json!({"identity": "a\tb"})), "pull identity"),
            (json!({"pull": []}), "pull is not an object"),
            (
                json!({"pull": ["admin.example.net:443", fingerprint(), null, "home", "x"]}),
                "pull is not an object",
            ),
        ];
        for (file, expected) in cases {
            let err = Limits::parse(&file.to_string()).unwrap_err();
            assert!(err.contains(expected), "{file}: {err}");
        }
    }

    /// 0015 §14.1: the join keys read with their defaults (`reader`, 7 days, the §7 scopes),
    /// `operator` is the most `join_role` takes, and `owner`, a zero `join_max_days` or an
    /// unknown scope fail the load.
    #[test]
    fn the_join_keys_read_and_never_take_owner() {
        use crate::fleet::enrol::JoinRole;
        let limits = Limits::default();
        assert_eq!(limits.join_role, JoinRole::Reader);
        assert_eq!(limits.join_max_days, 7);
        assert_eq!(
            limits.join_scopes(),
            strings(&["identities.mappings", "identities.vpn", "policy"])
        );
        let limits = Limits::parse(
            &json!({"join_role": "operator", "join_max_days": 2,
                    "join_scopes": ["policy", "listen"]})
            .to_string(),
        )
        .unwrap();
        assert_eq!(limits.join_role, JoinRole::Operator);
        assert_eq!(limits.join_max_days, 2);
        // `listen` is not in the node's §7 scopes, so a join never gets it.
        assert_eq!(limits.join_scopes(), strings(&["policy"]));
        for (file, expected) in [
            (json!({"join_role": "owner"}), "never"),
            (json!({"join_role": "admin"}), "join_role"),
            (
                json!({"join_max_days": 0}),
                "join_max_days must be at least 1",
            ),
            (json!({"join_scopes": ["everything"]}), "unknown scope"),
        ] {
            let err = Limits::parse(&file.to_string()).unwrap_err();
            assert!(err.contains(expected), "{file}: {err}");
        }
    }

    /// `describe` reports the scopes and the floor (0015 §3).
    #[test]
    fn describe_reports_scopes_and_approvals() {
        assert_eq!(
            Limits::default().describe(),
            json!({"scopes": ["identities.vpn", "identities.mappings", "policy"], "approvals": 1})
        );
    }
}
