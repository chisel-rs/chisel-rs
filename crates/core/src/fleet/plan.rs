//! The plan of a bundle on a node (decision 0015 §5, §6): what would change, what is refused
//! and why, and what a person should know before pushing. It changes nothing. Pure: a server
//! node and a client node plan alike (decision 0017).

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use super::limits::{Ceiling, covers};
use crate::admin::Code;
use crate::mappings::Target;
use crate::vpn::VpnPolicy;

/// The node's side of a plan.
#[derive(Debug, Clone, Copy)]
pub struct Current<'a> {
    /// The node's own config as `config.get` shows it: `identities` (each identity's policy
    /// fields, by name) and `policy` (the global policy file, or null).
    pub local: &'a Value,
    /// The pushed config in force, in a bundle's shape; empty until a bundle is applied.
    pub fleet: &'a Map<String, Value>,
    /// Where the node listens: `{"host", "port"}`, if known.
    pub listen: Option<&'a Value>,
    /// The identity of the session asking, whose own access a push may cut.
    pub login: &'a str,
}

/// One changed path.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub path: String,
    pub from: Value,
    pub to: Value,
}

/// One path the node will not take.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub path: String,
    pub code: Code,
    pub reason: String,
}

/// What [`plan`] found.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct Plan {
    pub diff: Vec<Change>,
    pub refused: Vec<Refused>,
    /// Consequences to see before pushing.
    pub effects: Vec<String>,
    /// The apply must carry a confirm window: the push may cut the admin off.
    pub confirm: bool,
    /// The pushed config as it would be: [`Current::fleet`] with the accepted changes.
    pub fleet: Map<String, Value>,
}

impl Plan {
    /// `diff`, `refused` and `effects` as the `plan` answer carries them.
    pub fn to_json(&self) -> Value {
        let diff: Vec<Value> = self
            .diff
            .iter()
            .map(|c| json!({"path": c.path, "from": c.from, "to": c.to}))
            .collect();
        let refused: Vec<Value> = self
            .refused
            .iter()
            .map(|r| json!({"path": r.path, "code": r.code.as_str(), "reason": r.reason}))
            .collect();
        json!({"diff": diff, "refused": refused, "effects": self.effects})
    }
}

/// The sections a bundle's config may hold now, and those 0015 §6 names that no node takes yet.
const SECTIONS: [&str; 3] = ["identities", "policy", "listen"];
const LATER: [&str; 4] = ["vpn", "extensions", "forwards", "limits"];
/// An identity's pushable fields, and the ones that stay on the node whatever a bundle says.
pub const IDENTITY_FIELDS: [&str; 3] = ["remotes", "mappings", "vpn"];
const LOCAL_ONLY: [&str; 4] = ["keys", "certs", "require", "admin"];
pub const POLICY_FIELDS: [&str; 2] = ["allow", "deny"];
const LISTEN_FIELDS: [&str; 2] = ["host", "port"];

/// The prefix of every ceiling refusal.
const OUTSIDE: &str = "outside the node's ceiling: ";

/// Plan `desired`, a bundle's config merged with this node's override, for an admin who may
/// touch `scopes`, under `ceiling`. `Err` is a bundle the node refuses whole (`Invalid`): it
/// carries something no bundle may, or has a shape the schema does not know.
///
/// The node's own files win (0015 §6): a field they set is not pushable, so a pushed value
/// differing from it is a conflict. Ceilings are checked on every value the push would put in
/// force, not on the difference, so two small pushes cannot add up past them.
pub fn plan(
    current: &Current<'_>,
    desired: &Map<String, Value>,
    scopes: &[String],
    ceiling: &Ceiling,
) -> Result<Plan, String> {
    check_schema(desired)?;
    let mut planner = Planner {
        scopes,
        ceiling,
        plan: Plan::default(),
    };
    planner.identities(current, desired);
    planner.policy(current, desired);
    planner.listen(current, desired);
    Ok(planner.plan)
}

/// Refuse what no bundle may carry, naming it, before anything is compared.
pub(crate) fn check_schema(desired: &Map<String, Value>) -> Result<(), String> {
    for (section, value) in desired {
        if LATER.contains(&section.as_str()) {
            return Err(format!("{section} is not pushable yet"));
        }
        if !SECTIONS.contains(&section.as_str()) {
            return Err(format!("{section} is not a pushable section"));
        }
        let fields: &[&str] = match section.as_str() {
            "policy" => &POLICY_FIELDS,
            "listen" => &LISTEN_FIELDS,
            _ => {
                for (name, entry) in object_of(section, value)?.into_iter().flatten() {
                    let path = format!("{section}.{name}");
                    if let Some(entry) = object_of(&path, entry)? {
                        known_fields(&path, entry, &IDENTITY_FIELDS)?;
                    }
                }
                continue;
            }
        };
        if let Some(entry) = object_of(section, value)? {
            known_fields(section, entry, fields)?;
        }
    }
    Ok(())
}

/// `value` as an object; `None` for null.
fn object_of<'a>(path: &str, value: &'a Value) -> Result<Option<&'a Map<String, Value>>, String> {
    match value {
        Value::Null => Ok(None),
        Value::Object(map) => Ok(Some(map)),
        _ => Err(format!("{path} is not an object")),
    }
}

fn known_fields(path: &str, entry: &Map<String, Value>, fields: &[&str]) -> Result<(), String> {
    for field in entry.keys() {
        if LOCAL_ONLY.contains(&field.as_str()) && path.starts_with("identities.") {
            return Err(format!(
                "{path}.{field} is local only: no bundle carries it"
            ));
        }
        if !fields.contains(&field.as_str()) {
            return Err(format!("{path}.{field} is not a pushable field"));
        }
    }
    Ok(())
}

/// The field `name` of the object at `value`, unless absent or null.
fn field<'a>(value: Option<&'a Value>, name: &str) -> Option<&'a Value> {
    value?.get(name).filter(|v| !v.is_null())
}

struct Planner<'a> {
    scopes: &'a [String],
    ceiling: &'a Ceiling,
    plan: Plan,
}

/// One pushable path, as the node has it and as the bundle wants it.
struct Path<'a> {
    path: String,
    scope: String,
    /// Set by the node's own files.
    local: Option<&'a Value>,
    /// Set by the pushed config in force.
    pushed: Option<&'a Value>,
    wanted: Option<&'a Value>,
}

impl Planner<'_> {
    fn identities(&mut self, current: &Current<'_>, desired: &Map<String, Value>) {
        let local = current.local.get("identities");
        let pushed = current.fleet.get("identities");
        let wanted = desired.get("identities");
        let names: BTreeSet<&String> = [pushed, wanted]
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(Map::keys)
            .collect();
        let mut fleet = Map::new();
        for name in names {
            let (local, pushed, wanted) =
                (field(local, name), field(pushed, name), field(wanted, name));
            let mut kept = Map::new();
            let mut changed = false;
            if local.is_none() {
                if wanted
                    .and_then(Value::as_object)
                    .is_some_and(|w| !w.is_empty())
                {
                    self.refuse(
                        format!("identities.{name}"),
                        Code::Conflict,
                        format!("no identity {name} on this node: identities are created locally"),
                    );
                }
                continue;
            }
            for f in IDENTITY_FIELDS {
                let path = Path {
                    path: format!("identities.{name}.{f}"),
                    scope: format!("identities.{f}"),
                    local: field(local, f),
                    pushed: field(pushed, f),
                    wanted: field(wanted, f),
                };
                let ceiling = self.ceiling;
                let check = |value: &Value| identity_field(ceiling, f, value);
                let (value, accepted) = self.consider(&path, check);
                changed |= accepted;
                if let Some(value) = value {
                    kept.insert(f.to_owned(), value.clone());
                }
            }
            if changed {
                self.identity_effect(name, current.login);
            }
            if !kept.is_empty() {
                fleet.insert(name.clone(), kept.into());
            }
        }
        if !fleet.is_empty() {
            self.plan.fleet.insert("identities".into(), fleet.into());
        }
    }

    fn policy(&mut self, current: &Current<'_>, desired: &Map<String, Value>) {
        let (local, pushed, wanted) = (
            current.local.get("policy"),
            current.fleet.get("policy"),
            desired.get("policy"),
        );
        let mut kept = Map::new();
        for f in POLICY_FIELDS {
            let path = Path {
                path: format!("policy.{f}"),
                scope: "policy".into(),
                local: field(local, f),
                pushed: field(pushed, f),
                wanted: field(wanted, f),
            };
            let check = |value: &Value| {
                crate::policy::parse_lists(&json!({f: value}).to_string())
                    .map(drop)
                    .map_err(|e| (Code::Invalid, e))
            };
            if let (Some(value), _) = self.consider(&path, check) {
                kept.insert(f.to_owned(), value.clone());
            }
        }
        if !kept.is_empty() {
            self.plan.fleet.insert("policy".into(), kept.into());
        }
    }

    /// Where the node listens is not an overlay on a local value: a bundle that names it moves
    /// the listener, one that does not leaves it.
    fn listen(&mut self, current: &Current<'_>, desired: &Map<String, Value>) {
        let Some(wanted) = desired.get("listen").filter(|v| !v.is_null()) else {
            return;
        };
        let path = Path {
            path: "listen".into(),
            scope: "listen".into(),
            local: None,
            pushed: current.listen,
            wanted: Some(wanted),
        };
        let ceiling = self.ceiling;
        let (_, accepted) = self.consider(&path, |value| listen_value(ceiling, value));
        if !accepted {
            return;
        }
        self.plan.fleet.insert("listen".into(), wanted.clone());
        let address = |v: Option<&Value>| match v {
            Some(v) => format!("{}:{}", v["host"].as_str().unwrap_or("?"), v["port"]),
            None => "nowhere known".to_owned(),
        };
        self.plan.confirm = true;
        self.plan.effects.push(format!(
            "moves the node's listener from {} to {}: the apply needs a confirm window of at \
             least 60 s, confirmed over the new address",
            address(current.listen),
            address(Some(wanted)),
        ));
    }

    /// Decide one path: unchanged, refused, or a change. Returns the value it holds in the
    /// pushed config afterwards, and whether a change was accepted.
    fn consider<'v>(
        &mut self,
        path: &Path<'v>,
        check: impl FnOnce(&Value) -> Result<(), (Code, String)>,
    ) -> (Option<&'v Value>, bool) {
        // Showing the node's own value back, as `config.get` gave it, asks for nothing.
        if path.wanted == path.pushed || (path.wanted.is_some() && path.wanted == path.local) {
            return (path.pushed, false);
        }
        let refusal = if !covers(self.scopes, &path.scope) {
            Some((
                Code::NotInScope,
                format!("{} is not in this admin's scopes on this node", path.scope),
            ))
        } else if path.wanted.is_some() && path.local.is_some() {
            Some((
                Code::Conflict,
                "set in the node's own file, which wins".to_owned(),
            ))
        } else {
            path.wanted.and_then(|v| check(v).err())
        };
        if let Some((code, reason)) = refusal {
            self.refuse(path.path.clone(), code, reason);
            return (path.pushed, false);
        }
        self.plan.diff.push(Change {
            path: path.path.clone(),
            from: path.pushed.cloned().unwrap_or_default(),
            to: path.wanted.cloned().unwrap_or_default(),
        });
        (path.wanted, true)
    }

    fn refuse(&mut self, path: String, code: Code, reason: String) {
        self.plan.refused.push(Refused { path, code, reason });
    }

    fn identity_effect(&mut self, name: &str, login: &str) {
        let effect = if name == login {
            self.plan.confirm = true;
            format!(
                "changes the policy of {name}, this session's own identity: the apply needs a \
                 confirm window of at least 60 s"
            )
        } else {
            format!("re-checks the live sessions of identity {name} against its new policy")
        };
        self.plan.effects.push(effect);
    }
}

/// The grammar of the node's files, then the ceilings, for an identity's field.
fn identity_field(ceiling: &Ceiling, name: &str, value: &Value) -> Result<(), (Code, String)> {
    let invalid = |e: String| (Code::Invalid, e);
    let outside = |why: String| Err((Code::Limit, format!("{OUTSIDE}{why}")));
    match name {
        "remotes" => {
            // The patterns' own grammar is the node loader's, which reads the result.
            if !value
                .as_array()
                .is_some_and(|l| l.iter().all(Value::is_string))
            {
                return Err(invalid("remotes is not a list of patterns".into()));
            }
        }
        "mappings" => {
            let policy = crate::mappings::parse_policy(value).map_err(invalid)?;
            if let Some(cap) = ceiling.mappings_max
                && policy.max > cap
            {
                return outside(format!("max {} is over mappings_max {cap}", policy.max));
            }
            if ceiling.never_internal {
                for rule in &policy.forward {
                    if let Target::Cidr(p) = &rule.to
                        && (p.within_internal() || p.straddles_internal())
                    {
                        return outside(format!(
                            "forward to {p} reaches internal addresses (never_internal)"
                        ));
                    }
                }
            }
        }
        _ => {
            let policy: VpnPolicy =
                serde_json::from_value(value.clone()).map_err(|e| invalid(e.to_string()))?;
            if let Some(within) = &ceiling.vpn_allow_within {
                for entry in &policy.allow {
                    if !within.iter().any(|w| w.covers(&entry.prefix)) {
                        return outside(format!(
                            "allow {} is not within vpn_allow_within",
                            entry.prefix
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// A listen address, then the ceilings.
fn listen_value(ceiling: &Ceiling, value: &Value) -> Result<(), (Code, String)> {
    let host = value["host"]
        .as_str()
        .and_then(|h| h.parse::<IpAddr>().ok());
    let port = value["port"].as_u64().and_then(|p| u16::try_from(p).ok());
    let (Some(host), Some(port)) = (host, port) else {
        return Err((
            Code::Invalid,
            "listen needs host, an IP address, and port".into(),
        ));
    };
    let (low, high) = ceiling.listen_ports;
    let why = if ceiling.listen_within.is_empty() {
        "the node names no listen_within".to_owned()
    } else if !ceiling.listen_within.iter().any(|p| p.contains(host)) {
        format!("{host} is not within listen_within")
    } else if !(low..=high).contains(&port) {
        format!("port {port} is not within listen_ports {low}-{high}")
    } else {
        return Ok(());
    };
    Err((Code::Limit, format!("{OUTSIDE}{why}")))
}

/// `config` with `patch` applied as a JSON merge patch (RFC 7386): the per-node override of
/// 0015 §5. A patch that is not an object (a node without an entry) changes nothing.
pub fn merge_patch(config: &Map<String, Value>, patch: &Value) -> Map<String, Value> {
    let mut merged = config.clone();
    if let Value::Object(patch) = patch {
        merge_into(&mut merged, patch);
    }
    merged
}

fn merge_into(target: &mut Map<String, Value>, patch: &Map<String, Value>) {
    for (key, value) in patch {
        match value {
            Value::Null => {
                target.remove(key);
            }
            Value::Object(inner) => {
                let slot = target
                    .entry(key.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if !slot.is_object() {
                    *slot = Value::Object(Map::new());
                }
                if let Value::Object(slot) = slot {
                    merge_into(slot, inner);
                }
            }
            other => {
                target.insert(key.clone(), other.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::fleet::limits::Limits;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().expect("an object").clone()
    }

    /// The node's own files: `alice` has remotes and mappings set locally, `bob` only keys.
    fn local() -> Value {
        json!({
            "identities": {
                "alice": {"remotes": ["^a:1$"], "mappings": {"max": 4}},
                "bob": {},
            },
            "policy": {"deny": [{"to": "10.0.0.0/8"}]},
        })
    }

    fn listen() -> Value {
        json!({"host": "10.1.0.1", "port": 8080})
    }

    fn all_scopes() -> Vec<String> {
        crate::admin::SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    fn ceiling(file: Value) -> Ceiling {
        Limits::parse(&json!({"ceiling": file}).to_string())
            .unwrap()
            .ceiling
    }

    fn run(desired: Value, scopes: &[String], ceiling: &Ceiling) -> Result<Plan, String> {
        let (local, listen, fleet) = (local(), listen(), Map::new());
        let current = Current {
            local: &local,
            fleet: &fleet,
            listen: Some(&listen),
            login: "ops",
        };
        plan(&current, &object(desired), scopes, ceiling)
    }

    fn open() -> Ceiling {
        ceiling(json!({"listen_within": ["10.0.0.0/8"], "never_internal": false}))
    }

    /// 0015 §5: planning back what `config.get` showed changes nothing.
    #[test]
    fn the_nodes_own_config_plans_to_nothing() {
        let plan = run(local(), &all_scopes(), &open()).unwrap();
        assert_eq!(plan, Plan::default());
        let with_listen = run(json!({"listen": listen()}), &all_scopes(), &open()).unwrap();
        assert!(with_listen.diff.is_empty(), "{with_listen:?}");
    }

    /// A field the node's files leave unset, in scope, is a change from null.
    #[test]
    fn an_unset_field_in_scope_is_a_change() {
        let desired = json!({"identities": {"bob": {"vpn": {"allow": ["10.9.0.0/24"]}}}});
        let plan = run(desired, &all_scopes(), &open()).unwrap();
        assert_eq!(
            plan.diff,
            [Change {
                path: "identities.bob.vpn".into(),
                from: Value::Null,
                to: json!({"allow": ["10.9.0.0/24"]}),
            }]
        );
        assert!(plan.refused.is_empty());
        assert_eq!(
            plan.fleet,
            object(json!({"identities": {"bob": {"vpn": {"allow": ["10.9.0.0/24"]}}}}))
        );
        assert_eq!(
            plan.effects,
            ["re-checks the live sessions of identity bob against its new policy"]
        );
        assert!(!plan.confirm);
        assert_eq!(
            plan.to_json(),
            json!({
                "diff": [{"path": "identities.bob.vpn", "from": null,
                          "to": {"allow": ["10.9.0.0/24"]}}],
                "refused": [],
                "effects": ["re-checks the live sessions of identity bob against its new policy"],
            })
        );
    }

    /// 0015 §6, §8 step 2: a path outside the admin's scopes is refused, not taken.
    #[test]
    fn a_path_out_of_scope_is_refused() {
        let desired = json!({"identities": {"bob": {"remotes": ["^b:1$"]}}});
        let scopes = Limits::default().scopes_for(&all_scopes());
        let plan = run(desired, &scopes, &open()).unwrap();
        assert!(plan.diff.is_empty());
        assert_eq!(
            plan.refused,
            [Refused {
                path: "identities.bob.remotes".into(),
                code: Code::NotInScope,
                reason: "identities.remotes is not in this admin's scopes on this node".into(),
            }]
        );
        assert!(plan.fleet.is_empty());
    }

    /// 0015 §6: the node's own file wins where both set a field, and a bundle may only name
    /// identities the node has.
    #[test]
    fn a_locally_set_field_and_an_unknown_identity_conflict() {
        let desired = json!({"identities": {
            "alice": {"mappings": {"max": 8}},
            "carol": {"vpn": {"allow": ["10.9.0.0/24"]}},
        }});
        let plan = run(desired, &all_scopes(), &open()).unwrap();
        assert!(plan.diff.is_empty(), "{plan:?}");
        assert_eq!(
            plan.refused,
            [
                Refused {
                    path: "identities.alice.mappings".into(),
                    code: Code::Conflict,
                    reason: "set in the node's own file, which wins".into(),
                },
                Refused {
                    path: "identities.carol".into(),
                    code: Code::Conflict,
                    reason: "no identity carol on this node: identities are created locally".into(),
                },
            ]
        );
    }

    /// 0015 §6: keys, the admin set and secrets are local only: a bundle carrying any is
    /// refused whole, never trimmed. So is a section not pushable yet, or an unknown one.
    #[test]
    fn a_bundle_with_a_local_only_field_or_an_unknown_section_is_invalid() {
        let cases = [
            (
                json!({"identities": {"bob": {"keys": ["ssh-ed25519 AAAA"]}}}),
                "identities.bob.keys is local only: no bundle carries it",
            ),
            (
                json!({"identities": {"bob": {"admin": {"role": "owner"}}}}),
                "identities.bob.admin is local only: no bundle carries it",
            ),
            (
                json!({"identities": {"bob": {"certs": []}}}),
                "identities.bob.certs is local only: no bundle carries it",
            ),
            (
                json!({"identities": {"bob": {"colour": "red"}}}),
                "identities.bob.colour is not a pushable field",
            ),
            (
                json!({"identities": {"bob": "x"}}),
                "identities.bob is not an object",
            ),
            (json!({"forwards": []}), "forwards is not pushable yet"),
            (json!({"keys": {}}), "keys is not a pushable section"),
            (
                json!({"listen": {"host": "10.1.0.2", "tls_key": "k"}}),
                "listen.tls_key is not a pushable field",
            ),
        ];
        for (desired, expected) in cases {
            let err = run(desired.clone(), &all_scopes(), &open()).unwrap_err();
            assert_eq!(err, expected, "{desired}");
        }
    }

    /// A pushed field is read with the same strict grammar as the node's files.
    #[test]
    fn a_field_that_does_not_parse_is_refused() {
        let desired = json!({"identities": {"bob": {"mappings": {"max": 0}}}});
        let plan = run(desired, &all_scopes(), &open()).unwrap();
        assert_eq!(plan.refused.len(), 1, "{plan:?}");
        assert_eq!(plan.refused[0].code, Code::Invalid);
        assert!(plan.refused[0].reason.contains("out of range"), "{plan:?}");
    }

    /// 0015 §7: the ceilings bound the pushed values: `vpn_allow_within`, `mappings_max`
    /// and `never_internal`.
    #[test]
    fn values_past_a_ceiling_are_refused() {
        let ceiling = ceiling(json!({
            "vpn_allow_within": ["10.0.0.0/8"],
            "mappings_max": 5,
        }));
        let desired = json!({"identities": {"bob": {
            "vpn": {"allow": ["192.168.1.0/24"]},
            "mappings": {"max": 6},
        }}});
        let plan = run(desired, &all_scopes(), &ceiling).unwrap();
        let reasons: Vec<_> = plan
            .refused
            .iter()
            .map(|r| (r.path.as_str(), r.code, r.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            [
                (
                    "identities.bob.mappings",
                    Code::Limit,
                    "outside the node's ceiling: max 6 is over mappings_max 5"
                ),
                (
                    "identities.bob.vpn",
                    Code::Limit,
                    "outside the node's ceiling: allow 192.168.1.0/24 is not within vpn_allow_within"
                ),
            ]
        );
        let within = json!({"identities": {"bob": {
            "vpn": {"allow": ["10.9.0.0/24"]},
            "mappings": {"max": 5},
        }}});
        assert!(
            run(within, &all_scopes(), &ceiling)
                .unwrap()
                .refused
                .is_empty()
        );

        let internal = json!({"identities": {"bob": {"mappings": {
            "max": 1, "forward": [{"to": "127.0.0.0/8", "ports": "22"}],
        }}}});
        let strict = run(internal.clone(), &all_scopes(), &ceiling).unwrap();
        assert_eq!(
            strict.refused[0].reason,
            "outside the node's ceiling: forward to 127.0.0.0/8 reaches internal addresses \
             (never_internal)"
        );
        let lifted = run(internal, &all_scopes(), &open()).unwrap();
        assert!(lifted.refused.is_empty(), "{lifted:?}");
    }

    /// 0015 §6: a listen address must lie within `listen_within` and `listen_ports`, and
    /// moving it needs a confirm window, confirmed over the new address.
    #[test]
    fn a_listen_address_is_bounded_and_needs_a_confirm_window() {
        let ceiling = ceiling(json!({
            "listen_within": ["10.0.0.0/8"], "listen_ports": "8000-9000"}));
        let moved = run(
            json!({"listen": {"host": "10.1.0.2", "port": 8443}}),
            &all_scopes(),
            &ceiling,
        )
        .unwrap();
        assert_eq!(
            moved.diff,
            [Change {
                path: "listen".into(),
                from: listen(),
                to: json!({"host": "10.1.0.2", "port": 8443}),
            }]
        );
        assert!(moved.confirm);
        assert_eq!(
            moved.effects,
            [
                "moves the node's listener from 10.1.0.1:8080 to 10.1.0.2:8443: the apply needs a \
              confirm window of at least 60 s, confirmed over the new address"
            ]
        );
        for (to, why) in [
            (
                json!({"host": "192.168.0.1", "port": 8443}),
                "192.168.0.1 is not within listen_within",
            ),
            (
                json!({"host": "10.1.0.2", "port": 80}),
                "port 80 is not within listen_ports 8000-9000",
            ),
        ] {
            let plan = run(json!({"listen": to}), &all_scopes(), &ceiling).unwrap();
            assert_eq!(plan.refused[0].code, Code::Limit);
            assert_eq!(
                plan.refused[0].reason,
                format!("outside the node's ceiling: {why}")
            );
        }
        let none = run(
            json!({"listen": {"host": "10.1.0.2", "port": 8443}}),
            &all_scopes(),
            &Limits::default().ceiling,
        )
        .unwrap();
        assert_eq!(
            none.refused[0].reason,
            "outside the node's ceiling: the node names no listen_within"
        );
        let bad = run(
            json!({"listen": {"host": "gw", "port": 1}}),
            &all_scopes(),
            &open(),
        );
        assert_eq!(bad.unwrap().refused[0].code, Code::Invalid);
    }

    /// 0015 §6, §8: a push that changes the session's own identity may cut it off, so it
    /// needs a confirm window.
    #[test]
    fn changing_the_admins_own_identity_needs_a_confirm_window() {
        let (local, fleet) = (
            json!({"identities": {"ops": {}}, "policy": null}),
            Map::new(),
        );
        let current = Current {
            local: &local,
            fleet: &fleet,
            listen: None,
            login: "ops",
        };
        let desired = object(json!({"identities": {"ops": {"vpn": {"allow": ["10.9.0.0/24"]}}}}));
        let plan = plan(&current, &desired, &all_scopes(), &open()).unwrap();
        assert!(plan.confirm);
        assert_eq!(
            plan.effects,
            [
                "changes the policy of ops, this session's own identity: the apply needs a \
              confirm window of at least 60 s"
            ]
        );
    }

    /// The global policy file: its fields are pushable where the local file leaves them unset.
    #[test]
    fn the_global_policy_merges_by_field() {
        let desired =
            json!({"policy": {"deny": [{"to": "10.0.0.0/8"}], "allow": [{"to": "10.9.0.0/24"}]}});
        let plan = run(desired, &all_scopes(), &open()).unwrap();
        assert_eq!(
            plan.diff,
            [Change {
                path: "policy.allow".into(),
                from: Value::Null,
                to: json!([{"to": "10.9.0.0/24"}]),
            }]
        );
        let changed = json!({"policy": {"deny": []}});
        let plan = run(changed, &all_scopes(), &open()).unwrap();
        assert_eq!(plan.refused[0].path, "policy.deny");
        assert_eq!(plan.refused[0].code, Code::Conflict);
    }

    /// Once a bundle is applied, a field it set and the next one leaves out is removed.
    #[test]
    fn a_pushed_field_left_out_is_removed() {
        let (local, listen) = (local(), listen());
        let fleet = object(json!({"identities": {"bob": {"vpn": {"allow": ["10.9.0.0/24"]}}}}));
        let current = Current {
            local: &local,
            fleet: &fleet,
            listen: Some(&listen),
            login: "ops",
        };
        let plan = plan(&current, &object(json!({})), &all_scopes(), &open()).unwrap();
        assert_eq!(
            plan.diff,
            [Change {
                path: "identities.bob.vpn".into(),
                from: json!({"allow": ["10.9.0.0/24"]}),
                to: Value::Null,
            }]
        );
        assert!(plan.fleet.is_empty(), "{plan:?}");
    }

    /// 0015 §5: a node's override patches the shared config, and null removes a field.
    #[test]
    fn an_override_is_a_merge_patch() {
        let config = object(json!({
            "identities": {"bob": {"vpn": {"allow": ["10.9.0.0/24"]}, "mappings": {"max": 2}}},
            "policy": {"deny": []},
        }));
        let patch =
            json!({"identities": {"bob": {"mappings": null, "remotes": ["^b$"]}}, "policy": null});
        assert_eq!(
            merge_patch(&config, &patch),
            object(json!({
                "identities": {"bob": {"vpn": {"allow": ["10.9.0.0/24"]}, "remotes": ["^b$"]}},
            }))
        );
        assert_eq!(merge_patch(&config, &Value::Null), config);
    }
}
