//! What `chisel admin` prints for the lines of an operation: results on stdout, refusals,
//! failures and warnings on stderr. Each line is made safe again on the way in
//! ([`safe_value`]), so text from a node or a control socket reaches no terminal raw.

use serde_json::Value;

use super::ops::{Reply, safe_value};

/// What to print: stdout and stderr.
#[derive(Debug, Default)]
pub struct Shown {
    pub out: String,
    pub err: String,
}

impl Shown {
    fn out(&mut self, line: impl AsRef<str>) {
        self.out.push_str(line.as_ref());
        self.out.push('\n');
    }

    fn err(&mut self, line: impl AsRef<str>) {
        self.err.push_str(line.as_ref());
        self.err.push('\n');
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn list(v: &Value) -> Vec<&Value> {
    v.as_array().map(|a| a.iter().collect()).unwrap_or_default()
}

/// `n` as a person counts it: wave 0 is wave 1.
fn nth(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0) + 1
}

/// A failure line's tail: `unreachable: …`, `refused (code): …` or `error: …`.
fn failure(f: &Value) -> String {
    match text(f, "kind") {
        "refused" => format!("refused ({}): {}", text(f, "code"), text(f, "text")),
        "unreachable" => format!("unreachable: {}", text(f, "text")),
        _ => format!("error: {}", text(f, "text")),
    }
}

/// A node's drift as one line, with what to do about it.
fn drift(name: &str, d: &Value) -> String {
    match text(d, "drift") {
        "in-sync" => "drift: in-sync".to_owned(),
        "drifted" => {
            let what = match (d["bundle"] == true, d["local"] == true) {
                (true, true) => "its bundle and its own config changed",
                (true, false) => "its bundle changed",
                _ => "its own config changed",
            };
            format!(
                "drift: DRIFTED ({what}): push --repush {name} to push over it, or adopt {name}"
            )
        }
        _ => format!("drift: unknown ({})", text(d, "reason")),
    }
}

/// A node's state on the map: `up`, `unreachable: why`, `mismatch: answered as …`.
fn state(s: &Value) -> String {
    match text(s, "state") {
        "unreachable" => format!("unreachable: {}", text(s, "error")),
        "mismatch" => format!("mismatch: answered as {}", text(s, "reported")),
        other => other.to_owned(),
    }
}

/// The lines for one push outcome of node `name`.
fn outcome(shown: &mut Shown, name: &str, o: &Value) {
    match text(o, "outcome") {
        "applied" => {
            let confirmed = if o["confirmed"] == true {
                ", confirmed"
            } else {
                ""
            };
            shown.out(format!(
                "{name}: applied generation {}{confirmed}",
                o["generation"]
            ));
        }
        "pending" => shown.out(format!("{name}: held for its local operator to accept")),
        "refused" => shown.err(format!(
            "{name}: refused ({}): {}",
            text(o, "Code"),
            text(o, "Text")
        )),
        "rolled-back" => shown.err(format!("{name}: rolled back: {}", text(o, "text"))),
        "unknown" => shown.err(format!(
            "{name}: not confirmed, it may yet roll back: {}",
            text(o, "text")
        )),
        "expired" => shown.err(format!(
            "{name}: unreachable until the bundle expired ({}): plan again",
            text(o, "last")
        )),
        "skipped" => shown.err(format!("{name}: skipped: an earlier wave failed")),
        _ => shown.err(format!("{name}: error: {}", text(o, "text"))),
    }
}

fn unrecorded(shown: &mut Shown, name: &str, reason: &str) {
    shown.err(format!(
        "WARNING: {name}: the push went in and was not recorded in the drift file ({reason}); \
         its drift shows unknown until you adopt it"
    ));
}

/// The lines for one event line (`{"event": …}`).
pub fn event(line: &Value) -> Shown {
    let line = safe_value(line.clone());
    let e = &line["event"];
    let mut shown = Shown::default();
    let name = text(e, "name");
    match text(e, "event") {
        "wave" => {
            let nodes: Vec<&str> = list(&e["nodes"])
                .iter()
                .filter_map(|n| n.as_str())
                .collect();
            let rest = if e["rest"] == true { " (the rest)" } else { "" };
            shown.out(format!(
                "wave {}{rest}: {}",
                nth(&e["index"]),
                nodes.join(", ")
            ));
        }
        "node" if e.get("outcome").is_some() => outcome(&mut shown, name, &e["outcome"]),
        "node" => {
            let mut line = format!("{name} {}", state(e));
            if let Some(d) = e.get("drift") {
                line.push_str(&format!(", {}", drift(name, d)));
            }
            shown.out(line);
        }
        "stopped" => shown.err(format!(
            "stopped after wave {}: {}",
            nth(&e["wave"]),
            text(e, "reason")
        )),
        "unrecorded" => unrecorded(&mut shown, name, text(e, "reason")),
        other => shown.out(format!("event {other}")),
    }
    shown
}

/// The lines for an operation's reply.
pub fn reply(reply: &Reply) -> Shown {
    let mut shown = Shown::default();
    if !reply.ok {
        if let Some(e) = &reply.error {
            let e = safe_value(serde_json::to_value(e).unwrap_or_default());
            shown.err(format!(
                "error ({}): {}",
                text(&e, "code"),
                text(&e, "text")
            ));
        }
        return shown;
    }
    let r = safe_value(reply.result.clone().unwrap_or_default());
    match reply.cmd.as_deref() {
        Some("fleet.describe") => describe(&mut shown, &r),
        Some("fleet.plan") => plan(&mut shown, &r),
        Some("fleet.push") => push(&mut shown, &r),
        Some("fleet.rollback") => match r.get("error") {
            Some(f) => shown.err(format!("{}: {}", text(&r, "node"), failure(f))),
            None => {
                let name = text(&r, "node");
                shown.out(format!(
                    "{name}: rolled back to generation {}, as generation {}",
                    r["answer"]["to"], r["answer"]["generation"]
                ));
                // The drift record still holds the push it went back from.
                if r["drifted"] == true {
                    shown.out(format!("{name}: now DRIFTED: adopt it or re-push it"));
                }
            }
        },
        Some("fleet.adopt") => adopt(&mut shown, &r),
        _ => {}
    }
    shown
}

fn describe(shown: &mut Shown, r: &Value) {
    if let Some(f) = r.get("error") {
        shown.err(format!("{}: {}", text(r, "node"), failure(f)));
        return;
    }
    if let Some(info) = r.get("info") {
        shown.out(format!("{} ({}):", text(r, "node"), text(r, "id")));
        shown.out(serde_json::to_string_pretty(info).unwrap_or_default());
        return;
    }
    let t = &r["topology"];
    let names: std::collections::BTreeMap<&str, &str> = list(&t["nodes"])
        .iter()
        .map(|n| (text(n, "id"), text(n, "name")))
        .collect();
    let name = |id: &str| names.get(id).copied().unwrap_or(id).to_owned();
    shown.out(format!(
        "fleet {}: {} node(s)",
        text(t, "fleet"),
        list(&t["nodes"]).len()
    ));
    for n in list(&t["nodes"]) {
        // A node's state is an object of its own: `{"state": "unreachable", "error": …}`.
        let mut line = format!(
            "  {} ({}) {}",
            text(n, "name"),
            text(n, "id"),
            state(&n["state"])
        );
        if let Some(via) = n.get("via").and_then(Value::as_str) {
            line.push_str(&format!(", via {via}"));
        }
        if let Some(version) = n.get("version").and_then(Value::as_str) {
            line.push_str(&format!(", version {version}"));
        }
        shown.out(line);
    }
    for net in list(&t["networks"]) {
        shown.out(format!(
            "  network {} ({}) on {}",
            text(net, "cidr"),
            text(net, "kind"),
            name(text(net, "owner"))
        ));
    }
    for link in list(&t["links"]) {
        shown.out(format!(
            "  link {} -> {} ({})",
            name(text(link, "from")),
            name(text(link, "to")),
            text(link, "kind")
        ));
    }
    for hint in list(&t["hints"]) {
        shown.out(format!("  hint: {}", text(hint, "text")));
    }
    for c in list(&t["conflicts"]) {
        shown.out(format!(
            "  conflict ({}): {} on {} and {} on {}",
            text(c, "kind"),
            text(&c["a"], "cidr"),
            name(text(&c["a"], "owner")),
            text(&c["b"], "cidr"),
            name(text(&c["b"], "owner"))
        ));
    }
    if t["conflicts_truncated"] == true {
        shown.out("  (more conflicts than shown)");
    }
}

/// `path: from -> to`, each value as JSON.
fn change(c: &Value) -> String {
    format!("{}: {} -> {}", text(c, "path"), c["from"], c["to"])
}

fn plan(shown: &mut Shown, r: &Value) {
    let waves = list(&r["waves"]);
    shown.out(format!(
        "push plan: {} node(s) in {} wave(s)",
        list(&r["order"]).len(),
        waves.len()
    ));
    for w in &waves {
        let nodes: Vec<&str> = list(&w["nodes"])
            .iter()
            .filter_map(|n| n.as_str())
            .collect();
        let rest = if w["rest"] == true { " (the rest)" } else { "" };
        shown.out(format!(
            "  wave {}{rest}: {}",
            nth(&w["index"]),
            nodes.join(", ")
        ));
    }
    for n in list(&r["nodes"]) {
        let name = text(n, "name");
        shown.out(format!("{name} ({})", text(n, "id")));
        if let Some(d) = n.get("drift") {
            shown.out(format!("  {}", drift(name, d)));
        }
        if let Some(f) = n.get("error") {
            shown.err(format!("{name}: {}", failure(f)));
            continue;
        }
        let p = &n["plan"];
        let needs = &p["needs"];
        if p["ok"] == true {
            shown.out(format!("  ok: seq {}", n["bundle"]["seq"]));
        } else {
            shown.err(format!(
                "{name}: would be refused: {} of {} approvals",
                needs["have"], needs["approvals"]
            ));
        }
        let diff = list(&p["diff"]);
        if diff.is_empty() {
            shown.out("  no change");
        }
        for c in diff {
            shown.out(format!("  {}", change(c)));
        }
        for refused in list(&p["refused"]) {
            shown.err(format!(
                "{name}: refused {} ({}): {}",
                text(refused, "path"),
                text(refused, "code"),
                text(refused, "reason")
            ));
        }
        for effect in list(&p["effects"]) {
            shown.out(format!("  effect: {}", effect.as_str().unwrap_or("")));
        }
        if p["confirm_secs"].as_u64().unwrap_or(0) > 0 {
            shown.out(format!("  confirm window: {}s", p["confirm_secs"]));
        }
    }
}

fn push(shown: &mut Shown, r: &Value) {
    let results = list(&r["results"]);
    let count = |o: &str| {
        results
            .iter()
            .filter(|n| text(&n["outcome"], "outcome") == o)
            .count()
    };
    let (applied, held) = (count("applied"), count("pending"));
    for n in &results {
        if !matches!(text(&n["outcome"], "outcome"), "applied" | "pending") {
            outcome(shown, text(n, "name"), &n["outcome"]);
        }
    }
    shown.out(format!(
        "push: {applied} applied, {held} held, {} not, of {}",
        results.len() - applied - held,
        results.len()
    ));
    if let Some(unrec) = r["unrecorded"].as_object() {
        for (name, reason) in unrec {
            unrecorded(shown, name, reason.as_str().unwrap_or(""));
        }
    }
}

fn adopt(shown: &mut Shown, r: &Value) {
    let name = text(r, "node");
    if let Some(f) = r.get("error") {
        shown.err(format!("{name}: {}", failure(f)));
        return;
    }
    let pushed = &r["pushed"];
    let recorded = r["recorded"] == true;
    if recorded {
        shown.out(format!(
            "{name}: adopted: what it has in force is the base of the next push (bundle {}, its \
             own config {})",
            pushed["bundle"].as_str().unwrap_or("none"),
            text(pushed, "local")
        ));
    }
    shown.out(format!(
        "the config {name} claims (unverified: the node's own word; it checks every bundle \
         itself), against your desired config:"
    ));
    if r["desired"] != true {
        shown.out(format!(
            "  (no desired config for {name}: shown against nothing)"
        ));
    }
    let diff = list(&r["diff"]);
    if diff.is_empty() {
        shown.out("  the same");
    }
    for c in diff {
        shown.out(format!(
            "  {}: {} (claimed) -> {} (desired)",
            text(c, "path"),
            c["from"],
            c["to"]
        ));
    }
    if !recorded {
        shown.out(format!(
            "{name}: not adopted: nothing is recorded. Run it again with --yes to make what it \
             has in force the base of the next push"
        ));
    }
}
