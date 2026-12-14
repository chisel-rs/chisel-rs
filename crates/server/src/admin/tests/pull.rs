//! Decision 0015 §11 (question 6), crs-rdqf.9.4: a node whose admin-limits name `pull` fetches
//! its bundle through a [`Fetch`] and treats what it gets exactly like a pushed one. The fetch
//! here is a fake: the mechanism (stores, mirrors, `fleet-fetch@D`) is crs-rdqf.14's.

use std::sync::Mutex;

use chisel_core::fleet::pull::{Answer, Fetch, Fetched, Sink, Wanted};

use super::*;

const ENDPOINT: &str = "admin.example.net:443";

fn pin() -> String {
    format!("SHA256:{}", "A".repeat(43))
}

/// Limits that pull fleet `fleet` under `identity`'s grant, with `extra` keys beside.
fn pulling(fleet: &str, identity: &str, extra: Value) -> Value {
    let mut limits = json!({"pull": {
        "endpoint": ENDPOINT, "fingerprint": pin(), "fleet": fleet, "identity": identity,
    }});
    for (key, value) in extra.as_object().unwrap() {
        limits[key] = value.clone();
    }
    limits
}

/// What one fetch asked for.
#[derive(Debug, Clone, PartialEq)]
struct Asked {
    node: String,
    fleet: String,
    endpoint: String,
    fingerprint: String,
    max_bytes: usize,
    /// The generation in force and its hash, and the release accepted last and the leaf.
    have: Owned,
}

type Owned = (Option<(u64, String)>, Option<(u64, String)>);

fn owned(have: chisel_core::fleet::pull::Have<'_>) -> Owned {
    let own = |pair: Option<(u64, &str)>| pair.map(|(n, s)| (n, s.to_owned()));
    (own(have.generation), own(have.release))
}

/// A fetch that answers what it was given, and records what it was asked. It writes its
/// document into the node's sink in 64 KiB chunks and ignores the sink's refusals, as a careless
/// or hostile fetch would.
#[derive(Default)]
struct Fake {
    answer: Mutex<Option<Result<Option<Vec<u8>>, String>>>,
    asked: Mutex<Vec<Asked>>,
    /// The most the sink ever held.
    held: Mutex<usize>,
    /// Run once while the next fetch is in flight.
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Fake {
    fn serving(document: &str) -> Arc<Fake> {
        let fake = Arc::new(Fake::default());
        fake.serve(document);
        fake
    }

    fn serve(&self, document: &str) {
        *self.answer.lock().unwrap() = Some(Ok(Some(document.as_bytes().to_vec())));
    }

    fn answer(&self, answer: Result<Option<Vec<u8>>, String>) {
        *self.answer.lock().unwrap() = Some(answer);
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

impl Fetch for Fake {
    fn fetch<'a>(&'a self, wanted: Wanted<'a>, into: &'a mut Sink) -> Fetched<'a> {
        self.asked.lock().unwrap().push(Asked {
            node: wanted.node.into(),
            fleet: wanted.fleet.into(),
            endpoint: wanted.endpoint.into(),
            fingerprint: wanted.fingerprint.into(),
            max_bytes: into.max(),
            have: owned(wanted.have),
        });
        if let Some(during) = self.during.lock().unwrap().take() {
            during();
        }
        let answer = self.answer.lock().unwrap().clone().unwrap_or(Ok(None));
        let answer = answer.map(|document| match document {
            None => Answer::Nothing,
            Some(bytes) => {
                for chunk in bytes.chunks(64 << 10) {
                    let _ = into.write(chunk);
                    let mut held = self.held.lock().unwrap();
                    *held = (*held).max(into.len());
                }
                Answer::Document
            }
        });
        Box::pin(async move { answer })
    }
}

/// A node with `limits` that fetches through `fake`.
fn puller(tag: &str, identities: &Value, limits: &Value, fake: &Arc<Fake>) -> Node {
    let fetch: Arc<dyn Fetch> = fake.clone();
    built(tag, identities, Some(limits), Some(fetch))
}

/// The audit entries a pull made.
fn pulled(node: &Node) -> Vec<Value> {
    audit_entries(node)
        .into_iter()
        .filter(|e| e["via"] == "pull")
        .collect()
}

/// A node without `pull` never contacts an admin, whatever fetch it has.
#[tokio::test]
async fn a_node_without_pull_never_fetches() {
    let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
    let node = puller("pull-off", &fleet(), &json!({}), &fake);
    assert!(node.hub.pull_once().await.is_none());
    assert!(fake.asked().is_empty());
    assert_eq!(bob_max(&node.ids), None);
    assert!(pulled(&node).is_empty());
}

/// 0015 §11: a pulled bundle gets every check a pushed one does and goes in force the same
/// way; the node asks for its own id in its own fleet, bounded by its limits, and the audit
/// records `via: pull` with the endpoint and the identity whose grant it was checked under.
#[tokio::test]
async fn a_pulled_bundle_applies_like_a_pushed_one_and_is_audited_via_pull() {
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let fake = Fake::serving(&document);
    let node = puller(
        "pull-bundle",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let reply = node.hub.pull_once().await.expect("a document").unwrap();
    assert_eq!(reply["generation"], 1, "{reply}");
    assert_eq!(reply["confirm_secs"], 0, "{reply}");
    assert_eq!(bob_max(&node.ids), Some(2));
    assert_eq!(
        fake.asked(),
        vec![Asked {
            node: node_id(),
            fleet: "home".into(),
            endpoint: ENDPOINT.into(),
            fingerprint: pin(),
            max_bytes: 1 << 20,
            have: (None, None),
        }]
    );
    let entries = pulled(&node);
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(entry["op"], "apply", "{entry}");
    assert_eq!(entry["result"], "ok", "{entry}");
    assert_eq!(entry["identity"], "alice", "{entry}");
    assert_eq!(entry["endpoint"], ENDPOINT, "{entry}");
    assert_eq!(entry["fingerprint"], pin(), "{entry}");
    assert_eq!(
        entry["bundle"],
        json!({
            "form": "bundle",
            "seq": 1,
            "hash": hash_of(&document),
            "signers": [alice().fingerprint],
            "paths": ["identities.bob.mappings"],
            "verdict": "applied",
            "generation": 1,
        })
    );

    // 0021 §5: the node says what it has, and the same document again is nothing new: no
    // second apply, no audit entry, every interval it is served.
    assert!(node.hub.pull_once().await.is_none());
    assert_eq!(fake.asked()[1].have, (Some((1, hash_of(&document))), None));
    assert_eq!(pulled(&node).len(), 1, "{:?}", pulled(&node));

    let (ids, _hub) = restart(&node);
    assert_eq!(bob_max(&ids), Some(2));
}

/// 0015 §5, §11: a pulled fleet bundle is merged with the node's own override and checked like
/// a pushed one; one whose other node's entry was changed after signing is refused.
#[tokio::test]
async fn a_pulled_fleet_bundle_applies_the_nodes_override() {
    let overrides = json!({node_id(): mappings(3), other_node(): mappings(1)});
    let document = for_the_fleet(mappings(2), overrides, &[alice()]);
    let fake = Fake::serving(&tampered(&document, mappings(9)));
    let node = puller(
        "pull-overrides",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let refused = node.hub.pull_once().await.expect("a document").unwrap_err();
    assert_eq!(refused.code, Code::Invalid, "{refused:?}");
    assert_eq!(bob_max(&node.ids), None);

    fake.serve(&document);
    let reply = node.hub.pull_once().await.expect("a document").unwrap();
    assert_eq!(reply["generation"], 1, "{reply}");
    assert_eq!(bob_max(&node.ids), Some(3));
}

/// 0021 §5: a pulled release part is verified as D2 says (signed header, salted leaf, proof,
/// release number) and applied as a pushed part is.
#[tokio::test]
async fn a_pulled_release_part_applies_like_a_pushed_one() {
    let (part, _) = release_parts(128, &mappings(2), &[alice()]);
    let fake = Fake::serving(&part);
    let node = puller(
        "pull-release",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let reply = node.hub.pull_once().await.expect("a document").unwrap();
    assert_eq!(reply["release"], 128, "{reply}");
    assert_eq!(bob_max(&node.ids), Some(2));
    let entry = &pulled(&node)[0];
    assert_eq!(entry["bundle"]["form"], "release", "{entry}");
    assert_eq!(entry["bundle"]["verdict"], "applied", "{entry}");

    // The endpoint can serve the same part again, which is nothing new (and not audited
    // again), or an older one: never a step back.
    let parsed = chisel_core::fleet::release::Part::parse(part.as_bytes(), 1 << 20).unwrap();
    let own = parsed.own.unwrap();
    let leaf = chisel_core::fleet::release::leaf(&own.salt, &own.view, &own.rollout).unwrap();
    assert!(node.hub.pull_once().await.is_none());
    assert_eq!(fake.asked()[1].have.1, Some((128, leaf.to_string())));
    assert_eq!(pulled(&node).len(), 1);
    fake.serve(&release_parts(127, &mappings(3), &[alice()]).0);
    let older = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(older.code, Code::Stale, "{older:?}");
    assert_eq!(bob_max(&node.ids), Some(2));
    assert_eq!(pulled(&node).len(), 2);
}

/// 0015 §11: "the channel proves nothing about the content". Whatever the endpoint serves
/// that a push would be refused is refused, with its code, nothing is applied, and the refusal
/// is audited via pull: unsigned, signed by a key the grant does not list, for another node,
/// for another fleet than `pull` names, expired, replayed, or not even a bundle.
#[tokio::test]
async fn pulled_content_is_untrusted_until_verified() {
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).unwrap();
    let expired = {
        let document = bundle(mappings(2), &node_id(), &[]);
        let mut b = chisel_core::fleet::bundle::Bundle::parse(document.as_bytes()).unwrap();
        b.body.issued = now - jiff::SignedDuration::from_hours(2);
        b.body.not_after = now - jiff::SignedDuration::from_hours(1);
        b.sign(&alice().private, DOMAIN).unwrap();
        String::from_utf8(b.to_json().unwrap()).unwrap()
    };
    let cases = [
        (
            "unsigned",
            bundle(mappings(2), &node_id(), &[]),
            Code::NeedApprovals,
        ),
        (
            "a stranger's key",
            bundle(mappings(2), &node_id(), &[phone()]),
            Code::Denied,
        ),
        (
            "another node",
            bundle(mappings(2), "SHA256:another", &[alice()]),
            Code::Invalid,
        ),
        ("expired", expired, Code::Stale),
        ("not a bundle", "{\"format\":1}".to_owned(), Code::Invalid),
        ("not JSON", "\u{1b}[31mhello".to_owned(), Code::Invalid),
    ];
    for (what, document, code) in cases {
        let fake = Fake::serving(&document);
        let tag = format!(
            "pull-untrusted-{}",
            what.replace(' ', "-").replace('\'', "")
        );
        let node = puller(&tag, &fleet(), &pulling("home", "alice", json!({})), &fake);
        let refused = node.hub.pull_once().await.expect(what).unwrap_err();
        assert_eq!(refused.code, code, "{what}: {refused:?}");
        assert_eq!(bob_max(&node.ids), None, "{what}");
        let entries = pulled(&node);
        assert_eq!(entries.len(), 1, "{what}: {entries:?}");
        assert_eq!(entries[0]["result"], code.as_str(), "{what}");
        let trail = std::fs::read_to_string(&node.audit).unwrap();
        assert!(
            !trail.contains('\u{1b}'),
            "{what}: no raw control bytes in the audit"
        );
    }

    // `pull` names the fleet: a bundle or a release part for another one is refused.
    let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
    let node = puller(
        "pull-fleet",
        &fleet(),
        &pulling("work", "alice", json!({})),
        &fake,
    );
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Invalid, "{refused:?}");
    fake.serve(&release_parts(128, &mappings(2), &[alice()]).0);
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Invalid, "{refused:?}");
    assert!(refused.text.contains("fleet"), "{refused:?}");
    assert_eq!(bob_max(&node.ids), None);

    // A replay of an older bundle is stale, as a pushed one is.
    let first = bundle(mappings(2), &node_id(), &[alice()]);
    let fake = Fake::serving(&first);
    let node = puller(
        "pull-replay",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    node.hub.pull_once().await.unwrap().unwrap();
    fake.serve(&chained(mappings(3), 2, Some(&hash_of(&first)), &[alice()]));
    node.hub.pull_once().await.unwrap().unwrap();
    fake.serve(&first);
    let replayed = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(replayed.code, Code::Stale, "{replayed:?}");
}

/// The audit is not flooded: a refusal the node meets again every interval (a grant that is
/// missing, the same bad document) is audited once, until it changes or a pull succeeds; the
/// caller still gets the refusal each time.
#[tokio::test]
async fn a_repeated_refusal_is_audited_once_until_it_changes() {
    let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
    let node = puller(
        "pull-repeat-grant",
        &fleet(),
        &pulling("home", "nobody", json!({})),
        &fake,
    );
    for _ in 0..3 {
        let refused = node.hub.pull_once().await.unwrap().unwrap_err();
        assert_eq!(refused.code, Code::Denied, "{refused:?}");
    }
    assert_eq!(pulled(&node).len(), 1, "{:?}", pulled(&node));

    // Another body than the one applied below: a bundle's hash leaves out its signatures, so
    // the same body under another key is the bundle in force, not a refusal.
    let stranger = bundle(mappings(3), &node_id(), &[phone()]);
    let fake = Fake::serving(&stranger);
    let node = puller(
        "pull-repeat-document",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    for _ in 0..3 {
        node.hub.pull_once().await.unwrap().unwrap_err();
    }
    assert_eq!(pulled(&node).len(), 1, "one bad document, one entry");
    fake.serve(&bundle(mappings(2), &node_id(), &[]));
    node.hub.pull_once().await.unwrap().unwrap_err();
    node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(pulled(&node).len(), 2, "another one, another entry");
    fake.serve(&bundle(mappings(2), &node_id(), &[alice()]));
    node.hub.pull_once().await.unwrap().unwrap();
    fake.serve(&stranger);
    node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(pulled(&node).len(), 4, "after a success, audited again");
}

/// The bound is the fetch's contract, kept by the node: a fetch writes into a sink that holds
/// no more than the node reads, so one that ignores the bound (here, 8 MiB in 64 KiB chunks)
/// never makes the node hold more, and its document is refused `limit` unread.
#[tokio::test]
async fn an_oversized_pull_is_refused_and_never_held() {
    let fake = Arc::new(Fake::default());
    fake.answer(Ok(Some(vec![b'{'; 8 << 20])));
    let node = puller(
        "pull-big",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Limit, "{refused:?}");
    assert!(
        *fake.held.lock().unwrap() <= 1 << 20,
        "never more than the bound"
    );
    fake.answer(Ok(Some(vec![b'{'; (1 << 20) + 1])));
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Limit, "one byte over: {refused:?}");
}

/// The identity `pull` names must hold a live operator grant, checked before anything is
/// fetched: no grant, a reader's, or an expired one is refused and audited, and the endpoint
/// is never asked.
#[tokio::test]
async fn pull_needs_a_live_operator_grant_before_it_fetches() {
    for identity in ["nobody", "phone", "bob"] {
        let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
        let tag = format!("pull-grant-{identity}");
        let node = puller(&tag, &fleet(), &pulling("home", identity, json!({})), &fake);
        let refused = node.hub.pull_once().await.unwrap().unwrap_err();
        assert_eq!(refused.code, Code::Denied, "{identity}: {refused:?}");
        assert!(fake.asked().is_empty(), "{identity}: never fetched");
        let entries = pulled(&node);
        assert_eq!(entries.len(), 1, "{identity}: {entries:?}");
        assert_eq!(entries[0]["op"], "pull", "{identity}");
        assert_eq!(entries[0]["result"], "denied", "{identity}");
    }
}

/// Nothing new, or an endpoint that cannot be reached, changes nothing and writes no audit
/// entry: a withheld bundle is all a hostile endpoint can do.
#[tokio::test]
async fn nothing_fetched_changes_nothing() {
    let fake = Arc::new(Fake::default());
    let node = puller(
        "pull-nothing",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    assert!(node.hub.pull_once().await.is_none());
    fake.answer(Err("connection refused \u{1b}[31m".into()));
    assert!(node.hub.pull_once().await.is_none());
    assert_eq!(fake.asked().len(), 2);
    assert!(pulled(&node).is_empty());
    assert_eq!(bob_max(&node.ids), None);
}

/// 0015 §7, §8: a pulled bundle meets the same local acts as a pushed one: the freeze file
/// refuses it, and `local-approval` holds it for the node's operator.
#[tokio::test]
async fn a_pull_meets_the_freeze_and_local_approval() {
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let fake = Fake::serving(&document);
    let node = puller(
        "pull-freeze",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    std::fs::write(node.freeze.as_ref().unwrap(), b"").unwrap();
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.text, "the node is frozen", "{refused:?}");
    assert_eq!(bob_max(&node.ids), None);

    let limits = pulling("home", "alice", json!({"apply": "local-approval"}));
    let node = puller("pull-approval", &fleet(), &limits, &fake);
    let held = node.hub.pull_once().await.unwrap().unwrap();
    assert_eq!(held["pending"], true, "{held}");
    assert_eq!(held["hash"], hash_of(&document), "{held}");
    assert_eq!(bob_max(&node.ids), None);
}

/// 0015 §6, §8: a change that may cut the admin off must be confirmed inside its window, and
/// a pull has no session to confirm from (the pull-side confirm is decision 0021 §6's): it
/// is refused rather than applied to roll back a minute later.
#[tokio::test]
async fn a_pulled_change_that_needs_a_confirm_is_refused() {
    let own = json!({"identities": {"alice": {"mappings": {"max": 1}}}});
    let fake = Fake::serving(&bundle(own, &node_id(), &[alice()]));
    let node = puller(
        "pull-cut",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Denied, "{refused:?}");
    assert!(refused.text.contains("confirm"), "{refused:?}");
    assert!(node.ids.get("alice").unwrap().mappings.is_none());
    assert_eq!(node.hub.store().state().current, 0);
}

/// `pull` needs a way to fetch: a node built without one refuses the setting at start and on
/// a reload, rather than take a setting it cannot act on (crs-rdqf.14 brings the mechanism).
#[test]
fn pull_without_a_fetch_mechanism_is_refused_at_start_and_on_reload() {
    let file = File::new("admin-pull-nofetch", &fleet());
    let limits = File::new(
        "admin-pull-nofetch-limits",
        &pulling("home", "alice", json!({})),
    );
    let ids = Arc::new(
        Identities::load_admin(file.path(), Arc::default(), crate::log::stderr(), 30).unwrap(),
    );
    let audit = format!("{}.admin-audit.jsonl", file.path());
    let mut settings = settings(&audit, Some(&limits));
    let _ = std::fs::remove_dir_all(&settings.store);
    settings.fetch = None;
    let err = Hub::new(settings, ids).err().expect("refused");
    assert!(err.contains("pull"), "{err}");

    let node = limited("pull-nofetch-reload", &fleet(), Some(&json!({})));
    std::fs::write(
        node.limits.as_ref().unwrap().path(),
        pulling("home", "alice", json!({})).to_string(),
    )
    .unwrap();
    let err = node.hub.reload_limits().unwrap_err();
    assert!(err.contains("pull"), "{err}");
    assert_eq!(node.hub.limits().pull, None, "the previous limits stay");
    let _ = std::fs::remove_file(&audit);
}

/// Let every task that can run do so, without moving the paused clock.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Limits that pull every `every`.
fn every(every: &str) -> Value {
    let mut limits = pulling("home", "alice", json!({}));
    limits["pull"]["every"] = every.into();
    limits
}

/// The trigger (0015 §11): the node pulls at once, then every `every`; the limits file is
/// live, so a reload that drops `pull` stops the fetches and one that sets it again starts them
/// at once, at the interval it now names.
#[tokio::test(start_paused = true)]
async fn the_node_pulls_at_once_then_every_interval_and_follows_a_reload() {
    let fake = Arc::new(Fake::default());
    let node = puller("pull-every", &fleet(), &every("30s"), &fake);
    let task = tokio::spawn(node.hub.clone().pull_every());
    settle().await;
    assert_eq!(fake.asked().len(), 1, "at once");
    tokio::time::advance(Duration::from_secs(29)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 1, "not before the interval");
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 2, "after it");

    let limits = node.limits.as_ref().unwrap().path().to_owned();
    std::fs::write(&limits, "{}").unwrap();
    node.hub.reload_limits().unwrap();
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
    }
    assert_eq!(fake.asked().len(), 2, "no pull, no fetch");

    std::fs::write(&limits, every("2m").to_string()).unwrap();
    node.hub.reload_limits().unwrap();
    settle().await;
    assert_eq!(fake.asked().len(), 3, "pulling again, at once");
    tokio::time::advance(Duration::from_secs(119)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 3, "at the new interval");
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 4);
    task.abort();
}

/// A reload re-times the pull (T-FLEET-23): shortening `every` from a day to 30 seconds takes
/// effect from the last pull, not after the day's wait, and a reload whose interval has already
/// passed since the last pull pulls at once.
#[tokio::test(start_paused = true)]
async fn a_reload_that_shortens_the_interval_re_times_the_pull() {
    let fake = Arc::new(Fake::default());
    let node = puller("pull-retime", &fleet(), &every("24h"), &fake);
    let task = tokio::spawn(node.hub.clone().pull_every());
    settle().await;
    assert_eq!(fake.asked().len(), 1, "at once");
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;

    let limits = node.limits.as_ref().unwrap().path().to_owned();
    std::fs::write(&limits, every("30s").to_string()).unwrap();
    node.hub.reload_limits().unwrap();
    settle().await;
    assert_eq!(
        fake.asked().len(),
        1,
        "30 s after the last pull, not at the reload"
    );
    tokio::time::advance(Duration::from_secs(19)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(fake.asked().len(), 2, "re-timed");

    std::fs::write(&limits, every("1h").to_string()).unwrap();
    node.hub.reload_limits().unwrap();
    tokio::time::advance(Duration::from_secs(40)).await;
    settle().await;
    std::fs::write(&limits, every("30s").to_string()).unwrap();
    node.hub.reload_limits().unwrap();
    settle().await;
    assert_eq!(fake.asked().len(), 3, "overdue: at once");
    task.abort();
}

/// The grant is read again once the fetch is back: a revoke while a fetch was in flight (up to
/// 60 s) takes effect, and nothing fetched under the old grant applies.
#[tokio::test]
async fn a_grant_revoked_during_the_fetch_stops_the_apply() {
    let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
    let node = puller(
        "pull-revoked",
        &fleet(),
        &pulling("home", "alice", json!({})),
        &fake,
    );
    let (path, ids) = (node.file.path().to_owned(), node.ids.clone());
    *fake.during.lock().unwrap() = Some(Box::new(move || {
        let mut people = fleet();
        people["alice"].as_object_mut().unwrap().remove("admin");
        std::fs::write(&path, people.to_string()).unwrap();
        ids.reload().unwrap();
    }));
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Denied, "{refused:?}");
    assert_eq!(fake.asked().len(), 1);
    assert_eq!(bob_max(&node.ids), None);
}

/// 0015 §2: a grant longer than the node's `max_grant_days` is no grant, for a pull as for a
/// session, and nothing is fetched.
#[tokio::test]
async fn a_grant_longer_than_max_grant_days_does_not_pull() {
    let mut people = fleet();
    people["alice"]["admin"]["not_after"] = in_days(10).into();
    let fake = Fake::serving(&bundle(mappings(2), &node_id(), &[alice()]));
    let limits = pulling("home", "alice", json!({"max_grant_days": 7}));
    let node = puller("pull-max-grant", &people, &limits, &fake);
    let refused = node.hub.pull_once().await.unwrap().unwrap_err();
    assert_eq!(refused.code, Code::Denied, "{refused:?}");
    assert!(refused.text.contains("max_grant_days"), "{refused:?}");
    assert!(fake.asked().is_empty());
}

/// A bundle held from a pull keeps the pull's rules when the operator accepts it: it records
/// that it came from a pull and for which fleet, applies with no confirm window, and one that
/// would now need a confirm is refused at the accept, not applied to roll back.
#[tokio::test]
async fn a_held_pulled_bundle_keeps_the_pull_rules_at_accept() {
    let document = bundle(mappings(2), &node_id(), &[alice()]);
    let fake = Fake::serving(&document);
    let limits = pulling("home", "alice", json!({"apply": "local-approval"}));
    let node = puller("pull-held", &fleet(), &limits, &fake);
    let watching = tokio::spawn(node.hub.clone().watch_local(crate::log::stderr()));
    node.hub.pull_once().await.unwrap().unwrap();
    let held = node.hub.store().pending().unwrap().unwrap();
    assert_eq!(held.pull_fleet.as_deref(), Some("home"));
    let accept = format!("{}/accept", node.store);
    std::fs::write(&accept, format!("{}\n", hash_of(&document))).unwrap();
    eventually("the held pull is accepted", || {
        bob_max(&node.ids) == Some(2)
    })
    .await;
    assert!(node.hub.store().state().unconfirmed.is_none(), "no window");

    // Held while it changed nothing of the admin's own; now it would.
    let own = chained(
        json!({"identities": {"alice": {"mappings": {"max": 1}}}}),
        2,
        Some(&hash_of(&document)),
        &[alice()],
    );
    let hash = hash_of(&own);
    let pending = chisel_core::fleet::store::Pending {
        seq: 2,
        hash: hash.clone(),
        by: "alice".into(),
        bundle: own,
        confirm_secs: 0,
        pull_fleet: Some("home".into()),
    };
    node.hub.store().hold(&pending).unwrap();
    std::fs::write(&accept, format!("{hash}\n")).unwrap();
    eventually("the accept is refused", || {
        audit_entries(&node)
            .iter()
            .any(|e| e["op"] == "accept" && e["result"] == "denied")
    })
    .await;
    assert!(node.ids.get("alice").unwrap().mappings.is_none());
    assert!(node.hub.store().state().unconfirmed.is_none());
    assert_eq!(node.hub.store().state().current, 1);
    watching.abort();
}
