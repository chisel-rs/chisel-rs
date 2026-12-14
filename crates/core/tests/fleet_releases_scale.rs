//! The release tooling at scale (decision 0021 §11, Scale; crs-rdqf.13): a generated
//! 50 000-node model is loaded, compiled and built into a release, signed once, co-signed
//! after a recompile, kept in the archive, read back and one node's part proved, within the
//! budget `docs/fleet.md` states ("Releases at scale"). A binary of its own, so its counting
//! allocator measures nothing else.

#[path = "common/sshsig.rs"]
#[allow(dead_code)]
mod sshsig;

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use chisel_core::fleet::model::{Bounds, Model};
use chisel_core::fleet::push::KeySigner;
use chisel_core::fleet::releases::{Archive, Options, build, check_proof, sign};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sshsig::{Scratch, key, print};

/// The budget for the whole run, in a debug build of the tests (what `cargo test` runs), as
/// `docs/fleet.md` states it: about 11 s and 341 MiB on the laptop it was measured on, so the
/// time leaves room for a slower CI runner and the memory, which does not vary, a margin.
const NODES: usize = 50_000;
const TIME_BUDGET: Duration = Duration::from_secs(60);
const MEMORY_BUDGET: usize = 512 << 20;

/// The system allocator, counting the bytes live now and the most live at once.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` with the caller's own pointer and layout; this only counts.
unsafe impl GlobalAlloc for Counting {
    // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract, which `System` gets as given.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: passed through to the system allocator with the caller's layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract, which `System` gets as given.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn id(i: usize) -> String {
    let hash = Sha256::digest(format!("node {i}").as_bytes());
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash)
    )
}

/// A hub and `NODES` edge nodes over 50 sites, each site signed for by the fleet's key; every
/// edge node dials the hub, and each site's nodes reach their site's network.
fn files(signer: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut put = |path: String, value: serde_json::Value| {
        files.insert(path, value.to_string().into_bytes());
    };
    put("fleet.json".into(), json!({"fleet": "scale"}));
    put("groups/site.json".into(), json!({"signers": [signer]}));
    put(
        "nodes/hub.json".into(),
        json!({"fingerprint": id(NODES), "url": "https://hub.example", "group": "core"}),
    );
    put("groups/core.json".into(), json!({"signers": [signer]}));
    for i in 0..NODES {
        put(
            format!("nodes/n{i}.json"),
            json!({"fingerprint": id(i), "url": format!("https://n{i}.example"),
                   "group": format!("site/s{}", i % 50), "labels": ["edge"]}),
        );
    }
    for s in 0..50 {
        put(
            format!("networks/lan{s}.json"),
            json!({"cidr": format!("10.{s}.0.0/16"), "owner": format!("n{s}")}),
        );
        put(
            format!("relations/lan{s}.json"),
            json!({"kind": "reach", "from": [format!("group:site/s{s}")],
                   "networks": [format!("lan{s}")]}),
        );
    }
    put(
        "relations/edges.json".into(),
        json!({"kind": "link", "from": ["label:edge"], "to": ["node:hub"],
               "remotes": ["^R:0.0.0.0:80$"]}),
    );
    files
}

#[tokio::test]
async fn a_50000_node_release_is_built_signed_kept_and_proved_within_budget() {
    let admin = key();
    let files = files(&print(&admin));
    let dir = Scratch::new("releases-scale");
    let archive = Archive::open(&dir.0);
    let signer = KeySigner::new(admin.clone());

    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let started = Instant::now();
    let mut phases = Vec::new();
    let mut phase = |name: &str, since: &mut Instant| {
        phases.push(format!("{name}: {:?}", since.elapsed()));
        *since = Instant::now();
    };
    let mut at = Instant::now();

    let model = Model::from_files(&files, &Bounds::default()).unwrap();
    phase("load", &mut at);
    let issued = Timestamp::now() - SignedDuration::from_mins(1);
    let options = Options::new(issued, usize::MAX, vec![print(&admin)]);
    let mut record = build(&model, None, 1, &options).unwrap();
    phase("compile and build", &mut at);
    let summary = sign(
        &mut record,
        &model,
        None,
        usize::MAX,
        &signer,
        "chisel.test",
    )
    .await
    .unwrap();
    assert_eq!(summary.changed.len(), NODES + 1);
    assert!(summary.waiting.is_empty());
    phase("recompile and sign", &mut at);
    archive.write(&record).unwrap();
    phase("archive write", &mut at);
    let read = archive.read(1).unwrap();
    assert_eq!(read.header.signatures.len(), 1, "one signature");
    phase("archive read", &mut at);
    let part = read.prove(&model, &id(4242)).unwrap();
    check_proof(&part, "chisel.test", &[print(&admin)], &id(4242)).unwrap();
    assert_eq!(part.proof.len(), 16, "16 hashes for 50 001 nodes");
    phase("prove", &mut at);

    let took = started.elapsed();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    eprintln!(
        "{NODES} nodes: {took:?}, peak {} MiB [{}]",
        peak >> 20,
        phases.join(", ")
    );
    assert!(
        took <= TIME_BUDGET,
        "took {took:?}, over the budget of {TIME_BUDGET:?}"
    );
    assert!(
        peak <= MEMORY_BUDGET,
        "peaked at {} MiB, over the budget of {} MiB",
        peak >> 20,
        MEMORY_BUDGET >> 20
    );
}
