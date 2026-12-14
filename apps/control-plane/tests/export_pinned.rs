//! What an export's audit chain proves (crs-jnep.27): its hashes are unkeyed and its head is in
//! the same file, so `check` catches damage and a cut-off chain, while only a head the auditor
//! got some other way, earlier, catches rows rewritten with their hashes recomputed.

mod common;

use axum::http::StatusCode;
use chisel_control_plane::audit;
use chisel_control_plane::export::{self, Head, Invalid};
use chisel_control_plane::limits::Limits;
use common::*;
use serde_json::json;

#[tokio::test]
async fn a_rewritten_chain_passes_check_but_not_a_pinned_head() {
    let h = Harness::with_limits(Limits::default());
    h.setup("alpha", "ann", &key(1)).await;
    let a = h.login("alpha", "ann", &key(1)).await;
    for name in ["edge", "core"] {
        h.post("/api/v1/fleets", As::Cli(&a), json!({"name": name}))
            .await;
    }
    // The auditor pins the head now, by another channel than the export.
    let audit_now = h.get("/api/v1/audit", As::Cli(&a)).await.body;
    let pinned = Head {
        seq: audit_now["head"]["seq"].as_u64().unwrap(),
        hash: audit_now["head"]["hash"].as_str().unwrap().to_string(),
    };
    h.post("/api/v1/fleets", As::Cli(&a), json!({"name": "late"}))
        .await;
    let reply = h.get("/api/v1/export", As::Cli(&a)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    // A longer export than the pin holds the pinned row: it checks against it.
    assert!(export::check_pinned(&reply.raw, &pinned).is_ok());

    // Someone rewrites a row and recomputes every hash after it, and the head.
    let mut doc = export::check(&reply.raw).unwrap();
    let rows = &mut doc.sections.audit.rows;
    rows[1].event.action = "nothing.happened".into();
    let mut prev = rows[0].hash.clone();
    for row in rows.iter_mut().skip(1) {
        row.prev_hash = prev.clone();
        row.hash = audit::row_hash(&prev, row.seq, row.at, &row.event);
        prev = row.hash.clone();
    }
    doc.sections.audit.head.hash = prev;
    let forged = serde_json::to_vec(&doc).unwrap();
    assert!(
        export::check(&forged).is_ok(),
        "the file alone cannot tell a careful rewrite"
    );
    assert_eq!(
        export::check_pinned(&forged, &pinned).unwrap_err(),
        Invalid::Pinned
    );

    // A pin past the export's end cannot be checked: the export is older than the pin.
    let ahead = Head {
        seq: doc.sections.audit.head.seq + 1,
        hash: pinned.hash.clone(),
    };
    assert_eq!(
        export::check_pinned(&reply.raw, &ahead).unwrap_err(),
        Invalid::Pinned
    );
}
