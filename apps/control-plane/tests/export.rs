//! Tenant export (decision 0023 §3: "Export is MVP: it is a backup of one tenant"; crs-jnep.27):
//! a tenant owner downloads everything the tenant has as one versioned document of sections, that
//! checks offline, holds no secret, and is bounded in rate, size and time.

mod common;

use std::time::Duration;

use axum::http::{Method, StatusCode, header};
use chisel_control_plane::export::{self, Document, Invalid};
use chisel_control_plane::ids::sha256_hex;
use chisel_control_plane::limits::{Limits, Rate};
use common::*;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use ssh_key::LineEnding;

/// Tenant alpha with one of everything: a viewer, a fleet, a CA and a revoked key id.
async fn full_alpha(h: &Harness) -> String {
    let a = h.login("alpha", "ann", &key(1)).await;
    h.add_member(&a, "val", "viewer", &key(3)).await;
    let fleet = h
        .post("/api/v1/fleets", As::Cli(&a), json!({"name": "edge"}))
        .await;
    assert_eq!(fleet.status, StatusCode::OK, "{}", fleet.body);
    let ca = h
        .post(
            "/api/v1/cas",
            As::Cli(&a),
            json!({"public_key": public(&key(5))}),
        )
        .await;
    assert_eq!(ca.status, StatusCode::OK, "{}", ca.body);
    let revoked = h
        .post(
            "/api/v1/revoked-key-ids",
            As::Cli(&a),
            json!({"key_id": "ann-laptop-2025"}),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    a
}

/// A service with tenant alpha set up; its tenant id.
async fn harness(limits: Limits) -> (Harness, String) {
    let h = Harness::with_limits(limits);
    let setup = h.setup("alpha", "ann", &key(1)).await;
    let tenant = setup.body["tenant"].as_str().unwrap().to_string();
    (h, tenant)
}

/// The export as `who`, which must succeed; its document, checked, and its reply.
async fn export_ok(h: &Harness, who: As<'_>) -> (Document, Reply) {
    let reply = h.get("/api/v1/export", who).await;
    assert_eq!(reply.status, StatusCode::OK, "export: {}", reply.body);
    let document = export::check(&reply.raw).expect("the export checks");
    (document, reply)
}

/// The tenant's newest audit row, as the owner `token` reads it.
async fn last_audit_row(h: &Harness, token: &str) -> Value {
    let audit = h.get("/api/v1/audit", As::Cli(token)).await.body;
    audit["rows"].as_array().unwrap().last().unwrap().clone()
}

#[tokio::test]
async fn an_owner_exports_the_whole_tenant_and_it_checks() {
    let (h, tenant) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    let members = h.get("/api/v1/members", As::Cli(&a)).await.body;
    let cas = h.get("/api/v1/cas", As::Cli(&a)).await.body;
    let fleets = h.get("/api/v1/fleets", As::Cli(&a)).await.body;
    let audit = h.get("/api/v1/audit", As::Cli(&a)).await.body;

    let (doc, _) = export_ok(&h, As::Cli(&a)).await;
    assert_eq!(doc.format, export::FORMAT);
    assert_eq!(doc.version, export::VERSION);
    assert_eq!(doc.exported_at, START);
    assert_eq!(
        (doc.tenant.id.as_str(), doc.tenant.name.as_str()),
        (tenant.as_str(), "alpha")
    );
    let s = &doc.sections;
    assert_eq!(json!(s.members), members["members"]);
    assert_eq!(json!(s.cas), cas["cas"]);
    assert_eq!(json!(s.fleets), fleets["fleets"]);
    assert_eq!(
        s.revoked_key_ids
            .iter()
            .map(|r| (r.key_id.as_str(), r.created))
            .collect::<Vec<_>>(),
        [("ann-laptop-2025", START)]
    );
    // The chain up to the export: the audit read just before it, then that read's own rows
    // (none: reads are not audited), so the two agree row for row.
    assert_eq!(json!(s.audit.rows), audit["rows"]);
    assert_eq!(json!(s.audit.head), audit["head"]);
    assert!(s.audit.rows.len() >= 5, "setup, sign-in and four changes");
}

#[tokio::test]
async fn a_browser_owner_exports_too_and_the_reply_is_a_private_download() {
    let (h, tenant) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    let browser = h.browser_login(&a).await;
    let (_, reply) = export_ok(&h, As::Browser(&browser)).await;
    let header = |name| {
        reply
            .headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    };
    assert_eq!(
        header(header::CONTENT_DISPOSITION),
        Some(format!(
            "attachment; filename=\"chisel-export-{tenant}.json\""
        ))
    );
    assert_eq!(header(header::CACHE_CONTROL).as_deref(), Some("no-store"));
    assert_eq!(
        header(header::CONTENT_TYPE).as_deref(),
        Some("application/json")
    );
}

#[tokio::test]
async fn every_role_but_the_owner_is_refused() {
    let (h, _) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    for (seed, role) in [
        (10, "viewer"),
        (11, "editor"),
        (12, "approver"),
        (13, "fleet-admin"),
        (14, "auditor"),
    ] {
        let name = format!("op{seed}");
        h.add_member(&a, &name, role, &key(seed)).await;
        let token = h.login("alpha", &name, &key(seed)).await;
        let reply = h.get("/api/v1/export", As::Cli(&token)).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "forbidden"),
            "{role}: {}",
            reply.body
        );
    }
    let reply = h.get("/api/v1/export", As::Nobody).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
}

#[tokio::test]
async fn the_export_is_audited_with_its_size_never_its_content() {
    let (h, tenant) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    let (doc, reply) = export_ok(&h, As::Cli(&a)).await;
    let size = reply.raw.len();
    let last = last_audit_row(&h, &a).await;
    assert_eq!(last["action"], "tenant.export");
    assert_eq!(last["result"], "ok");
    assert_eq!(last["object"], format!("{tenant} {size} bytes"));
    assert!(
        last["actor"]
            .as_str()
            .unwrap()
            .starts_with("ann cli session ")
    );
    assert_eq!(last["seq"], doc.sections.audit.head.seq + 1);
    for content in ["val", "edge", "ann-laptop-2025", &public(&key(5))] {
        assert!(
            !last.to_string().contains(content),
            "the audit row holds {content:?}"
        );
    }
}

/// Every key of every object in `value`, at any depth.
fn keys(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                keys(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| keys(v, out)),
        _ => {}
    }
}

#[tokio::test]
async fn no_secret_leaves_in_an_export() {
    let h = Harness::new();
    let setup_token = h.service.issue_setup_token();
    let body = json!({"token": setup_token, "tenant": "alpha", "operator": "ann",
        "public_key": public(&key(1))});
    let setup = h.post("/api/v1/setup", As::Nobody, body).await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.body);
    let a = full_alpha(&h).await;
    let browser = h.browser_login(&a).await;
    let pending = h
        .start_browser()
        .await
        .cookie("__Host-chisel-pending")
        .unwrap();
    let (_, reply) = export_ok(&h, As::Cli(&a)).await;
    let text = String::from_utf8(reply.raw.clone()).unwrap();

    let mut secrets = vec![
        ("CLI session token", a.clone()),
        ("browser session token", browser.clone()),
        ("set-up token", setup_token.clone()),
        ("pending browser secret", pending.clone()),
        ("private key marker", "PRIVATE KEY".to_string()),
    ];
    for token in [&a, &browser, &setup_token, &pending] {
        secrets.push(("a stored token hash", sha256_hex(token.as_bytes())));
    }
    for seed in [1, 3, 5] {
        let private = key(seed).to_openssh(LineEnding::LF).unwrap();
        // Each line of the private key's body.
        for line in private.lines().filter(|l| !l.starts_with("-----")) {
            secrets.push(("private key material", line.to_string()));
        }
    }
    // The message names the secret by its place in the list, never by anything derived from it.
    for (i, (_, secret)) in secrets.iter().enumerate() {
        assert!(
            !text.contains(secret.as_str()),
            "the export holds secret number {i} of the list above"
        );
    }

    let mut names = Vec::new();
    keys(&serde_json::from_str(&text).unwrap(), &mut names);
    for name in names {
        let lower = name.to_ascii_lowercase();
        for word in [
            "token", "secret", "password", "private", "cookie", "session",
        ] {
            assert!(!lower.contains(word), "the export has a field {name:?}");
        }
        if lower.contains("hash") {
            assert!(
                ["hash", "prev_hash"].contains(&name.as_str()),
                "only the audit chain's hashes: {name:?}"
            );
        }
    }
}

#[tokio::test]
async fn the_audit_chain_checks_offline_and_tampering_is_caught() {
    let (h, _) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    let (_, reply) = export_ok(&h, As::Cli(&a)).await;
    let original: Value = serde_json::from_slice(&reply.raw).unwrap();
    let check = |v: &Value| export::check(&serde_json::to_vec(v).unwrap());
    assert!(check(&original).is_ok());

    let mut edited = original.clone();
    edited["sections"]["audit"]["rows"][2]["action"] = json!("nothing.happened");
    assert_eq!(check(&edited).unwrap_err(), Invalid::Chain(3));

    let mut gap = original.clone();
    gap["sections"]["audit"]["rows"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    assert_eq!(check(&gap).unwrap_err(), Invalid::Chain(3));

    let mut cut = original.clone();
    cut["sections"]["audit"]["rows"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(check(&cut).unwrap_err(), Invalid::Head);

    let mut other = original.clone();
    other["format"] = json!("something-else");
    assert!(matches!(check(&other), Err(Invalid::Format(_))));
    let mut newer = original.clone();
    newer["version"] = json!(export::VERSION + 1);
    assert_eq!(
        check(&newer).unwrap_err(),
        Invalid::Version(export::VERSION + 1)
    );
    assert!(matches!(export::check(b"{not json"), Err(Invalid::Json(_))));

    // A section a later version adds is read past, so the format extends without a new version.
    let mut later = original.clone();
    later["sections"]["releases"] = json!([{"number": 1}]);
    assert!(check(&later).is_ok());
}

#[tokio::test]
async fn exports_have_a_small_bucket_of_their_own_per_tenant() {
    let limits = Limits {
        tenant_export: Rate::new(1, 1),
        ..Limits::default()
    };
    let (h, _) = harness(limits).await;
    let a = full_alpha(&h).await;
    export_ok(&h, As::Cli(&a)).await;
    let again = h.get("/api/v1/export", As::Cli(&a)).await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate-limited"),
        "{}",
        again.body
    );
    assert_eq!(
        again.headers.get(header::RETRY_AFTER).unwrap(),
        "60",
        "one export a minute"
    );
    // The rest of the API, and another tenant's export, go on.
    assert_eq!(
        h.get("/api/v1/members", As::Cli(&a)).await.status,
        StatusCode::OK
    );
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    export_ok(&h, As::Cli(&b)).await;
    h.clock.advance(60);
    export_ok(&h, As::Cli(&a)).await;
}

#[tokio::test]
async fn a_refused_role_spends_none_of_the_owners_exports() {
    let limits = Limits {
        tenant_export: Rate::new(1, 1),
        ..Limits::default()
    };
    let (h, _) = harness(limits).await;
    let a = full_alpha(&h).await;
    let viewer = h.login("alpha", "val", &key(3)).await;
    for _ in 0..3 {
        let reply = h.get("/api/v1/export", As::Cli(&viewer)).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
    }
    export_ok(&h, As::Cli(&a)).await;
}

#[tokio::test]
async fn an_export_over_the_size_cap_is_refused_and_audited() {
    let limits = Limits {
        max_export: 512,
        ..Limits::default()
    };
    let (h, tenant) = harness(limits).await;
    let a = full_alpha(&h).await;
    let reply = h.get("/api/v1/export", As::Cli(&a)).await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, "too-large"),
        "{}",
        reply.body
    );
    let last = last_audit_row(&h, &a).await;
    assert_eq!(last["action"], "tenant.export");
    assert_eq!(last["object"], tenant);
    assert_eq!(last["result"], "refused: too-large");
}

#[test]
fn the_export_limits_have_defaults_and_names() {
    use chisel_control_plane::limits::Kind;
    let limits = Limits::default();
    assert_eq!(Kind::parse("tenant-export"), Some(Kind::TenantExport));
    assert_eq!(limits.rate(Kind::TenantExport), Rate::new(2, 1));
    assert_eq!(limits.max_export, 64 * 1024 * 1024);
    assert_eq!(limits.export_timeout, 30);
    assert_eq!(limits.exports, 2);
    let none = Limits {
        exports: 0,
        ..Limits::default()
    };
    assert!(none.check().is_err());
    let instant = Limits {
        export_timeout: 0,
        ..Limits::default()
    };
    assert!(instant.check().is_err());
    // A timeout is at most an hour: a deadline past what the clock can hold would panic.
    for (seconds, ok) in [(3600, true), (3601, false), (u64::MAX, false)] {
        let limits = Limits {
            export_timeout: seconds,
            ..Limits::default()
        };
        assert_eq!(limits.check().is_ok(), ok, "{seconds} s");
    }
}

/// Alpha with an audit long enough that its export takes several chunks to send.
async fn long_alpha(h: &Harness) -> String {
    let a = full_alpha(h).await;
    for n in 0..200 {
        let key_id = format!("{n:03}-{}", "k".repeat(200));
        let reply = h
            .post(
                "/api/v1/revoked-key-ids",
                As::Cli(&a),
                json!({"key_id": key_id}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    a
}

#[tokio::test]
async fn a_stalled_reader_holds_its_place_only_until_the_send_deadline() {
    let limits = Limits {
        tenant_export: Rate::new(2, 1),
        exports: 1,
        export_timeout: 1,
        ..Limits::default()
    };
    let (h, _) = harness(limits).await;
    let a = long_alpha(&h).await;
    let request = Harness::request(Method::GET, "/api/v1/export", As::Cli(&a))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = h.response(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let length: usize = response.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(length > 100_000, "a long export: {length} bytes");
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(first.len() < length, "the body is sent in pieces");

    // The reader stalls. Its export keeps the service's one place while it is being sent, so
    // another is turned away, and that refusal costs the tenant's bucket nothing.
    let busy = h.get("/api/v1/export", As::Cli(&a)).await;
    assert_eq!(
        (busy.status, busy.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate-limited"),
        "{}",
        busy.body
    );
    assert_eq!(busy.headers.get(header::RETRY_AFTER).unwrap(), "10");

    // Past the send deadline the stalled export lets go of its place and its document.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let next = h.get("/api/v1/export", As::Cli(&a)).await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.body);
    export::check(&next.raw).unwrap();
    // And the stalled body ends in an error, never as a short document that looks whole.
    assert!(body.collect().await.is_err(), "a cut body is an error");
}

#[tokio::test]
async fn an_export_needs_a_fresh_sign_in() {
    let (h, _) = harness(Limits::default()).await;
    let a = full_alpha(&h).await;
    let browser = h.browser_login(&a).await;
    h.clock.advance(15 * 60);
    for who in [As::Cli(&a), As::Browser(&browser)] {
        let reply = h.get("/api/v1/export", who).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "step-up-required"),
            "{}",
            reply.body
        );
    }
    let fresh = h.login("alpha", "ann", &key(1)).await;
    export_ok(&h, As::Cli(&fresh)).await;
}
