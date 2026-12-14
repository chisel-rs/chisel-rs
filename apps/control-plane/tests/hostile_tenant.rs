//! The hostile second tenant, end to end (decision 0023 §3): signed in as tenant B's owner, every
//! read and write of tenant A's resources, by id, by name and by guessed id, is "not found",
//! never "forbidden", and changes nothing in A.

mod common;

use axum::http::{Method, StatusCode};
use chisel_control_plane::ids::{CaId, FleetId, OperatorId};
use common::*;
use serde_json::{Value, json};

struct World {
    h: Harness,
    a: String,
    b: String,
    a_member: String,
    a_fleet: String,
    a_ca: String,
}

/// Tenant alpha (owner ann, member val, fleet edge, a CA, a revoked key id) and tenant beta
/// (owner bob), both signed in through the CLI.
async fn world() -> World {
    let (h, a) = alpha().await;
    let a_member = h.add_member(&a, "val", "viewer", &key(3)).await;
    let fleet = h
        .post("/api/v1/fleets", As::Cli(&a), json!({"name": "edge"}))
        .await;
    let a_fleet = fleet.body["id"].as_str().unwrap().to_string();
    let ca = h
        .post(
            "/api/v1/cas",
            As::Cli(&a),
            json!({"public_key": public(&key(5))}),
        )
        .await;
    let a_ca = ca.body["id"].as_str().unwrap().to_string();
    h.post(
        "/api/v1/revoked-key-ids",
        As::Cli(&a),
        json!({"key_id": "alpha-secret-id"}),
    )
    .await;
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    World {
        h,
        a,
        b,
        a_member,
        a_fleet,
        a_ca,
    }
}

fn not_found(reply: &Reply, what: &str) {
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::NOT_FOUND, "not-found"),
        "{what}: {}",
        reply.body
    );
}

fn text(v: &Value) -> String {
    v.to_string()
}

#[tokio::test]
async fn b_reads_nothing_of_a_by_id() {
    let w = world().await;
    let b = As::Cli(&w.b);
    not_found(
        &w.h.get(&format!("/api/v1/members/{}", w.a_member), b).await,
        "member",
    );
    not_found(
        &w.h.get(&format!("/api/v1/fleets/{}", w.a_fleet), b).await,
        "fleet",
    );
}

#[tokio::test]
async fn b_reads_nothing_of_a_by_guessed_id() {
    let w = world().await;
    let b = As::Cli(&w.b);
    not_found(
        &w.h.get(&format!("/api/v1/members/{}", OperatorId::random()), b)
            .await,
        "member",
    );
    not_found(
        &w.h.get(&format!("/api/v1/fleets/{}", FleetId::random()), b)
            .await,
        "fleet",
    );
    not_found(
        &w.h.get("/api/v1/fleets/not-an-id", b).await,
        "malformed id",
    );
}

#[tokio::test]
async fn b_lists_nothing_of_a() {
    let w = world().await;
    let b = As::Cli(&w.b);
    for (path, secret) in [
        ("/api/v1/members", "val"),
        ("/api/v1/fleets", "edge"),
        ("/api/v1/cas", &w.a_ca),
        ("/api/v1/revoked-key-ids", "alpha-secret-id"),
        ("/api/v1/audit", &w.a_fleet),
        ("/api/v1/audit", "alpha"),
    ] {
        let reply = w.h.get(path, b).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.body);
        assert!(
            !text(&reply.body).contains(secret),
            "{path} leaked the secret"
        );
    }
}

#[tokio::test]
async fn b_changes_nothing_of_a() {
    let w = world().await;
    let b = As::Cli(&w.b);
    let member = format!("/api/v1/members/{}", w.a_member);
    let patch =
        w.h.call(
            Method::PATCH,
            &member,
            b,
            Some(json!({"role": "tenant-owner"})),
        )
        .await;
    not_found(&patch, "role");
    not_found(
        &w.h.call(Method::DELETE, &member, b, None).await,
        "remove member",
    );
    let ca = format!("/api/v1/cas/{}", w.a_ca);
    not_found(&w.h.call(Method::DELETE, &ca, b, None).await, "remove CA");
    let guessed = format!("/api/v1/cas/{}", CaId::random());
    not_found(
        &w.h.call(Method::DELETE, &guessed, b, None).await,
        "remove guessed CA",
    );

    let a = As::Cli(&w.a);
    let still = w.h.get(&member, a).await;
    assert_eq!(
        (still.status, &still.body["role"]),
        (StatusCode::OK, &json!("viewer"))
    );
    assert_eq!(
        w.h.get("/api/v1/cas", a).await.body["cas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn names_are_per_tenant() {
    let w = world().await;
    let mine =
        w.h.post("/api/v1/fleets", As::Cli(&w.b), json!({"name": "edge"}))
            .await;
    assert_eq!(
        mine.status,
        StatusCode::OK,
        "B may use a name A uses: {}",
        mine.body
    );
    assert_ne!(mine.body["id"], json!(w.a_fleet));
    let body = json!({"name": "val", "role": "viewer", "keys": [public(&key(3))]});
    assert_eq!(
        w.h.post("/api/v1/members", As::Cli(&w.b), body)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn bs_key_does_not_sign_in_to_a() {
    let w = world().await;
    let reply = w.h.try_login("alpha", "bob", &key(2), None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let reply = w.h.try_login("alpha", "ann", &key(2), None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bs_ca_does_not_sign_in_to_a() {
    let w = world().await;
    let b = As::Cli(&w.b);
    assert_eq!(
        w.h.post("/api/v1/cas", b, json!({"public_key": public(&key(7))}))
            .await
            .status,
        StatusCode::OK
    );
    let cert = certificate(
        &key(7),
        &key(6),
        &["alpha/val"],
        "x",
        (START - 1, START + 60),
    );
    let reply = w.h.try_login("alpha", "val", &key(6), Some(&cert)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn b_cannot_approve_as_cross_tenant_step_up() {
    let w = world().await;
    let browser = w.h.browser_login(&w.a).await;
    w.h.clock.advance(15 * 60);
    let step =
        w.h.post("/api/v1/stepup", As::Browser(&browser), json!({}))
            .await;
    let code = step.body["code"].as_str().unwrap();
    let reply =
        w.h.post(
            "/api/v1/browser/approve",
            As::Cli(&w.b),
            json!({"code": code}),
        )
        .await;
    not_found(&reply, "step-up");
}

#[tokio::test]
async fn a_browser_approved_by_b_is_in_b() {
    let w = world().await;
    let browser = w.h.browser_login(&w.b).await;
    let me = w.h.get("/api/v1/me", As::Browser(&browser)).await;
    assert_eq!(me.body["tenant"], "beta");
    not_found(
        &w.h.get(
            &format!("/api/v1/fleets/{}", w.a_fleet),
            As::Browser(&browser),
        )
        .await,
        "fleet",
    );
}

/// Every string anywhere in `value`.
fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                strings(v, out);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn bs_export_holds_nothing_of_a_whatever_it_asks() {
    let w = world().await;
    let a_owner = w.h.get("/api/v1/me", As::Cli(&w.a)).await.body["operator"]["id"].clone();
    let a_audit = w.h.get("/api/v1/audit", As::Cli(&w.a)).await.body;
    let mut of_a = vec![
        w.a_member.clone(),
        w.a_fleet.clone(),
        w.a_ca.clone(),
        a_owner.as_str().unwrap().to_string(),
        "alpha".to_string(),
        "alpha-secret-id".to_string(),
        "val".to_string(),
        public(&key(1)),
        public(&key(3)),
        public(&key(5)),
    ];
    for row in a_audit["rows"].as_array().unwrap() {
        of_a.push(row["hash"].as_str().unwrap().to_string());
    }
    // A's tenant id, as A's set-up gave it, found through A's own export.
    let mine = w.h.get("/api/v1/export", As::Cli(&w.a)).await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.body);
    let a_id = mine.body["tenant"]["id"].as_str().unwrap().to_string();
    of_a.push(a_id.clone());

    let b = As::Cli(&w.b);
    for path in [
        "/api/v1/export".to_string(),
        format!("/api/v1/export?tenant={a_id}"),
        format!("/api/v1/export?tenant_id={a_id}&tenant=alpha"),
        "/api/v1/export?scope=all".to_string(),
    ] {
        // Past the export bucket's refill, so each path is answered, not rate-limited.
        w.h.clock.advance(60);
        let reply = w.h.get(&path, b).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.body);
        assert_eq!(reply.body["tenant"]["name"], "beta", "{path}");
        let mut found = Vec::new();
        strings(&reply.body, &mut found);
        for text in &found {
            for (i, secret) in of_a.iter().enumerate() {
                assert!(
                    !text.contains(secret.as_str()),
                    "{path}: B's export holds A's secret number {i}"
                );
            }
        }
        let disposition = reply.headers.get("content-disposition").unwrap();
        assert!(!disposition.to_str().unwrap().contains(&a_id), "{path}");
    }
    // A path that names A's tenant is no export at all.
    not_found(
        &w.h.get(&format!("/api/v1/export/{a_id}"), b).await,
        "export by tenant id",
    );
    not_found(
        &w.h.get("/api/v1/tenants/alpha/export", b).await,
        "export by tenant name",
    );
}
