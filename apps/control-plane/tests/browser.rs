//! A browser signed in by the CLI (decision 0023 §4 item 2), its session and its guards (item 4),
//! and step-up (item 5).

mod common;

use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use common::*;
use serde_json::json;

#[tokio::test]
async fn the_cli_approves_a_browser_by_its_code() {
    let (h, cli) = alpha().await;
    let start = h.start_browser().await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let code = start.body["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 9, "XXXX-XXXX: {code}");
    let pending = start.cookie("__Host-chisel-pending").unwrap();

    let waiting = h.complete(&pending).await;
    assert_eq!(waiting.status, StatusCode::ACCEPTED);
    assert!(waiting.cookie("__Host-chisel-session").is_none());

    let shown = h
        .get(&format!("/api/v1/browser/requests/{code}"), As::Cli(&cli))
        .await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    assert_eq!(shown.body["user_agent"], "test-browser/1");

    let approve = h
        .post(
            "/api/v1/browser/approve",
            As::Cli(&cli),
            json!({"code": code}),
        )
        .await;
    assert_eq!(approve.status, StatusCode::OK, "{}", approve.body);
    let done = h.complete(&pending).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let session = done.cookie("__Host-chisel-session").unwrap();
    let me = h.get("/api/v1/me", As::Browser(&session)).await;
    assert_eq!(
        (me.status, &me.body["session"]["kind"]),
        (StatusCode::OK, &json!("browser"))
    );

    let again = h.complete(&pending).await;
    assert_eq!(
        again.status,
        StatusCode::UNAUTHORIZED,
        "the request is used up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_code_is_approved_once_however_many_approvals_race() {
    let (h, cli) = alpha().await;
    let h = std::sync::Arc::new(h);
    let rounds = 20;
    for round in 0..rounds {
        // A browser of its own each round, so the rounds stay within one address's limit.
        let peer = std::net::IpAddr::from([192, 0, 2, u8::try_from(round).unwrap()]);
        let start = h.start_browser_from(Some(peer)).await;
        let code = start.body["code"].as_str().unwrap().to_string();
        let racers: Vec<_> = (0..8)
            .map(|_| {
                let (h, cli, code) = (h.clone(), cli.clone(), code.clone());
                tokio::spawn(async move {
                    let body = json!({"code": code});
                    h.post("/api/v1/browser/approve", As::Cli(&cli), body)
                        .await
                        .status
                })
            })
            .collect();
        let mut approved = 0;
        for racer in racers {
            if racer.await.unwrap() == StatusCode::OK {
                approved += 1;
            }
        }
        assert_eq!(approved, 1, "round {round}: one code, one approval");
    }
    let audit = h.get("/api/v1/audit", As::Cli(&cli)).await;
    let sessions = audit.body["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "browser.sign-in")
        .count();
    assert_eq!(sessions, rounds, "one browser session per code");
}

#[tokio::test]
async fn an_unknown_code_is_not_found() {
    let (h, cli) = alpha().await;
    let reply = h
        .post(
            "/api/v1/browser/approve",
            As::Cli(&cli),
            json!({"code": "ABCD-EFGH"}),
        )
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::NOT_FOUND, "not-found")
    );
    let shown = h
        .get("/api/v1/browser/requests/ABCD-EFGH", As::Cli(&cli))
        .await;
    assert_eq!(shown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_a_cli_session_approves_a_browser() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    let start = h.start_browser().await;
    let code = start.body["code"].as_str().unwrap();
    let reply = h
        .post(
            "/api/v1/browser/approve",
            As::Browser(&browser),
            json!({"code": code}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_browser_request_lives_ten_minutes() {
    let (h, cli) = alpha().await;
    let start = h.start_browser().await;
    let code = start.body["code"].as_str().unwrap();
    h.clock.advance(601);
    let reply = h
        .post(
            "/api/v1/browser/approve",
            As::Cli(&cli),
            json!({"code": code}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_session_cookie_is_host_only_secure_http_only_and_strict() {
    let (h, cli) = alpha().await;
    let start = h.start_browser().await;
    let code = start.body["code"].as_str().unwrap().to_string();
    let pending = start.cookie("__Host-chisel-pending").unwrap();
    h.post(
        "/api/v1/browser/approve",
        As::Cli(&cli),
        json!({"code": code}),
    )
    .await;
    let done = h.complete(&pending).await;
    let cookies = [start.set_cookies(), done.set_cookies()].concat();
    assert!(!cookies.is_empty());
    for cookie in &cookies {
        let attributes: Vec<&str> = cookie.split(';').map(str::trim).collect();
        assert!(attributes[0].starts_with("__Host-"), "{cookie}");
        for wanted in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
            assert!(attributes.contains(&wanted), "{cookie} lacks {wanted}");
        }
        assert!(!cookie.to_ascii_lowercase().contains("domain="), "{cookie}");
    }
}

#[tokio::test]
async fn a_browser_session_ends_after_twelve_idle_hours() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    h.clock.advance(12 * 3600);
    assert_eq!(
        h.get("/api/v1/me", As::Browser(&browser)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_browser_session_ends_after_seven_days_however_active() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    let step = 12 * 3600 - 60;
    for _ in 0..14 {
        h.clock.advance(step);
        assert_eq!(
            h.get("/api/v1/me", As::Browser(&browser)).await.status,
            StatusCode::OK
        );
    }
    h.clock.advance(7 * 24 * 3600 - 14 * step);
    assert_eq!(
        h.get("/api/v1/me", As::Browser(&browser)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_browser_post_needs_the_services_origin() {
    let (h, cli) = alpha().await;
    let browser = h.browser_login(&cli).await;
    let cookie = format!("__Host-chisel-session={browser}");
    let body = json!({"name": "edge"});
    for origin in [Some("https://evil.test"), Some("null"), None] {
        let mut b = Harness::request(Method::POST, "/api/v1/fleets", As::Nobody)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        let reply = h.send(b.body(Body::from(body.to_string())).unwrap()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "bad-origin"),
            "{origin:?}"
        );
    }
    let ok = h.post("/api/v1/fleets", As::Browser(&browser), body).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
}

#[tokio::test]
async fn a_cli_post_from_another_origin_is_refused_too() {
    let (h, cli) = alpha().await;
    let reply = h
        .send(
            Harness::request(Method::POST, "/api/v1/fleets", As::Cli(&cli))
                .header(header::ORIGIN, "https://evil.test")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"name": "edge"}).to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn every_request_needs_the_services_host() {
    let (h, cli) = alpha().await;
    for path in ["/", "/api/v1", "/api/v1/me"] {
        let reply = h
            .send(
                axum::http::Request::builder()
                    .uri(path)
                    .header(header::HOST, "rebound.test")
                    .header(header::AUTHORIZATION, format!("Bearer {cli}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::BAD_REQUEST, "bad-host"),
            "{path}"
        );
    }
}

#[tokio::test]
async fn every_response_carries_the_security_headers() {
    let (h, cli) = alpha().await;
    for reply in [
        h.get("/", As::Nobody).await,
        h.get("/api/v1", As::Nobody).await,
        h.get("/api/v1/me", As::Cli(&cli)).await,
        h.get("/api/v1/nothing-here", As::Nobody).await,
    ] {
        let csp = reply.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(
            csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
            "{csp}"
        );
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(reply.headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(reply.headers[header::X_FRAME_OPTIONS], "DENY");
        assert!(
            reply
                .headers
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
    }
}

mod step_up {
    use super::*;

    async fn browser_add_member(h: &Harness, browser: &str) -> Reply {
        let body = json!({"name": "val", "role": "viewer", "keys": [public(&key(3))]});
        h.post("/api/v1/members", As::Browser(browser), body).await
    }

    #[tokio::test]
    async fn a_fresh_browser_session_changes_members() {
        let (h, cli) = alpha().await;
        let browser = h.browser_login(&cli).await;
        assert_eq!(
            browser_add_member(&h, &browser).await.status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn an_old_session_needs_a_cli_approval_to_change_members() {
        let (h, _) = alpha().await;
        let cli = h.login("alpha", "ann", &key(1)).await;
        let browser = h.browser_login(&cli).await;
        h.clock.advance(15 * 60);
        let refused = browser_add_member(&h, &browser).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::FORBIDDEN, "step-up-required")
        );

        let step = h
            .post("/api/v1/stepup", As::Browser(&browser), json!({}))
            .await;
        assert_eq!(step.status, StatusCode::OK, "{}", step.body);
        let code = step.body["code"].as_str().unwrap();
        let fresh_cli = h.login("alpha", "ann", &key(1)).await;
        let approve = h
            .post(
                "/api/v1/browser/approve",
                As::Cli(&fresh_cli),
                json!({"code": code}),
            )
            .await;
        assert_eq!(approve.status, StatusCode::OK, "{}", approve.body);
        assert_eq!(
            browser_add_member(&h, &browser).await.status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_stale_cli_session_cannot_approve_a_fresh_browser() {
        let (h, cli) = alpha().await;
        h.clock.advance(15 * 60);
        let browser = h.browser_login(&cli).await;
        let refused = browser_add_member(&h, &browser).await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::FORBIDDEN, "step-up-required"),
            "a browser approved by an old CLI session is no fresher than it"
        );
    }

    #[tokio::test]
    async fn an_old_cli_session_signs_in_again_to_change_members() {
        let (h, cli) = alpha().await;
        h.clock.advance(15 * 60);
        let body = json!({"name": "val", "role": "viewer", "keys": [public(&key(3))]});
        let refused = h.post("/api/v1/members", As::Cli(&cli), body.clone()).await;
        assert_eq!(refused.code(), "step-up-required");
        let fresh = h.login("alpha", "ann", &key(1)).await;
        assert_eq!(
            h.post("/api/v1/members", As::Cli(&fresh), body)
                .await
                .status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn another_operator_cannot_approve_a_step_up() {
        let (h, owner) = alpha().await;
        h.add_member(&owner, "otto", "tenant-owner", &key(4)).await;
        let browser = h.browser_login(&owner).await;
        h.clock.advance(15 * 60);
        let step = h
            .post("/api/v1/stepup", As::Browser(&browser), json!({}))
            .await;
        let code = step.body["code"].as_str().unwrap();
        let otto = h.login("alpha", "otto", &key(4)).await;
        let reply = h
            .post(
                "/api/v1/browser/approve",
                As::Cli(&otto),
                json!({"code": code}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(
            browser_add_member(&h, &browser).await.code(),
            "step-up-required"
        );
    }

    #[tokio::test]
    async fn step_up_also_guards_roles_cas_and_revocations() {
        let (h, cli) = alpha().await;
        let id = h.add_member(&cli, "val", "viewer", &key(3)).await;
        h.clock.advance(15 * 60);
        let path = format!("/api/v1/members/{id}");
        for reply in [
            h.call(
                Method::PATCH,
                &path,
                As::Cli(&cli),
                Some(json!({"role": "editor"})),
            )
            .await,
            h.call(Method::DELETE, &path, As::Cli(&cli), None).await,
            h.post(
                "/api/v1/cas",
                As::Cli(&cli),
                json!({"public_key": public(&key(5))}),
            )
            .await,
            h.post(
                "/api/v1/revoked-key-ids",
                As::Cli(&cli),
                json!({"key_id": "x"}),
            )
            .await,
        ] {
            assert_eq!(reply.code(), "step-up-required", "{}", reply.body);
        }
    }
}
