//! Rate limits on the sign-in routes, the code lookups, the event socket and the signed-in API
//! (decision 0023 §3, threat model §4.19; crs-jnep.26), and the waiting room under a flood.

mod common;

use std::net::IpAddr;

use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use chisel_control_plane::limits::{Limits, Rate};
use common::*;
use serde_json::json;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Limits of three requests at once from one address, refilled at six a minute (one every ten
/// seconds); the tenants' limits are [`loose`]'s.
fn tight() -> Limits {
    let rate = Rate::new(3, 6);
    Limits {
        sign_in: rate,
        codes: rate,
        events: rate,
        credentials: rate,
        ..loose()
    }
}

/// Limits no test reaches, but the waiting room's.
fn loose() -> Limits {
    let rate = Rate::new(1_000_000, 1_000_000);
    Limits {
        sign_in: rate,
        tenant_sign_in: rate,
        tenant_network: rate,
        codes: rate,
        tenant_codes: rate,
        events: rate,
        tenant_events: rate,
        tenant_api: rate,
        credentials: rate,
        ..Limits::default()
    }
}

fn assert_limited(reply: &Reply, retry_after: &str) {
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate-limited"),
        "{}",
        reply.body
    );
    assert_eq!(
        reply
            .headers
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap()),
        Some(retry_after)
    );
    // The body says it too, for a client that reads only the body (the GUI's fetch transport).
    assert_eq!(
        reply.body["error"]["retry_after"].to_string(),
        retry_after,
        "{}",
        reply.body
    );
}

/// A lookup of `code` by the CLI session `cli`, from `peer`.
async fn lookup(h: &Harness, cli: &str, peer: IpAddr, code: &str) -> Reply {
    let path = format!("/api/v1/browser/requests/{code}");
    let request = Harness::request(Method::GET, &path, As::Cli(cli))
        .body(Body::empty())
        .unwrap();
    h.send_from(Some(peer), request).await
}

/// A `GET` of the event socket from `peer` (not an upgrade: the limits come before it).
async fn events_from(h: &Harness, peer: IpAddr, who: As<'_>) -> Reply {
    let request = Harness::request(Method::GET, "/api/v1/control/events", who)
        .header(header::ORIGIN, ORIGIN)
        .body(Body::empty())
        .unwrap();
    h.send_from(Some(peer), request).await
}

async fn challenge_from(h: &Harness, peer: IpAddr, tenant: &str) -> Reply {
    h.post_from(
        Some(peer),
        "/api/v1/login/challenge",
        As::Nobody,
        json!({"tenant": tenant, "operator": "ann"}),
    )
    .await
}

#[tokio::test]
async fn challenges_are_limited_by_address_and_one_address_does_not_hold_back_another() {
    let h = Harness::with_limits(tight());
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    for _ in 0..3 {
        assert_eq!(challenge_from(&h, a, "alpha").await.status, StatusCode::OK);
    }
    assert_limited(&challenge_from(&h, a, "alpha").await, "10");
    assert_eq!(challenge_from(&h, b, "beta").await.status, StatusCode::OK);
    h.clock.advance(10);
    assert_eq!(challenge_from(&h, a, "alpha").await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_refused_sign_in_costs_its_challenge_nothing() {
    let h = Harness::with_limits(tight());
    h.setup("alpha", "ann", &key(1)).await;
    let peer = ip("192.0.2.1");
    let reply = challenge_from(&h, peer, "alpha").await;
    let id = reply.body["id"].as_str().unwrap().to_string();
    let text = reply.body["challenge"].as_str().unwrap().to_string();
    let signature = chisel_control_plane::login::sign(&key(1), DOMAIN, &text).unwrap();
    // The challenge and two more requests spend the address's burst.
    for _ in 0..2 {
        let wrong = json!({"id": "00", "signature": "x"});
        let r = h
            .post_from(Some(peer), "/api/v1/login", As::Nobody, wrong)
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    }
    let answer = json!({"id": id, "signature": signature});
    let refused = h
        .post_from(Some(peer), "/api/v1/login", As::Nobody, answer.clone())
        .await;
    assert_limited(&refused, "10");
    // Refused before the challenge was taken: it still signs in.
    h.clock.advance(10);
    let reply = h
        .post_from(Some(peer), "/api/v1/login", As::Nobody, answer)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn browser_starts_are_limited_by_address() {
    let h = Harness::with_limits(tight());
    let (a, b) = (ip("192.0.2.1"), ip("198.51.100.1"));
    for _ in 0..3 {
        assert_eq!(h.start_browser_from(Some(a)).await.status, StatusCode::OK);
    }
    let refused = h.start_browser_from(Some(a)).await;
    assert_limited(&refused, "10");
    assert!(refused.cookie("__Host-chisel-pending").is_none());
    assert_eq!(h.start_browser_from(Some(b)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn sign_ins_naming_one_tenant_are_limited_from_every_address() {
    let mut limits = loose();
    limits.tenant_sign_in = Rate::new(3, 6);
    let h = Harness::with_limits(limits);
    for n in 1..=3 {
        let r = challenge_from(&h, ip(&format!("192.0.2.{n}")), "alpha").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    assert_limited(&challenge_from(&h, ip("192.0.2.9"), "alpha").await, "10");
    assert_eq!(
        challenge_from(&h, ip("192.0.2.9"), "beta").await.status,
        StatusCode::OK,
        "another tenant's sign-ins are not held back"
    );
}

/// Signs `ann` of `tenant` in from `peer` with `key(seed)`: the challenge's reply if it was
/// refused, else the sign-in's.
async fn sign_in_from(h: &Harness, peer: IpAddr, tenant: &str, seed: u8) -> Reply {
    let reply = challenge_from(h, peer, tenant).await;
    if reply.status != StatusCode::OK {
        return reply;
    }
    let text = reply.body["challenge"].as_str().unwrap();
    let signature = chisel_control_plane::login::sign(&key(seed), DOMAIN, text).unwrap();
    let answer = json!({"id": reply.body["id"], "signature": signature});
    h.post_from(Some(peer), "/api/v1/login", As::Nobody, answer)
        .await
}

/// Each of a tenant's networks (an IPv4 /24, an IPv6 /48) gets three sign-ins at once, refilled
/// at six a minute, in front of a tenant-wide `backstop`.
fn per_network(backstop: Rate) -> Limits {
    Limits {
        tenant_network: Rate::new(3, 6),
        tenant_sign_in: backstop,
        ..loose()
    }
}

#[tokio::test]
async fn a_flood_from_one_network_naming_a_tenant_is_held_back_without_starving_others() {
    let h = Harness::with_limits(per_network(Rate::new(1_000_000, 1_000_000)));
    h.setup("alpha", "ann", &key(1)).await;
    // Different addresses of one IPv4 /24, and different /64s of one IPv6 /48, share one share.
    for n in 1..=3 {
        for peer in [format!("192.0.2.{n}"), format!("2001:db8:7:{n}::1")] {
            let r = challenge_from(&h, ip(&peer), "alpha").await;
            assert_eq!(r.status, StatusCode::OK, "{peer}: {}", r.body);
        }
    }
    assert_limited(&challenge_from(&h, ip("192.0.2.200"), "alpha").await, "10");
    assert_limited(
        &challenge_from(&h, ip("2001:db8:7:ff::1"), "alpha").await,
        "10",
    );
    // Another network signs in to the same tenant, and the held-back network may still name
    // another tenant.
    for peer in ["198.51.100.7", "2001:db8:8::1"] {
        let r = sign_in_from(&h, ip(peer), "alpha", 1).await;
        assert_eq!(r.status, StatusCode::OK, "{peer}: {}", r.body);
    }
    assert_eq!(
        challenge_from(&h, ip("192.0.2.200"), "beta").await.status,
        StatusCode::OK
    );
    h.clock.advance(10);
    assert_eq!(
        challenge_from(&h, ip("192.0.2.200"), "alpha").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_distributed_flood_naming_a_tenant_leaves_its_operators_on_another_network_signing_in() {
    // Thirty networks, each trying five times, spend their shares of three: 90 of the 150 reach
    // a tenant-wide backstop of 100, which would otherwise be empty.
    let h = Harness::with_limits(per_network(Rate::new(100, 60)));
    h.setup("alpha", "ann", &key(1)).await;
    let mut refused = 0;
    for n in 0..15 {
        for host in 1..=5 {
            for peer in [
                format!("198.18.{n}.{host}"),
                format!("2001:db8:{n:x}:{host}::1"),
            ] {
                let r = challenge_from(&h, ip(&peer), "alpha").await;
                if r.status == StatusCode::TOO_MANY_REQUESTS {
                    refused += 1;
                }
            }
        }
    }
    assert_eq!(refused, 60, "each network is held to its share");
    let r = sign_in_from(&h, ip("203.0.113.7"), "alpha", 1).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn code_lookups_that_miss_are_limited_by_address_and_by_tenant() {
    let mut limits = loose();
    limits.codes = Rate::new(3, 6);
    limits.tenant_codes = Rate::new(5, 6);
    let h = Harness::with_limits(limits);
    h.setup("alpha", "ann", &key(1)).await;
    let cli = h.login("alpha", "ann", &key(1)).await;
    let start = h.start_browser().await;
    let code = start.body["code"].as_str().unwrap().to_string();
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    // A lookup that finds its code does not count.
    for _ in 0..10 {
        assert_eq!(lookup(&h, &cli, a, &code).await.status, StatusCode::OK);
    }
    for _ in 0..3 {
        let r = lookup(&h, &cli, a, "ZZZZ-ZZZZ").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert_limited(&lookup(&h, &cli, a, "ZZZZ-ZZZZ").await, "10");
    // An approval by a guessed code counts as a lookup.
    let approve = h
        .send_from(
            Some(a),
            Harness::request(Method::POST, "/api/v1/browser/approve", As::Cli(&cli))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code": "ZZZZ-ZZZZ"}).to_string()))
                .unwrap(),
        )
        .await;
    assert_limited(&approve, "10");
    // Another address of the same tenant has two misses left of the tenant's five.
    for _ in 0..2 {
        assert_eq!(
            lookup(&h, &cli, b, "ZZZZ-ZZZZ").await.status,
            StatusCode::NOT_FOUND
        );
    }
    assert_limited(&lookup(&h, &cli, b, "ZZZZ-ZZZZ").await, "10");
}

#[tokio::test]
async fn event_socket_upgrades_are_limited_by_address_before_anything_else() {
    let h = Harness::with_limits(tight());
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    for _ in 0..3 {
        assert_ne!(
            events_from(&h, a, As::Nobody).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_limited(&events_from(&h, a, As::Nobody).await, "10");
    assert_ne!(
        events_from(&h, b, As::Nobody).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn a_tenants_event_socket_upgrades_are_limited_from_every_address() {
    let mut limits = loose();
    limits.tenant_events = Rate::new(3, 6);
    let h = Harness::with_limits(limits);
    h.setup("alpha", "ann", &key(1)).await;
    let cli = h.login("alpha", "ann", &key(1)).await;
    h.setup("beta", "bob", &key(2)).await;
    let other = h.login("beta", "bob", &key(2)).await;
    for n in 1..=3 {
        let r = events_from(&h, ip(&format!("192.0.2.{n}")), As::Cli(&cli)).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_limited(&events_from(&h, ip("192.0.2.9"), As::Cli(&cli)).await, "10");
    let r = events_from(&h, ip("192.0.2.9"), As::Cli(&other)).await;
    assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
}

#[tokio::test]
async fn a_tenants_signed_in_requests_are_limited_and_another_tenants_are_not() {
    let mut limits = loose();
    limits.tenant_api = Rate::new(3, 6);
    let h = Harness::with_limits(limits);
    h.setup("alpha", "ann", &key(1)).await;
    let a = h.login("alpha", "ann", &key(1)).await;
    h.setup("beta", "bob", &key(2)).await;
    let b = h.login("beta", "bob", &key(2)).await;
    for _ in 0..2 {
        assert_eq!(
            h.get("/api/v1/me", As::Cli(&a)).await.status,
            StatusCode::OK
        );
    }
    // The control API's POST counts with the REST routes.
    let hello = h
        .post(
            "/api/v1/control",
            As::Cli(&a),
            json!({"v": 1, "id": 1, "cmd": "hello"}),
        )
        .await;
    assert_eq!(hello.status, StatusCode::OK, "{}", hello.body);
    assert_limited(&h.get("/api/v1/me", As::Cli(&a)).await, "10");
    let control = h
        .post(
            "/api/v1/control",
            As::Cli(&a),
            json!({"v": 1, "id": 2, "cmd": "hello"}),
        )
        .await;
    assert_limited(&control, "10");
    assert_eq!(
        h.get("/api/v1/me", As::Cli(&b)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_request_body_over_the_bound_is_refused() {
    let h = Harness::new();
    let big = "a".repeat(Limits::default().max_body + 1);
    let reply = h
        .post(
            "/api/v1/login/challenge",
            As::Nobody,
            json!({"tenant": big, "operator": "ann"}),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        reply.body
    );
}

#[tokio::test]
async fn an_ipv6_slash_64_shares_one_bucket() {
    let h = Harness::with_limits(tight());
    for peer in ["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9"] {
        assert_eq!(
            challenge_from(&h, ip(peer), "alpha").await.status,
            StatusCode::OK
        );
    }
    assert_limited(
        &challenge_from(&h, ip("2001:db8:1:2:abcd::1"), "alpha").await,
        "10",
    );
    assert_eq!(
        challenge_from(&h, ip("2001:db8:1:3::1"), "alpha")
            .await
            .status,
        StatusCode::OK
    );
}

async fn challenge_forwarded(h: &Harness, peer: IpAddr, forwarded_for: &str) -> Reply {
    h.send_from(
        Some(peer),
        Harness::request(Method::POST, "/api/v1/login/challenge", As::Nobody)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", forwarded_for)
            .body(Body::from(
                json!({"tenant": "alpha", "operator": "ann"}).to_string(),
            ))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn forwarded_for_is_ignored_unless_the_peer_is_a_trusted_proxy() {
    let proxy = ip("10.0.0.5");
    let h = Harness::with_limits(tight());
    for n in 1..=3 {
        let r = challenge_forwarded(&h, proxy, &format!("192.0.2.{n}")).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    assert_limited(&challenge_forwarded(&h, proxy, "192.0.2.4").await, "10");

    let h = Harness::with_limits(Limits {
        trusted_proxies: vec!["10.0.0.0/24".parse().unwrap()],
        ..tight()
    });
    for n in 1..=6 {
        let r = challenge_forwarded(&h, proxy, &format!("192.0.2.{n}")).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "each client behind the proxy has its own bucket"
        );
    }
    // A client cannot choose its address by writing its own header: the proxy appends the
    // address it saw, and that is the one counted.
    for _ in 0..3 {
        challenge_forwarded(&h, proxy, "192.0.2.50").await;
    }
    let spoofed = challenge_forwarded(&h, proxy, "203.0.113.1, 192.0.2.50").await;
    assert_limited(&spoofed, "10");
}

#[tokio::test]
async fn a_flood_from_many_addresses_does_not_push_out_anothers_waiting_sign_ins() {
    // A waiting room of 50 of each kind, ten to an address; twenty flooding addresses fill it
    // four times over.
    let h = Harness::with_limits(Limits {
        pending: 50,
        pending_per_address: 10,
        ..loose()
    });
    h.setup("alpha", "ann", &key(1)).await;
    let cli = h.login("alpha", "ann", &key(1)).await;
    let real = ip("198.51.100.7");

    let start = h.start_browser_from(Some(real)).await;
    let code = start.body["code"].as_str().unwrap().to_string();
    let pending = start.cookie("__Host-chisel-pending").unwrap();
    let challenge = challenge_from(&h, real, "alpha").await;
    let id = challenge.body["id"].as_str().unwrap().to_string();
    let text = challenge.body["challenge"].as_str().unwrap().to_string();

    for n in 0..200 {
        let flood = ip(&format!("192.0.2.{}", 1 + n % 20));
        h.start_browser_from(Some(flood)).await;
        challenge_from(&h, flood, "alpha").await;
    }

    let shown = h
        .get(&format!("/api/v1/browser/requests/{code}"), As::Cli(&cli))
        .await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    assert_eq!(h.complete(&pending).await.status, StatusCode::ACCEPTED);
    let signature = chisel_control_plane::login::sign(&key(1), DOMAIN, &text).unwrap();
    let reply = h.answer(&id, &signature, None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn credentials_that_find_no_session_are_limited_by_address() {
    let h = Harness::with_limits(tight());
    h.setup("alpha", "ann", &key(1)).await;
    let cli = h.login("alpha", "ann", &key(1)).await;
    let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
    let me = |peer, token: &str| {
        let request = Harness::request(Method::GET, "/api/v1/me", As::Cli(token))
            .body(Body::empty())
            .unwrap();
        h.send_from(Some(peer), request)
    };
    // A credential that finds its session does not count.
    for _ in 0..10 {
        assert_eq!(me(a, &cli).await.status, StatusCode::OK);
    }
    for _ in 0..3 {
        assert_eq!(me(a, "bogus").await.status, StatusCode::UNAUTHORIZED);
    }
    assert_limited(&me(a, "bogus").await, "10");
    let logout = h
        .post_from(Some(a), "/api/v1/logout", As::Cli("bogus"), json!({}))
        .await;
    assert_limited(&logout, "10");
    assert_eq!(me(b, &cli).await.status, StatusCode::OK);

    // The control API's POST with no credential at all counts too.
    let hello = json!({"v": 1, "id": 1, "cmd": "hello"});
    for _ in 0..3 {
        let r = h
            .post_from(Some(b), "/api/v1/control", As::Nobody, hello.clone())
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    }
    let r = h
        .post_from(Some(b), "/api/v1/control", As::Nobody, hello)
        .await;
    assert_limited(&r, "10");

    // So does a browser's pending cookie that finds nothing; a real browser polls freely.
    let start = h.start_browser_from(Some(c)).await;
    let pending = start.cookie("__Host-chisel-pending").unwrap();
    let complete = |peer, cookie: &str| {
        let request = Harness::request(Method::POST, "/api/v1/browser/complete", As::Nobody)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, format!("__Host-chisel-pending={cookie}"))
            .body(Body::empty())
            .unwrap();
        h.send_from(Some(peer), request)
    };
    for _ in 0..10 {
        assert_eq!(complete(c, &pending).await.status, StatusCode::ACCEPTED);
    }
    for _ in 0..3 {
        assert_eq!(complete(c, "bogus").await.status, StatusCode::UNAUTHORIZED);
    }
    assert_limited(&complete(c, "bogus").await, "10");
}

#[tokio::test]
async fn set_up_is_limited_by_address() {
    let h = Harness::with_limits(tight());
    let peer = ip("192.0.2.1");
    let body = json!({"token": "wrong", "tenant": "alpha", "operator": "ann", "public_key": public(&key(1))});
    for _ in 0..3 {
        let r = h
            .post_from(Some(peer), "/api/v1/setup", As::Nobody, body.clone())
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    }
    assert_limited(
        &h.post_from(Some(peer), "/api/v1/setup", As::Nobody, body)
            .await,
        "10",
    );
}

#[tokio::test]
async fn clients_behind_a_port_appending_proxy_keep_their_own_buckets() {
    let proxy = ip("10.0.0.5");
    let h = Harness::with_limits(Limits {
        trusted_proxies: vec!["10.0.0.0/24".parse().unwrap()],
        ..tight()
    });
    for n in 1..=6 {
        let r = challenge_forwarded(&h, proxy, &format!("192.0.2.{n}:5{n}000")).await;
        assert_eq!(r.status, StatusCode::OK, "each client has its own bucket");
    }
    for n in 1..=6 {
        let r = challenge_forwarded(&h, proxy, &format!("[2001:db8:{n}::1]:443")).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "each IPv6 client has its own bucket"
        );
    }
    // An entry that is no address is a client of its own, not the proxy.
    for _ in 0..3 {
        challenge_forwarded(&h, proxy, "unknown").await;
    }
    assert_limited(&challenge_forwarded(&h, proxy, "unknown").await, "10");
    let other = challenge_forwarded(&h, proxy, "192.0.2.99").await;
    assert_eq!(other.status, StatusCode::OK);
}
