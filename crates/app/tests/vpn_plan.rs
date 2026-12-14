//! The VPN's route plan (decision 0010 §6.3, §7, crs-jnep.7): what a link asks the server for
//! once the user's excludes and this node's own offered networks are cut out, and which
//! networks were left out and why, for the screen to say. Nothing on the user's own network is
//! ever routed into the VPN.

use std::net::IpAddr;

use chisel_app::api::{SkipReason, SkippedRoute};
use chisel_app::profile::Vpn;
use chisel_app::vpn::{MAX_ASKED, plan};
use chisel_rs::client::vpn::Route;

fn vpn(include: &[&str], exclude: &[&str], offers: &[&str]) -> Vpn {
    Vpn {
        on: true,
        include: include.iter().map(ToString::to_string).collect(),
        exclude: exclude.iter().map(ToString::to_string).collect(),
        offers: offers.iter().map(ToString::to_string).collect(),
        ..Vpn::default()
    }
}

fn routed(ask: &[Route], ip: &str) -> bool {
    let ip: IpAddr = ip.parse().unwrap();
    ask.iter().filter(|r| r.contains(ip)).count() == 1
}

fn skipped(network: &str, overlaps: &str, reason: SkipReason) -> SkippedRoute {
    SkippedRoute {
        network: network.into(),
        overlaps: overlaps.into(),
        reason,
    }
}

#[test]
fn with_nothing_left_out_the_link_asks_as_the_user_wrote() {
    let plan = plan(&vpn(&[], &[], &[])).unwrap();
    assert!(plan.everything && plan.ask.is_empty() && plan.skipped.is_empty());

    let plan = plan_of(&["10.20.0.0/16", "fd00::/8"], &[], &[]);
    assert!(!plan.everything);
    let asked: Vec<String> = plan.ask.iter().map(ToString::to_string).collect();
    assert_eq!(asked, ["10.20.0.0/16", "fd00::/8"]);
}

fn plan_of(include: &[&str], exclude: &[&str], offers: &[&str]) -> chisel_app::vpn::Plan {
    plan(&vpn(include, exclude, offers)).unwrap()
}

#[test]
fn an_excluded_network_is_cut_out_of_an_include_and_said() {
    let plan = plan_of(&["10.20.0.0/16"], &["10.20.9.0/24"], &[]);
    for ip in ["10.20.0.1", "10.20.8.255", "10.20.10.0", "10.20.255.255"] {
        assert!(
            routed(&plan.ask, ip),
            "{ip} is not routed once: {:?}",
            plan.ask
        );
    }
    for ip in ["10.20.9.0", "10.20.9.77", "10.21.0.1"] {
        assert!(
            !plan.ask.iter().any(|r| r.contains(ip.parse().unwrap())),
            "{ip} is routed"
        );
    }
    assert_eq!(
        plan.ask.len(),
        8,
        "16 to 24 bits is 8 prefixes: {:?}",
        plan.ask
    );
    assert_eq!(
        plan.skipped,
        [skipped(
            "10.20.9.0/24",
            "10.20.0.0/16",
            SkipReason::Excluded
        )]
    );
}

#[test]
fn an_offered_network_is_this_nodes_own_and_never_routed() {
    // Asked for everything: both ranges of a translated offer are cut out, and both said.
    let offer = "192.168.1.0/24=10.201.1.0/24";
    let plan = plan_of(&[], &[], &[offer]);
    assert!(!plan.everything, "everything less this node's own networks");
    for ip in [
        "8.8.8.8",
        "10.0.0.1",
        "192.168.0.1",
        "192.168.2.1",
        "10.201.2.1",
        "::1",
        "fd00::1",
    ] {
        assert!(routed(&plan.ask, ip), "{ip} is not routed once");
    }
    for ip in ["192.168.1.20", "10.201.1.20"] {
        assert!(
            !plan.ask.iter().any(|r| r.contains(ip.parse().unwrap())),
            "{ip} is routed"
        );
    }
    let own = SkipReason::OwnNetwork {
        offer: offer.into(),
    };
    assert_eq!(
        plan.skipped,
        [
            skipped("10.201.1.0/24", "0.0.0.0/0", own.clone()),
            skipped("192.168.1.0/24", "0.0.0.0/0", own),
        ]
    );
}

#[test]
fn an_include_inside_a_left_out_network_leaves_nothing_to_ask() {
    let plan = plan_of(&["10.20.9.0/25"], &["10.20.0.0/16"], &[]);
    assert!(
        plan.ask.is_empty() && !plan.everything,
        "nothing, not everything"
    );
    assert_eq!(
        plan.skipped,
        [skipped(
            "10.20.9.0/25",
            "10.20.9.0/25",
            SkipReason::Excluded
        )]
    );
}

#[test]
fn ipv6_networks_are_cut_out_alike() {
    let plan = plan_of(&["fd00::/8"], &["fd00:1::/32"], &[]);
    assert!(routed(&plan.ask, "fd00:2::1"));
    assert!(
        !plan
            .ask
            .iter()
            .any(|r| r.contains("fd00:1::5".parse().unwrap()))
    );
    assert_eq!(plan.ask.len(), 24);
}

#[test]
fn a_plan_too_large_to_ask_for_is_refused() {
    let many: Vec<String> = (0..64).map(|i| format!("10.{i}.0.1/32")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let err = plan(&vpn(&[], &many, &[])).unwrap_err().to_string();
    assert!(err.contains(&MAX_ASKED.to_string()), "{err}");
}
