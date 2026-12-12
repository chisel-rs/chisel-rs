//! Decision 0019 §3, §8 (slice L1): the negotiation of the L3 mode, with no data path. The
//! `vpn-l3` capability, `Mode` in the `vpn-setup@D` request and reply, `vpn.l3` in an
//! identity, and the three client preferences with their fall back.

use chisel_core::vpn::l3::{self, Mode, Preference};
use chisel_core::vpn::{SetupReply, SetupRequest, VpnPolicy};

/// §8: `vpn-l3` is an extension capability, version 1, with no wire names of its own: the
/// mode rides on `vpn-setup@D`.
#[test]
fn the_capability_is_vpn_l3_version_1_without_wire_names() {
    assert_eq!(l3::CAPABILITY.name, "vpn-l3");
    assert_eq!(l3::CAPABILITY.versions, &[1]);
    const { assert!(!l3::CAPABILITY.wire_names) };
}

/// §8: `Mode` is `"stream"` (the default) or `"l3"`, in the setup request and reply, and a
/// request or reply without it is exactly what a Go-compatible peer sends: nothing new is
/// on the wire unless both sides opted in.
#[test]
fn mode_is_optional_in_the_setup_request_and_reply() {
    assert_eq!(Mode::default(), Mode::Stream);
    let plain = serde_json::to_string(&SetupRequest::default()).unwrap();
    assert_eq!(
        plain, r#"{"Routes":[],"Mtu":0}"#,
        "no Mode when none was asked"
    );
    let asked = SetupRequest {
        mode: Some(Mode::L3),
        ..SetupRequest::default()
    };
    let json = serde_json::to_string(&asked).unwrap();
    assert_eq!(json, r#"{"Routes":[],"Mtu":0,"Mode":"l3"}"#);
    assert_eq!(serde_json::from_str::<SetupRequest>(&json).unwrap(), asked);
    assert_eq!(
        serde_json::from_str::<SetupRequest>(r#"{"Mode":"stream"}"#)
            .unwrap()
            .mode,
        Some(Mode::Stream)
    );
    assert!(serde_json::from_str::<SetupRequest>(r#"{"Mode":"tap"}"#).is_err());
    let reply = SetupReply {
        mode: Some(Mode::L3),
        ..SetupReply::default()
    };
    let json = serde_json::to_string(&reply).unwrap();
    assert!(json.contains(r#""Mode":"l3""#), "{json}");
    assert_eq!(serde_json::from_str::<SetupReply>(&json).unwrap(), reply);
    let none = serde_json::to_string(&SetupReply::default()).unwrap();
    assert!(!none.contains("Mode"), "{none}");
}

/// §8: `vpn.l3` per identity; absent means stream mode only, so existing identities files
/// change nothing.
#[test]
fn an_identity_opts_in_with_vpn_l3() {
    let policy = |json: &str| serde_json::from_str::<VpnPolicy>(json).unwrap();
    assert!(!policy(r#"{"allow":["10.0.0.0/8"]}"#).l3);
    assert!(policy(r#"{"allow":["10.0.0.0/8"],"l3":true}"#).l3);
    assert!(!policy(r#"{"allow":["10.0.0.0/8"],"l3":false}"#).l3);
    assert!(serde_json::from_str::<VpnPolicy>(r#"{"allow":[],"l3":"yes"}"#).is_err());
}

/// §8: `--vpn-l3 off|auto|strict`, `off` by default.
#[test]
fn the_preference_parses_off_auto_and_strict() {
    assert_eq!(Preference::default(), Preference::Off);
    assert_eq!("off".parse(), Ok(Preference::Off));
    assert_eq!("auto".parse(), Ok(Preference::Auto));
    assert_eq!("strict".parse(), Ok(Preference::Strict));
    assert_eq!(
        "maybe".parse::<Preference>().unwrap_err(),
        r#""maybe": want off, auto or strict"#
    );
    assert_eq!(Preference::Strict.to_string(), "strict");
}

/// §3: the client asks for `l3` only when it wants it and QUIC is attached; `auto` falls
/// back to stream mode, `strict` fails with the reason.
#[test]
fn a_client_asks_for_l3_only_with_quic_and_falls_back_or_refuses() {
    let quic = Ok(());
    let no_quic = Err("the server has no QUIC listener");
    assert_eq!(l3::request(Preference::Off, quic), Ok(None));
    assert_eq!(l3::request(Preference::Off, no_quic), Ok(None));
    assert_eq!(l3::request(Preference::Auto, quic), Ok(Some(Mode::L3)));
    assert_eq!(l3::request(Preference::Auto, no_quic), Ok(None));
    assert_eq!(l3::request(Preference::Strict, quic), Ok(Some(Mode::L3)));
    assert_eq!(
        l3::request(Preference::Strict, no_quic),
        Err("L3 VPN unavailable (QUIC: the server has no QUIC listener)".into())
    );
    assert_eq!(
        l3::fallback_note("the server has no QUIC listener"),
        "L3 VPN unavailable (QUIC: the server has no QUIC listener): using the stream mode"
    );
}

/// §8: the server answers a request that names a mode with the mode it grants, and `l3`
/// only when it serves it; a request without a mode gets a reply without one.
#[test]
fn the_server_grants_l3_only_when_it_serves_it() {
    assert_eq!(l3::grant(None, true), None);
    assert_eq!(l3::grant(None, false), None);
    assert_eq!(l3::grant(Some(Mode::Stream), true), Some(Mode::Stream));
    assert_eq!(l3::grant(Some(Mode::L3), true), Some(Mode::L3));
    assert_eq!(l3::grant(Some(Mode::L3), false), Some(Mode::Stream));
}

/// §3, §8: the client takes the reply's mode (a peer that does not know the field answers as
/// stream mode); a refusal to grant is a fall back under `auto` and an error under `strict`.
#[test]
fn the_client_settles_on_what_the_server_granted() {
    use Preference::{Auto, Strict};
    assert_eq!(
        l3::settle(Auto, Some(Mode::L3), Some(Mode::L3)),
        Ok(Mode::L3)
    );
    assert_eq!(
        l3::settle(Strict, Some(Mode::L3), Some(Mode::L3)),
        Ok(Mode::L3)
    );
    assert_eq!(
        l3::settle(Auto, Some(Mode::L3), Some(Mode::Stream)),
        Ok(Mode::Stream)
    );
    assert_eq!(l3::settle(Auto, Some(Mode::L3), None), Ok(Mode::Stream));
    assert_eq!(
        l3::settle(Strict, Some(Mode::L3), None),
        Err("L3 VPN unavailable (the server did not grant it): nothing is routed".into())
    );
    assert_eq!(
        l3::settle(Strict, Some(Mode::L3), Some(Mode::Stream)),
        Err("L3 VPN unavailable (the server did not grant it): nothing is routed".into())
    );
    // Nothing was asked: stream mode, whatever the reply says.
    assert_eq!(
        l3::settle(Preference::Off, None, Some(Mode::L3)),
        Ok(Mode::Stream)
    );
    assert_eq!(l3::settle(Auto, None, None), Ok(Mode::Stream));
}

// ---- slice L5: the identity's per-packet policy (0019 §6) ----

fn l3_policy(json: &str) -> Result<VpnPolicy, String> {
    serde_json::from_str::<VpnPolicy>(json).map_err(|e| e.to_string())
}

/// §6.3: `vpn.protocols` lists the IP protocols an L3 session carries beyond the default
/// four, by number or by name; absent, none.
#[test]
fn an_identity_lists_extra_protocols_by_number_or_name() {
    let policy = l3_policy(r#"{"allow":["10.0.0.0/8"]}"#).unwrap();
    assert!(policy.protocols.is_empty());
    let policy =
        l3_policy(r#"{"allow":["10.0.0.0/8"],"protocols":["gre",50,"ah","sctp",4]}"#).unwrap();
    assert_eq!(policy.protocols, [47, 50, 51, 132, 4]);
    for bad in [r#"["ipx"]"#, "[256]", "[-1]", r#""gre""#] {
        let json = format!(r#"{{"allow":["10.0.0.0/8"],"protocols":{bad}}}"#);
        let err = l3_policy(&json).expect_err(bad);
        assert!(err.contains("protocol"), "{bad}: {err}");
    }
}

/// §6.6: `vpn.rate` is a packet and a byte rate a second, each optional; absent, no limit. A
/// rate of zero would drop everything and is refused, as is an unknown field.
#[test]
fn an_identity_sets_a_packet_and_byte_rate() {
    assert_eq!(l3_policy(r#"{"allow":["10.0.0.0/8"]}"#).unwrap().rate, None);
    let policy = l3_policy(r#"{"allow":["10.0.0.0/8"],"rate":{"packets":1000}}"#).unwrap();
    assert_eq!(
        policy.rate,
        Some(l3::Rate {
            packets: Some(1000),
            bytes: None
        })
    );
    let policy =
        l3_policy(r#"{"allow":["10.0.0.0/8"],"rate":{"packets":10,"bytes":125000}}"#).unwrap();
    assert_eq!(policy.rate.unwrap().bytes, Some(125_000));
    for bad in [
        r#"{"packets":0}"#,
        r#"{"bytes":0}"#,
        r#"{"pps":10}"#,
        r#"{}"#,
    ] {
        let json = format!(r#"{{"allow":["10.0.0.0/8"],"rate":{bad}}}"#);
        assert!(l3_policy(&json).is_err(), "{bad}");
    }
}

/// §6.4: an address of the server itself is reached only through an `allow` entry that names
/// it exactly: a prefix of that one address, with or without ports.
#[test]
fn an_allow_entry_names_an_address_exactly_only_as_a_host_prefix() {
    let policy = l3_policy(
        r#"{"allow":["2001:db8::/32","2001:db8:1::53/128:53/udp","10.0.0.1","10.9.0.0/16"]}"#,
    )
    .unwrap();
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert!(policy.names_exactly(ip("2001:db8:1::53")));
    assert!(policy.names_exactly(ip("10.0.0.1")));
    assert!(!policy.names_exactly(ip("2001:db8::1")), "only covered");
    assert!(
        !policy.names_exactly(ip("10.9.0.0")),
        "a network, not a host"
    );
    assert!(!policy.names_exactly(ip("10.0.0.2")));
}

/// §6.5: the network behind the server starts a flow toward a client only through a `reach`
/// rule from `@local` (or `@any`) in that client's entry. A rule for identities, which is
/// what a `reach` rule without `from` is, never opens one, so existing files widen nothing.
#[test]
fn only_a_reach_rule_from_local_lets_the_network_start_a_flow() {
    use chisel_core::mappings::Proto;
    use chisel_core::policy::{Denial, Lists};
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let me = ip("fd00::2");
    let global = Lists::default();
    let policy = l3_policy(
        r#"{"allow":["2001:db8::/32"],"reach":[
            {"to":"fd00::/64"},
            {"from":"@local","to":"fd00::2/128","ports":"22","proto":"tcp"},
            {"from":"@any","to":"fd00::2/128","ports":"53","proto":"udp"}]}"#,
    )
    .unwrap();
    assert_eq!(
        policy.decide_inbound(&global, me, Some((Proto::Tcp, 22))),
        Ok(())
    );
    assert_eq!(
        policy.decide_inbound(&global, me, Some((Proto::Udp, 53))),
        Ok(())
    );
    assert!(
        policy
            .decide_inbound(&global, me, Some((Proto::Tcp, 80)))
            .is_err()
    );
    assert!(
        policy.decide_inbound(&global, me, None).is_err(),
        "a ported rule does not open the host to ICMP"
    );
    assert!(
        policy
            .decide_inbound(&global, ip("fd00::3"), Some((Proto::Tcp, 22)))
            .is_err()
    );
    // A rule for identities alone opens nothing from the network.
    let identities_only = l3_policy(r#"{"allow":["::/0"],"reach":[{"to":"*"}]}"#).unwrap();
    assert_eq!(
        identities_only.decide_inbound(&global, me, Some((Proto::Tcp, 22))),
        Err(Denial::NoAllowRule)
    );
    // A whole-host rule opens ICMP too, and a deny from `@local` wins over it.
    let host = l3_policy(
        r#"{"allow":["::/0"],"reach":[{"from":"@local","to":"fd00::2/128"}],
            "deny":[{"from":"@local","to":"fd00::2/128","ports":"23"}]}"#,
    )
    .unwrap();
    assert_eq!(host.decide_inbound(&global, me, None), Ok(()));
    assert!(matches!(
        host.decide_inbound(&global, me, Some((Proto::Tcp, 23))),
        Err(Denial::Deny { global: false, .. })
    ));
}
