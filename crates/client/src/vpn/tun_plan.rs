//! What a TUN at the client's end of the VPN is given for a grant (crs-javd, decision 0019 §4):
//! the addresses the server granted and the routes it granted, never the path to the server.
//! A granted route that holds an address the client's own transports use (the server, a
//! proxy, the QUIC path) is installed as the prefixes around that address, so the session's
//! own packets never enter the TUN they carry.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::{L3Mode, VpnSetup};
    use std::net::IpAddr;

    fn setup(routes: &[&str]) -> VpnSetup {
        VpnSetup {
            address4: Some("100.64.0.7".parse().unwrap()),
            address6: Some("fd64::7".parse().unwrap()),
            routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
            mtu: 1400,
            dns: vec![],
            split: vec![],
            mode: L3Mode::default(),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The granted addresses and routes, as granted, when no transport is inside them.
    #[test]
    fn a_grant_is_its_addresses_and_routes() {
        let plan = tun_plan(&setup(&["10.0.0.0/8", "fd98::1/128"]), &[ip("203.0.113.5")]).unwrap();
        assert_eq!(plan.addresses, vec![ip("100.64.0.7"), ip("fd64::7")]);
        let routes: Vec<String> = plan.routes.iter().map(|r| r.to_string()).collect();
        assert_eq!(routes, ["10.0.0.0/8", "fd98::1/128"]);
        assert!(plan.kept_out.is_empty());
    }

    /// The server's own address inside a granted route (an exit node's 0.0.0.0/0) is cut
    /// out of it, and said: the session's own packets never route into its TUN.
    #[test]
    fn a_transport_address_inside_a_route_is_cut_out_of_it() {
        let transport = [ip("203.0.113.5"), ip("2001:db8::5")];
        let plan = tun_plan(&setup(&["0.0.0.0/0", "::/0"]), &transport).unwrap();
        for t in transport {
            assert!(!plan.routes.iter().any(|r| r.contains(t)), "{t} is routed into the TUN");
        }
        assert!(plan.routes.iter().any(|r| r.contains(ip("8.8.8.8"))));
        assert!(plan.routes.iter().any(|r| r.contains(ip("2001:4860::8888"))));
        assert_eq!(plan.routes.len(), 32 + 128);
        assert_eq!(plan.kept_out, transport);
    }

    /// More routes than the helper keeps per connection is an error, never a cut-short plan.
    #[test]
    fn a_plan_beyond_the_helpers_route_limit_is_an_error() {
        // Addresses that part at their first bits share almost no prefix once split.
        let transport = [ip("203.0.113.5"), ip("2001:db8::5"), ip("fd00::5")];
        let e = tun_plan(&setup(&["0.0.0.0/0", "::/0"]), &transport).unwrap_err();
        assert!(e.to_string().contains("256"), "{e}");
    }
}
