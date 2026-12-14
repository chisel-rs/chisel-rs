//! `chisel client --vpn-helper SOCKET` (crs-javd): the client's TUN, opened through the TUN
//! helper (decision 0019 §4) and given what the server granted: its addresses, and its routes
//! with the client's own path to the server cut out of them ([`tun_plan`]). The helper is the
//! only privileged piece: chisel asks it for the device and each change, and never needs root.
//!
//! [`tun_plan`]: chisel_rs::client::vpn::tun_plan

#[cfg(test)]
mod tests {
    use super::super::helper_testing::served;
    use super::*;
    use chisel_core::prefix::Prefix;
    use chisel_rs::client::vpn::{DeviceEnd, PacketDevice, packet_device};
    use std::net::IpAddr;
    use std::os::fd::OwnedFd;

    /// Open through `helper`, adopting its descriptor as a stand-in device: the test's
    /// descriptor is no TUN, which `Tun::from_fd` would refuse.
    fn opened(
        helper: chisel_rs::client::vpn::TunHelper,
    ) -> (ClientTun<(OwnedFd, DeviceEnd)>, PacketDevice) {
        ClientTun::open_with(helper, |fd| {
            let (device, end) = packet_device(16);
            Ok((device, (fd, end)))
        })
        .unwrap()
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| p.parse().unwrap()).collect()
    }

    /// The device opens under its own name, at the packet channel's MTU; the first grant
    /// gives it its addresses, then its routes.
    #[test]
    fn the_first_grant_becomes_the_tuns_addresses_and_routes() {
        let (helper, recorded, done) = served(false);
        let (mut tun, _device) = opened(helper);
        tun.apply(
            &ips(&["100.64.0.7", "fd64::7"]),
            &prefixes(&["10.0.0.0/8", "fd00:9::/32"]),
        )
        .unwrap();
        assert_eq!(
            recorded.calls(),
            [
                "open-tun chisel-vpn 1400",
                "addr chisel-vpn 100.64.0.7/32",
                "addr chisel-vpn fd64::7/128",
                "route-add chisel-vpn 10.0.0.0/8",
                "route-add chisel-vpn fd00:9::/32",
            ]
        );
        drop(tun);
        done.join().unwrap();
    }

    /// A later grant (a reconnect, a policy change) drops the routes it no longer has before
    /// it adds the new ones, so the helper's limit holds throughout; the rest stay.
    #[test]
    fn a_later_grant_drops_and_adds_only_what_changed() {
        let (helper, recorded, done) = served(false);
        let (mut tun, _device) = opened(helper);
        let addresses = ips(&["100.64.0.7"]);
        tun.apply(&addresses, &prefixes(&["10.0.0.0/8", "192.168.5.0/24"]))
            .unwrap();
        tun.apply(&addresses, &prefixes(&["10.0.0.0/8", "172.16.0.0/12"]))
            .unwrap();
        assert_eq!(
            recorded.calls()[4..],
            [
                "route-del chisel-vpn 192.168.5.0/24",
                "route-add chisel-vpn 172.16.0.0/12",
            ]
        );
        tun.apply(&addresses, &prefixes(&["10.0.0.0/8", "172.16.0.0/12"]))
            .unwrap();
        assert_eq!(recorded.calls().len(), 6, "an unchanged grant asks nothing");
        drop(tun);
        done.join().unwrap();
    }

    /// The helper cannot take an address back, so a grant that moves the client's address
    /// is an error, and nothing is asked of the helper.
    #[test]
    fn a_grant_that_moves_the_address_is_an_error() {
        let (helper, recorded, done) = served(false);
        let (mut tun, _device) = opened(helper);
        tun.apply(&ips(&["100.64.0.7"]), &prefixes(&["10.0.0.0/8"]))
            .unwrap();
        let before = recorded.calls();
        let error = tun
            .apply(&ips(&["100.64.0.9"]), &prefixes(&["10.0.0.0/8"]))
            .unwrap_err();
        assert!(
            error.contains("100.64.0.7") && error.contains("100.64.0.9"),
            "{error}"
        );
        assert_eq!(recorded.calls(), before);
        drop(tun);
        done.join().unwrap();
    }

    /// A helper refusal names the flag, as the server's do.
    #[test]
    fn a_helper_refusal_names_the_flag() {
        let (helper, _recorded, done) = served(false);
        let (mut tun, _device) = opened(helper);
        // One past the helper's limit of 256 routes a connection.
        let many: Vec<Prefix> = (0..=256u32)
            .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256).parse().unwrap())
            .collect();
        let error = tun.apply(&ips(&[]), &many).unwrap_err();
        assert!(
            error.starts_with("--vpn-helper: ") && error.contains("at most 256 routes"),
            "{error}"
        );
        drop(tun);
        done.join().unwrap();
    }
}
