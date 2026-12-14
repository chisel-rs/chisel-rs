//! `chisel client --vpn-helper SOCKET` (crs-javd): the client's TUN, opened through the TUN
//! helper (decision 0019 §4) and given what the server granted: its addresses, and its routes
//! with the client's own path to the server cut out of them ([`tun_plan`]). The helper is the
//! only privileged piece: chisel asks it for the device and each change, and never needs root.
//!
//! [`tun_plan`]: chisel_rs::client::vpn::tun_plan

use chisel_core::prefix::Prefix;
use chisel_rs::client::Client;
use chisel_rs::client::vpn::{PacketDevice, TunHelper, TunTasks, tun_plan};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

/// The client's TUN when the helper opens it: apart from the server's `chisel-l3`, so both
/// ends can run on one host.
const CLIENT_TUN: &str = "chisel-vpn";
/// Its MTU: the packet channel's default, which the client asks for.
pub(super) const CLIENT_TUN_MTU: usize = 1400;

/// `--vpn-helper`: the TUN the helper opened for the client, the connection that holds its
/// addresses and routes (the routes go when it closes), what it was given, and the tasks that
/// carry its packets.
pub(super) struct ClientTun<T = TunTasks> {
    helper: TunHelper,
    /// The addresses given, once the first grant gave them: the helper cannot take one back.
    addresses: Option<Vec<IpAddr>>,
    /// The routes the helper holds for the device.
    routes: Vec<Prefix>,
    _tasks: T,
}

impl ClientTun {
    /// Open the client's TUN through `helper`; its packet device, for the VPN's config.
    pub(super) fn open(helper: TunHelper) -> Result<(ClientTun, PacketDevice), String> {
        ClientTun::open_with(helper, |fd| {
            chisel_rs::client::vpn::Tun::from_fd(CLIENT_TUN, CLIENT_TUN_MTU, fd)?.into_device(256)
        })
    }
}

impl<T> ClientTun<T> {
    /// Open the client's TUN through `helper`, and `adopt` the descriptor it hands over: the
    /// packet device, and what carries its packets for as long as the client runs.
    fn open_with(
        mut helper: TunHelper,
        adopt: impl FnOnce(OwnedFd) -> std::io::Result<(PacketDevice, T)>,
    ) -> Result<(ClientTun<T>, PacketDevice), String> {
        let fd = helper
            .open_tun(CLIENT_TUN, CLIENT_TUN_MTU)
            .map_err(helper_failed)?;
        let (device, tasks) = adopt(fd).map_err(helper_failed)?;
        let tun = ClientTun {
            helper,
            addresses: None,
            routes: Vec::new(),
            _tasks: tasks,
        };
        Ok((tun, device))
    }

    /// Resolves, with the client's error, once the helper's connection closes: the helper
    /// takes the device's routes with it.
    fn lost(&self) -> impl std::future::Future<Output = String> + use<T> {
        let closed = self.helper.closed();
        async move {
            match closed {
                Ok(closed) => closed.await,
                Err(e) => {
                    return helper_failed(format!("cannot watch the helper's connection: {e}"));
                }
            }
            helper_failed("the TUN helper's connection closed, and the client's TUN with it")
        }
    }

    /// Give the device `addresses` (the first time) and exactly `routes`: the routes it no
    /// longer has are dropped before the new ones are added. Addresses that differ from the
    /// first ones are an error, and nothing is asked.
    pub(super) fn apply(&mut self, addresses: &[IpAddr], routes: &[Prefix]) -> Result<(), String> {
        match &self.addresses {
            Some(given) if given.as_slice() != addresses => {
                return Err(format!(
                    "the server moved this client's VPN address from {} to {}, and the TUN \
                     helper cannot take an address back: restart the client",
                    list(given),
                    list(addresses)
                ));
            }
            Some(_) => {}
            None => {
                for &addr in addresses {
                    self.helper
                        .add_addr(CLIENT_TUN, addr)
                        .map_err(helper_failed)?;
                }
                self.addresses = Some(addresses.to_vec());
            }
        }
        let dropped: Vec<Prefix> = self
            .routes
            .iter()
            .filter(|r| !routes.contains(r))
            .copied()
            .collect();
        for route in dropped {
            self.helper
                .del_route(CLIENT_TUN, route)
                .map_err(helper_failed)?;
            self.routes.retain(|r| *r != route);
        }
        for &route in routes {
            if !self.routes.contains(&route) {
                self.helper
                    .add_route(CLIENT_TUN, route)
                    .map_err(helper_failed)?;
                self.routes.push(route);
            }
        }
        Ok(())
    }
}

/// Give `tun` each of `client`'s grants, and again whenever its path to the server changes;
/// resolves, with the reason, once it cannot (the helper refused, or its connection closed,
/// which takes the routes with it).
pub(super) async fn follow(client: Arc<Client>, mut tun: ClientTun) -> String {
    let Some(mut updates) = client.vpn_updates() else {
        return std::future::pending().await;
    };
    let lost = tun.lost();
    tokio::pin!(lost);
    let mut granted = None;
    loop {
        tokio::select! {
            why = &mut lost => return why,
            update = updates.next() => match update {
                Some(Ok(setup)) => granted = Some(setup),
                // A refusal is the VPN's to log; the TUN keeps what it had.
                Some(Err(_)) => continue,
                None => return std::future::pending().await,
            },
            () = client.transport_changed() => {}
        }
        let Some(setup) = &granted else { continue };
        let transport = client.transport_addrs().await;
        let plan = match tun_plan(setup, &transport) {
            Ok(plan) => plan,
            Err(e) => return helper_failed(e),
        };
        if let Err(why) = tokio::task::block_in_place(|| tun.apply(&plan.addresses, &plan.routes)) {
            return why;
        }
        chisel_core::log::print_stamped(&format!(
            "client: VPN: TUN {CLIENT_TUN}: addresses {}, {} routes, the path to the server ({}) \
             kept out",
            list(&plan.addresses),
            plan.routes.len(),
            list(&plan.kept_out)
        ));
    }
}

/// Addresses for a message, `none` for none.
fn list(addresses: &[IpAddr]) -> String {
    match addresses {
        [] => "none".into(),
        _ => addresses
            .iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// A `--vpn-helper` step's failure, as the client reports it.
fn helper_failed(e: impl std::fmt::Display) -> String {
    format!("--vpn-helper: {e}")
}

#[cfg(test)]
mod tests {
    use super::super::helper_testing::served;
    use super::*;
    use chisel_rs::client::vpn::{DeviceEnd, packet_device};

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
