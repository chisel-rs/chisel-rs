//! A TUN the TUN helper opened (decision 0019 §4), for either role's `--vpn-helper`: the
//! helper's connection, which holds the TUN's routes and rules until it closes, and what
//! carries the TUN's packets.

use chisel_rs::client::vpn::{PacketDevice, TunHelper};
use std::os::fd::OwnedFd;

/// The helper's connection for one TUN, and the tasks `T` that carry the TUN's packets.
pub(super) struct HelperTun<T> {
    helper: TunHelper,
    _tasks: T,
}

impl<T> HelperTun<T> {
    /// Open the TUN `name` at `mtu` through `helper`, and `adopt` the descriptor it hands
    /// over: the packet device, and what carries its packets for as long as the TUN is held.
    pub(super) fn open_with(
        mut helper: TunHelper,
        name: &'static str,
        mtu: usize,
        adopt: impl FnOnce(OwnedFd) -> std::io::Result<(PacketDevice, T)>,
    ) -> Result<(HelperTun<T>, PacketDevice), String> {
        let fd = helper.open_tun(name, mtu).map_err(helper_failed)?;
        let (device, tasks) = adopt(fd).map_err(helper_failed)?;
        let tun = HelperTun {
            helper,
            _tasks: tasks,
        };
        Ok((tun, device))
    }

    /// The helper, for the TUN's addresses, routes and rules.
    pub(super) fn helper(&mut self) -> &mut TunHelper {
        &mut self.helper
    }

    /// Resolves, with the error `why` names, once the helper's connection closes.
    pub(super) fn lost(&self, why: &'static str) -> impl Future<Output = String> + use<T> {
        let closed = self.helper.closed();
        async move {
            match closed {
                Ok(closed) => closed.await,
                Err(e) => {
                    return helper_failed(format!("cannot watch the helper's connection: {e}"));
                }
            }
            helper_failed(format!("the TUN helper's connection closed: {why}"))
        }
    }
}

/// A `--vpn-helper` step's failure, as either role reports it.
pub(super) fn helper_failed(e: impl std::fmt::Display) -> String {
    format!("--vpn-helper: {e}")
}
