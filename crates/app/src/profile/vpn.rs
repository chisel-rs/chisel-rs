//! A profile's VPN settings (decision 0010 §6.3, §7): what they must be, and the userspace
//! VPN they become on the in-process engine (0010 §4, engine hosts).

use std::net::SocketAddr;

use chisel_rs::client::vpn::{L3Preference, Offer, Route, VpnConfig};

use super::rules::{check_text, invalid};
use super::{MAX_ROUTES, ProfileError, Vpn, VpnMode};

impl Vpn {
    /// Everything a profile's VPN settings must be; `extended` is whether its link is.
    pub(super) fn check(&self, extended: bool) -> Result<(), ProfileError> {
        if self.on && !extended {
            return Err(invalid(
                "the VPN is a chisel-rs extension: turn on extended mode to use it",
            ));
        }
        for (what, list) in [
            ("VPN include", &self.include),
            ("VPN exclude", &self.exclude),
            ("VPN offer", &self.offers),
        ] {
            if list.len() > MAX_ROUTES {
                return Err(invalid(format!(
                    "more than {MAX_ROUTES} in the {what} list"
                )));
            }
            for item in list {
                check_text(what, item)?;
            }
        }
        self.routes(&self.include)?;
        self.routes(&self.exclude)?;
        self.offered()?;
        if let Some(socks) = &self.socks {
            check_text("VPN SOCKS proxy", socks)?;
            self.socks()?;
        }
        Ok(())
    }

    /// The userspace VPN these settings ask for, or `None` while it is off.
    pub(super) fn to_config(&self) -> Result<Option<VpnConfig>, ProfileError> {
        if !self.on {
            return Ok(None);
        }
        let plan = crate::vpn::plan(self)?;
        if !plan.everything && plan.ask.is_empty() {
            // Every route is left out: asking for none would ask for everything.
            return Ok(None);
        }
        let mut config = VpnConfig::default();
        config.routes = plan.ask;
        config.l3 = match self.mode {
            VpnMode::Streams => L3Preference::Off,
            // Packets when they can be had, else streams, saying so: never nothing.
            VpnMode::Packets => L3Preference::Auto,
        };
        config.offers = self.offered()?;
        config.socks = self.socks()?;
        Ok(Some(config))
    }

    fn routes(&self, list: &[String]) -> Result<Vec<Route>, ProfileError> {
        parse_each("VPN route", list)
    }

    /// The offers, each parsed and, together, translating every shared address alike.
    fn offered(&self) -> Result<Vec<Offer>, ProfileError> {
        let offers: Vec<chisel_core::offers::Offer> = parse_each("VPN offer", &self.offers)?;
        chisel_core::offers::check_translations(&offers)
            .map_err(|e| invalid(format!("VPN offers: {e}")))?;
        parse_each("VPN offer", &self.offers)
    }

    /// The SOCKS proxy's address: on loopback, so nothing else on the network reaches the VPN
    /// through it.
    fn socks(&self) -> Result<Option<SocketAddr>, ProfileError> {
        let Some(socks) = &self.socks else {
            return Ok(None);
        };
        match socks.parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_loopback() => Ok(Some(addr)),
            _ => Err(invalid(format!(
                "the VPN's SOCKS proxy listens on a loopback address and port \
                 (127.0.0.1:1080, [::1]:1080), not {socks:?}"
            ))),
        }
    }
}

/// Each of `list` parsed, or a refusal naming the first that does not parse.
fn parse_each<T>(what: &str, list: &[String]) -> Result<Vec<T>, ProfileError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    list.iter()
        .map(|item| {
            item.parse()
                .map_err(|e| invalid(format!("{what} {item:?}: {e}")))
        })
        .collect()
}
