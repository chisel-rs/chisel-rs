//! A TUN helper for the CLI's tests (crs-javd): the real helper's connection handling over a
//! socketpair, with a backend that records what it is asked and hands out one end of a
//! socketpair as each TUN. Shared by the server's and the client's `--vpn-helper` tests.

use chisel_rs::client::vpn::TunHelper;
use chisel_tun_helper::nat::{Host, Rules};
use chisel_tun_helper::protocol::{Cidr, Frames};
use chisel_tun_helper::server::{Backend, Policy, serve_connection};
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::{Arc, Mutex};
use std::thread;

/// A helper backend that records what it is asked, and hands out one end of a socketpair
/// as the TUN.
#[derive(Clone, Default)]
pub struct Recorded {
    calls: Arc<Mutex<Vec<String>>>,
    tuns: Arc<Mutex<Vec<UnixDatagram>>>,
}

impl Recorded {
    fn push(&self, call: String) -> io::Result<()> {
        self.calls.lock().unwrap().push(call);
        Ok(())
    }
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Backend for Recorded {
    fn open_tun(&mut self, name: &str, mtu: u32, _frames: Frames) -> io::Result<OwnedFd> {
        self.push(format!("open-tun {name} {mtu}"))?;
        let (kernel, ours) = UnixDatagram::pair()?;
        self.tuns.lock().unwrap().push(kernel);
        Ok(ours.into())
    }
    fn add_addr(&mut self, name: &str, addr: IpAddr, len: u8) -> io::Result<()> {
        self.push(format!("addr {name} {addr}/{len}"))
    }
    fn add_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
        self.push(format!("route-add {name} {prefix}"))
    }
    fn del_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
        self.push(format!("route-del {name} {prefix}"))
    }
    fn forwarding(&mut self, _name: &str) -> io::Result<bool> {
        Ok(false)
    }
    fn set_forwarding(&mut self, name: &str, on: bool) -> io::Result<()> {
        self.push(format!(
            "forwarding {name} {}",
            if on { "on" } else { "off" }
        ))
    }
    fn apply_nat(&mut self, rules: &Rules) -> io::Result<()> {
        let entries: Vec<String> = rules
            .entries
            .iter()
            .map(|e| format!("nat {} {} {}", e.tun, e.prefix, e.oif))
            .chain(rules.forwarded.iter().map(|tun| format!("hold {tun}")))
            .collect();
        match entries.is_empty() {
            true => self.push("nat none".into()),
            false => self.push(entries.join(", ")),
        }
    }
}

/// A helper connection served under a policy that allows NAT or not.
pub fn served(allow_nat: bool) -> (TunHelper, Recorded, thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let mut policy = Policy::new(vec![me]);
    if allow_nat {
        policy.allow_nat = vec!["100.64.0.0/10".parse().unwrap()];
        policy.nat_out = vec!["eth0".into()];
    }
    let recorded = Recorded::default();
    let mut backend = recorded.clone();
    let done = thread::spawn(move || {
        let _ = serve_connection(server, &policy, &Host::default(), &mut backend);
    });
    (TunHelper::from_stream(client), recorded, done)
}
