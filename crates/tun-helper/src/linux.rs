//! The Linux backend: `/dev/net/tun` for the device, `ip` for the link, addresses and routes,
//! `nft` for the NAT table, and `/proc/sys/net/ipv4/conf/<name>/forwarding`.
//!
//! `ip` and `nft` are run by absolute path, with their arguments as an array (never through a
//! shell) and an empty environment. The names and prefixes in them have been through the
//! protocol's checks.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::protocol::{Cidr, Frames};
use crate::server::Backend;

const TUN_DEVICE: &str = "/dev/net/tun";
/// `_IOW('T', 202, int)`.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
/// Each frame leads with a `virtio_net_hdr` (10 bytes, the kernel's default size).
const IFF_VNET_HDR: libc::c_short = 0x4000;
/// `_IOW('T', 208, unsigned int)`: which offloads the device may hand over (and take).
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
/// `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`: partial checksums, and large IPv4 and IPv6 TCP
/// packets. Fixed here: the client names a frame mode, never these flags.
const OFFLOADS: libc::c_ulong = 0x1 | 0x2 | 0x4;
const IP_PATHS: [&str; 4] = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"];
const NFT_PATHS: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];

/// `struct ifreq`, as far as `TUNSETIFF` reads it.
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _rest: [u8; 22],
}

/// Does the real thing; needs `CAP_NET_ADMIN`.
#[derive(Debug, Default)]
pub struct Linux;

/// Run the tool `name`, found at the first of `paths` that exists, with `args` and an empty
/// environment, `stdin` written to it; its first line of error output is the error.
fn run_tool(name: &str, paths: &[&str], args: &[&str], stdin: Option<&str>) -> io::Result<()> {
    let path = paths
        .iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("the {name} command was not found"),
            )
        })?;
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(text), Some(mut input)) = (stdin, child.stdin.take()) {
        input.write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!(
        "{name} {}: {}",
        args.join(" "),
        stderr.lines().next().unwrap_or("failed")
    )))
}

fn ip(args: &[&str]) -> io::Result<()> {
    run_tool("ip", &IP_PATHS, args, None)
}

/// The IPv4 forwarding switch of the interface `name`, checked again here: only a plain name can
/// be a path under `conf/`.
fn forwarding_path(name: &str) -> io::Result<std::path::PathBuf> {
    crate::protocol::valid_iface(name).map_err(io::Error::other)?;
    Ok(Path::new("/proc/sys/net/ipv4/conf")
        .join(name)
        .join("forwarding"))
}

impl Backend for Linux {
    fn open_tun(&mut self, name: &str, mtu: u32, frames: Frames) -> io::Result<OwnedFd> {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(TUN_DEVICE)?;
        let mut request = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: match frames {
                Frames::Plain => IFF_TUN | IFF_NO_PI,
                Frames::VnetHdr => IFF_TUN | IFF_NO_PI | IFF_VNET_HDR,
            },
            _rest: [0; 22],
        };
        let bytes = name.as_bytes();
        if bytes.len() >= libc::IFNAMSIZ {
            return Err(io::Error::other("interface name too long"));
        }
        request.name[..bytes.len()].copy_from_slice(bytes);
        // SAFETY: `request` is a live ifreq of the layout TUNSETIFF reads, and the fd is the open /dev/net/tun.
        if unsafe { libc::ioctl(device.as_raw_fd(), TUNSETIFF as _, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: TUNSETOFFLOAD takes its flags by value, and the fd is the TUN just attached.
        if frames == Frames::VnetHdr
            && unsafe { libc::ioctl(device.as_raw_fd(), TUNSETOFFLOAD as _, OFFLOADS) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // The device goes with its last descriptor, so a failure below drops `device` and it is gone.
        ip(&["link", "set", "dev", name, "mtu", &mtu.to_string(), "up"])?;
        Ok(device.into())
    }

    fn add_addr(&mut self, name: &str, addr: IpAddr, len: u8) -> io::Result<()> {
        ip(&["addr", "add", &format!("{addr}/{len}"), "dev", name])
    }

    fn add_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
        ip(&["route", "add", &prefix.to_string(), "dev", name])
    }

    fn del_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
        ip(&["route", "del", &prefix.to_string(), "dev", name])
    }

    fn forwarding(&mut self, name: &str) -> io::Result<bool> {
        Ok(std::fs::read_to_string(forwarding_path(name)?)?.trim() != "0")
    }

    fn set_forwarding(&mut self, name: &str, on: bool) -> io::Result<()> {
        std::fs::write(forwarding_path(name)?, if on { "1" } else { "0" })
    }

    fn apply_nat(&mut self, rules: &crate::nat::Rules) -> io::Result<()> {
        let script = crate::nat::script(rules);
        match run_tool("nft", &NFT_PATHS, &["-f", "-"], Some(&script)) {
            // No nft: no table can be there to remove. Anything else needs one: a forwarded TUN
            // without its drop would forward everything.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && *rules == crate::nat::Rules::default() =>
            {
                Ok(())
            }
            other => other,
        }
    }
}
