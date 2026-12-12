//! A real TUN through the Linux backend. Needs `CAP_NET_ADMIN` and `/dev/net/tun`: it skips,
//! saying why, when the process has neither (CI runs it under sudo, see tun-helper.yml).

#![cfg(target_os = "linux")]

use chisel_tun_helper::linux::Linux;
use chisel_tun_helper::protocol::Frames;
use chisel_tun_helper::server::Backend;
use std::os::fd::AsRawFd;
use std::process::Command;

fn skip_reason() -> Option<&'static str> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Some("not root (CAP_NET_ADMIN is needed to create a TUN)");
    }
    if !std::path::Path::new("/dev/net/tun").exists() {
        return Some("/dev/net/tun does not exist");
    }
    None
}

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().expect("run ip");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_tun_gets_its_mtu_address_and_routes_and_they_go_with_it() {
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED real_tun: {why}");
        return;
    }
    let mut linux = Linux;
    let fd = linux.open_tun("chiseltest0", 1380, Frames::Plain).unwrap();
    assert!(fd.as_raw_fd() >= 0);
    linux
        .add_addr("chiseltest0", "100.99.0.2".parse().unwrap(), 32)
        .unwrap();
    linux
        .add_route("chiseltest0", "10.99.0.0/16".parse().unwrap())
        .unwrap();
    let link = ip(&["link", "show", "chiseltest0"]);
    assert!(link.contains("mtu 1380"), "{link}");
    assert!(ip(&["route", "show", "dev", "chiseltest0"]).contains("10.99.0.0/16"));
    linux
        .del_route("chiseltest0", "10.99.0.0/16".parse().unwrap())
        .unwrap();
    assert!(!ip(&["route", "show", "dev", "chiseltest0"]).contains("10.99.0.0/16"));
    drop(fd);
    assert!(
        !ip(&["link", "show"]).contains("chiseltest0"),
        "the device goes with its last descriptor"
    );
}

/// The flags the kernel reports for a TUN descriptor (`TUNGETIFF`).
fn tun_flags(fd: &impl AsRawFd) -> i16 {
    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: i16,
        _rest: [u8; 22],
    }
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: 0,
        _rest: [0; 22],
    };
    // SAFETY: `req` is a live ifreq of the layout TUNGETIFF fills, and the fd is a TUN.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF as _, &mut req) };
    assert_eq!(rc, 0, "TUNGETIFF: {}", std::io::Error::last_os_error());
    req.flags
}

/// crs-6jii: the descriptor itself says which frame mode it is in, so whoever receives it can
/// ask the kernel rather than trust a word on the socket.
#[test]
fn an_offloaded_tun_carries_the_offload_header_and_a_plain_one_does_not() {
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED real_tun: {why}");
        return;
    }
    const IFF_VNET_HDR: i16 = 0x4000;
    let mut linux = Linux;
    let offloaded = linux
        .open_tun("chiseltest1", 1400, Frames::VnetHdr)
        .unwrap();
    assert_ne!(tun_flags(&offloaded) & IFF_VNET_HDR, 0);
    let plain = linux.open_tun("chiseltest2", 1400, Frames::Plain).unwrap();
    assert_eq!(tun_flags(&plain) & IFF_VNET_HDR, 0);
}
