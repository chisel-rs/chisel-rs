//! The addresses a node's kernel delivers to itself (decision 0019 §6.4), read from Linux's
//! routing tables as text: every one is internal in L3 mode. Pure parsers: the caller reads
//! the files.

use std::net::{Ipv4Addr, Ipv6Addr};

use chisel_core::prefix::Prefix;

/// `RTF_LOCAL` in `/proc/net/ipv6_route`'s flags: the kernel delivers the route to itself.
const RTF_LOCAL: u32 = 0x8000_0000;
/// `RTF_ANYCAST`: an anycast address the host answers, such as the subnet-router anycast
/// address a router joins for each prefix it forwards.
const RTF_ANYCAST: u32 = 0x0010_0000;

/// The local, broadcast and anycast entries of `/proc/net/fib_trie` (IPv4), as prefixes:
/// the interface addresses, the loopback block and any route of type `local` or `anycast`.
pub fn fib_trie(text: &str) -> Vec<Prefix> {
    let mut leaf: Option<Ipv4Addr> = None;
    let mut found = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(addr) = line.strip_prefix("|-- ") {
            leaf = addr.parse().ok();
            continue;
        }
        let Some(entry) = line.strip_prefix('/') else {
            continue;
        };
        let words: Vec<&str> = entry.split_whitespace().collect();
        let (Some(addr), [len, _scope, "LOCAL" | "BROADCAST" | "ANYCAST", ..]) =
            (leaf, words.as_slice())
        else {
            continue;
        };
        if let Ok(prefix) = Prefix::parse(&format!("{addr}/{len}")) {
            found.push(prefix);
        }
    }
    found
}

/// The routes of `/proc/net/ipv6_route` flagged local or anycast (IPv6), as prefixes.
pub fn ipv6_route(text: &str) -> Vec<Prefix> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [dst, len, _, _, _, _, _, _, flags, ..] = fields.as_slice() else {
                return None;
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            if flags & (RTF_LOCAL | RTF_ANYCAST) == 0 || dst.len() != 32 {
                return None;
            }
            let dst = Ipv6Addr::from(u128::from_str_radix(dst, 16).ok()?);
            let len = u8::from_str_radix(len, 16).ok()?;
            Prefix::parse(&format!("{dst}/{len}")).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests;
