//! The addresses a node's kernel delivers to itself (decision 0019 §6.4), read from Linux's
//! routing tables as text: every one is internal in L3 mode. Pure parsers: the caller reads
//! the files.

use chisel_core::prefix::Prefix;

/// The local and broadcast entries of `/proc/net/fib_trie` (IPv4), as prefixes: the
/// interface addresses, the loopback block and any route of type `local`.
pub fn fib_trie(text: &str) -> Vec<Prefix> {
    let _ = text;
    todo!()
}

/// The routes of `/proc/net/ipv6_route` flagged local (IPv6), as prefixes.
pub fn ipv6_route(text: &str) -> Vec<Prefix> {
    let _ = text;
    todo!()
}

#[cfg(test)]
mod tests;
