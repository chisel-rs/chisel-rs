//! The helper's commands and replies: one text line each, at most [`MAX_LINE`] bytes.
//!
//! ```text
//! hello <version>             name the client's protocol version; the reply is `ok <version>
//!                              <offer>...`, what the helper speaks and offers (`vnet-hdr`)
//! open-tun <name> <mtu> [vnet-hdr]
//!                              create the TUN <name> with this MTU, up; the reply carries its fd,
//!                              and is `ok vnet-hdr` when the device carries offloaded frames
//! addr <name> <address>/<len>  give the TUN an address
//! route-add <name> <prefix>    route a prefix through the TUN
//! route-del <name> <prefix>    remove such a route
//! close <name>                 remove the routes this connection added and forget the TUN
//! forward <name> on|off        switch the TUN's IPv4 forwarding (needs --allow-nat)
//! nat <name> <prefix> <oif>    masquerade the prefix from the TUN out of <oif> (needs --allow-nat)
//! ```
//!
//! A reply is `ok`, `ok <words>` or `err <why>`.
//!
//! Protocol 1 had no `hello` and no frame mode; a client that needs neither still speaks it, so a
//! plain TUN opens on any helper. A client that wants offloaded frames says `hello` first, and an
//! older helper's `err unknown command` tells it the helper cannot give them.

use std::fmt;
use std::net::IpAddr;

/// The longest command or reply line, newline included.
pub const MAX_LINE: usize = 256;
/// The lowest and highest MTU a TUN may be given.
pub const MTU_RANGE: std::ops::RangeInclusive<u32> = 576..=9000;
/// The longest interface name (`IFNAMSIZ` less the terminating NUL).
pub const MAX_NAME: usize = 15;
/// The protocol this helper speaks: 2 added `hello` and the `vnet-hdr` frame mode.
pub const PROTOCOL_VERSION: u32 = 2;

/// How the packets on a TUN's descriptor are framed. The client names a mode, never the
/// kernel's flags: the helper turns a mode into a fixed set of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Frames {
    /// One packet per read and write (`IFF_TUN | IFF_NO_PI`): the default.
    #[default]
    Plain,
    /// Each frame leads with a `virtio_net_hdr` and may be a large TCP packet (`IFF_VNET_HDR`,
    /// with TCP segmentation offload).
    VnetHdr,
}

impl Frames {
    /// The word that names the mode on the wire; the plain mode has none.
    pub fn word(self) -> Option<&'static str> {
        match self {
            Frames::Plain => None,
            Frames::VnetHdr => Some("vnet-hdr"),
        }
    }
}

/// An address and prefix length: `10.0.0.0/8`, `fd00::/8`, an address as `/32` or `/128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub len: u8,
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl Cidr {
    /// Whether `inner` lies wholly inside this prefix (same family, as long or longer).
    pub fn contains(&self, inner: Cidr) -> bool {
        self.addr.is_ipv4() == inner.addr.is_ipv4()
            && inner.len >= self.len
            && mask(inner.addr, self.len) == mask(self.addr, self.len)
    }
}

impl std::str::FromStr for Cidr {
    type Err = ProtocolError;
    fn from_str(text: &str) -> Result<Cidr, ProtocolError> {
        parse_cidr(text)
    }
}

/// One request of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Hello {
        version: u32,
    },
    OpenTun {
        name: String,
        mtu: u32,
        frames: Frames,
    },
    Addr {
        name: String,
        cidr: Cidr,
    },
    RouteAdd {
        name: String,
        prefix: Cidr,
    },
    RouteDel {
        name: String,
        prefix: Cidr,
    },
    Close {
        name: String,
    },
    Forward {
        name: String,
        on: bool,
    },
    Nat {
        name: String,
        prefix: Cidr,
        oif: String,
    },
}

/// Why a line is not a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(pub String);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtocolError {}

/// Parse a `a.b.c.d/n` or `x::y/n` prefix or interface address.
///
/// The host bits are cleared, so `10.1.2.3/8` is the route `10.0.0.0/8`. An interface address
/// keeps them: see [`parse_ifaddr`].
pub fn parse_cidr(text: &str) -> Result<Cidr, ProtocolError> {
    let cidr = parse_ifaddr(text)?;
    Ok(Cidr {
        addr: mask(cidr.addr, cidr.len),
        len: cidr.len,
    })
}

/// Parse an interface address with its prefix length, host bits kept.
pub fn parse_ifaddr(text: &str) -> Result<Cidr, ProtocolError> {
    let bad = |why: &str| ProtocolError(format!("bad prefix {text:?}: {why}"));
    let (addr, len) = text
        .split_once('/')
        .ok_or_else(|| bad("it needs a /length"))?;
    let addr: IpAddr = addr.parse().map_err(|_| bad("not an IP address"))?;
    let len: u8 = len.parse().map_err(|_| bad("the length is not a number"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(bad(&format!("the length is at most {max}")));
    }
    Ok(Cidr { addr, len })
}

fn mask(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let bits = u32::from(a) & u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            IpAddr::V4(bits.into())
        }
        IpAddr::V6(a) => {
            let bits = u128::from(a) & u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            IpAddr::V6(bits.into())
        }
    }
}

/// Parse one command line (without its newline).
pub fn parse(line: &str) -> Result<Command, ProtocolError> {
    let words: Vec<&str> = line.split(' ').collect();
    let err = |why: &str| Err(ProtocolError(why.to_string()));
    match words.as_slice() {
        [""] => err("empty command"),
        ["hello", version] => match version.parse() {
            Ok(version) => Ok(Command::Hello { version }),
            Err(_) => err("hello takes a protocol version"),
        },
        ["hello", ..] => err("hello takes a protocol version"),
        ["open-tun", name, mtu, mode @ ..] if mode.len() <= 1 => {
            let frames = match mode {
                [] => Frames::Plain,
                [word] if Some(*word) == Frames::VnetHdr.word() => Frames::VnetHdr,
                _ => return err("the only frame mode is vnet-hdr"),
            };
            let mtu = mtu
                .parse::<u32>()
                .ok()
                .filter(|m| MTU_RANGE.contains(m))
                .ok_or_else(|| {
                    ProtocolError(format!(
                        "mtu must be {} to {}",
                        MTU_RANGE.start(),
                        MTU_RANGE.end()
                    ))
                })?;
            Ok(Command::OpenTun {
                name: (*name).into(),
                mtu,
                frames,
            })
        }
        ["open-tun", ..] => err("open-tun takes a name and an mtu"),
        ["addr", name, cidr] => Ok(Command::Addr {
            name: (*name).into(),
            cidr: parse_ifaddr(cidr)?,
        }),
        ["addr", ..] => err("addr takes a name and an address/length"),
        ["route-add", name, prefix] => Ok(Command::RouteAdd {
            name: (*name).into(),
            prefix: parse_cidr(prefix)?,
        }),
        ["route-add", ..] => err("route-add takes a name and a prefix"),
        ["route-del", name, prefix] => Ok(Command::RouteDel {
            name: (*name).into(),
            prefix: parse_cidr(prefix)?,
        }),
        ["route-del", ..] => err("route-del takes a name and a prefix"),
        ["close", name] => Ok(Command::Close {
            name: (*name).into(),
        }),
        ["close", ..] => err("close takes a name"),
        ["forward", name, on @ ("on" | "off")] => Ok(Command::Forward {
            name: (*name).into(),
            on: *on == "on",
        }),
        ["forward", _, _] => err("forward takes on or off"),
        ["forward", ..] => err("forward takes a name and on or off"),
        ["nat", name, prefix, oif] => {
            let prefix = parse_cidr(prefix)?;
            if !prefix.addr.is_ipv4() {
                return err("nat takes an IPv4 prefix");
            }
            valid_iface(oif)?;
            Ok(Command::Nat {
                name: (*name).into(),
                prefix,
                oif: (*oif).into(),
            })
        }
        ["nat", ..] => err("nat takes a name, an IPv4 prefix and an interface"),
        _ => err("unknown command"),
    }
}

/// Whether `name` is a plain interface name: at most [`MAX_NAME`] bytes of letters, digits,
/// `-`, `_` and `.`, and not `.` or `..`. Nothing in it can be a word or a wildcard of `ip` or
/// `nft`, or leave `/proc/sys/net/ipv4/conf/`.
pub fn valid_iface(name: &str) -> Result<(), ProtocolError> {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if name.is_empty() || name.len() > MAX_NAME || !plain || name == "." || name == ".." {
        return Err(ProtocolError(format!(
            "invalid interface {name:?}: at most {MAX_NAME} letters, digits, - _ ."
        )));
    }
    Ok(())
}

/// Whether `name` is an interface name the helper will touch: at most [`MAX_NAME`] bytes of
/// letters, digits, `-`, `_` and `.`, and starting with `prefix` (so it can never name `eth0`).
pub fn valid_name(name: &str, prefix: &str) -> Result<(), ProtocolError> {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if name.is_empty() || name.len() > MAX_NAME || !plain || !name.starts_with(prefix) {
        return Err(ProtocolError(format!(
            "invalid name {name:?}: at most {MAX_NAME} letters, digits, - _ . starting with {prefix:?}"
        )));
    }
    Ok(())
}

impl Command {
    /// The command's line, newline included.
    pub fn encode(&self) -> String {
        match self {
            Command::Hello { version } => format!("hello {version}\n"),
            Command::OpenTun { name, mtu, frames } => match frames.word() {
                Some(word) => format!("open-tun {name} {mtu} {word}\n"),
                None => format!("open-tun {name} {mtu}\n"),
            },
            Command::Addr { name, cidr } => format!("addr {name} {cidr}\n"),
            Command::RouteAdd { name, prefix } => format!("route-add {name} {prefix}\n"),
            Command::RouteDel { name, prefix } => format!("route-del {name} {prefix}\n"),
            Command::Close { name } => format!("close {name}\n"),
            Command::Forward { name, on } => {
                format!("forward {name} {}\n", if *on { "on" } else { "off" })
            }
            Command::Nat { name, prefix, oif } => format!("nat {name} {prefix} {oif}\n"),
        }
    }
}

/// The helper's answer to one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ok,
    /// `ok` with words: what `hello` offers, or the frame mode of an opened TUN.
    OkWith(String),
    Err(String),
}

impl Reply {
    pub fn encode(&self) -> String {
        match self {
            Reply::Ok => "ok\n".into(),
            Reply::OkWith(words) => format!("ok {}\n", words.replace(['\n', '\r'], " ")),
            // A reply is one line whatever the error says.
            Reply::Err(why) => format!("err {}\n", why.replace(['\n', '\r'], " ")),
        }
    }

    pub fn parse(line: &str) -> Result<Reply, ProtocolError> {
        match line {
            "ok" => Ok(Reply::Ok),
            _ => {
                if let Some(words) = line.strip_prefix("ok ") {
                    Ok(Reply::OkWith(words.into()))
                } else if let Some(why) = line.strip_prefix("err ") {
                    Ok(Reply::Err(why.into()))
                } else {
                    Err(ProtocolError(format!("unexpected reply {line:?}")))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        parse_cidr(s).unwrap()
    }

    #[test]
    fn every_command_parses_and_encodes_back() {
        for line in [
            "open-tun chisel0 1400",
            "addr chisel0 100.70.0.5/32",
            "addr chisel0 fd7a:1::5/128",
            "route-add chisel0 10.0.0.0/8",
            "route-del chisel0 fd00::/8",
            "close chisel0",
            "open-tun chisel0 1400 vnet-hdr",
            "hello 2",
            "forward chisel0 on",
            "forward chisel0 off",
            "nat chisel0 100.64.0.0/16 eth0",
        ] {
            let command = parse(line).unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!(command.encode(), format!("{line}\n"));
        }
    }

    #[test]
    fn commands_carry_their_arguments() {
        assert_eq!(
            parse("open-tun chisel0 1400").unwrap(),
            Command::OpenTun {
                name: "chisel0".into(),
                mtu: 1400,
                frames: Frames::Plain,
            }
        );
        assert_eq!(
            parse("open-tun chisel0 1400 vnet-hdr").unwrap(),
            Command::OpenTun {
                name: "chisel0".into(),
                mtu: 1400,
                frames: Frames::VnetHdr,
            }
        );
        assert_eq!(parse("hello 2").unwrap(), Command::Hello { version: 2 });
        assert_eq!(
            parse("route-add chisel0 10.0.0.0/8").unwrap(),
            Command::RouteAdd {
                name: "chisel0".into(),
                prefix: cidr("10.0.0.0/8")
            }
        );
    }

    #[test]
    fn malformed_commands_are_refused_with_a_reason() {
        for (line, why) in [
            ("", "empty"),
            ("shell chisel0", "unknown command"),
            ("open-tun chisel0", "takes a name and an mtu"),
            ("open-tun chisel0 1400 extra", "vnet-hdr"),
            (
                "open-tun chisel0 1400 vnet-hdr extra",
                "takes a name and an mtu",
            ),
            ("hello", "hello takes a protocol version"),
            ("hello two", "hello takes a protocol version"),
            ("hello 2 3", "hello takes a protocol version"),
            ("open-tun chisel0 100", "mtu"),
            ("open-tun chisel0 99999", "mtu"),
            ("open-tun chisel0 big", "mtu"),
            ("route-add chisel0 10.0.0.0", "prefix"),
            ("route-add chisel0 10.0.0.0/33", "prefix"),
            ("route-add chisel0 ::/129", "prefix"),
            ("route-add chisel0 not-an-ip/8", "prefix"),
            ("addr chisel0 10.0.0.1", "prefix"),
            ("close", "takes a name"),
            ("forward chisel0", "takes a name and on or off"),
            ("forward chisel0 yes", "on or off"),
            (
                "nat chisel0 100.64.0.0/16",
                "takes a name, an IPv4 prefix and an interface",
            ),
            ("nat chisel0 fd00::/48 eth0", "IPv4"),
            ("nat chisel0 100.64.0.0 eth0", "prefix"),
            ("nat chisel0 100.64.0.0/16 eth0\"", "interface"),
            ("nat chisel0 100.64.0.0/16 eth*", "interface"),
            (
                "nat chisel0 100.64.0.0/16 a-very-long-interface",
                "interface",
            ),
            ("nat chisel0 100.64.0.0/16 ..", "interface"),
        ] {
            let error = parse(line).expect_err(line).to_string();
            assert!(error.contains(why), "{line:?}: {error}");
        }
    }

    /// Decision 0019 §4 (slice L4): `forward` and `nat` carry only a TUN name, on or off, an
    /// IPv4 prefix and a plain interface name: nothing the helper could pass on as a rule.
    #[test]
    fn forward_and_nat_carry_narrow_arguments() {
        assert_eq!(
            parse("forward chisel0 on").unwrap(),
            Command::Forward {
                name: "chisel0".into(),
                on: true
            }
        );
        assert_eq!(
            parse("nat chisel0 100.64.7.9/16 eth0").unwrap(),
            Command::Nat {
                name: "chisel0".into(),
                prefix: cidr("100.64.0.0/16"),
                oif: "eth0".into()
            }
        );
    }

    #[test]
    fn host_bits_of_a_route_prefix_are_cleared() {
        assert_eq!(cidr("10.1.2.3/8").to_string(), "10.0.0.0/8");
        assert_eq!(cidr("fd00:1::5/16").to_string(), "fd00::/16");
        // An interface address keeps its host bits: only routes are masked by the caller.
        assert_eq!(cidr("100.70.0.5/32").to_string(), "100.70.0.5/32");
    }

    #[test]
    fn names_must_start_with_the_prefix_and_be_plain() {
        assert!(valid_name("chisel0", "chisel").is_ok());
        assert!(valid_name("chisel-vpn_1.a", "chisel").is_ok());
        for name in [
            "eth0",
            "",
            "chisel/../x",
            "chisel 0",
            "chisel0;rm",
            "chisel-0123456789",
            "chisel\n0",
        ] {
            assert!(valid_name(name, "chisel").is_err(), "{name:?}");
        }
    }

    #[test]
    fn replies_round_trip() {
        assert_eq!(Reply::Ok.encode(), "ok\n");
        assert_eq!(Reply::parse("ok").unwrap(), Reply::Ok);
        let err = Reply::Err("not allowed".into());
        assert_eq!(err.encode(), "err not allowed\n");
        assert_eq!(Reply::parse("err not allowed").unwrap(), err);
        assert!(Reply::parse("maybe").is_err());
        let said = Reply::OkWith("2 vnet-hdr".into());
        assert_eq!(said.encode(), "ok 2 vnet-hdr\n");
        assert_eq!(Reply::parse("ok 2 vnet-hdr").unwrap(), said);
    }

    /// The offload set is fixed by the helper: a client names a frame mode, never the flags.
    #[test]
    fn the_frame_modes_are_two_named_words() {
        assert_eq!(Frames::Plain.word(), None);
        assert_eq!(Frames::VnetHdr.word(), Some("vnet-hdr"));
        assert_eq!(PROTOCOL_VERSION, 2);
    }
}
