//! IP prefixes (`10.0.0.0/8`), and the internal addresses that only a prefix naming them
//! reaches: shared by VPN policies (decision 0007) and mapping rules (decision 0011 §3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 or IPv6 prefix, `10.0.0.0/8`; a bare address is a prefix of one address. The
/// address has no bits set beyond the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    /// The prefix of `addr` alone: `/32` or `/128`.
    pub fn host(addr: IpAddr) -> Prefix {
        Prefix {
            addr,
            len: Prefix::width(addr),
        }
    }

    /// The prefix's first address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u8 {
        self.len
    }

    /// The prefix of `len` bits at `addr`, which has no bits set beyond them.
    pub(crate) fn new(addr: IpAddr, len: u8) -> Prefix {
        let prefix = Prefix { addr, len };
        debug_assert!(len <= Prefix::width(addr) && bits(addr) & !prefix.mask() == 0);
        prefix
    }

    /// How many bits of an address the prefix leaves to the host.
    pub(crate) fn host_bits(&self) -> u32 {
        u32::from(Prefix::width(self.addr) - self.len)
    }

    /// `ip`'s host number within the prefix: its bits beyond the prefix length.
    pub(crate) fn host_number(&self, ip: IpAddr) -> u128 {
        bits(ip) & !self.mask()
    }

    /// The address with host number `host` within the prefix.
    pub(crate) fn nth(&self, host: u128) -> IpAddr {
        let n = bits(self.addr) | host;
        match self.addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(u32::try_from(n).expect("an IPv4 address"))),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(n)),
        }
    }

    /// Whether `ip` is in this prefix. An IPv4 prefix holds IPv4 addresses only.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4() && bits(ip) & self.mask() == bits(self.addr)
    }

    /// Whether every address of `other` is in this prefix.
    pub fn covers(&self, other: &Prefix) -> bool {
        self.len <= other.len && self.contains(other.addr)
    }

    /// The prefixes that hold every address of this one but `ip`: one per bit past the
    /// prefix length, widest first, none overlapping. This prefix itself when it lacks `ip`
    /// (another family included), and none for a host prefix of `ip`.
    pub fn without(&self, ip: IpAddr) -> Vec<Prefix> {
        if !self.contains(ip) {
            return vec![*self];
        }
        let width = Prefix::width(self.addr);
        (self.len + 1..=width)
            .map(|len| {
                // The half at `len` bits that does not hold `ip`: `ip`'s own, its last bit flipped.
                let own = bits(ip) & netmask(width, len);
                let sibling = own ^ (1u128 << (width - len));
                Prefix::new(self.nth(sibling & !self.mask()), len)
            })
            .collect()
    }

    /// Whether an allowlist entry of this prefix reaches `ip`: it contains `ip`, and if `ip`
    /// is a loopback, link-local or unspecified address, this prefix lies wholly within such
    /// a block, so `0.0.0.0/0` does not reach cloud metadata. Shared by VPN flows and
    /// mappings (decision 0011 §3, crs-t6dx).
    ///
    /// An IPv4-mapped address is dialled as its IPv4 host, so only a prefix inside
    /// `::ffff:0:0/96` reaches one: `::/0` stays IPv6 only (review crs-wwxa.8).
    pub fn reaches(&self, ip: IpAddr) -> bool {
        self.contains(ip)
            && (!internal(ip) || INTERNAL.iter().any(|b| b.covers(self)))
            && (ip.to_canonical() == ip || V4_MAPPED.covers(self))
    }

    /// Whether this prefix lies wholly within a loopback, link-local or unspecified block.
    pub fn within_internal(&self) -> bool {
        INTERNAL.iter().any(|b| b.covers(self))
    }

    /// Whether this prefix shares addresses with such a block, without lying inside one:
    /// a prefix that would name internal addresses by accident.
    pub fn straddles_internal(&self) -> bool {
        !self.within_internal() && INTERNAL.iter().any(|b| self.covers(b))
    }

    /// Whether the two prefixes share an address: one covers the other.
    pub fn overlaps(&self, other: &Prefix) -> bool {
        self.covers(other) || other.covers(self)
    }

    fn width(addr: IpAddr) -> u8 {
        if addr.is_ipv4() { 32 } else { 128 }
    }

    /// The prefix's netmask, in the low bits for IPv4.
    fn mask(&self) -> u128 {
        netmask(Prefix::width(self.addr), self.len)
    }
}

/// The netmask of `len` bits in an address `width` bits wide, in the low bits for IPv4.
fn netmask(width: u8, len: u8) -> u128 {
    let all = if width == 32 {
        u128::from(u32::MAX)
    } else {
        u128::MAX
    };
    let host = u32::from(width - len);
    all.checked_shr(host).map_or(0, |m| m << host)
}

impl FromStr for Prefix {
    type Err = String;

    fn from_str(s: &str) -> Result<Prefix, String> {
        Prefix::parse(s).map_err(|why| format!("invalid prefix {s:?}: {why}"))
    }
}

impl Prefix {
    /// Parses `s`; the error is the reason alone, without `s`.
    pub fn parse(s: &str) -> Result<Prefix, String> {
        let invalid = |why: &str| why.to_owned();
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| invalid("not an address"))?;
        let width = Prefix::width(addr);
        let len = match len {
            None => width,
            Some(l) => l
                .parse::<u8>()
                .ok()
                .filter(|l| *l <= width)
                .ok_or_else(|| invalid(&format!("prefix length must be 0 to {width}")))?,
        };
        let prefix = Prefix { addr, len };
        if bits(addr) & !prefix.mask() != 0 {
            return Err(invalid("address has bits set beyond the prefix length"));
        }
        Ok(prefix)
    }
}

/// `ip` as a number, IPv4 in the low 32 bits.
fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl Serialize for Prefix {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Prefix {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Prefix, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The IPv4-mapped addresses, `::ffff:0:0/96`.
static V4_MAPPED: LazyLock<Prefix> =
    LazyLock::new(|| "::ffff:0:0/96".parse().expect("a valid prefix"));

/// The addresses a broad prefix or a host-name rule never reaches, by kind.
static INTERNAL: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    [
        // Loopback, link-local (cloud metadata at 169.254.169.254) and unspecified.
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/32",
        "::1/128",
        "::/128",
        "fe80::/10",
        // The same IPv4 blocks as IPv4-mapped IPv6 addresses.
        "::ffff:127.0.0.0/104",
        "::ffff:169.254.0.0/112",
        "::ffff:0.0.0.0/128",
        // The same IPv4 blocks behind NAT64 (RFC 6052) and 6to4 (RFC 3056), whose gateways
        // deliver the embedded IPv4 address.
        "64:ff9b::7f00:0/104",
        "64:ff9b::a9fe:0/112",
        "64:ff9b::/128",
        "2002:7f00::/24",
        "2002:a9fe::/32",
        "2002::/48",
        // Metadata services that are not link-local: Alibaba Cloud, Oracle Cloud (old),
        // Azure's wire server, and AWS's IPv6 endpoint.
        "100.100.100.200/32",
        "192.0.0.192/32",
        "168.63.129.16/32",
        "fd00:ec2::254/128",
    ]
    .iter()
    .map(|b| b.parse().expect("a valid prefix"))
    .collect()
});

/// Whether `ip` is an address that only a prefix naming it reaches: loopback, link-local,
/// unspecified (IPv4-mapped, NAT64 and 6to4 forms included) or a cloud metadata endpoint.
/// A broad prefix or a host-name rule never reaches one (decision 0011 §3).
pub fn internal(ip: IpAddr) -> bool {
    INTERNAL.iter().any(|b| b.contains(ip))
}

#[cfg(test)]
mod tests {

    /// crs-javd: a prefix without one of its addresses is the prefixes that hold every other
    /// address of it, disjoint, at most one per bit, and without that address.
    #[test]
    fn a_prefix_without_an_address_covers_the_rest_of_it_exactly() {
        let p: Prefix = "10.0.0.0/8".parse().unwrap();
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let rest = p.without(ip);
        assert_eq!(rest.len(), 24);
        assert!(rest.iter().all(|r| p.covers(r) && !r.contains(ip)));
        let size = |r: &Prefix| 1u128 << r.host_bits();
        assert_eq!(rest.iter().map(size).sum::<u128>(), (1 << 24) - 1);
        for (i, a) in rest.iter().enumerate() {
            for b in &rest[i + 1..] {
                assert!(!a.covers(b) && !b.covers(a), "{a} and {b} overlap");
            }
        }
        let v6: Prefix = "::/0".parse().unwrap();
        let rest = v6.without("2001:db8::1".parse().unwrap());
        assert_eq!(rest.len(), 128);
        assert!(
            !rest
                .iter()
                .any(|r| r.contains("2001:db8::1".parse().unwrap()))
        );
    }

    /// crs-javd: an address outside the prefix, or of the other family, leaves it whole; a
    /// host prefix without its own address is nothing.
    #[test]
    fn a_prefix_without_an_address_it_lacks_is_itself() {
        let p: Prefix = "10.0.0.0/8".parse().unwrap();
        assert_eq!(p.without("192.168.0.1".parse().unwrap()), vec![p]);
        assert_eq!(p.without("::1".parse().unwrap()), vec![p]);
        let host = Prefix::host("10.0.0.1".parse().unwrap());
        assert_eq!(host.without("10.0.0.1".parse().unwrap()), vec![]);
    }
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn prefixes_parse_and_print() {
        assert_eq!(p("10.0.0.0/8").to_string(), "10.0.0.0/8");
        assert_eq!(p("10.1.2.3").to_string(), "10.1.2.3/32");
        assert_eq!(p("fd00::/8").to_string(), "fd00::/8");
        assert_eq!(p("::1").to_string(), "::1/128");
        assert_eq!(p("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(Prefix::host("10.1.2.3".parse().unwrap()), p("10.1.2.3/32"));
        assert_eq!(Prefix::host("fd00::1".parse().unwrap()), p("fd00::1/128"));
    }

    #[test]
    fn bad_prefixes_are_refused() {
        let err = |s: &str| s.parse::<Prefix>().unwrap_err();
        assert_eq!(
            err("10.0.0.1/8"),
            "invalid prefix \"10.0.0.1/8\": address has bits set beyond the prefix length"
        );
        assert_eq!(
            err("10.0.0.0/33"),
            "invalid prefix \"10.0.0.0/33\": prefix length must be 0 to 32"
        );
        assert_eq!(
            err("fd00::/129"),
            "invalid prefix \"fd00::/129\": prefix length must be 0 to 128"
        );
        assert_eq!(err("host/8"), "invalid prefix \"host/8\": not an address");
        assert_eq!(
            err("10.0.0.0/x"),
            "invalid prefix \"10.0.0.0/x\": prefix length must be 0 to 32"
        );
    }

    #[test]
    fn a_prefix_contains_its_own_family_only() {
        let ten = p("10.0.0.0/8");
        assert!(ten.contains(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))));
        assert!(!ten.contains(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
        assert!(
            !ten.contains("::ffff:10.0.0.1".parse().unwrap()),
            "v4-mapped is IPv6"
        );
        assert!(p("0.0.0.0/0").contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
        assert!(!p("0.0.0.0/0").contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(p("::/0").contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(p("fd00::/8").contains("fd12::1".parse().unwrap()));
        assert!(p("10.1.2.3").contains("10.1.2.3".parse().unwrap()));
        assert!(!p("10.1.2.3").contains("10.1.2.4".parse().unwrap()));
    }

    /// Review crs-wwxa.8: NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) carry an IPv4 address
    /// that a gateway delivers, so they are loopback, link-local and unspecified addresses
    /// in disguise, like the IPv4-mapped forms.
    #[test]
    fn nat64_and_6to4_forms_of_internal_addresses_are_internal() {
        for ip in [
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::",
            "2002:7f00:1::",
            "2002:a9fe:a9fe::1",
            "2002::",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(internal(ip), "{ip}");
            assert!(!p("::/0").reaches(ip), "{ip}");
        }
        for ip in ["64:ff9b::808:808", "2002:808:808::1"] {
            assert!(!internal(ip.parse().unwrap()), "{ip}");
        }
    }

    /// Review crs-wwxa.8: the cloud metadata services that are not link-local `169.254.169.254`
    /// are as private as it is, so a broad prefix does not reach them either.
    #[test]
    fn other_cloud_metadata_addresses_are_internal() {
        for ip in [
            "100.100.100.200",
            "192.0.0.192",
            "168.63.129.16",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(internal(ip), "{ip}");
            assert!(
                !p("0.0.0.0/0").reaches(ip) && !p("::/0").reaches(ip),
                "{ip}"
            );
            assert!(Prefix::host(ip).reaches(ip), "{ip} by its own entry");
        }
        assert!(!internal("100.100.100.201".parse().unwrap()));
        assert!(!internal("fd00:ec2::255".parse().unwrap()));
    }

    /// Review crs-wwxa.8: a v4-mapped address is dialled as its IPv4 host, so a prefix that
    /// is not itself in `::ffff:0:0/96` never reaches it: `::/0` is IPv6 only, as the IPv4
    /// prefixes already are.
    #[test]
    fn only_a_v4_mapped_prefix_reaches_a_v4_mapped_address() {
        let mapped = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(!p("::/0").reaches(mapped("::ffff:8.8.8.8")));
        assert!(!p("::/1").reaches(mapped("::ffff:8.8.8.8")));
        assert!(!p("10.0.0.0/8").reaches(mapped("::ffff:10.1.2.3")));
        assert!(p("::ffff:0:0/96").reaches(mapped("::ffff:8.8.8.8")));
        assert!(p("::ffff:10.0.0.0/104").reaches(mapped("::ffff:10.1.2.3")));
        assert!(p("::ffff:127.0.0.0/104").reaches(mapped("::ffff:127.0.0.1")));
        assert!(!p("::ffff:0:0/96").reaches(mapped("::ffff:127.0.0.1")));
        assert!(p("::/0").reaches(mapped("fd00::1")));
    }

    #[test]
    fn covers_is_containment_of_prefixes() {
        assert!(p("10.0.0.0/8").covers(&p("10.1.0.0/16")));
        assert!(p("10.0.0.0/8").covers(&p("10.0.0.0/8")));
        assert!(!p("10.1.0.0/16").covers(&p("10.0.0.0/8")));
        assert!(!p("10.0.0.0/8").covers(&p("fd00::/8")));
        assert!(p("::/0").covers(&p("fd00::/8")));
    }
}
