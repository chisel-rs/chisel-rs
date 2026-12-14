//! Rate limits on the requests anyone can send (decision 0023 §3, threat model §4.19; crs-jnep.26).
//!
//! Each limit is a token bucket of a [`Rate`]: `burst` requests at once, refilled at
//! `per_minute`. The buckets of one client address (an IPv4 address, or an IPv6 /64, which one
//! subscriber usually holds whole) limit the sign-in routes, the code lookups and the event
//! socket's upgrades; the buckets of one tenant limit the same routes for all addresses together,
//! and every signed-in request. A sign-in naming a tenant first spends its network's share of that
//! tenant (an IPv4 /24 or an IPv6 /48), so a flood from a few networks leaves the others signing
//! in, and the tenant-wide bucket is a backstop. A refusal is `429 rate-limited` with
//! `Retry-After`, decided from memory alone, before any signature check, database query or
//! upgrade.
//!
//! The buckets live in one table of fixed capacity: when it fills, the buckets that have refilled
//! go first (an absent bucket is a full one), then the fullest, so a spray of fresh addresses can
//! neither grow the table nor clear the bucket of an address that is being held back.
//!
//! The client address is the socket's peer, unless the peer is one of the configured trusted
//! proxies: then it is the right-most `X-Forwarded-For` entry that is not itself a trusted proxy.
//! A header from anyone else is ignored, so a client cannot choose its own address.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use axum::http::HeaderMap;

use crate::ids::TenantId;

/// One token, in the bucket's units: a rate of `per_minute` adds `per_minute * 1000` units a
/// second, so the arithmetic is exact on a clock of whole seconds.
const TOKEN: u64 = 60_000;

/// A token bucket's size and refill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// The requests allowed at once.
    pub burst: u32,
    /// The requests allowed a minute, once the burst is spent.
    pub per_minute: u32,
}

impl Rate {
    pub const fn new(burst: u32, per_minute: u32) -> Rate {
        Rate { burst, per_minute }
    }

    fn capacity(self) -> u64 {
        u64::from(self.burst) * TOKEN
    }

    /// The units added each second.
    fn refill(self) -> u64 {
        u64::from(self.per_minute) * 1000
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.burst, self.per_minute)
    }
}

impl FromStr for Rate {
    type Err = String;

    /// `BURST/PER_MINUTE`, both at least 1.
    fn from_str(text: &str) -> Result<Rate, String> {
        let bad = || format!("{text:?}: want BURST/PER_MINUTE, both at least 1");
        let (burst, per_minute) = text.split_once('/').ok_or_else(bad)?;
        let rate = Rate::new(
            burst.parse().map_err(|_| bad())?,
            per_minute.parse().map_err(|_| bad())?,
        );
        if rate.burst == 0 || rate.per_minute == 0 {
            return Err(bad());
        }
        Ok(rate)
    }
}

/// What a bucket limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// `POST /api/v1/login/challenge`, `/login` and `/browser/start`, by address.
    SignIn,
    /// The challenges and sign-ins naming one tenant, from every address.
    TenantSignIn,
    /// The same, from one network (an IPv4 /24 or an IPv6 /48).
    TenantNetwork,
    /// Code lookups that find nothing (`GET /api/v1/browser/requests/{code}`,
    /// `POST /api/v1/browser/approve`), by address.
    Codes,
    /// The same, by the looking-up session's tenant.
    TenantCodes,
    /// Event socket upgrades (`GET /api/v1/control/events`), by address.
    Events,
    /// The same, by the session's tenant.
    TenantEvents,
    /// Credentials that find no session (a bearer token, a session or pending cookie, or none
    /// where one is needed), by address, counted before the lookup.
    Credentials,
    /// Every signed-in REST request, `POST /api/v1/control` and message on an open event
    /// socket, by tenant.
    TenantApi,
    /// Tenant exports (`GET /api/v1/export`), by tenant: a few, since each reads the whole
    /// tenant.
    TenantExport,
}

impl Kind {
    pub const ALL: [Kind; 10] = [
        Kind::Credentials,
        Kind::SignIn,
        Kind::TenantSignIn,
        Kind::TenantNetwork,
        Kind::Codes,
        Kind::TenantCodes,
        Kind::Events,
        Kind::TenantEvents,
        Kind::TenantApi,
        Kind::TenantExport,
    ];

    /// Its name in `--limit NAME=BURST/PER_MINUTE`.
    pub fn name(self) -> &'static str {
        match self {
            Kind::SignIn => "sign-in",
            Kind::TenantSignIn => "tenant-sign-in",
            Kind::TenantNetwork => "tenant-network",
            Kind::Codes => "codes",
            Kind::TenantCodes => "tenant-codes",
            Kind::Events => "events",
            Kind::TenantEvents => "tenant-events",
            Kind::TenantApi => "tenant-api",
            Kind::TenantExport => "tenant-export",
            Kind::Credentials => "credentials",
        }
    }

    pub fn parse(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// A trusted proxy's address or network, `ADDR` or `ADDR/PREFIX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, canonical(address)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                masked(u128::from(n.to_bits()), self.prefix, 32)
                    == masked(u128::from(a.to_bits()), self.prefix, 32)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                masked(n.to_bits(), self.prefix, 128) == masked(a.to_bits(), self.prefix, 128)
            }
            _ => false,
        }
    }
}

/// The top `prefix` bits of a `width`-bit address.
fn masked(bits: u128, prefix: u8, width: u32) -> u128 {
    let drop = width - u32::from(prefix);
    bits.checked_shr(drop).unwrap_or(0)
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(text: &str) -> Result<Cidr, String> {
        let bad = || format!("{text:?}: want an IP address or ADDRESS/PREFIX");
        let (address, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let parsed: IpAddr = address.parse().map_err(|_| bad())?;
        let width = if parsed.is_ipv4() { 32 } else { 128 };
        let mut prefix = match prefix {
            Some(p) => p.parse::<u8>().map_err(|_| bad())?,
            None => width,
        };
        if prefix > width {
            return Err(bad());
        }
        let network = canonical(parsed);
        if network.is_ipv4() && parsed.is_ipv6() {
            // A mapped IPv4 network: its prefix counts the 96 bits of the mapping.
            prefix = prefix.checked_sub(96).ok_or_else(|| {
                format!("{text:?}: a mapped IPv4 network needs a prefix of at least 96")
            })?;
        }
        // Trusting a network that wide trusts hops that clients control, and with them every
        // address a client writes into X-Forwarded-For.
        let narrowest = if network.is_ipv4() { 8 } else { 32 };
        if prefix < narrowest {
            return Err(format!(
                "{text:?}: a trusted proxy network is at most /{narrowest} wide; list the proxies you run"
            ));
        }
        Ok(Cidr { network, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    }
}

/// A client's address: an IP address, or a forwarded entry that is none, kept as at most
/// [`MAX_UNPARSED`] printable characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Ip(IpAddr),
    Unparsed(String),
}

/// The longest unparsed forwarded entry kept.
pub const MAX_UNPARSED: usize = 64;

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(ip) => write!(f, "{ip}"),
            Address::Unparsed(text) => write!(f, "{text}"),
        }
    }
}

impl Address {
    /// The bucket group of a client, or of none.
    pub fn group(address: Option<&Address>) -> Group {
        match address {
            Some(Address::Ip(ip)) => Group::of(Some(*ip)),
            Some(Address::Unparsed(text)) => {
                let mut hasher = std::hash::DefaultHasher::new();
                std::hash::Hash::hash(text, &mut hasher);
                Group::Named(std::hash::Hasher::finish(&hasher))
            }
            None => Group::Unknown,
        }
    }
}

/// The client a request is from: the socket's `peer`, or, when the peer is a trusted proxy, the
/// right-most `X-Forwarded-For` entry that is not one. `None` without a peer.
pub fn client_address(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &[Cidr],
) -> Option<Address> {
    let peer = canonical(peer?);
    let is_trusted = |a: IpAddr| trusted.iter().any(|c| c.contains(a));
    if !is_trusted(peer) {
        return Some(Address::Ip(peer));
    }
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect::<Vec<_>>();
    let mut client = Address::Ip(peer);
    for entry in forwarded.into_iter().rev().filter(|e| !e.is_empty()) {
        let Some(address) = forwarded_ip(entry) else {
            // A trusted hop wrote an entry that is no address: it is the client's own key, so
            // clients behind a proxy that writes such entries never share the proxy's bucket.
            client = Address::Unparsed(
                entry
                    .chars()
                    .filter(char::is_ascii_graphic)
                    .take(MAX_UNPARSED)
                    .collect(),
            );
            break;
        };
        client = Address::Ip(address);
        if !is_trusted(address) {
            break;
        }
    }
    Some(client)
}

/// The IP address of a forwarded entry: `ADDR`, `V4:PORT`, `[V6]` or `[V6]:PORT`, with any IPv6
/// zone (`%eth0`) dropped.
fn forwarded_ip(entry: &str) -> Option<IpAddr> {
    let is_port = |p: &str| p.parse::<u16>().is_ok();
    let host = if let Some(rest) = entry.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(is_port) {
            return None;
        }
        inside
    } else if let Some((host, port)) = entry
        .split_once(':')
        .filter(|_| entry.matches(':').count() == 1)
    {
        if !is_port(port) {
            return None;
        }
        host
    } else {
        entry
    };
    let host = host
        .split_once('%')
        .map_or(host, |(address, _zone)| address);
    host.parse().ok().map(canonical)
}

/// The addresses one bucket covers: an IPv4 address, or an IPv6 /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    V4(u32),
    V6(u64),
    /// A forwarded entry that is no address, by a hash of its text.
    Named(u64),
    /// No peer (only in tests driving the router directly).
    Unknown,
}

impl Group {
    /// The group the waiting room counts by: IPv6 by its /48, the block one site is usually
    /// given, so one subscriber's 65 536 /64s are one source there.
    pub fn room(self) -> Group {
        match self {
            Group::V6(top) => Group::V6(top & !0xffff),
            other => other,
        }
    }

    /// The network a tenant's sign-ins share: an IPv4 /24, or an IPv6 /48, the blocks one site
    /// is usually given, so a flood from a few networks spends only their own shares.
    pub fn network(self) -> Group {
        match self {
            Group::V4(address) => Group::V4(address & !0xff),
            Group::V6(top) => Group::V6(top & !0xffff),
            other => other,
        }
    }

    pub fn of(address: Option<IpAddr>) -> Group {
        match address.map(canonical) {
            Some(IpAddr::V4(a)) => Group::V4(a.to_bits()),
            // The top 64 bits; the truncation is the grouping.
            #[allow(clippy::cast_possible_truncation)]
            Some(IpAddr::V6(a)) => Group::V6((a.to_bits() >> 64) as u64),
            None => Group::Unknown,
        }
    }
}

/// Whose bucket.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Subject {
    Address(Group),
    /// A tenant by the name a sign-in gives, which may name no tenant.
    TenantName(String),
    /// A tenant by name, from one network: [`Group::network`].
    TenantNetwork(String, Group),
    Tenant(TenantId),
}

/// The longest export timeout, in seconds: an export holds one of the service's few export
/// places while it runs.
pub const MAX_EXPORT_TIMEOUT: u64 = 3600;

/// The limits, with their defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub sign_in: Rate,
    pub tenant_sign_in: Rate,
    pub tenant_network: Rate,
    pub codes: Rate,
    pub tenant_codes: Rate,
    pub events: Rate,
    pub tenant_events: Rate,
    pub tenant_api: Rate,
    pub tenant_export: Rate,
    pub credentials: Rate,
    /// The most buckets held at once.
    pub buckets: usize,
    /// The most challenges, and the most browser requests, waiting at once.
    pub pending: usize,
    /// The most challenges, and the most browser requests, one address holds at once; more
    /// push out that address's oldest, never another's.
    pub pending_per_address: usize,
    /// The largest request body, in bytes.
    pub max_body: usize,
    /// The proxies whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Vec<Cidr>,
    /// The largest tenant export, in bytes; a larger one is refused.
    pub max_export: usize,
    /// The seconds an export may take before it is given up, at most [`MAX_EXPORT_TIMEOUT`].
    pub export_timeout: u64,
    /// The most exports running at once, across every tenant.
    pub exports: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            // A CLI sign-in is two requests and a browser's one.
            sign_in: Rate::new(20, 10),
            // A backstop on the work one tenant's name can cost; each network's share comes first.
            tenant_sign_in: Rate::new(3000, 1800),
            tenant_network: Rate::new(30, 20),
            // Only misses count: an operator types a code once.
            codes: Rate::new(10, 5),
            tenant_codes: Rate::new(30, 15),
            events: Rate::new(20, 30),
            tenant_events: Rate::new(100, 120),
            tenant_api: Rate::new(1200, 1800),
            // Each export reads the whole tenant: two at once, then one a minute.
            tenant_export: Rate::new(2, 1),
            credentials: Rate::new(30, 30),
            buckets: 65_536,
            pending: 10_000,
            pending_per_address: 32,
            max_body: 64 * 1024,
            trusted_proxies: Vec::new(),
            max_export: 64 * 1024 * 1024,
            export_timeout: 30,
            exports: 2,
        }
    }
}

impl Limits {
    pub fn rate(&self, kind: Kind) -> Rate {
        match kind {
            Kind::SignIn => self.sign_in,
            Kind::TenantSignIn => self.tenant_sign_in,
            Kind::TenantNetwork => self.tenant_network,
            Kind::Codes => self.codes,
            Kind::TenantCodes => self.tenant_codes,
            Kind::Events => self.events,
            Kind::TenantEvents => self.tenant_events,
            Kind::TenantApi => self.tenant_api,
            Kind::TenantExport => self.tenant_export,
            Kind::Credentials => self.credentials,
        }
    }

    pub fn rate_mut(&mut self, kind: Kind) -> &mut Rate {
        match kind {
            Kind::SignIn => &mut self.sign_in,
            Kind::TenantSignIn => &mut self.tenant_sign_in,
            Kind::TenantNetwork => &mut self.tenant_network,
            Kind::Codes => &mut self.codes,
            Kind::TenantCodes => &mut self.tenant_codes,
            Kind::Events => &mut self.events,
            Kind::TenantEvents => &mut self.tenant_events,
            Kind::TenantApi => &mut self.tenant_api,
            Kind::TenantExport => &mut self.tenant_export,
            Kind::Credentials => &mut self.credentials,
        }
    }

    /// How long an export may take to make, and then to send.
    pub fn export_time(&self) -> Duration {
        Duration::from_secs(self.export_timeout)
    }

    /// Why these limits cannot run, if they cannot.
    pub fn check(&self) -> Result<(), String> {
        for kind in Kind::ALL {
            let rate = self.rate(kind);
            if rate.burst == 0 || rate.per_minute == 0 {
                return Err(format!(
                    "limit {}: {rate}, both must be at least 1",
                    kind.name()
                ));
            }
        }
        if self.buckets < 8
            || self.pending == 0
            || self.pending_per_address == 0
            || self.max_body == 0
        {
            return Err(
                "buckets (at least 8), pending, pending per address and body size must be set"
                    .into(),
            );
        }
        if self.max_export == 0 || self.export_timeout == 0 || self.exports == 0 {
            return Err("the export's size, timeout and number at once must be set".into());
        }
        if self.export_timeout > MAX_EXPORT_TIMEOUT {
            return Err(format!(
                "export timeout {} s: at most {MAX_EXPORT_TIMEOUT}",
                self.export_timeout
            ));
        }
        Ok(())
    }
}

/// A bucket: its level in [`TOKEN`] units at `at`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    level: u64,
    at: u64,
}

impl Bucket {
    fn level(self, rate: Rate, now: u64) -> u64 {
        let gained = now.saturating_sub(self.at).saturating_mul(rate.refill());
        self.level.saturating_add(gained).min(rate.capacity())
    }
}

/// A refusal: try again in this many seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limited {
    pub retry_after: u64,
}

/// The buckets.
pub struct Limiter {
    limits: Limits,
    table: HashMap<(Kind, Subject), Bucket>,
}

impl Limiter {
    pub fn new(limits: Limits) -> Limiter {
        Limiter {
            limits,
            table: HashMap::new(),
        }
    }

    /// The buckets held.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.table.len()
    }

    /// Takes one request from `subject`'s bucket of `kind`, or says when there will be one.
    pub fn take(&mut self, kind: Kind, subject: Subject, now: u64) -> Result<(), Limited> {
        let rate = self.limits.rate(kind);
        let key = (kind, subject);
        if !self.table.contains_key(&key) {
            self.make_room(now);
        }
        let bucket = self.table.entry(key).or_insert(Bucket {
            level: rate.capacity(),
            at: now,
        });
        let level = bucket.level(rate, now);
        *bucket = Bucket { level, at: now };
        if level >= TOKEN {
            bucket.level -= TOKEN;
            Ok(())
        } else {
            Err(Limited {
                retry_after: (TOKEN - level).div_ceil(rate.refill()).max(1),
            })
        }
    }

    /// Gives back a request [`Limiter::take`] took, for a request that turned out not to count.
    pub fn give_back(&mut self, kind: Kind, subject: Subject, now: u64) {
        let rate = self.limits.rate(kind);
        if let Some(bucket) = self.table.get_mut(&(kind, subject)) {
            let level = bucket
                .level(rate, now)
                .saturating_add(TOKEN)
                .min(rate.capacity());
            *bucket = Bucket { level, at: now };
        }
    }

    /// Makes room for one more bucket: drops the full ones, then, if that is not enough, the
    /// fullest eighth, so the table never grows past its capacity and a spray costs a sort only
    /// once in every eighth of it.
    fn make_room(&mut self, now: u64) {
        let capacity = self.limits.buckets;
        if self.table.len() < capacity {
            return;
        }
        let limits = &self.limits;
        self.table.retain(|(kind, _), b| {
            b.level(limits.rate(*kind), now) < limits.rate(*kind).capacity()
        });
        let target = capacity - capacity / 8;
        if self.table.len() < target {
            return;
        }
        // Fullness as a share of each bucket's own capacity, so a tenant's large bucket is not
        // taken for a full one.
        let mut by_fullness: Vec<(u128, (Kind, Subject))> = self
            .table
            .iter()
            .map(|((kind, subject), b)| {
                let rate = limits.rate(*kind);
                let share =
                    u128::from(b.level(rate, now)) * 1_000_000 / u128::from(rate.capacity());
                (share, (*kind, subject.clone()))
            })
            .collect();
        by_fullness.sort_unstable_by_key(|(share, _)| std::cmp::Reverse(*share));
        let excess = self.table.len() - target + 1;
        for (_, key) in by_fullness.into_iter().take(excess) {
            self.table.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(n: u32) -> Subject {
        Subject::Address(Group::V4(n))
    }

    fn small(buckets: usize) -> Limiter {
        Limiter::new(Limits {
            sign_in: Rate::new(3, 6),
            buckets,
            ..Limits::default()
        })
    }

    #[test]
    fn a_bucket_allows_its_burst_then_refills_at_its_rate() {
        let mut l = small(16);
        for _ in 0..3 {
            assert_eq!(l.take(Kind::SignIn, v4(1), 0), Ok(()));
        }
        // Six a minute: one every ten seconds.
        assert_eq!(
            l.take(Kind::SignIn, v4(1), 0),
            Err(Limited { retry_after: 10 })
        );
        assert_eq!(
            l.take(Kind::SignIn, v4(1), 4),
            Err(Limited { retry_after: 6 })
        );
        assert_eq!(l.take(Kind::SignIn, v4(1), 10), Ok(()));
        assert!(l.take(Kind::SignIn, v4(1), 10).is_err());
    }

    #[test]
    fn a_given_back_request_does_not_count() {
        let mut l = small(16);
        for _ in 0..10 {
            l.take(Kind::SignIn, v4(1), 0).unwrap();
            l.give_back(Kind::SignIn, v4(1), 0);
        }
        assert_eq!(l.take(Kind::SignIn, v4(1), 0), Ok(()));
    }

    #[test]
    fn the_table_stays_within_its_bound_and_keeps_the_held_back() {
        let mut l = small(64);
        for _ in 0..3 {
            l.take(Kind::SignIn, v4(0), 0).unwrap();
        }
        for n in 1..10_000 {
            let _ = l.take(Kind::SignIn, v4(n), 0);
            assert!(l.len() <= 64, "{} buckets", l.len());
        }
        assert!(
            l.take(Kind::SignIn, v4(0), 0).is_err(),
            "a spray of addresses cleared a held-back address's bucket"
        );
    }

    #[test]
    fn an_ipv6_slash_64_is_one_group_and_a_mapped_ipv4_address_is_its_ipv4_address() {
        let a: Ipv6Addr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let c: Ipv6Addr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(Group::of(Some(a.into())), Group::of(Some(b.into())));
        assert_ne!(Group::of(Some(a.into())), Group::of(Some(c.into())));
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        assert_eq!(
            Group::of(Some(v4.to_ipv6_mapped().into())),
            Group::of(Some(v4.into()))
        );
    }

    #[test]
    fn forwarded_for_counts_only_from_a_trusted_proxy() {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let trusted = ["10.0.0.0/24".parse::<Cidr>().unwrap()];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.9, 10.0.0.4".parse().unwrap(),
        );
        let outsider: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            client_address(Some(outsider), &headers, &trusted),
            Some(Address::Ip(outsider))
        );
        assert_eq!(
            client_address(Some(proxy), &headers, &[]),
            Some(Address::Ip(proxy))
        );
        // The right-most address the trusted chain did not add; the left-most is the client's
        // own word.
        assert_eq!(
            client_address(Some(proxy), &headers, &trusted),
            Some(Address::Ip("203.0.113.9".parse().unwrap()))
        );
    }

    #[test]
    fn rates_and_networks_parse() {
        assert_eq!("20/10".parse(), Ok(Rate::new(20, 10)));
        assert!("0/10".parse::<Rate>().is_err());
        assert!("20".parse::<Rate>().is_err());
        let net: Cidr = "2001:db8::/32".parse().unwrap();
        assert!(net.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!net.contains("2001:db9::1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!(
            "10.0.0.0/8"
                .parse::<Cidr>()
                .unwrap()
                .contains("10.200.0.1".parse().unwrap())
        );
    }

    #[test]
    fn a_trusted_proxy_network_is_never_broader_than_slash_8_or_slash_32() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "2001::/31",
            "::ffff:0.0.0.0/95",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad} was taken");
        }
        for good in ["10.0.0.0/8", "2001:db8::/32", "192.0.2.7", "::1"] {
            assert!(good.parse::<Cidr>().is_ok(), "{good} was refused");
        }
        // A mapped IPv4 network is that IPv4 network.
        let mapped: Cidr = "::ffff:10.0.0.0/104".parse().unwrap();
        assert_eq!(mapped, "10.0.0.0/8".parse().unwrap());
        assert!(mapped.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!mapped.contains("11.0.0.1".parse().unwrap()));
    }

    fn forwarded(entry: &str) -> Option<Address> {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let trusted = ["10.0.0.0/24".parse::<Cidr>().unwrap()];
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", entry.parse().unwrap());
        client_address(Some(proxy), &headers, &trusted)
    }

    #[test]
    fn forwarded_entries_with_ports_brackets_and_zones_are_addresses() {
        for (entry, want) in [
            ("203.0.113.9:4711", "203.0.113.9"),
            ("[2001:db8::7]", "2001:db8::7"),
            ("[2001:db8::7]:443", "2001:db8::7"),
            ("2001:db8::7", "2001:db8::7"),
            ("fe80::1%eth0", "fe80::1"),
            ("[fe80::1%eth0]:80", "fe80::1"),
            ("[::ffff:192.0.2.1]:80", "192.0.2.1"),
        ] {
            assert_eq!(
                forwarded(entry),
                Some(Address::Ip(want.parse().unwrap())),
                "{entry}"
            );
        }
    }

    #[test]
    fn an_unparseable_forwarded_entry_is_a_client_of_its_own_never_the_proxy() {
        let unknown = forwarded("unknown").unwrap();
        assert_eq!(unknown, Address::Unparsed("unknown".into()));
        let proxy = Address::Ip("10.0.0.5".parse().unwrap());
        assert_ne!(Address::group(Some(&unknown)), Address::group(Some(&proxy)));
        assert_ne!(
            Address::group(Some(&unknown)),
            Address::group(forwarded("_hidden").as_ref())
        );
        assert_eq!(
            Address::group(Some(&unknown)),
            Address::group(forwarded("unknown").as_ref())
        );
        let Some(Address::Unparsed(long)) = forwarded(&"x".repeat(200)) else {
            panic!("an unparsed entry");
        };
        assert!(long.len() <= MAX_UNPARSED, "{} characters kept", long.len());
    }

    #[test]
    fn a_tenants_network_is_an_ipv4_slash_24_or_an_ipv6_slash_48() {
        let group = |a: &str| Group::of(Some(a.parse().unwrap()));
        assert_eq!(group("192.0.2.1").network(), group("192.0.2.254").network());
        assert_ne!(group("192.0.2.1").network(), group("192.0.3.1").network());
        assert_eq!(
            group("2001:db8:1:2::1").network(),
            group("2001:db8:1:ff::1").network()
        );
        assert_ne!(
            group("2001:db8:1::1").network(),
            group("2001:db8:2::1").network()
        );
        let named = Address::group(Some(&Address::Unparsed("unknown".into())));
        assert_eq!(
            named.network(),
            named,
            "an unparsed entry is a network of its own"
        );
    }

    #[test]
    fn a_spray_of_tenant_networks_stays_within_the_bound_and_keeps_the_held_back() {
        let mut l = Limiter::new(Limits {
            tenant_network: Rate::new(3, 6),
            buckets: 64,
            ..Limits::default()
        });
        let network = |n: u32| Subject::TenantNetwork("alpha".into(), Group::V4(n << 8));
        for _ in 0..3 {
            l.take(Kind::TenantNetwork, network(0), 0).unwrap();
        }
        for n in 1..10_000 {
            let _ = l.take(Kind::TenantNetwork, network(n), 0);
            assert!(l.len() <= 64, "{} buckets", l.len());
        }
        assert!(
            l.take(Kind::TenantNetwork, network(0), 0).is_err(),
            "a spray of networks cleared a held-back network's bucket"
        );
    }

    #[test]
    fn the_waiting_room_counts_ipv6_by_its_slash_48() {
        let group = |a: &str| Group::of(Some(a.parse().unwrap()));
        let (a, b) = (group("2001:db8:1:2::1"), group("2001:db8:1:ff::1"));
        assert_ne!(a, b, "the buckets count by /64");
        assert_eq!(a.room(), b.room());
        assert_ne!(a.room(), group("2001:db8:2::1").room());
        assert_eq!(group("192.0.2.1").room(), group("192.0.2.1"));
        assert_ne!(group("192.0.2.1").room(), group("192.0.2.2").room());
    }
}
