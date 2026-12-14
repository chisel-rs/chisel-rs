//! VPN mode (decision 0007): the `vpn` capability and its wire names, the `vpn-setup@D`
//! request and reply, route grants, an identity's `vpn` policy, and the framing of the
//! `vpn-packets@D` channel. chisel-rs only: used only when `vpn` was agreed.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::extensions::Capability;
use crate::mappings::{Ports, Proto};
use crate::policy::{self, Consumer, Denial, Dest, Flow, Lists, Rule, Source};
pub use crate::prefix::Prefix;

pub mod icmp;
pub mod l3;
pub mod pool;

/// The `vpn` extension (0007 §2): version 1. Its request and channel are named
/// `<name>@<domain>`, so it is agreed only with a domain.
pub const CAPABILITY: Capability = Capability {
    name: "vpn",
    versions: &[1],
    wire_names: true,
};

/// The `vpn-offer` extension (0013 §2): version 1, with wire names of its own.
pub const OFFER_CAPABILITY: Capability = Capability {
    name: "vpn-offer",
    versions: &[1],
    wire_names: true,
};

/// The request that declares the offered networks (0013 §2), before its `@<domain>`.
pub const OFFER: &str = "vpn-offer";

/// The global request that sets the VPN up (0007 §2.1), before its `@<domain>`.
pub const SETUP: &str = "vpn-setup";
/// The packet channel (0007 §2.2), before its `@<domain>`.
pub const PACKETS: &str = "vpn-packets";
/// A TCP flow's channel (0007 §2.3), before its `@<domain>`.
pub const TCP: &str = "vpn-tcp";
/// A UDP flow's channel (0007 §2.3), before its `@<domain>`.
pub const UDP: &str = "vpn-udp";
/// The discovery channel (0013 §16.8), before its `@<domain>`: its data says which end opens
/// it, [`DISC_OFFER`] or [`DISC_CONSUME`].
pub const DISC: &str = "vpn-disc";
/// The discovery channel of an offering client's relay.
pub const DISC_OFFER: &[u8] = b"offer";
/// The discovery channel of a consumer.
pub const DISC_CONSUME: &[u8] = b"consume";

/// `<name>@<domain>`, the wire name of `name` in a session whose domain is `domain`.
pub fn wire_name(name: &str, domain: &str) -> String {
    format!("{name}@{domain}")
}

/// `items` for a log line, comma-separated; `none` when there are none.
pub fn list<T: fmt::Display>(items: &[T]) -> String {
    if items.is_empty() {
        return "none".into();
    }
    items
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The packet channel's MTU when the client asks for none (0007 §6).
pub const DEFAULT_MTU: usize = 1400;
/// The smallest packet-channel MTU: IPv6's minimum link MTU.
pub const MIN_MTU: usize = 1280;
/// The smallest frame: an IPv4 header.
pub const MIN_PACKET: usize = 20;

/// The packet-channel MTU granted for a request of `requested` (`0`: none asked for).
pub fn granted_mtu(requested: usize) -> usize {
    match requested {
        0 => DEFAULT_MTU,
        n => n.clamp(MIN_MTU, DEFAULT_MTU),
    }
}

/// The routes granted for `requested` under `allow` (0007 §3): each requested prefix
/// narrowed to what `allow` covers, or all of `allow` when nothing was requested. Sorted,
/// without duplicates.
pub fn grant(requested: &[Prefix], allow: &[Prefix]) -> Vec<Prefix> {
    let mut routes: Vec<Prefix> = if requested.is_empty() {
        allow.to_vec()
    } else {
        // Two prefixes overlap only when one covers the other; the narrower is what both allow.
        requested
            .iter()
            .flat_map(|r| {
                allow.iter().filter_map(move |a| {
                    if a.covers(r) {
                        Some(*r)
                    } else if r.covers(a) {
                        Some(*a)
                    } else {
                        None
                    }
                })
            })
            .collect()
    };
    routes.sort();
    routes.dedup();
    routes
}

/// One entry of a policy's `allow` (0007 §7): a prefix, and optionally the ports and
/// protocol a flow to it may use, `10.0.0.0/8` or `10.1.2.3/32:443/tcp`. Without ports every
/// port of both protocols is allowed; without a protocol, both. A bare address is a prefix
/// of one, and an IPv6 prefix needs its length when ports follow (`fd00::5/128:53/udp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub prefix: Prefix,
    /// `None`: every port.
    ports: Option<Ports>,
    /// `None`: both protocols.
    proto: Option<Proto>,
}

impl AllowEntry {
    /// Whether the entry limits ports or protocol, so that it allows flows only.
    fn is_limited(&self) -> bool {
        self.ports.is_some()
    }

    /// Whether the entry covers `ip` and, for TCP and UDP (`flow`), the protocol and port;
    /// traffic with no port only through an entry that limits neither.
    fn covers(&self, ip: IpAddr, flow: Option<(Proto, u16)>) -> bool {
        self.prefix.contains(ip)
            && match flow {
                None => !self.is_limited(),
                Some((proto, port)) => {
                    self.ports.as_ref().is_none_or(|p| p.allows(port, true))
                        && self.proto.is_none_or(|p| p == proto)
                }
            }
    }
}

impl AllowEntry {
    /// The entry as a rule of the shared grammar (0013 §10), for every identity.
    fn rule(&self) -> Rule {
        Rule {
            from: Source::default_source(),
            to: Dest::Net(self.prefix),
            ports: self.ports.clone(),
            proto: self.proto,
            domains: Vec::new(),
            resolvers: Vec::new(),
            discovery: None,
            discover: false,
        }
    }
}

impl From<Prefix> for AllowEntry {
    fn from(prefix: Prefix) -> AllowEntry {
        AllowEntry {
            prefix,
            ports: None,
            proto: None,
        }
    }
}

impl FromStr for AllowEntry {
    type Err = String;

    fn from_str(s: &str) -> Result<AllowEntry, String> {
        let invalid = |why: &str| format!("invalid allow entry {s:?}: {why}");
        // A whole IPv6 address or prefix has colons of its own: it is a prefix before it is
        // an entry with ports.
        let whole = Prefix::parse(s);
        if let Ok(prefix) = whole {
            return Ok(prefix.into());
        }
        let Some((prefix, limit)) = s.rsplit_once(':') else {
            return Err(invalid(&whole.expect_err("it did not parse")));
        };
        let prefix = Prefix::parse(prefix).map_err(|why| invalid(&why))?;
        let (ports, proto) = match limit.split_once('/') {
            Some((ports, proto)) => (ports, Some(proto)),
            None => (limit, None),
        };
        let ports = Ports::parse(ports).ok_or_else(|| {
            invalid("expected ports and ranges from 1 to 65535, such as 22,8000-8099")
        })?;
        let proto = match proto {
            None => None,
            Some("tcp") => Some(Proto::Tcp),
            Some("udp") => Some(Proto::Udp),
            Some(_) => return Err(invalid("the protocol must be tcp or udp")),
        };
        Ok(AllowEntry {
            prefix,
            ports: Some(ports),
            proto,
        })
    }
}

impl fmt::Display for AllowEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.prefix)?;
        if let Some(ports) = &self.ports {
            write!(f, ":{ports}")?;
            if let Some(proto) = self.proto {
                write!(f, "/{proto}")?;
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for AllowEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<AllowEntry, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A `deny` list of a VPN entry: the shared rules, but by address. A host name (mappings only)
/// would never match a packet, so it fails the load instead.
fn address_rules<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Rule>, D::Error> {
    let rules = Vec::<Rule>::deserialize(d)?;
    by_address(&rules).map_err(serde::de::Error::custom)?;
    Ok(rules)
}

/// `Err` names the first rule of `rules` whose destination is a host name.
fn by_address(rules: &[Rule]) -> Result<(), String> {
    match rules.iter().find(|r| r.to.is_host()) {
        Some(r) => Err(format!(
            "invalid rule {:?}: host names are for mappings; a VPN rule is by address",
            r.to.to_string()
        )),
        None => Ok(()),
    }
}

/// `discovery: true` is for a `reach` rule alone (0013 §16.2).
fn reach_only_discovery(rules: &[Rule], place: &str) -> Result<(), String> {
    match rules.iter().find(|r| r.discover) {
        Some(r) => Err(format!(
            "invalid rule {:?}: discovery true is for a reach rule, not {place}",
            r.to.to_string()
        )),
        None => Ok(()),
    }
}

/// `domains`, `resolvers` and `discovery` are for an `offer` rule alone (0013 §15.1, §16.2).
fn offer_only_names(rules: &[Rule], place: &str) -> Result<(), String> {
    match rules
        .iter()
        .find(|r| !r.domains.is_empty() || !r.resolvers.is_empty() || r.discovery.is_some())
    {
        Some(r) => Err(format!(
            "invalid rule {:?}: domains, resolvers and discovery are for an offer rule, not {place}",
            r.to.to_string()
        )),
        None => Ok(()),
    }
}

/// An identity's `vpn` entry in the identities file (0007 §7, 0006 §8): the prefixes it may
/// reach, each optionally limited to ports and a protocol. Absent, or with an empty `allow`, the identity has no VPN.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawPolicy")]
pub struct VpnPolicy {
    pub allow: Vec<AllowEntry>,
    /// The networks this identity may offer to the server (0013 §3); empty: none.
    pub offer: Vec<Rule>,
    /// The offered networks this identity may reach as a consumer (0013 §6).
    pub reach: Vec<Rule>,
    /// Rules that win over every allow-type entry, in both directions (0013 §10).
    pub deny: Vec<Rule>,
    /// A static IPv4 address from the server's pool (§3); `None`: derived from the name.
    pub address4: Option<Ipv4Addr>,
    /// A static IPv6 address from the server's pool (§3); `None`: derived from the name.
    pub address6: Option<Ipv6Addr>,
    /// Resolvers granted to the client, in place of the server's `--vpn-dns`; each must be
    /// inside `allow`.
    pub dns: Vec<IpAddr>,
    /// The identity may use the L3 mode (0019 §8), when the server and the client opt in too;
    /// absent means stream mode only.
    pub l3: bool,
    /// IP protocol numbers an L3 session carries beyond TCP, UDP, ICMP and ICMPv6 (0019 §6.3);
    /// written as numbers or as `gre`, `esp`, `ah`, `sctp`.
    pub protocols: Vec<u8>,
    /// A packet and byte rate per L3 session (0019 §6.6); `None`: no limit.
    pub rate: Option<l3::Rate>,
    /// Who may start a flow toward this identity's L3 session from the network behind the
    /// server (0019 §6.5 as built): entries of the `allow` grammar whose prefix is the
    /// flow's source and whose ports and protocol are this identity's. Empty: nobody.
    pub inbound: Vec<AllowEntry>,
}

/// An identity's `vpn` entry as written: `allow` may be absent when the entry offers or
/// reaches (0013 §3), but an entry with none of the three is not a VPN entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    allow: Option<Vec<AllowEntry>>,
    offer: Option<Vec<Rule>>,
    reach: Option<Vec<Rule>>,
    #[serde(default, deserialize_with = "address_rules")]
    deny: Vec<Rule>,
    #[serde(default)]
    address4: Option<Ipv4Addr>,
    #[serde(default)]
    address6: Option<Ipv6Addr>,
    #[serde(default)]
    dns: Vec<IpAddr>,
    #[serde(default)]
    l3: bool,
    #[serde(default, deserialize_with = "protocol_numbers")]
    protocols: Vec<u8>,
    #[serde(default)]
    rate: Option<l3::Rate>,
    #[serde(default)]
    inbound: Vec<AllowEntry>,
}

/// The names `vpn.protocols` takes beside numbers, with their IP protocol numbers.
const PROTOCOL_NAMES: &[(&str, u8)] = &[("gre", 47), ("esp", 50), ("ah", 51), ("sctp", 132)];

/// `vpn.protocols` (0019 §6.3): a list of IP protocol numbers, or names from
/// [`PROTOCOL_NAMES`].
fn protocol_numbers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    use serde::de::{Error, SeqAccess, Visitor};

    struct One(u8);

    impl<'de> Deserialize<'de> for One {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<One, D::Error> {
            struct Number;

            impl Visitor<'_> for Number {
                type Value = One;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a protocol number from 0 to 255, or gre, esp, ah or sctp")
                }

                fn visit_u64<E: Error>(self, n: u64) -> Result<One, E> {
                    u8::try_from(n)
                        .map(One)
                        .map_err(|_| E::custom(format!("invalid protocol {n}: want 0 to 255")))
                }

                fn visit_i64<E: Error>(self, n: i64) -> Result<One, E> {
                    u8::try_from(n)
                        .map(One)
                        .map_err(|_| E::custom(format!("invalid protocol {n}: want 0 to 255")))
                }

                fn visit_str<E: Error>(self, name: &str) -> Result<One, E> {
                    PROTOCOL_NAMES
                        .iter()
                        .find(|(known, _)| *known == name)
                        .map(|(_, n)| One(*n))
                        .ok_or_else(|| {
                            E::custom(format!(
                                "unknown protocol {name:?}: want a number, or gre, esp, ah or sctp"
                            ))
                        })
                }
            }

            d.deserialize_any(Number)
        }
    }

    struct List;

    impl<'de> Visitor<'de> for List {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of protocols")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut numbers = Vec::new();
            while let Some(One(n)) = seq.next_element()? {
                numbers.push(n);
            }
            Ok(numbers)
        }
    }

    d.deserialize_seq(List)
}

impl TryFrom<RawPolicy> for VpnPolicy {
    type Error = String;

    fn try_from(raw: RawPolicy) -> Result<VpnPolicy, String> {
        if raw.allow.is_none() && raw.offer.is_none() && raw.reach.is_none() {
            return Err("missing field `allow`".into());
        }
        let reach = raw.reach.unwrap_or_default();
        by_address(&reach)?;
        offer_only_names(&reach, "reach")?;
        offer_only_names(&raw.deny, "deny")?;
        reach_only_discovery(&raw.deny, "deny")?;
        reach_only_discovery(raw.offer.as_deref().unwrap_or_default(), "offer")?;
        Ok(VpnPolicy {
            allow: raw.allow.unwrap_or_default(),
            offer: raw.offer.unwrap_or_default(),
            reach,
            deny: raw.deny,
            address4: raw.address4,
            address6: raw.address6,
            dns: raw.dns,
            l3: raw.l3,
            protocols: raw.protocols,
            rate: raw.rate,
            inbound: raw.inbound,
        })
    }
}

impl VpnPolicy {
    /// The prefixes of every entry, limited or not: the routes a client may ask for (0007
    /// §3), which carry no ports. The limits are enforced where flows open.
    pub fn prefixes(&self) -> Vec<Prefix> {
        self.allow.iter().map(|e| e.prefix).collect()
    }

    /// The prefixes a client may be granted routes for (0013 §6): its `allow` entries and the
    /// `to` prefixes of its `reach` rules, from the identities file and not from live offers.
    /// A `*` reach names no prefix: no default route is offered.
    pub fn routable_prefixes(&self) -> Vec<Prefix> {
        let reach = self.reach.iter().filter_map(|r| match r.to {
            Dest::Net(net) => Some(net),
            Dest::Any | Dest::Host(_) => None,
        });
        let mut all: Vec<Prefix> = self.prefixes().into_iter().chain(reach).collect();
        all.sort();
        all.dedup();
        all
    }

    /// Whether this identity, `consumer`, may see discovery of `ip` that `offerer` relays
    /// (0013 §16.2): a hub flow to the host with no port would pass
    /// [`decide_reach`](Self::decide_reach) through a `reach` rule that opts in with
    /// `discovery: true`. So the global lists judge the consumer, and its own `deny` and the
    /// rule's `from` the offerer; ports and protocol play no part.
    pub fn sees(&self, consumer: &Consumer<'_>, global: &Lists, offerer: &str, ip: IpAddr) -> bool {
        policy::evaluate_hub_host(
            self.discovery_reach(),
            &self.deny,
            global,
            *consumer,
            offerer,
            ip,
        )
        .is_ok()
    }

    /// Whether this identity, `consumer`, opted in to the discovery `offerer` relays for the
    /// offered network `net` (0013 §16.2): a `reach` rule with `discovery: true` names the
    /// offerer and covers some of the network, no deny covers all of it, and the global allow
    /// list, when there is one, covers some of it for the consumer.
    pub fn discovers(
        &self,
        consumer: &Consumer<'_>,
        global: &Lists,
        offerer: &str,
        net: &Prefix,
    ) -> bool {
        policy::evaluate_hub_net(
            self.discovery_reach(),
            &self.deny,
            global,
            *consumer,
            offerer,
            net,
        )
        .is_ok()
    }

    /// The `reach` rules that opt in to discovery, borrowed.
    fn discovery_reach(&self) -> impl Iterator<Item = &Rule> + Clone {
        self.reach.iter().filter(|r| r.discover)
    }

    /// Whether the identity has a VPN at all: it reaches through the server's egress, or it
    /// reaches other clients' offers.
    pub fn has_vpn(&self) -> bool {
        !self.allow.is_empty() || !self.reach.is_empty()
    }

    /// Whether this policy lets a `proto` flow reach `dst`, port included: [`decide`](Self::decide)
    /// for an identity that no rule's `from` names and without the global lists, so what the
    /// entries and the deny rules for everyone say (0007 §7).
    pub fn allows_flow(&self, dst: SocketAddr, proto: Proto) -> bool {
        let anyone = Consumer::Identity {
            name: "",
            address: None,
        };
        self.decide(&anyone, &Lists::default(), dst, proto).is_ok()
    }

    /// The `allow` entries as rules of the shared grammar, which grant what they list.
    fn grant(&self) -> Vec<Rule> {
        self.allow.iter().map(AllowEntry::rule).collect()
    }

    /// The shared evaluator's answer for a `proto` flow of `consumer` to `dst` (0013 §10):
    /// the internal-address rule, the global and then the identity's `deny`, then `allow`
    /// and the global allow list; the reason of the refusal otherwise.
    pub fn decide(
        &self,
        consumer: &Consumer<'_>,
        global: &Lists,
        dst: SocketAddr,
        proto: Proto,
    ) -> Result<(), Denial> {
        let flow = Flow {
            consumer: *consumer,
            dst,
            proto,
            host: None,
        };
        policy::evaluate(&self.grant(), &self.deny, global, &flow)
    }

    /// The answer for a hub flow (0013 §6) of this client, `consumer`, to `dst`, in an offer
    /// that `owner` owns: its `reach` and `deny` rules, whose `from` names the offerer, and the
    /// `global` lists, whose `from` names the consumer ([`policy::evaluate_hub`]). Admission
    /// and the re-check after every reload use this one function with the same inputs, so the
    /// two cannot disagree.
    pub fn decide_reach(
        &self,
        consumer: &Consumer<'_>,
        global: &Lists,
        owner: &str,
        dst: SocketAddr,
        proto: Proto,
    ) -> Result<(), Denial> {
        policy::evaluate_hub(
            &self.reach,
            &self.deny,
            global,
            *consumer,
            owner,
            dst,
            proto,
        )
    }

    /// Whether the deny lists (the global ones, then this entry's) and the global allow list
    /// leave a resolver at `ip` to the client: what a setup may grant, after its own `allow`.
    pub fn screen_host(&self, consumer: &Consumer<'_>, global: &Lists, ip: IpAddr) -> bool {
        policy::screen_host(&self.deny, global, *consumer, ip).is_ok()
    }

    /// The per-suffix resolvers this client, `consumer`, is granted (0013 §15.3, §15.4), from
    /// the identities file: for each of `offerers` (name and policy) that a `reach` rule names,
    /// the `domains` of its `offer` rules that are bound to `resolvers`, when a hub flow to each
    /// resolver on udp and tcp 53 would pass [`decide_reach`](Self::decide_reach), so the
    /// grant and the flow cannot disagree.
    pub fn split_dns(
        &self,
        consumer: &Consumer<'_>,
        offerers: &[(&str, &VpnPolicy)],
        global: &Lists,
    ) -> Vec<SplitEntry> {
        let mut granted: Vec<SplitEntry> = Vec::new();
        for (offerer, policy) in offerers {
            let reaches = |ip: IpAddr| {
                [Proto::Udp, Proto::Tcp].into_iter().all(|proto| {
                    self.decide_reach(consumer, global, offerer, SocketAddr::new(ip, 53), proto)
                        .is_ok()
                })
            };
            for rule in &policy.offer {
                let resolvers: Vec<IpAddr> = rule
                    .resolvers
                    .iter()
                    .copied()
                    .filter(|ip| reaches(*ip))
                    .collect();
                if resolvers.is_empty() {
                    continue;
                }
                for domain in &rule.domains {
                    // `*.x` claims `x` and everything under it, which is what a suffix is.
                    let domain = domain.strip_prefix("*.").unwrap_or(domain);
                    if !granted.iter().any(|e| e.domain == domain) {
                        granted.push(SplitEntry {
                            domain: domain.to_owned(),
                            resolvers: resolvers.clone(),
                        });
                    }
                }
            }
        }
        granted
    }

    /// Whether an `allow` entry names `ip` exactly, as a prefix of that one address (0019
    /// §6.4): what reaches an address of the server itself in L3 mode.
    pub fn names_exactly(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|e| e.prefix == Prefix::host(ip))
    }

    /// This policy with only the `allow` entries that name `ip` exactly: how an address of
    /// the server itself is decided in L3 mode (0019 §6.4), so a broad entry beside an exact
    /// one does not open its other ports.
    pub fn naming_only(&self, ip: IpAddr) -> VpnPolicy {
        let mut narrowed = self.clone();
        narrowed.allow.retain(|e| e.prefix == Prefix::host(ip));
        narrowed
    }

    /// Whether a flow from `src` in the network behind the server may start toward this
    /// identity's L3 session (0019 §6.5 as built): an `inbound` entry covers `src` and, for
    /// TCP and UDP (`flow`), the port and protocol; only a whole-host entry covers the rest.
    pub fn admits_inbound(&self, src: IpAddr, flow: Option<(Proto, u16)>) -> bool {
        self.inbound.iter().any(|e| e.covers(src, flow))
    }

    /// [`decide`](Self::decide) for traffic with no port, a packet, an echo or a resolver,
    /// to `ip`: only whole-host rules cover it.
    pub fn decide_host(
        &self,
        consumer: &Consumer<'_>,
        global: &Lists,
        ip: IpAddr,
    ) -> Result<(), Denial> {
        policy::evaluate_host(&self.grant(), &self.deny, global, *consumer, ip)
    }

    /// Whether this policy lets traffic that has no port, a packet, an ICMP echo or a
    /// resolver, reach `ip`: only an entry without ports does, so a limited entry never
    /// opens the whole host. A loopback, link-local or
    /// unspecified address is reached only through a prefix that lies wholly within such a
    /// block: `0.0.0.0/0` does not reach cloud metadata (as for mappings, crs-10g.7).
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allow
            .iter()
            .any(|e| !e.is_limited() && e.prefix.reaches(ip))
    }
}

/// The extra data of a flow channel open, `vpn-tcp@D` or `vpn-udp@D` (0007 §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowOpen {
    /// Where the flow goes: an address, never a name.
    #[serde(rename = "Dst")]
    pub dst: SocketAddr,
    /// The client's end, for logs only: the server never routes by it.
    #[serde(rename = "Src", default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// Who the flow is for when the server routes it between clients (0013 §6): the
    /// consumer's identity. Absent on a flow the client opens towards the server.
    #[serde(rename = "Via", default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// The extra data of a flow channel open that names its destination (0013 §15.2): the owner
/// resolves `name` itself. A version 1 peer, which wants a `Dst`, refuses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameFlowOpen {
    #[serde(rename = "DstName")]
    pub name: String,
    #[serde(rename = "DstPort")]
    pub port: u16,
    /// As [`FlowOpen::src`].
    #[serde(rename = "Src", default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// As [`FlowOpen::via`].
    #[serde(rename = "Via", default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

/// The `vpn-setup@D` request payload (0007 §2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupRequest {
    /// The prefixes the client would like to reach; empty asks for all the policy allows.
    #[serde(rename = "Routes", default)]
    pub routes: Vec<Prefix>,
    /// The client's packet-device MTU; `0` for none.
    #[serde(rename = "Mtu", default)]
    pub mtu: usize,
    /// The mode asked for (0019 §8); `None` is stream mode and is not sent, so a peer that
    /// does not know the field sees the request it always did.
    #[serde(rename = "Mode", default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<l3::Mode>,
}

/// The `vpn-setup@D` success reply (0007 §2.1): what the server grants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupReply {
    #[serde(rename = "Address4", default, skip_serializing_if = "Option::is_none")]
    pub address4: Option<Prefix>,
    #[serde(rename = "Address6", default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<Prefix>,
    #[serde(rename = "Routes", default)]
    pub routes: Vec<Prefix>,
    /// The packet channel's MTU.
    #[serde(rename = "Mtu")]
    pub mtu: usize,
    #[serde(rename = "Dns", default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<IpAddr>,
    /// Per-suffix resolvers for offered names (0013 §15.3); a version 1 peer ignores it.
    #[serde(rename = "Split", default, skip_serializing_if = "Vec::is_empty")]
    pub split: Vec<SplitEntry>,
    /// The mode the server grants (0019 §8): present only in answer to a request that named
    /// a mode.
    #[serde(rename = "Mode", default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<l3::Mode>,
}

/// One suffix of [`SetupReply::split`]: names at or under `domain` go to `resolvers`, which
/// the client reaches through the VPN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitEntry {
    #[serde(rename = "Domain")]
    pub domain: String,
    #[serde(rename = "Resolvers")]
    pub resolvers: Vec<IpAddr>,
}

/// One packet as a frame of the packet channel: `uint32` big-endian length, then the packet.
pub fn encode_frame(packet: &[u8], out: &mut Vec<u8>) {
    let len = u32::try_from(packet.len()).expect("a packet is at most an MTU");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(packet);
}

/// A frame length outside `20..=MTU` (0007 §2.2): a bug in the peer, so the channel closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError {
    pub len: u64,
    pub mtu: usize,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "vpn packet frame length {} is outside {MIN_PACKET}..={}",
            self.len, self.mtu
        )
    }
}

impl std::error::Error for FrameError {}

/// Splits the packet channel's byte stream into packets: a frame may span reads, and one
/// read may hold several.
#[derive(Debug)]
pub struct FrameReader {
    buf: Vec<u8>,
    /// Where the unread bytes of `buf` start: packets are taken by moving it, and the
    /// consumed front is dropped only when more bytes arrive.
    start: usize,
    mtu: usize,
}

impl FrameReader {
    /// A reader that accepts packets of up to `mtu` bytes.
    pub fn new(mtu: usize) -> FrameReader {
        FrameReader {
            buf: Vec::new(),
            start: 0,
            mtu,
        }
    }

    /// Bytes read from the channel.
    pub fn push(&mut self, data: &[u8]) {
        self.buf.drain(..self.start);
        self.start = 0;
        self.buf.extend_from_slice(data);
    }

    /// The next whole packet, `None` until one has arrived, or the framing error.
    pub fn next_packet(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let unread = &self.buf[self.start..];
        let Some(head) = unread.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(*head);
        let n = usize::try_from(len).unwrap_or(usize::MAX);
        if !(MIN_PACKET..=self.mtu).contains(&n) {
            return Err(FrameError {
                len: len.into(),
                mtu: self.mtu,
            });
        }
        let Some(packet) = unread.get(4..4 + n) else {
            return Ok(None);
        };
        let packet = packet.to_vec();
        self.start += 4 + n;
        Ok(Some(packet))
    }
}

/// One datagram as a frame of a `vpn-udp@D` channel (0007 §2.3): `uint16` big-endian
/// length, then the payload.
pub fn encode_datagram(payload: &[u8], out: &mut Vec<u8>) {
    let len = u16::try_from(payload.len()).expect("a UDP datagram is at most 65535 bytes");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
}

/// What a `vpn-udp@D` channel's byte stream holds next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Datagram {
    /// A whole datagram of at most the reader's maximum size.
    Data(Vec<u8>),
    /// A datagram of this many bytes, over the maximum: dropped, its bytes skipped as they
    /// arrive.
    Oversized(usize),
}

/// Splits a `vpn-udp@D` channel's byte stream into datagrams: a frame may span reads, and
/// one read may hold several.
#[derive(Debug)]
pub struct DatagramReader {
    buf: Vec<u8>,
    /// Where the unread bytes of `buf` start.
    start: usize,
    max: usize,
    /// Bytes of an oversized datagram still to come, dropped as they arrive.
    skip: usize,
}

impl DatagramReader {
    /// A reader that passes datagrams of up to `max` bytes (`CHISEL_UDP_MAX_SIZE`).
    pub fn new(max: usize) -> DatagramReader {
        DatagramReader {
            buf: Vec::new(),
            start: 0,
            max,
            skip: 0,
        }
    }

    /// Bytes read from the channel.
    pub fn push(&mut self, data: &[u8]) {
        let skipped = self.skip.min(data.len());
        self.skip -= skipped;
        self.buf.drain(..self.start);
        self.start = 0;
        self.buf.extend_from_slice(&data[skipped..]);
    }

    /// The next datagram, or `None` until one has arrived.
    pub fn next_datagram(&mut self) -> Option<Datagram> {
        let unread = &self.buf[self.start..];
        let n = usize::from(u16::from_be_bytes(*unread.first_chunk::<2>()?));
        if n > self.max {
            // Drop what has arrived of it, and the rest as it comes.
            let here = (unread.len() - 2).min(n);
            self.start += 2 + here;
            self.skip = n - here;
            return Some(Datagram::Oversized(n));
        }
        let payload = unread.get(2..2 + n)?.to_vec();
        self.start += 2 + n;
        Some(Datagram::Data(payload))
    }
}

/// What the server needs from an IP packet's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub dst: IpAddr,
    /// ICMP (IPv4) or ICMPv6: the only protocol the packet channel carries in v1 (§2.2).
    pub icmp: bool,
}

/// The header of `packet`, an IPv4 or IPv6 packet; `None` when it is neither, or too short.
pub fn inspect(packet: &[u8]) -> Option<PacketInfo> {
    const ICMP: u8 = 1;
    const ICMPV6: u8 = 58;
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(PacketInfo {
                dst: IpAddr::from(dst),
                icmp: packet[9] == ICMP,
            })
        }
        6 if packet.len() >= 40 => {
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(PacketInfo {
                dst: IpAddr::from(dst),
                icmp: packet[6] == ICMPV6,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mappings::Proto;
    use crate::policy::{Consumer, Lists};
    use std::net::Ipv6Addr;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn ps(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|s| p(s)).collect()
    }

    fn entries(list: &[&str]) -> Vec<AllowEntry> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    /// 0013 §2: `vpn-offer`, version 1, with wire names of its own.
    #[test]
    fn the_vpn_offer_capability_is_version_1_with_wire_names() {
        assert_eq!(OFFER_CAPABILITY.name, "vpn-offer");
        assert_eq!(OFFER_CAPABILITY.versions, &[1]);
        const { assert!(OFFER_CAPABILITY.wire_names) };
        assert_eq!(
            wire_name(OFFER, "jlcodesource.github.io"),
            "vpn-offer@jlcodesource.github.io"
        );
    }

    fn policy_json(value: serde_json::Value) -> Result<VpnPolicy, String> {
        serde_json::from_value(value).map_err(|e| e.to_string())
    }

    /// 0013 §3: `offer`, `reach` and `deny` are rule objects, and a policy that offers or
    /// reaches needs no `allow`.
    #[test]
    fn a_policy_reads_offer_reach_and_deny_rules() {
        let policy = policy_json(serde_json::json!({
            "offer": [
                {"to": "192.168.1.0/24", "ports": "22,443", "proto": "tcp"},
                {"to": "10.9.0.0/16"}
            ],
            "reach": [{"from": "home-*", "to": "192.168.50.0/24"}],
            "deny": [{"to": "192.168.1.1/32"}]
        }))
        .unwrap();
        assert!(policy.allow.is_empty());
        let rules = |list: &[Rule]| list.iter().map(|r| r.to_string()).collect::<Vec<_>>();
        assert_eq!(
            rules(&policy.offer),
            ["192.168.1.0/24:22,443/tcp", "10.9.0.0/16"]
        );
        assert_eq!(rules(&policy.reach), ["home-* -> 192.168.50.0/24"]);
        assert_eq!(rules(&policy.deny), ["192.168.1.1/32"]);
        let both = policy_json(serde_json::json!({"allow": ["10.0.0.0/8"], "offer": []})).unwrap();
        assert_eq!(both.allow.len(), 1);
    }

    /// An entry with none of `allow`, `offer` and `reach` keeps failing the load, and unknown
    /// fields and invalid rules fail it too (0006 §2).
    #[test]
    fn a_policy_needs_allow_offer_or_reach_and_valid_rules() {
        let err = policy_json(serde_json::json!({})).unwrap_err();
        assert!(err.contains("missing field `allow`"), "{err}");
        let err = policy_json(serde_json::json!({"deny": [{"to": "10.0.0.0/8"}]})).unwrap_err();
        assert!(err.contains("missing field `allow`"), "{err}");
        for bad in [
            serde_json::json!({"offer": [{"to": "10.0.0.1/8"}]}),
            serde_json::json!({"offer": [{"to": "10.0.0.0/8", "nope": 1}]}),
            serde_json::json!({"offer": [], "extra": 1}),
        ] {
            assert!(policy_json(bad.clone()).is_err(), "{bad}");
        }
    }

    /// 0013 §15.1: `domains` and `resolvers` belong to an `offer` rule alone; on `reach` or
    /// `deny` they fail the load, and on `offer` they load.
    #[test]
    fn domains_and_resolvers_load_only_on_an_offer_rule() {
        let named = |field: &str| {
            serde_json::json!([{"to": "192.168.1.0/24", field: if field == "domains" {
                serde_json::json!(["home.lan"])
            } else {
                serde_json::json!(["192.168.1.1"])
            }}])
        };
        for field in ["domains", "resolvers"] {
            let offer = policy_json(serde_json::json!({"offer": named(field)}));
            assert!(offer.is_ok(), "{field} on offer: {offer:?}");
            for place in ["reach", "deny"] {
                let mut policy = serde_json::json!({"allow": ["10.0.0.0/8"]});
                policy[place] = named(field);
                let err = policy_json(policy).unwrap_err();
                assert!(
                    err.contains(field) && err.contains("offer"),
                    "{place}: {err}"
                );
            }
        }
    }

    /// 0013 §16.2: `discovery` belongs to an `offer` rule alone.
    #[test]
    fn discovery_loads_only_on_an_offer_rule() {
        let rule = serde_json::json!([{"to": "192.168.1.0/24", "discovery": ["mdns"]}]);
        assert!(policy_json(serde_json::json!({"offer": rule.clone()})).is_ok());
        for place in ["reach", "deny"] {
            let mut policy = serde_json::json!({"allow": ["10.0.0.0/8"]});
            policy[place] = rule.clone();
            let err = policy_json(policy).unwrap_err();
            assert!(
                err.contains("discovery") && err.contains("offer"),
                "{place}: {err}"
            );
        }
    }

    fn reach_policy(rule: serde_json::Value, deny: serde_json::Value) -> VpnPolicy {
        policy_json(serde_json::json!({"reach": [rule], "deny": deny})).unwrap()
    }

    /// 0013 §16.2: a `reach` rule opts in to discovery with `"discovery": true`; on any other
    /// rule that value is refused, and a list of kinds stays an `offer` rule's.
    #[test]
    fn discovery_true_opts_a_reach_rule_in_and_only_a_reach_rule() {
        let on = reach_policy(
            serde_json::json!({"from": "lab", "to": "192.168.1.0/24", "discovery": true}),
            serde_json::json!([]),
        );
        assert!(on.reach[0].discover);
        let off = reach_policy(
            serde_json::json!({"to": "192.168.1.0/24", "discovery": false}),
            serde_json::json!([]),
        );
        assert!(!off.reach[0].discover);
        let kinds = policy_json(
            serde_json::json!({"reach": [{"to": "192.168.1.0/24", "discovery": ["mdns"]}]}),
        );
        assert!(kinds.unwrap_err().contains("discovery"));
        for place in ["offer", "deny"] {
            let mut policy = serde_json::json!({"allow": ["10.0.0.0/8"]});
            policy[place] = serde_json::json!([{"to": "192.168.1.0/24", "discovery": true}]);
            let err = policy_json(policy).unwrap_err();
            assert!(
                err.contains("discovery") && err.contains("reach"),
                "{place}: {err}"
            );
        }
    }

    #[test]
    fn a_consumer_sees_a_hosts_discovery_only_through_an_opted_in_reach_rule() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let opted = reach_policy(
            serde_json::json!({"from": "lab-*", "to": "192.168.1.0/24", "discovery": true}),
            serde_json::json!([{"to": "192.168.1.66/32"}]),
        );
        assert!(opted.sees(&alice(), &Lists::default(), "lab-1", ip("192.168.1.9")));
        assert!(
            !opted.sees(&alice(), &Lists::default(), "home", ip("192.168.1.9")),
            "another offerer"
        );
        assert!(
            !opted.sees(&alice(), &Lists::default(), "lab-1", ip("192.168.2.9")),
            "outside the rule"
        );
        assert!(
            !opted.sees(&alice(), &Lists::default(), "lab-1", ip("192.168.1.66")),
            "denied"
        );
        let plain = reach_policy(
            serde_json::json!({"to": "192.168.1.0/24"}),
            serde_json::json!([]),
        );
        assert!(
            !plain.sees(&alice(), &Lists::default(), "lab-1", ip("192.168.1.9")),
            "no opt-in, no discovery"
        );
        let ported = reach_policy(
            serde_json::json!({"to": "192.168.1.0/24", "ports": "22", "discovery": true}),
            serde_json::json!([]),
        );
        assert!(
            !ported.sees(&alice(), &Lists::default(), "lab-1", ip("192.168.1.9")),
            "a rule with ports covers no host"
        );
    }

    #[test]
    fn a_consumer_discovers_an_offer_its_opted_in_rule_overlaps() {
        let net = |s: &str| Prefix::parse(s).unwrap();
        let p = reach_policy(
            serde_json::json!({"from": "lab", "to": "192.168.1.0/25", "discovery": true}),
            serde_json::json!([]),
        );
        assert!(
            p.discovers(&alice(), &Lists::default(), "lab", &net("192.168.1.0/24")),
            "the rule covers part of it"
        );
        assert!(!p.discovers(&alice(), &Lists::default(), "lab", &net("10.0.0.0/8")));
        assert!(!p.discovers(&alice(), &Lists::default(), "home", &net("192.168.1.0/24")));
        let plain = reach_policy(
            serde_json::json!({"from": "lab", "to": "192.168.1.0/24"}),
            serde_json::json!([]),
        );
        assert!(!plain.discovers(&alice(), &Lists::default(), "lab", &net("192.168.1.0/24")));
    }

    fn discovering() -> VpnPolicy {
        reach_policy(
            serde_json::json!({"from": "lab", "to": "192.168.1.0/24", "discovery": true}),
            serde_json::json!([]),
        )
    }

    /// Crs-evv1, 0013 §16.2 and §10: the global deny hides a host from discovery as it refuses a
    /// hub flow to it (B-560), its `from` matched against the consumer; one that names only
    /// the offerer, or that limits ports, hides nothing.
    #[test]
    fn a_global_deny_hides_a_host_from_the_consumer_it_names() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let p = discovering();
        let host = ip("192.168.1.66");
        let denied = lists(r#"{"deny": [{"from": "alice", "to": "192.168.1.66/32"}]}"#);
        assert!(!p.sees(&alice(), &denied, "lab", host), "global deny");
        assert!(
            p.sees(&alice(), &denied, "lab", ip("192.168.1.9")),
            "another host"
        );
        let owner = lists(r#"{"deny": [{"from": "lab", "to": "192.168.1.0/24"}]}"#);
        assert!(
            p.sees(&alice(), &owner, "lab", host),
            "names only the offerer"
        );
        let ported = lists(r#"{"deny": [{"to": "192.168.1.66/32", "ports": "22"}]}"#);
        assert!(
            p.sees(&alice(), &ported, "lab", host),
            "a ported deny hides no host"
        );
    }

    /// Crs-evv1: a global allow list, when there is one, must cover the host for the consumer.
    #[test]
    fn a_global_allow_list_bounds_the_hosts_a_consumer_sees() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let p = discovering();
        let allow = lists(r#"{"allow": [{"from": "alice", "to": "192.168.1.0/25"}]}"#);
        assert!(p.sees(&alice(), &allow, "lab", ip("192.168.1.9")));
        assert!(
            !p.sees(&alice(), &allow, "lab", ip("192.168.1.200")),
            "outside"
        );
        let others = lists(r#"{"allow": [{"from": "bob", "to": "192.168.1.0/24"}]}"#);
        assert!(
            !p.sees(&alice(), &others, "lab", ip("192.168.1.9")),
            "not alice's"
        );
    }

    /// Crs-evv1 (the `discovers` half): the global lists bound which offers a consumer is
    /// discovering. A global deny of the consumer that covers the whole offer, or a global allow
    /// list that covers none of it, stops discovery there; a deny of part of it leaves the rest.
    #[test]
    fn the_global_lists_bound_the_offers_a_consumer_discovers() {
        let net = |s: &str| Prefix::parse(s).unwrap();
        let p = discovering();
        let offer = net("192.168.1.0/24");
        let all = lists(r#"{"deny": [{"from": "alice", "to": "192.168.0.0/16"}]}"#);
        assert!(!p.discovers(&alice(), &all, "lab", &offer), "denied whole");
        let any = lists(r#"{"deny": [{"from": "alice", "to": "*"}]}"#);
        assert!(!p.discovers(&alice(), &any, "lab", &offer), "denied by *");
        let part = lists(r#"{"deny": [{"from": "alice", "to": "192.168.1.66/32"}]}"#);
        assert!(
            p.discovers(&alice(), &part, "lab", &offer),
            "denied in part"
        );
        let owner = lists(r#"{"deny": [{"from": "lab", "to": "*"}]}"#);
        assert!(
            p.discovers(&alice(), &owner, "lab", &offer),
            "names only the offerer"
        );
        let ported = lists(r#"{"deny": [{"from": "alice", "to": "*", "ports": "22"}]}"#);
        assert!(
            p.discovers(&alice(), &ported, "lab", &offer),
            "a ported deny"
        );
        let elsewhere = lists(r#"{"allow": [{"from": "alice", "to": "10.0.0.0/8"}]}"#);
        assert!(
            !p.discovers(&alice(), &elsewhere, "lab", &offer),
            "allow misses it"
        );
        let inside = lists(r#"{"allow": [{"from": "alice", "to": "192.168.1.0/28"}]}"#);
        assert!(
            p.discovers(&alice(), &inside, "lab", &offer),
            "allow covers some"
        );
    }

    /// PR 485 review: discovery of an offer is portless, as of a host. A rule that limits ports
    /// covers no host, so it opens no discovery: not as a `reach` rule that opts in, and not
    /// as the global allow list. An answer that carries no address (a PTR alone) is judged by
    /// the offer only, so a port-limited rule must not open it.
    #[test]
    fn a_rule_that_limits_ports_opens_no_discovery_of_an_offer() {
        let net = Prefix::parse("192.168.1.0/24").unwrap();
        let one_port =
            lists(r#"{"allow": [{"from": "alice", "to": "192.168.1.0/24", "ports": "631"}]}"#);
        assert!(
            !discovering().discovers(&alice(), &one_port, "lab", &net),
            "global allow"
        );
        let ported = reach_policy(
            serde_json::json!({"from": "lab", "to": "192.168.1.0/24", "ports": "631", "discovery": true}),
            serde_json::json!([]),
        );
        assert!(
            !ported.discovers(&alice(), &Lists::default(), "lab", &net),
            "reach"
        );
    }

    /// PR 485 review (the open question, answered yes): the identity's own `deny`, whose `from`
    /// names the offerer, bounds discovery of an offer as it refuses a flow there. One with no
    /// ports that covers the offer stops it; the same deny limited to a port does not.
    #[test]
    fn the_entrys_own_deny_bounds_discovery_of_an_offer() {
        let net = Prefix::parse("192.168.1.0/24").unwrap();
        let rule = serde_json::json!({"from": "lab", "to": "192.168.1.0/24", "discovery": true});
        let whole = reach_policy(rule.clone(), serde_json::json!([{"to": "192.168.1.0/24"}]));
        assert!(!whole.discovers(&alice(), &Lists::default(), "lab", &net));
        let ported = reach_policy(
            rule,
            serde_json::json!([{"to": "192.168.1.0/24", "ports": "22"}]),
        );
        assert!(ported.discovers(&alice(), &Lists::default(), "lab", &net));
    }

    /// 0007 §2: `vpn`, version 1, with wire names of its own.
    #[test]
    fn the_vpn_capability_is_version_1_with_wire_names() {
        assert_eq!(CAPABILITY.name, "vpn");
        assert_eq!(CAPABILITY.versions, &[1]);
        const { assert!(CAPABILITY.wire_names) };
        assert_eq!(
            wire_name(SETUP, "jlcodesource.github.io"),
            "vpn-setup@jlcodesource.github.io"
        );
        assert_eq!(wire_name(PACKETS, "example.org"), "vpn-packets@example.org");
    }

    #[test]
    fn lists_for_log_lines() {
        assert_eq!(list::<Prefix>(&[]), "none");
        assert_eq!(list(&[p("10.0.0.0/8")]), "10.0.0.0/8");
        assert_eq!(
            list(&[p("10.0.0.0/8"), p("fd00::/8")]),
            "10.0.0.0/8, fd00::/8"
        );
    }

    /// 0007 §3: routes are the requested ones intersected with policy, or the policy's when
    /// none were requested.
    #[test]
    fn routes_are_the_request_narrowed_to_policy() {
        let allow = ps(&["10.0.0.0/8", "192.168.1.0/24", "fd00::/8"]);
        assert_eq!(
            grant(&[], &allow),
            ps(&["10.0.0.0/8", "192.168.1.0/24", "fd00::/8"])
        );
        assert_eq!(
            grant(
                &ps(&["10.1.0.0/16", "192.168.0.0/16", "172.16.0.0/12"]),
                &allow
            ),
            ps(&["10.1.0.0/16", "192.168.1.0/24"]),
            "a narrower request is kept, a wider one is narrowed, an unrelated one is dropped"
        );
        assert_eq!(
            grant(&ps(&["0.0.0.0/0", "::/0"]), &allow),
            ps(&["10.0.0.0/8", "192.168.1.0/24", "fd00::/8"]),
            "full tunnel becomes what policy allows"
        );
        assert_eq!(
            grant(&ps(&["10.0.0.0/8", "10.0.0.0/8"]), &allow),
            ps(&["10.0.0.0/8"])
        );
        assert_eq!(grant(&ps(&["172.16.0.0/12"]), &allow), vec![]);
        assert_eq!(grant(&[], &[]), vec![]);
    }

    #[test]
    fn a_policy_allows_the_addresses_of_its_prefixes() {
        let policy = VpnPolicy {
            allow: entries(&["10.0.0.0/8", "fd00::/8"]),
            ..VpnPolicy::default()
        };
        assert!(policy.allows("10.9.8.7".parse().unwrap()));
        assert!(policy.allows("fd00::5".parse().unwrap()));
        assert!(!policy.allows("8.8.8.8".parse().unwrap()));
        assert!(!VpnPolicy::default().allows("10.0.0.1".parse().unwrap()));
    }

    /// Loopback, link-local (cloud metadata at 169.254.169.254) and unspecified addresses
    /// are reached only through a prefix that lies wholly within them: `0.0.0.0/0` or
    /// `::/0` does not name them (as for mappings, crs-10g.7).
    #[test]
    fn internal_addresses_need_a_prefix_that_names_them() {
        let internal = [
            "127.0.0.1",
            "127.9.9.9",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        let everything = VpnPolicy {
            allow: entries(&["0.0.0.0/0", "::/0"]),
            ..VpnPolicy::default()
        };
        for ip in internal {
            assert!(!everything.allows(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "10.0.0.1",
            "2001:db8::1",
            "169.255.0.1",
            "126.0.0.1",
        ] {
            assert!(everything.allows(ip.parse().unwrap()), "{ip}");
        }
        let wide = VpnPolicy {
            allow: entries(&["0.0.0.0/1", "169.254.0.0/15", "fe80::/9"]),
            ..VpnPolicy::default()
        };
        for ip in ["127.0.0.1", "169.254.169.254", "fe80::1"] {
            assert!(!wide.allows(ip.parse().unwrap()), "{ip}");
        }
        let named = VpnPolicy {
            allow: entries(&[
                "127.0.0.0/8",
                "169.254.169.254/32",
                "0.0.0.0/32",
                "::1/128",
                "::/128",
                "fe80::/10",
                "::ffff:127.0.0.0/104",
                "::ffff:169.254.0.0/112",
            ]),
            ..VpnPolicy::default()
        };
        for ip in internal {
            assert!(named.allows(ip.parse().unwrap()), "{ip}");
        }
        assert!(!named.allows("169.254.0.1".parse().unwrap()));
    }

    fn policy_of(allow: &[&str]) -> VpnPolicy {
        serde_json::from_value(serde_json::json!({ "allow": allow })).unwrap()
    }

    fn flow_ok(policy: &VpnPolicy, dst: &str, proto: Proto) -> bool {
        policy.allows_flow(dst.parse().unwrap(), proto)
    }

    /// 0007 §7: an entry may name ports and a protocol after its prefix; without them it
    /// allows every port of both.
    #[test]
    fn an_entry_may_limit_ports_and_protocol() {
        let policy = policy_of(&[
            "10.1.2.3/32:443/tcp",
            "10.2.0.0/16:22,8000-8099",
            "fd00::5/128:53/udp",
            "10.3.0.0/16",
        ]);
        assert!(flow_ok(&policy, "10.1.2.3:443", Proto::Tcp));
        assert!(!flow_ok(&policy, "10.1.2.3:443", Proto::Udp), "protocol");
        assert!(!flow_ok(&policy, "10.1.2.3:80", Proto::Tcp), "port");
        assert!(!flow_ok(&policy, "10.1.2.4:443", Proto::Tcp), "address");
        for proto in [Proto::Tcp, Proto::Udp] {
            assert!(flow_ok(&policy, "10.2.9.9:22", proto));
            assert!(flow_ok(&policy, "10.2.9.9:8050", proto));
            assert!(!flow_ok(&policy, "10.2.9.9:8100", proto));
            assert!(flow_ok(&policy, "10.3.0.1:1", proto), "no limit");
            assert!(flow_ok(&policy, "10.3.0.1:65535", proto), "no limit");
        }
        assert!(flow_ok(&policy, "[fd00::5]:53", Proto::Udp));
        assert!(!flow_ok(&policy, "[fd00::5]:53", Proto::Tcp));
    }

    /// Review crs-wwxa.8: an IPv4 host written as a v4-mapped IPv6 address is still that IPv4
    /// host, so an IPv6 entry must not open IPv4 to a flow that spells it that way.
    #[test]
    fn an_ipv6_entry_does_not_open_ipv4_through_the_mapped_form() {
        let policy = policy_of(&["10.0.0.0/8", "::/0"]);
        assert!(flow_ok(&policy, "10.1.2.3:443", Proto::Tcp));
        assert!(flow_ok(&policy, "[2001:db8::1]:443", Proto::Tcp));
        for dst in [
            "[::ffff:8.8.8.8]:443",
            "[::ffff:10.1.2.3]:443",
            "[::ffff:127.0.0.1]:80",
            "[64:ff9b::a9fe:a9fe]:80",
        ] {
            assert!(!flow_ok(&policy, dst, Proto::Tcp), "{dst}");
            assert!(!flow_ok(&policy, dst, Proto::Udp), "{dst}");
        }
        let mapped = policy_of(&["::ffff:10.0.0.0/104"]);
        assert!(flow_ok(&mapped, "[::ffff:10.1.2.3]:443", Proto::Tcp));
    }

    /// The packet channel, ICMP and resolvers have no port: only an entry without a limit
    /// lets them through, so a port-limited entry never opens a whole host.
    #[test]
    fn a_limited_entry_does_not_allow_portless_traffic() {
        let policy = policy_of(&["10.1.2.3/32:443/tcp", "10.3.0.0/16"]);
        assert!(!policy.allows("10.1.2.3".parse().unwrap()));
        assert!(policy.allows("10.3.0.9".parse().unwrap()));
    }

    /// Route grants stay prefix-only: a limited entry still routes its prefix, and the
    /// limit is enforced where flows open.
    #[test]
    fn route_grants_ignore_ports_and_protocols() {
        let policy = policy_of(&["10.1.2.3/32:443/tcp", "10.3.0.0/16", "10.2.0.0/16:22"]);
        assert_eq!(
            policy.prefixes(),
            ps(&["10.1.2.3/32", "10.3.0.0/16", "10.2.0.0/16"])
        );
        assert_eq!(
            grant(&ps(&["10.0.0.0/8"]), &policy.prefixes()),
            ps(&["10.1.2.3/32", "10.2.0.0/16", "10.3.0.0/16"])
        );
    }

    /// The internal-address rule of `allows` holds for flows, with ports as well.
    #[test]
    fn internal_destinations_stay_named_when_ports_are_listed() {
        let wide = policy_of(&["0.0.0.0/0:443", "::/0:443/tcp"]);
        for dst in ["127.0.0.1:443", "169.254.169.254:443", "[::1]:443"] {
            assert!(!flow_ok(&wide, dst, Proto::Tcp), "{dst}");
        }
        assert!(flow_ok(&wide, "8.8.8.8:443", Proto::Tcp));
        let named = policy_of(&["127.0.0.0/8:8080", "169.254.169.254/32:80/tcp"]);
        assert!(flow_ok(&named, "127.0.0.1:8080", Proto::Udp));
        assert!(!flow_ok(&named, "127.0.0.1:8081", Proto::Tcp));
        assert!(flow_ok(&named, "169.254.169.254:80", Proto::Tcp));
        assert!(!flow_ok(&named, "169.254.169.254:80", Proto::Udp));
    }

    /// A flow only dials out, so a range covers every port in it, privileged ones included
    /// (unlike a mapping, which may bind a port on the server).
    #[test]
    fn a_port_range_covers_privileged_ports() {
        let policy = policy_of(&[
            "10.0.0.0/8:1-65535/tcp",
            "11.2.0.0/16:1-1024",
            "11.3.0.0/16:22",
        ]);
        assert!(flow_ok(&policy, "10.0.0.1:443", Proto::Tcp));
        assert!(flow_ok(&policy, "10.0.0.1:1", Proto::Tcp));
        assert!(flow_ok(&policy, "11.2.0.1:22", Proto::Tcp));
        assert!(flow_ok(&policy, "11.2.0.1:1024", Proto::Udp));
        assert!(!flow_ok(&policy, "11.2.0.1:1025", Proto::Tcp));
        assert!(flow_ok(&policy, "11.3.0.1:22", Proto::Tcp));
    }

    /// Entries read back as written, whatever the spacing of their port lists.
    #[test]
    fn entries_display_in_the_form_they_are_read() {
        let allow = [
            "10.1.2.3/32:443/tcp",
            "10.2.0.0/16:22,8000-8099",
            "fd00::/8",
        ];
        let policy = policy_of(&allow);
        let shown: Vec<String> = policy.allow.iter().map(|e| e.to_string()).collect();
        assert_eq!(shown, allow);
        assert_eq!(
            policy_of(&["10.1.2.3:443"]).allow[0].to_string(),
            "10.1.2.3/32:443",
            "a bare address is a prefix of one"
        );
    }

    #[test]
    fn a_bad_entry_fails_the_load() {
        for bad in [
            "10.0.0.0/8:",
            "10.0.0.0/8:0",
            "10.0.0.0/8:70000",
            "10.0.0.0/8:9-1",
            "10.0.0.0/8:443/",
            "10.0.0.0/8:443/icmp",
            "10.0.0.0/8:443/tcp/udp",
            "10.0.0.1/8:443/tcp",
            "10.0.0.0/33:443",
            ":443",
        ] {
            let allow = serde_json::json!({ "allow": [bad] });
            let err = serde_json::from_value::<VpnPolicy>(allow).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("invalid allow entry {bad:?}")),
                "{bad}: {err}"
            );
        }
    }

    /// 0007 §2.3: a `vpn-udp@D` frame is a big-endian `uint16` length, then the payload.
    #[test]
    fn a_datagram_frame_is_a_u16_length_then_the_payload() {
        let mut out = Vec::new();
        encode_datagram(b"abc", &mut out);
        encode_datagram(b"", &mut out);
        assert_eq!(out, [0, 3, b'a', b'b', b'c', 0, 0]);
    }

    #[test]
    fn datagrams_are_split_however_they_arrive() {
        let mut stream = Vec::new();
        for d in [&b"one"[..], b"", b"three"] {
            encode_datagram(d, &mut stream);
        }
        for chunk in [1, 2, 3, stream.len()] {
            let mut reader = DatagramReader::new(16);
            let mut got = Vec::new();
            for piece in stream.chunks(chunk) {
                reader.push(piece);
                while let Some(d) = reader.next_datagram() {
                    got.push(d);
                }
            }
            assert_eq!(
                got,
                [
                    Datagram::Data(b"one".to_vec()),
                    Datagram::Data(Vec::new()),
                    Datagram::Data(b"three".to_vec()),
                ],
                "chunks of {chunk}"
            );
        }
    }

    /// A datagram over `CHISEL_UDP_MAX_SIZE` is reported once and its bytes skipped, however
    /// they arrive; the stream goes on after it.
    #[test]
    fn an_oversized_datagram_is_skipped() {
        let mut stream = Vec::new();
        encode_datagram(&[7; 9], &mut stream);
        encode_datagram(b"ok", &mut stream);
        for chunk in [1, 4, stream.len()] {
            let mut reader = DatagramReader::new(8);
            let mut got = Vec::new();
            for piece in stream.chunks(chunk) {
                reader.push(piece);
                while let Some(d) = reader.next_datagram() {
                    got.push(d);
                }
            }
            assert_eq!(
                got,
                [Datagram::Oversized(9), Datagram::Data(b"ok".to_vec())],
                "chunks of {chunk}"
            );
        }
    }

    /// 0007 §2.3: a flow open's JSON; `Src` is optional, and `Dst` an address with a port.
    #[test]
    fn flow_open_json() {
        let open: FlowOpen =
            serde_json::from_str(r#"{"Dst":"10.0.0.5:443","Src":"100.64.3.7:51123"}"#).unwrap();
        assert_eq!(open.dst, "10.0.0.5:443".parse().unwrap());
        assert_eq!(open.src.as_deref(), Some("100.64.3.7:51123"));
        let v6: FlowOpen = serde_json::from_str(r#"{"Dst":"[fd00::5]:22"}"#).unwrap();
        assert_eq!(v6.dst, "[fd00::5]:22".parse().unwrap());
        assert_eq!(
            serde_json::to_string(&v6).unwrap(),
            r#"{"Dst":"[fd00::5]:22"}"#
        );
        for bad in [
            r#"{"Dst":"example.com:443"}"#,
            r#"{"Dst":"10.0.0.5"}"#,
            "{}",
        ] {
            assert!(serde_json::from_str::<FlowOpen>(bad).is_err(), "{bad}");
        }
    }

    fn lists(json: &str) -> Lists {
        serde_json::from_str(json).unwrap()
    }

    fn alice() -> Consumer<'static> {
        Consumer::Identity {
            name: "alice",
            address: Some("100.64.0.9".parse().unwrap()),
        }
    }

    fn decide(policy: &VpnPolicy, global: &Lists, dst: &str, proto: Proto) -> Result<(), String> {
        policy
            .decide(&alice(), global, dst.parse().unwrap(), proto)
            .map_err(|d| d.to_string())
    }

    /// 0013 §10: `deny` sits beside `allow` in the `vpn` entry, takes the shared rule forms
    /// (compact string or object), and wins over any `allow`.
    #[test]
    fn a_deny_entry_wins_over_an_allow_entry() {
        let policy: VpnPolicy = serde_json::from_value(serde_json::json!({
            "allow": ["10.0.0.0/8", "192.168.0.0/16:22/tcp"],
            "deny": [
                "10.9.0.0/16",
                {"to": "10.2.0.0/16", "ports": "22", "proto": "tcp"},
                "ops-* -> 10.3.0.0/16"
            ]
        }))
        .unwrap();
        let none = Lists::default();
        assert_eq!(decide(&policy, &none, "10.1.0.1:22", Proto::Tcp), Ok(()));
        assert_eq!(
            decide(&policy, &none, "10.9.4.4:80", Proto::Tcp),
            Err("deny[0]".into()),
            "the whole block"
        );
        assert_eq!(
            decide(&policy, &none, "10.2.0.1:22", Proto::Tcp),
            Err("deny[1]".into())
        );
        assert_eq!(
            decide(&policy, &none, "10.2.0.1:22", Proto::Udp),
            Ok(()),
            "a deny for tcp leaves udp"
        );
        assert_eq!(
            decide(&policy, &none, "10.2.0.1:23", Proto::Tcp),
            Ok(()),
            "and other ports"
        );
        assert_eq!(
            decide(&policy, &none, "10.3.0.1:80", Proto::Tcp),
            Ok(()),
            "alice is not an ops-* identity"
        );
    }

    /// 0013 §10: VPN flows carry addresses, so a host-name rule (mapping-only) in a VPN
    /// entry's `deny` fails the load, where it would silently never match.
    #[test]
    fn a_vpn_deny_refuses_host_names() {
        for rule in ["db.internal", "*.corp.example"] {
            let e = serde_json::from_value::<VpnPolicy>(serde_json::json!({
                "allow": ["10.0.0.0/8"], "deny": [rule]
            }))
            .unwrap_err()
            .to_string();
            assert!(e.contains("host names"), "{rule}: {e}");
        }
    }

    /// 0013 §6, §10: a `reach` rule names an offered network, which is by address; a host name
    /// in it fails the load, as in `deny`, where it would never match and add no route.
    #[test]
    fn a_vpn_reach_refuses_host_names() {
        for rule in ["db.internal", "*.corp.example"] {
            let e = serde_json::from_value::<VpnPolicy>(serde_json::json!({
                "reach": [{"from": "lab", "to": rule}]
            }))
            .unwrap_err()
            .to_string();
            assert!(e.contains("host names"), "{rule}: {e}");
        }
    }

    /// A policy without `deny`, which is every file written before it existed, reads and
    /// decides as it did.
    #[test]
    fn an_entry_without_deny_is_as_before() {
        let policy = policy_of(&["10.0.0.0/8:443/tcp"]);
        assert!(policy.deny.is_empty());
        let none = Lists::default();
        assert_eq!(decide(&policy, &none, "10.1.1.1:443", Proto::Tcp), Ok(()));
        assert_eq!(
            decide(&policy, &none, "10.1.1.1:80", Proto::Tcp),
            Err("port/proto".into())
        );
        assert_eq!(
            decide(&policy, &none, "11.1.1.1:443", Proto::Tcp),
            Err("no allow rule".into())
        );
    }

    /// 0013 §10: the global deny list is checked before the identity's, and the global allow
    /// list, when there is one, must also permit.
    #[test]
    fn the_global_lists_apply_to_every_identity() {
        let policy = policy_of(&["10.0.0.0/8", "192.168.0.0/16"]);
        let global = lists(
            r#"{"allow": ["10.0.0.0/8", "alice -> 192.168.1.0/24"],
                "deny": ["10.66.0.0/16", "bob -> 10.7.0.0/16"]}"#,
        );
        assert_eq!(decide(&policy, &global, "10.1.1.1:80", Proto::Tcp), Ok(()));
        assert_eq!(
            decide(&policy, &global, "10.66.1.1:80", Proto::Tcp),
            Err("global deny[0]".into())
        );
        assert_eq!(
            decide(&policy, &global, "10.7.1.1:80", Proto::Tcp),
            Ok(()),
            "bob's deny is not alice's"
        );
        assert_eq!(
            decide(&policy, &global, "192.168.1.5:80", Proto::Tcp),
            Ok(())
        );
        assert_eq!(
            decide(&policy, &global, "192.168.2.5:80", Proto::Tcp),
            Err("global allow list".into()),
            "the grant permits it, the global allow list does not"
        );
        let own = VpnPolicy {
            deny: vec!["10.66.0.0/16".parse().unwrap()],
            ..policy_of(&["10.0.0.0/8"])
        };
        let all_deny = lists(r#"{"deny": ["10.66.0.0/16"]}"#);
        assert_eq!(
            decide(&own, &all_deny, "10.66.0.1:1", Proto::Tcp),
            Err("global deny[0]".into()),
            "the global deny comes first"
        );
    }

    /// The internal-address rule is checked first: a wildcard in a list cannot reopen it,
    /// and a deny can still close a block the grant names.
    #[test]
    fn internal_addresses_stay_closed_under_the_lists() {
        let wide = policy_of(&["0.0.0.0/0"]);
        let global = lists(r#"{"allow": ["*"]}"#);
        assert_eq!(
            decide(&wide, &global, "127.0.0.1:80", Proto::Tcp),
            Err("internal address".into())
        );
        let named: VpnPolicy = serde_json::from_value(serde_json::json!({
            "allow": ["127.0.0.0/8"], "deny": ["127.0.0.1:22"]
        }))
        .unwrap();
        let none = Lists::default();
        assert_eq!(decide(&named, &none, "127.0.0.1:80", Proto::Tcp), Ok(()));
        assert_eq!(
            decide(&named, &none, "127.0.0.1:22", Proto::Tcp),
            Err("deny[0]".into())
        );
    }

    /// A packet or a resolver has no port: a deny covering the whole host stops it, a deny
    /// that names ports does not, and the global allow list needs a whole-host rule too.
    #[test]
    fn a_whole_host_deny_stops_traffic_that_has_no_port() {
        let policy: VpnPolicy = serde_json::from_value(serde_json::json!({
            "allow": ["10.0.0.0/8"],
            "deny": ["10.9.0.0/16", "10.8.0.0/16:22"]
        }))
        .unwrap();
        let echo = |policy: &VpnPolicy, global: &Lists, ip: &str| {
            policy
                .decide_host(&alice(), global, ip.parse().unwrap())
                .map_err(|d| d.to_string())
        };
        let none = Lists::default();
        assert_eq!(echo(&policy, &none, "10.1.0.1"), Ok(()));
        assert_eq!(echo(&policy, &none, "10.9.0.1"), Err("deny[0]".into()));
        assert_eq!(echo(&policy, &none, "10.8.0.1"), Ok(()), "ports only");
        assert_eq!(
            echo(&policy, &lists(r#"{"deny": ["10.1.0.0/16"]}"#), "10.1.0.1"),
            Err("global deny[0]".into())
        );
        assert_eq!(
            echo(
                &policy,
                &lists(r#"{"allow": ["10.0.0.0/8:443"]}"#),
                "10.1.0.1"
            ),
            Err("global allow list".into()),
            "a limited global rule never opens a whole host"
        );
    }

    /// 0013 §6: `Via` is the consumer's identity, sent beside `Src`, and absent when unset.
    #[test]
    fn flow_open_names_the_consumer_with_via() {
        let open: FlowOpen =
            serde_json::from_str(r#"{"Dst":"10.0.0.5:22","Src":"100.64.3.7:1","Via":"bob"}"#)
                .unwrap();
        assert_eq!(open.via.as_deref(), Some("bob"));
        assert_eq!(
            serde_json::to_string(&open).unwrap(),
            r#"{"Dst":"10.0.0.5:22","Src":"100.64.3.7:1","Via":"bob"}"#
        );
    }

    /// 0013 §6: the routes an identity may be granted are its `allow` prefixes and the `to`
    /// prefixes of its `reach` rules; a `*` reach adds none (no default route is offered).
    #[test]
    fn reach_prefixes_are_routable() {
        let policy: VpnPolicy = serde_json::from_str(
            r#"{"allow":["10.0.0.0/8"],"reach":[{"from":"home-*","to":"192.168.50.0/24"},{"to":"*"},{"to":"192.168.50.0/24"}]}"#,
        )
        .unwrap();
        let want: Vec<Prefix> = ["10.0.0.0/8", "192.168.50.0/24"]
            .iter()
            .map(|p| p.parse().unwrap())
            .collect();
        assert_eq!(policy.routable_prefixes(), want);
        assert!(policy.has_vpn());
        let none: VpnPolicy = serde_json::from_str(r#"{"offer":[{"to":"10.9.0.0/16"}]}"#).unwrap();
        assert!(!none.has_vpn());
    }

    #[test]
    fn a_policy_reads_from_json_strictly() {
        let policy: VpnPolicy = serde_json::from_str(r#"{"allow":["10.0.0.0/8"]}"#).unwrap();
        assert_eq!(policy.allow, entries(&["10.0.0.0/8"]));
        let err = serde_json::from_str::<VpnPolicy>(r#"{"allow":[],"routes":[]}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field `routes`"), "{err}");
        let err = serde_json::from_str::<VpnPolicy>(r#"{"allow":["10.0.0.1/8"]}"#).unwrap_err();
        assert!(err.to_string().contains("bits set beyond"), "{err}");
    }

    /// 0007 §2.1: the request and reply JSON, field names as in the design.
    #[test]
    fn setup_request_and_reply_json() {
        let req: SetupRequest =
            serde_json::from_str(r#"{"Routes":["10.0.0.0/8"],"Mtu":1500}"#).unwrap();
        assert_eq!(
            req,
            SetupRequest {
                routes: ps(&["10.0.0.0/8"]),
                mtu: 1500,
                mode: None,
            }
        );
        assert_eq!(
            serde_json::from_str::<SetupRequest>("{}").unwrap(),
            SetupRequest::default(),
            "fields can be left out"
        );
        assert!(
            serde_json::from_str::<SetupRequest>(r#"{"Routes":["x"]}"#).is_err(),
            "a bad prefix fails the request"
        );
        let reply = SetupReply {
            routes: ps(&["10.0.0.0/8"]),
            mtu: 1400,
            ..SetupReply::default()
        };
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            serde_json::json!({"Routes": ["10.0.0.0/8"], "Mtu": 1400}),
            "addresses and resolvers are left out when there are none"
        );
        let full = SetupReply {
            address4: Some(p("100.64.3.7/32")),
            address6: Some(p("fd7a::7/128")),
            routes: vec![],
            mtu: 1400,
            dns: vec!["10.0.0.53".parse().unwrap()],
            split: vec![SplitEntry {
                domain: "home.lan".into(),
                resolvers: vec!["192.168.1.1".parse().unwrap()],
            }],
            mode: None,
        };
        let json = serde_json::to_string(&full).unwrap();
        assert_eq!(
            json,
            r#"{"Address4":"100.64.3.7/32","Address6":"fd7a::7/128","Routes":[],"Mtu":1400,"Dns":["10.0.0.53"],"Split":[{"Domain":"home.lan","Resolvers":["192.168.1.1"]}]}"#
        );
        assert_eq!(serde_json::from_str::<SetupReply>(&json).unwrap(), full);
    }

    // ---- split DNS in `vpn-setup` (0013 §15.3, §15.4) ----

    fn policy(json: serde_json::Value) -> VpnPolicy {
        serde_json::from_value(json).unwrap_or_else(|e| panic!("{e}"))
    }

    /// An offerer whose `offer` rule binds `domains` to `resolvers` inside its network.
    fn offerer(domains: &[&str], resolvers: &[&str]) -> VpnPolicy {
        policy(serde_json::json!({"offer": [{
            "to": "192.168.0.0/16", "domains": domains, "resolvers": resolvers,
        }]}))
    }

    /// `me`, the consumer of [`split`], as the global lists see it.
    const ME: Consumer<'static> = Consumer::Identity {
        name: "me",
        address: None,
    };

    fn split(consumer: &VpnPolicy, offerers: &[(&str, &VpnPolicy)]) -> Vec<(String, Vec<String>)> {
        consumer
            .split_dns(&ME, offerers, &Lists::default())
            .into_iter()
            .map(|e| {
                (
                    e.domain,
                    e.resolvers.iter().map(ToString::to_string).collect(),
                )
            })
            .collect()
    }

    fn entry(domain: &str, resolvers: &[&str]) -> (String, Vec<String>) {
        (
            domain.into(),
            resolvers.iter().map(|r| (*r).into()).collect(),
        )
    }

    #[test]
    fn a_client_that_reaches_the_offerer_is_granted_its_bound_suffixes() {
        let lab = offerer(&["home.lan", "*.corp.example"], &["192.168.1.1"]);
        let me = policy(serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16"}]}));
        assert_eq!(
            split(&me, &[("lab", &lab)]),
            [
                entry("home.lan", &["192.168.1.1"]),
                entry("corp.example", &["192.168.1.1"])
            ]
        );
    }

    #[test]
    fn nothing_is_granted_without_a_reach_rule_that_covers_the_resolver_on_53() {
        let lab = offerer(&["home.lan"], &["192.168.1.1"]);
        let none = policy(serde_json::json!({"allow": ["10.0.0.0/8"]}));
        let other =
            policy(serde_json::json!({"reach": [{"from": "other", "to": "192.168.0.0/16"}]}));
        let elsewhere =
            policy(serde_json::json!({"reach": [{"from": "lab", "to": "192.168.2.0/24"}]}));
        let tcp_only = policy(
            serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16", "proto": "tcp"}]}),
        );
        let ssh_only = policy(
            serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16", "ports": "22"}]}),
        );
        for me in [&none, &other, &elsewhere, &tcp_only, &ssh_only] {
            assert_eq!(split(me, &[("lab", &lab)]), []);
        }
    }

    #[test]
    fn a_suffix_with_no_resolver_in_the_file_is_not_granted() {
        let lab = offerer(&["home.lan"], &[]);
        let me = policy(serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16"}]}));
        assert_eq!(split(&me, &[("lab", &lab)]), []);
    }

    #[test]
    fn a_deny_that_covers_a_resolver_drops_it_and_its_suffix_when_none_is_left() {
        let lab = offerer(&["home.lan"], &["192.168.1.1", "192.168.1.2"]);
        let me = policy(serde_json::json!({
            "reach": [{"from": "lab", "to": "192.168.0.0/16"}],
            "deny": ["192.168.1.1"],
        }));
        assert_eq!(
            split(&me, &[("lab", &lab)]),
            [entry("home.lan", &["192.168.1.2"])]
        );
        let me = policy(serde_json::json!({
            "reach": [{"from": "lab", "to": "192.168.0.0/16"}],
            "deny": ["192.168.1.0/24"],
        }));
        assert_eq!(split(&me, &[("lab", &lab)]), []);
        // The global deny list counts too.
        let me = policy(serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16"}]}));
        let global = Lists {
            allow: None,
            deny: vec!["192.168.1.0/24".parse().unwrap()],
        };
        assert_eq!(me.split_dns(&ME, &[("lab", &lab)], &global), []);
    }

    /// Crs-fu28, 0013 §10, §15.4: a global rule's `from` names the consumer, as for the hub
    /// flow to the resolver itself, never the offerer: a global deny that names only the
    /// offerer leaves the resolver granted, one that names the consumer strips it, and so
    /// does a global allow list that does not cover it.
    #[test]
    fn the_global_lists_judge_a_split_dns_resolver_by_the_consumer() {
        let lab = offerer(&["home.lan"], &["192.168.1.1"]);
        let me = policy(serde_json::json!({"reach": [{"from": "lab", "to": "192.168.0.0/16"}]}));
        let global = Lists {
            allow: None,
            deny: vec!["lab -> 192.168.1.0/24".parse().unwrap()],
        };
        assert_eq!(
            me.split_dns(&ME, &[("lab", &lab)], &global).len(),
            1,
            "the offerer's name stripped the consumer's resolver"
        );
        let global = Lists {
            allow: None,
            deny: vec!["me -> 192.168.1.0/24".parse().unwrap()],
        };
        assert_eq!(
            me.split_dns(&ME, &[("lab", &lab)], &global),
            [],
            "a global deny that names the consumer strips the resolver"
        );
        let global = Lists {
            allow: Some(vec!["me -> 10.0.0.0/8".parse().unwrap()]),
            deny: vec![],
        };
        assert_eq!(
            me.split_dns(&ME, &[("lab", &lab)], &global),
            [],
            "a global allow list that does not cover the resolver strips it"
        );
    }

    /// Two offerers with the same suffix cannot both be granted: overlap is refused at offer
    /// time, but the file alone must not hand a client two answers.
    #[test]
    fn each_offerer_contributes_its_own_suffixes() {
        let lab = offerer(&["home.lan"], &["192.168.1.1"]);
        let shop = offerer(&["shop.lan"], &["192.168.9.1"]);
        let me = policy(serde_json::json!({"reach": [{"from": "*", "to": "192.168.0.0/16"}]}));
        assert_eq!(
            split(&me, &[("lab", &lab), ("shop", &shop)]),
            [
                entry("home.lan", &["192.168.1.1"]),
                entry("shop.lan", &["192.168.9.1"])
            ]
        );
    }

    /// 0007 §6: default 1400, never below 1280 nor above the default.
    #[test]
    fn the_granted_mtu_is_between_1280_and_1400() {
        assert_eq!(granted_mtu(0), 1400);
        assert_eq!(granted_mtu(1500), 1400);
        assert_eq!(granted_mtu(1400), 1400);
        assert_eq!(granted_mtu(1300), 1300);
        assert_eq!(granted_mtu(576), 1280);
    }

    fn packet(len: usize, fill: u8) -> Vec<u8> {
        vec![fill; len]
    }

    #[test]
    fn a_frame_is_a_big_endian_length_then_the_packet() {
        let mut out = Vec::new();
        encode_frame(&packet(20, 7), &mut out);
        assert_eq!(&out[..4], &[0, 0, 0, 20]);
        assert_eq!(&out[4..], &packet(20, 7)[..]);
        encode_frame(&packet(300, 1), &mut out);
        assert_eq!(&out[24..28], &[0, 0, 1, 44], "frames append");
    }

    /// §2.2: a frame may span reads, and one read may carry several.
    #[test]
    fn frames_are_split_however_they_arrive() {
        let mut stream = Vec::new();
        for (len, fill) in [(20, 1), (1400, 2), (64, 3)] {
            encode_frame(&packet(len, fill), &mut stream);
        }
        for chunk in [1, 3, 7, 1000, stream.len()] {
            let mut reader = FrameReader::new(1400);
            let mut got = Vec::new();
            for piece in stream.chunks(chunk) {
                reader.push(piece);
                while let Some(p) = reader.next_packet().unwrap() {
                    got.push(p);
                }
            }
            assert_eq!(
                got,
                vec![packet(20, 1), packet(1400, 2), packet(64, 3)],
                "in chunks of {chunk}"
            );
        }
        let mut reader = FrameReader::new(1400);
        reader.push(&[0, 0]);
        assert_eq!(reader.next_packet(), Ok(None), "half a length");
    }

    /// §2.2: a length outside 20..=MTU is a framing error, not loss.
    #[test]
    fn a_length_outside_the_range_is_a_framing_error() {
        for (len, mtu) in [
            (19u32, 1400usize),
            (0, 1400),
            (1401, 1400),
            (u32::MAX, 1400),
            (1301, 1300),
        ] {
            let mut reader = FrameReader::new(mtu);
            reader.push(&len.to_be_bytes());
            assert_eq!(
                reader.next_packet(),
                Err(FrameError {
                    len: len.into(),
                    mtu
                })
            );
        }
        assert_eq!(
            FrameError { len: 19, mtu: 1400 }.to_string(),
            "vpn packet frame length 19 is outside 20..=1400"
        );
    }

    fn ipv4(proto: u8, dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = proto;
        p[12..16].copy_from_slice(&[100, 64, 0, 1]);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn ipv6(next: u8, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[6] = next;
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn inspect_reads_the_destination_and_whether_it_is_icmp() {
        assert_eq!(
            inspect(&ipv4(1, [10, 0, 0, 5])),
            Some(PacketInfo {
                dst: "10.0.0.5".parse().unwrap(),
                icmp: true
            })
        );
        assert_eq!(
            inspect(&ipv4(6, [10, 0, 0, 5])).map(|i| i.icmp),
            Some(false),
            "TCP"
        );
        let dst: Ipv6Addr = "fd00::5".parse().unwrap();
        assert_eq!(
            inspect(&ipv6(58, dst)),
            Some(PacketInfo {
                dst: IpAddr::V6(dst),
                icmp: true
            })
        );
        assert_eq!(inspect(&ipv6(17, dst)).map(|i| i.icmp), Some(false), "UDP");
        assert_eq!(
            inspect(&ipv6(1, dst)).map(|i| i.icmp),
            Some(false),
            "1 is not ICMPv6"
        );
    }

    #[test]
    fn inspect_refuses_what_is_not_an_ip_packet() {
        assert_eq!(inspect(&[]), None);
        assert_eq!(
            inspect(&ipv4(1, [10, 0, 0, 5])[..19]),
            None,
            "short IPv4 header"
        );
        assert_eq!(
            inspect(&ipv6(58, Ipv6Addr::LOCALHOST)[..39]),
            None,
            "short IPv6 header"
        );
        let mut other = ipv4(1, [10, 0, 0, 5]);
        other[0] = 0x55;
        assert_eq!(inspect(&other), None, "version 5");
    }
}
