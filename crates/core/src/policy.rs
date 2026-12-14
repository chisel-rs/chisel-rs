//! The shared allow/deny rule grammar and its evaluator (decision 0013 §10): one compact
//! form, `[FROM ->] TO[:PORTS][/PROTO]`, and one JSON object form, and one function that
//! decides a flow. chisel-rs only: used by the reverse VPN first (0013 §14 step 1).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::mappings::{Ports, Proto, Target};
use crate::prefix::Prefix;

/// Who a rule speaks for (0013 §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// An identity name or glob; `*` is every identity, the default. Never `@local`.
    Identity(String),
    /// `@local`: the server's own proxies, which have no SSH identity.
    Local,
    /// `@any`: every identity and `@local`.
    Any,
    /// A source CIDR, matched against the consumer's pool address.
    Cidr(Prefix),
}

impl Source {
    pub(crate) fn default_source() -> Source {
        Source::Identity("*".into())
    }

    pub fn matches(&self, consumer: &Consumer<'_>) -> bool {
        match (self, consumer) {
            (Source::Any, _) => true,
            (Source::Local, Consumer::Local) => true,
            (Source::Identity(glob), Consumer::Identity { name, .. }) => glob_match(glob, name),
            (
                Source::Cidr(net),
                Consumer::Identity {
                    address: Some(ip), ..
                },
            ) => net.contains(*ip),
            _ => false,
        }
    }

    fn parse(s: &str) -> Result<Source, String> {
        match s {
            "" => Err("no source".into()),
            "@local" => Ok(Source::Local),
            "@any" => Ok(Source::Any),
            _ if s.starts_with('@') => Err(format!("unknown source {s:?}")),
            _ => match Prefix::parse(s) {
                Ok(net) => Ok(Source::Cidr(net)),
                Err(_) if s.chars().any(char::is_whitespace) => {
                    Err(format!("source {s:?} has whitespace"))
                }
                Err(_) => Ok(Source::Identity(s.into())),
            },
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Identity(glob) => f.write_str(glob),
            Source::Local => f.write_str("@local"),
            Source::Any => f.write_str("@any"),
            Source::Cidr(net) => write!(f, "{net}"),
        }
    }
}

/// What a rule covers: by address, or (mappings only, 0011 §3) by the host name a forward
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dest {
    /// `*`: any address (internal ones never, see [`evaluate`]).
    Any,
    Net(Prefix),
    /// A host name or `*.suffix` wildcard: covers a flow whose [`Flow::host`] it names,
    /// whatever the name resolved to. VPN flows carry no name, so it never covers one.
    Host(Target),
}

impl Dest {
    /// Whether the rule's address covers `ip`, internal addresses included: how a deny matches.
    fn contains(&self, ip: IpAddr) -> bool {
        match self {
            Dest::Any => true,
            Dest::Net(net) => net.contains(ip),
            Dest::Host(_) => false,
        }
    }

    /// Whether the rule names the host the flow asked for, case aside.
    fn names(&self, host: Option<&str>) -> bool {
        match (self, host) {
            (Dest::Host(rule), Some(host)) => {
                rule.names(host.trim_end_matches('.').to_ascii_lowercase().as_str())
            }
            _ => false,
        }
    }

    /// Whether a deny with this address could cover a flow to `name`, which the offer `net`'s
    /// owner will resolve: it names the host, or may cover an address of `net`.
    fn may_name(&self, name: &str, net: &Prefix) -> bool {
        match self {
            Dest::Any => true,
            Dest::Net(rule) => rule.overlaps(net),
            Dest::Host(_) => self.names(Some(name)),
        }
    }

    /// Whether an allow with this address covers a flow to `name` whatever it resolves to
    /// inside `net`: it names the host, or covers all of `net`.
    fn grants_name(&self, name: &str, net: &Prefix) -> bool {
        match self {
            Dest::Any => !net.within_internal(),
            Dest::Net(rule) => rule.covers(net),
            Dest::Host(_) => self.names(Some(name)),
        }
    }

    /// Whether a deny with this address covers every address of `net`.
    fn covers_net(&self, net: &Prefix) -> bool {
        match self {
            Dest::Any => true,
            Dest::Net(rule) => rule.covers(net),
            Dest::Host(_) => false,
        }
    }

    /// Whether an allow of this address reaches every address of `net`: as
    /// [`reaches`](Self::reaches) for each, so `*` reaches no network with an internal address.
    fn reaches_net(&self, net: &Prefix) -> bool {
        match self {
            Dest::Any => !net.touches_internal(),
            Dest::Net(rule) => rule.reaches_all(net),
            Dest::Host(_) => false,
        }
    }

    /// Whether this address covers some address of `net`.
    fn overlaps_net(&self, net: &Prefix) -> bool {
        match self {
            Dest::Any => true,
            Dest::Net(rule) => rule.overlaps(net),
            Dest::Host(_) => false,
        }
    }

    /// A host-name rule: only mappings carry names.
    pub fn is_host(&self) -> bool {
        matches!(self, Dest::Host(_))
    }

    /// Whether an allow reaches `ip`: as [`Prefix::reaches`], and `*` never reaches an
    /// internal address.
    fn reaches(&self, ip: IpAddr) -> bool {
        match self {
            Dest::Any => !crate::prefix::internal(ip),
            Dest::Net(net) => net.reaches(ip),
            Dest::Host(_) => false,
        }
    }

    /// `1.2.3.4`, `10.*` or `10.1.*.*`: a CIDR, or whole trailing octets as one.
    fn parse(s: &str) -> Result<Dest, String> {
        if s.is_empty() {
            return Err("no destination".into());
        }
        if s == "*" {
            return Ok(Dest::Any);
        }
        // A name has a letter, which no address, prefix or octet wildcard has.
        let named = s.bytes().any(|b| b.is_ascii_alphabetic()) && !s.contains(['/', ':']);
        if named && (!s.contains('*') || s.starts_with("*.")) {
            return Target::parse(s).map(Dest::Host);
        }
        if !s.contains('*') {
            return Prefix::parse(s).map(Dest::Net);
        }
        if s.contains(':') || s.contains('/') {
            return Err("wildcards are whole IPv4 octets, as in 10.*".into());
        }
        let octets: Vec<&str> = s.split('.').collect();
        if octets.len() > 4 {
            return Err("an IPv4 address has four octets".into());
        }
        let fixed = octets.iter().take_while(|o| **o != "*").count();
        if fixed == 0 || octets[fixed..].iter().any(|o| *o != "*") {
            return Err("wildcards must be whole octets at the end, as in 10.1.*.*".into());
        }
        let mut addr = [0u8; 4];
        for (slot, octet) in addr.iter_mut().zip(&octets[..fixed]) {
            *slot = octet
                .parse()
                .map_err(|_| format!("octet {octet:?} is not 0 to 255"))?;
        }
        let len = u8::try_from(fixed * 8).expect("at most 32");
        Prefix::parse(&format!("{}/{len}", Ipv4Addr::from(addr))).map(Dest::Net)
    }
}

impl fmt::Display for Dest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Dest::Any => f.write_str("*"),
            Dest::Net(net) => write!(f, "{net}"),
            Dest::Host(Target::Name(name)) => f.write_str(name),
            Dest::Host(Target::Wildcard(suffix)) => write!(f, "*.{suffix}"),
            Dest::Host(Target::Cidr(net)) => write!(f, "{net}"),
        }
    }
}

/// One allow or deny rule: who, where, and the ports and protocol it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub from: Source,
    pub to: Dest,
    /// `None`: every port.
    pub ports: Option<Ports>,
    /// `None`: both protocols.
    pub proto: Option<Proto>,
    /// Only on an identity's `offer` rule (0013 §15.1): the DNS suffixes it may claim, lower
    /// case; `*.home.lan` is that suffix and everything under it.
    pub domains: Vec<String>,
    /// Only on an `offer` rule with `domains` (0013 §15.4): the resolvers its offers may name.
    pub resolvers: Vec<IpAddr>,
    /// Only on an `offer` rule (0013 §16.2): the discovery relay kinds and service types it
    /// lets an offer ask for; `None`: no discovery.
    pub discovery: Option<crate::discovery::Discovery>,
    /// Only on a `reach` rule (0013 §16.2): the consumer opts in to the offerer's discovery
    /// frames for the hosts the rule covers.
    pub discover: bool,
}

pub(crate) fn parse_proto(s: &str) -> Result<Proto, String> {
    match s {
        "tcp" => Ok(Proto::Tcp),
        "udp" => Ok(Proto::Udp),
        _ => Err(format!("the protocol {s:?} must be tcp or udp")),
    }
}

pub(crate) fn parse_ports(s: &str) -> Result<Ports, String> {
    Ports::parse(s).ok_or_else(|| {
        format!("ports {s:?}: expected ports and ranges from 1 to 65535, such as 22,8000-8099")
    })
}

/// A suffix an `offer` rule may let an identity claim (0013 §15.1): at least two labels,
/// lower case, and optionally `*.` in front, meaning the suffix and everything under it.
pub(crate) fn parse_domain_claim(s: &str) -> Result<String, String> {
    let name = s.to_ascii_lowercase();
    let base = name.strip_prefix("*.").unwrap_or(&name);
    let valid = base.contains('.') && crate::extensions::validate_domain(base).is_ok();
    if valid {
        Ok(name)
    } else {
        Err(format!(
            "domain {s:?}: expected a DNS suffix of two or more labels, such as home.lan or *.home.lan"
        ))
    }
}

/// An `offer` rule's `discovery` kinds and `services` as one value (0013 §16.2).
fn rule_discovery(
    kinds: Option<&[String]>,
    services: &[String],
) -> Result<Option<crate::discovery::Discovery>, String> {
    let Some(kinds) = kinds else {
        return match services.is_empty() {
            true => Ok(None),
            false => Err("services need a discovery list".into()),
        };
    };
    format!("{}={}", kinds.join(","), services.join(";"))
        .trim_end_matches('=')
        .parse()
        .map(Some)
}

impl Rule {
    /// The destination part of the compact form: `TO[:PORTS][/PROTO]`.
    pub(crate) fn parse_target(s: &str) -> Result<(Dest, Option<Ports>, Option<Proto>), String> {
        let whole = Dest::parse(s);
        if let Ok(to) = whole {
            return Ok((to, None, None));
        }
        // A trailing `/tcp` or `/udp` after a destination without ports.
        for suffix in ["/tcp", "/udp"] {
            if let Some(head) = s.strip_suffix(suffix)
                && let Ok(to) = Dest::parse(head)
            {
                return Ok((to, None, Some(parse_proto(&suffix[1..])?)));
            }
        }
        // An IPv6 prefix has colons of its own, so the ports follow the last one.
        let Some((to, limit)) = s.rsplit_once(':') else {
            return Err(whole.expect_err("it did not parse"));
        };
        let to = Dest::parse(to)?;
        let (ports, proto) = match limit.split_once('/') {
            Some((ports, proto)) => (ports, Some(parse_proto(proto)?)),
            None => (limit, None),
        };
        Ok((to, Some(parse_ports(ports)?), proto))
    }

    /// A rule from the pieces of its JSON form.
    fn from_parts(
        from: Option<&str>,
        to: &str,
        ports: Option<&str>,
        proto: Option<&str>,
        domains: &[String],
        resolvers: &[String],
    ) -> Result<Rule, String> {
        let from = from.map_or_else(|| Ok(Source::default_source()), Source::parse)?;
        Ok(Rule {
            from,
            to: Dest::parse(to)?,
            ports: ports.map(parse_ports).transpose()?,
            proto: proto.map(parse_proto).transpose()?,
            domains: domains
                .iter()
                .map(|d| parse_domain_claim(d))
                .collect::<Result<_, _>>()?,
            resolvers: resolvers
                .iter()
                .map(|r| {
                    r.parse()
                        .map_err(|_| format!("resolver {r:?} is not an IP address"))
                })
                .collect::<Result<_, _>>()?,
            discovery: None,
            discover: false,
        })
    }

    /// Whether a deny rule covers the flow: any address it lists, internal ones included.
    /// A `portless` flow (a packet, an echo, a resolver) is covered only by a rule that
    /// limits neither ports nor protocol.
    fn denies(&self, flow: &Flow<'_>, portless: bool) -> bool {
        (self.to.contains(flow.dst.ip()) || self.to.names(flow.host))
            && self.port_proto(flow, portless)
    }

    /// Whether the rule limits neither ports nor protocol, so it covers a whole host.
    fn whole_host(&self) -> bool {
        self.ports.is_none() && self.proto.is_none()
    }

    fn port_proto(&self, flow: &Flow<'_>, portless: bool) -> bool {
        if portless {
            return self.whole_host();
        }
        self.ports
            .as_ref()
            .is_none_or(|p| p.allows(flow.dst.port(), true))
            && self.proto.is_none_or(|p| p == flow.proto)
    }
}

impl FromStr for Rule {
    type Err = String;

    fn from_str(s: &str) -> Result<Rule, String> {
        let invalid = |why: &str| format!("invalid rule {s:?}: {why}");
        let (from, target) = match s.split_once("->") {
            Some((from, target)) => (Source::parse(from.trim()), target.trim()),
            None => (Ok(Source::default_source()), s.trim()),
        };
        let from = from.map_err(|why| invalid(&why))?;
        let (to, ports, proto) = Rule::parse_target(target).map_err(|why| invalid(&why))?;
        Ok(Rule {
            from,
            to,
            ports,
            proto,
            domains: Vec::new(),
            resolvers: Vec::new(),
            discovery: None,
            discover: false,
        })
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.from != Source::default_source() {
            write!(f, "{} -> ", self.from)?;
        }
        write!(f, "{}", self.to)?;
        if let Some(ports) = &self.ports {
            write!(f, ":{ports}")?;
        }
        if let Some(proto) = self.proto {
            write!(f, "/{proto}")?;
        }
        Ok(())
    }
}

/// A rule in either form (0013 §10): the compact string, or the object with `from`, `to`,
/// `ports` and `proto`.
impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Rule, D::Error> {
        struct Form;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Object {
            from: Option<String>,
            to: String,
            ports: Option<String>,
            proto: Option<String>,
            #[serde(default)]
            domains: Vec<String>,
            #[serde(default)]
            resolvers: Vec<String>,
            discovery: Option<DiscoveryField>,
            #[serde(default)]
            services: Vec<String>,
        }

        /// An `offer` rule's list of kinds, or a `reach` rule's opt-in.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum DiscoveryField {
            Flag(bool),
            Kinds(Vec<String>),
        }

        impl<'de> Visitor<'de> for Form {
            type Value = Rule;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a rule: a string such as \"10.0.0.0/8:22/tcp\" or an object")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Rule, E> {
                s.parse().map_err(E::custom)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Rule, A::Error> {
                let raw = Object::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Rule::from_parts(
                    raw.from.as_deref(),
                    &raw.to,
                    raw.ports.as_deref(),
                    raw.proto.as_deref(),
                    &raw.domains,
                    &raw.resolvers,
                )
                .and_then(|rule| {
                    let kinds = match &raw.discovery {
                        Some(DiscoveryField::Kinds(kinds)) => Some(kinds.as_slice()),
                        _ => None,
                    };
                    Ok(Rule {
                        discovery: rule_discovery(kinds, &raw.services)?,
                        discover: matches!(raw.discovery, Some(DiscoveryField::Flag(true))),
                        ..rule
                    })
                })
                .map_err(|why| {
                    serde::de::Error::custom(format!("invalid rule {:?}: {why}", raw.to))
                })
            }
        }

        d.deserialize_any(Form)
    }
}

/// The global lists (0013 §10): `allow` is absent when there is no global allow list, and
/// then only the grant applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lists {
    #[serde(default)]
    pub allow: Option<Vec<Rule>>,
    #[serde(default)]
    pub deny: Vec<Rule>,
}

/// Who opens a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consumer<'a> {
    /// A server-side proxy: `@local`.
    Local,
    /// A VPN client, by identity name and pool address.
    Identity {
        name: &'a str,
        address: Option<IpAddr>,
    },
}

/// A flow to decide: who, to where, over what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow<'a> {
    pub consumer: Consumer<'a>,
    pub dst: SocketAddr,
    pub proto: Proto,
    /// The host name a forward mapping asked for, which `dst` is one answer of; `None` for a
    /// flow that has only an address.
    pub host: Option<&'a str>,
}

/// Why a flow was refused; `Display` is the reason of the audit line (0013 §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    /// Loopback, link-local or unspecified, and no grant rule names it.
    InternalAddress,
    /// A deny rule matched: the global list's, or the identity's, by position.
    Deny { global: bool, index: usize },
    /// No grant rule covers the consumer and address.
    NoAllowRule,
    /// A grant rule covers them, but not this port or protocol.
    PortProto,
    /// The grant permits it, the global allow list does not.
    GlobalAllow,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Denial::InternalAddress => f.write_str("internal address"),
            Denial::Deny {
                global: true,
                index,
            } => write!(f, "global deny[{index}]"),
            Denial::Deny {
                global: false,
                index,
            } => write!(f, "deny[{index}]"),
            Denial::NoAllowRule => f.write_str("no allow rule"),
            Denial::PortProto => f.write_str("port/proto"),
            Denial::GlobalAllow => f.write_str("global allow list"),
        }
    }
}

impl std::error::Error for Denial {}

/// Decide `flow` against the identity's `grant` (its `allow`, `reach` or `offer` rules), its
/// own `deny` rules and the `global` lists, in 0013 §10's order: the internal-address rule,
/// then deny (global, then the identity's), then the grant AND the global allow list when
/// there is one, with ports and protocol inside each rule's match.
pub fn evaluate(
    grant: &[Rule],
    deny: &[Rule],
    global: &Lists,
    flow: &Flow<'_>,
) -> Result<(), Denial> {
    decide(grant, deny, global, flow, false)
}

/// [`evaluate`] for traffic that has no port, a packet, an echo or a resolver, to `ip`: only
/// a rule that limits neither ports nor protocol covers it, so a deny naming a port leaves
/// the host reachable and an allow naming one never opens it.
pub fn evaluate_host(
    grant: &[Rule],
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    ip: IpAddr,
) -> Result<(), Denial> {
    let flow = Flow {
        consumer,
        dst: SocketAddr::new(ip, 0),
        proto: Proto::Tcp,
        host: None,
    };
    decide(grant, deny, global, &flow, true)
}

/// Check what a grant of another form, such as a mapping's host-name rules, cannot say: the
/// deny lists (global, then `deny`) and the global allow list. The grant and the
/// internal-address rule are the caller's.
pub fn screen(deny: &[Rule], global: &Lists, flow: &Flow<'_>) -> Result<(), Denial> {
    denied(deny, global, flow, false)?;
    global_permits(global, flow, false)
}

/// [`screen`] for traffic that has no port: only a rule that limits neither ports nor
/// protocol covers it.
pub fn screen_host(
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    ip: IpAddr,
) -> Result<(), Denial> {
    let flow = Flow {
        consumer,
        dst: SocketAddr::new(ip, 0),
        proto: Proto::Tcp,
        host: None,
    };
    denied(deny, global, &flow, true)?;
    global_permits(global, &flow, true)
}

fn decide(
    grant: &[Rule],
    deny: &[Rule],
    global: &Lists,
    flow: &Flow<'_>,
    portless: bool,
) -> Result<(), Denial> {
    internal_named(grant, global, flow.dst.ip())?;
    denied(deny, global, flow, portless)?;
    permits(grant, flow, portless)?;
    global_permits(global, flow, portless)
}

/// The internal-address rule (crs-t6dx, 0013 §10 step 2): a loopback, link-local or
/// unspecified `ip` is refused unless `grant` names its block, and the global allow list too
/// when there is one, so a wildcard cannot reopen it. Checked before any list.
fn internal_named(grant: &[Rule], global: &Lists, ip: IpAddr) -> Result<(), Denial> {
    let names = |rules: &[Rule]| rules.iter().any(|r| r.to.reaches(ip));
    if crate::prefix::internal(ip)
        && (!names(grant) || global.allow.as_deref().is_some_and(|a| !names(a)))
    {
        return Err(Denial::InternalAddress);
    }
    Ok(())
}

/// A flow to a name that an offer's owner resolves (0013 §15.3): the server never learns the
/// address, so rules are judged on the name and on the offer's whole network.
#[derive(Debug, Clone, Copy)]
pub struct NameFlow<'a> {
    pub consumer: Consumer<'a>,
    /// The host name, lower case.
    pub name: &'a str,
    pub port: u16,
    pub proto: Proto,
    /// The accepted offer whose domains answer for the name.
    pub net: &'a Prefix,
}

/// [`evaluate`] for a [`NameFlow`]. A deny rule matches when it names the host, or when it
/// could cover an address of the offer (`*`, or a network that overlaps it): the server cannot
/// know which address the owner will resolve, so it errs on the side of refusing. A grant
/// rule permits it when it names the host, or covers the whole offer; the global allow list
/// is held to the same test. The owner screens the resolved addresses again (§15.3).
pub fn evaluate_name(
    grant: &[Rule],
    deny: &[Rule],
    global: &Lists,
    flow: &NameFlow<'_>,
) -> Result<(), Denial> {
    // Only the port and protocol of the flow matter to a rule; there is no address yet.
    let port = Flow {
        consumer: flow.consumer,
        dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), flow.port),
        proto: flow.proto,
        host: Some(flow.name),
    };
    let first = |rules: &[Rule], global: bool| {
        rules
            .iter()
            .position(|r| {
                r.from.matches(&flow.consumer)
                    && r.to.may_name(flow.name, flow.net)
                    && r.port_proto(&port, false)
            })
            .map(|index| Denial::Deny { global, index })
    };
    if let Some(denial) = first(&global.deny, true).or_else(|| first(deny, false)) {
        return Err(denial);
    }
    let permits = |rules: &[Rule]| {
        let mut seen = false;
        for r in rules {
            if r.from.matches(&flow.consumer) && r.to.grants_name(flow.name, flow.net) {
                if r.port_proto(&port, false) {
                    return Ok(());
                }
                seen = true;
            }
        }
        Err(if seen {
            Denial::PortProto
        } else {
            Denial::NoAllowRule
        })
    };
    permits(grant)?;
    match &global.allow {
        Some(allow) => permits(allow).map_err(|_| Denial::GlobalAllow),
        None => Ok(()),
    }
}

/// A matching deny rule, the global list's first.
fn denied(deny: &[Rule], global: &Lists, flow: &Flow<'_>, portless: bool) -> Result<(), Denial> {
    match first_deny(&global.deny, true, flow, portless)
        .or_else(|| first_deny(deny, false, flow, portless))
    {
        Some(denial) => Err(denial),
        None => Ok(()),
    }
}

/// The first rule of `rules` (the global list when `global`) that denies `flow`.
fn first_deny(rules: &[Rule], global: bool, flow: &Flow<'_>, portless: bool) -> Option<Denial> {
    rules
        .iter()
        .position(|r| r.from.matches(&flow.consumer) && r.denies(flow, portless))
        .map(|index| Denial::Deny { global, index })
}

/// [`evaluate`] for a hub flow (0013 §6): `consumer` opens a `proto` flow to `dst`, in an offer
/// that `owner` owns. A `reach` rule's `from`, and a `deny` rule's of the consumer's own entry,
/// name the offerer; the global lists' `from` names the consumer, as for any other flow, so an
/// operator's global deny and allow list hold through the hub as they do for egress (§10,
/// T-RVPN-10). The order is §10's: the internal-address rule, the global deny, the entry's
/// deny, then `reach` AND the global allow list when there is one.
pub fn evaluate_hub(
    reach: &[Rule],
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    owner: &str,
    dst: SocketAddr,
    proto: Proto,
) -> Result<(), Denial> {
    let flow = Flow {
        consumer,
        dst,
        proto,
        host: None,
    };
    hub(reach, deny, global, &flow, owner, false)
}

/// [`evaluate_hub`] for a host with no port, as discovery of it (0013 §16.2): only a rule
/// that limits neither ports nor protocol covers it, as for [`evaluate_host`].
pub fn evaluate_hub_host(
    reach: &[Rule],
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    owner: &str,
    ip: IpAddr,
) -> Result<(), Denial> {
    let flow = Flow {
        consumer,
        dst: SocketAddr::new(ip, 0),
        proto: Proto::Tcp,
        host: None,
    };
    hub(reach, deny, global, &flow, owner, true)
}

/// [`evaluate_hub`] for a whole offered network `net`, as a consumer's discovery of it (0013
/// §16.2): the `from` of each list names whom it does for a flow. A deny refuses it only when
/// it covers all of `net` with no port or protocol limit, since a host it leaves out may still
/// be discovered; `reach` and the global allow list each need a rule that covers some of it.
pub fn evaluate_hub_net(
    reach: &[Rule],
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    owner: &str,
    net: &Prefix,
) -> Result<(), Denial> {
    let owner = Consumer::Identity {
        name: owner,
        address: None,
    };
    let first = |rules: &[Rule], who: &Consumer<'_>, global: bool| {
        rules
            .iter()
            .position(|r| r.from.matches(who) && r.to.covers_net(net) && r.whole_host())
            .map(|index| Denial::Deny { global, index })
    };
    if let Some(denial) =
        first(&global.deny, &consumer, true).or_else(|| first(deny, &owner, false))
    {
        return Err(denial);
    }
    let some = |rules: &[Rule], who: &Consumer<'_>| {
        rules
            .iter()
            .any(|r| r.from.matches(who) && r.to.overlaps_net(net))
    };
    if !some(reach, &owner) {
        return Err(Denial::NoAllowRule);
    }
    match &global.allow {
        Some(allow) if !some(allow, &consumer) => Err(Denial::GlobalAllow),
        _ => Ok(()),
    }
}

/// Whether [`evaluate_hub_host`] passes every host of the offered network `net` (crs-u66v):
/// for discovery that names no host, which only a consumer who may see all of the offer gets.
/// No deny that hides a host may touch `net`, and one rule of `reach`, and of the global allow
/// list when there is one, must reach all of it; rules that only reach it together do not
/// count, so this fails closed.
pub fn evaluate_hub_all(
    reach: &[Rule],
    deny: &[Rule],
    global: &Lists,
    consumer: Consumer<'_>,
    owner: &str,
    net: &Prefix,
) -> Result<(), Denial> {
    let owner = Consumer::Identity {
        name: owner,
        address: None,
    };
    let first = |rules: &[Rule], who: &Consumer<'_>, global: bool| {
        rules
            .iter()
            .position(|r| r.from.matches(who) && r.whole_host() && r.to.overlaps_net(net))
            .map(|index| Denial::Deny { global, index })
    };
    if let Some(denial) =
        first(&global.deny, &consumer, true).or_else(|| first(deny, &owner, false))
    {
        return Err(denial);
    }
    let all = |rules: &[Rule], who: &Consumer<'_>| {
        rules
            .iter()
            .any(|r| r.from.matches(who) && r.whole_host() && r.to.reaches_net(net))
    };
    if !all(reach, &owner) {
        return Err(Denial::NoAllowRule);
    }
    match &global.allow {
        Some(allow) if !all(allow, &consumer) => Err(Denial::GlobalAllow),
        _ => Ok(()),
    }
}

/// The hub's order (0013 §10) for `flow`, whose consumer the global lists name, in an offer
/// that `owner` owns, whom `reach` and `deny` name.
fn hub(
    reach: &[Rule],
    deny: &[Rule],
    global: &Lists,
    flow: &Flow<'_>,
    owner: &str,
    portless: bool,
) -> Result<(), Denial> {
    let to_owner = Flow {
        consumer: Consumer::Identity {
            name: owner,
            address: None,
        },
        ..*flow
    };
    internal_named(reach, global, flow.dst.ip())?;
    if let Some(denial) = first_deny(&global.deny, true, flow, portless)
        .or_else(|| first_deny(deny, false, &to_owner, portless))
    {
        return Err(denial);
    }
    permits(reach, &to_owner, portless)?;
    global_permits(global, flow, portless)
}

/// Some rule of `rules` covers the flow; why not if none does.
fn permits(rules: &[Rule], flow: &Flow<'_>, portless: bool) -> Result<(), Denial> {
    let ip = flow.dst.ip();
    let mut seen = false;
    for r in rules {
        if r.from.matches(&flow.consumer)
            && (r.to.reaches(ip) || (r.to.names(flow.host) && !crate::prefix::internal(ip)))
        {
            if r.port_proto(flow, portless) {
                return Ok(());
            }
            seen = true;
        }
    }
    Err(if seen {
        Denial::PortProto
    } else {
        Denial::NoAllowRule
    })
}

/// The global allow list, when there is one, permits the flow too.
fn global_permits(global: &Lists, flow: &Flow<'_>, portless: bool) -> Result<(), Denial> {
    match &global.allow {
        Some(allow) => permits(allow, flow, portless).map_err(|_| Denial::GlobalAllow),
        None => Ok(()),
    }
}

/// Read a policy file (0013 §10): JSON, `{"allow": [..], "deny": [..]}`, rules in either
/// form. `Err` is the message after the caller's own prefix.
pub fn parse_lists(text: &str) -> Result<Lists, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

/// Whether `pattern` matches `text`: `*` is any run of characters, `?` one, and everything
/// else itself. No regexes: the trap documented in Go's `--authfile` help.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    // Where the last `*` was, and the text position it has consumed up to.
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mappings::Proto;
    use crate::prefix::Prefix;
    use std::net::{IpAddr, SocketAddr};

    fn rule(s: &str) -> Rule {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn rules(list: &[&str]) -> Vec<Rule> {
        list.iter().map(|s| rule(s)).collect()
    }

    /// `bob` (pool address 100.64.0.9) opens a hub flow to `dst` in `lab`'s offer.
    fn hub(reach: &[&str], deny: &[&str], global: &Lists, dst: &str) -> Result<(), Denial> {
        let bob = Consumer::Identity {
            name: "bob",
            address: Some("100.64.0.9".parse().unwrap()),
        };
        let dst: SocketAddr = dst.parse().unwrap();
        evaluate_hub(
            &rules(reach),
            &rules(deny),
            global,
            bob,
            "lab",
            dst,
            Proto::Tcp,
        )
    }

    /// Crs-fu28, 0013 §6, §10: the `from` of `reach` and of the entry's own `deny` names the
    /// owner; the global lists' `from` names the consumer, by name or pool address.
    #[test]
    fn a_hub_flow_matches_reach_by_owner_and_the_global_lists_by_consumer() {
        let reach = ["lab -> 10.8.0.0/16"];
        let none = Lists::default();
        assert_eq!(hub(&reach, &[], &none, "10.8.1.5:22"), Ok(()));
        assert_eq!(
            hub(&["bob -> 10.8.0.0/16"], &[], &none, "10.8.1.5:22"),
            Err(Denial::NoAllowRule)
        );
        assert_eq!(
            hub(&reach, &["lab -> 10.8.1.5"], &none, "10.8.1.5:22"),
            Err(Denial::Deny {
                global: false,
                index: 0
            })
        );
        assert_eq!(
            hub(&reach, &["bob -> 10.8.1.5"], &none, "10.8.1.5:22"),
            Ok(())
        );
        let global = |allow: Option<&[&str]>, deny: &[&str]| Lists {
            allow: allow.map(rules),
            deny: rules(deny),
        };
        for by in ["bob -> 10.8.1.5", "100.64.0.0/16 -> 10.8.1.5", "10.8.1.5"] {
            assert_eq!(
                hub(&reach, &[], &global(None, &[by]), "10.8.1.5:22"),
                Err(Denial::Deny {
                    global: true,
                    index: 0
                }),
                "{by}"
            );
        }
        assert_eq!(
            hub(
                &reach,
                &[],
                &global(None, &["lab -> 10.8.1.5"]),
                "10.8.1.5:22"
            ),
            Ok(()),
            "a global deny names the consumer, never the owner"
        );
        let allow = global(Some(&["bob -> 10.8.1.0/24"]), &[]);
        assert_eq!(hub(&reach, &[], &allow, "10.8.1.5:22"), Ok(()));
        assert_eq!(
            hub(&reach, &[], &allow, "10.8.2.5:22"),
            Err(Denial::GlobalAllow)
        );
        assert_eq!(
            hub(
                &reach,
                &[],
                &global(Some(&["lab -> 10.8.0.0/16"]), &[]),
                "10.8.1.5:22"
            ),
            Err(Denial::GlobalAllow),
            "the global allow list names the consumer, never the owner"
        );
    }

    /// Crs-fu28: the internal-address rule comes first for hub flows too: `reach` and the
    /// global allow list (when there is one) must both name the block.
    #[test]
    fn a_hub_flow_to_an_internal_address_needs_rules_that_name_it() {
        let none = Lists::default();
        assert_eq!(
            hub(&["lab -> *"], &[], &none, "169.254.169.254:80"),
            Err(Denial::InternalAddress)
        );
        assert_eq!(
            hub(&["lab -> 169.254.0.0/16"], &[], &none, "169.254.169.254:80"),
            Ok(())
        );
        let allow = Lists {
            allow: Some(rules(&["*"])),
            deny: vec![],
        };
        assert_eq!(
            hub(
                &["lab -> 169.254.0.0/16"],
                &[],
                &allow,
                "169.254.169.254:80"
            ),
            Err(Denial::InternalAddress)
        );
    }

    fn net(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn flow<'a>(consumer: Consumer<'a>, dst: &str, proto: Proto) -> Flow<'a> {
        Flow {
            consumer,
            dst: dst.parse::<SocketAddr>().unwrap(),
            proto,
            host: None,
        }
    }

    fn name_flow<'a>(name: &'a str, port: u16, net: &'a Prefix) -> NameFlow<'a> {
        NameFlow {
            consumer: Consumer::Local,
            name,
            port,
            proto: Proto::Tcp,
            net,
        }
    }

    fn judge(grant: &[&str], deny: &[&str], name: &str) -> Result<(), Denial> {
        let offer = net("10.8.0.0/16");
        evaluate_name(
            &rules(grant),
            &rules(deny),
            &Lists::default(),
            &name_flow(name, 443, &offer),
        )
    }

    /// 0013 §15.3: a rule that names the host, or covers the whole offer, grants a name flow.
    #[test]
    fn a_name_flow_is_granted_by_a_host_rule_or_a_rule_for_the_whole_offer() {
        assert_eq!(
            judge(&["@local -> *.home.lan"], &[], "nas.home.lan"),
            Ok(())
        );
        assert_eq!(
            judge(&["@local -> nas.home.lan:443"], &[], "nas.home.lan"),
            Ok(())
        );
        assert_eq!(
            judge(&["@local -> 10.8.0.0/16"], &[], "nas.home.lan"),
            Ok(())
        );
        assert_eq!(
            judge(&["@local -> 10.0.0.0/8"], &[], "nas.home.lan"),
            Ok(())
        );
    }

    #[test]
    fn a_name_flow_needs_a_rule_that_covers_it() {
        let no = Err(Denial::NoAllowRule);
        assert_eq!(judge(&[], &[], "nas.home.lan"), no);
        assert_eq!(judge(&["@local -> *.other.lan"], &[], "nas.home.lan"), no);
        // Part of the offer is not the offer: the answer may fall outside it.
        assert_eq!(judge(&["@local -> 10.8.1.0/24"], &[], "nas.home.lan"), no);
        // `*.home.lan` is one label deep; it does not cover the suffix itself.
        assert_eq!(judge(&["@local -> *.home.lan"], &[], "home.lan"), no);
        assert_eq!(
            judge(&["@local -> *.home.lan:22"], &[], "nas.home.lan"),
            Err(Denial::PortProto)
        );
    }

    #[test]
    fn a_deny_that_names_the_host_or_could_cover_the_offer_refuses_a_name_flow() {
        let all = ["@local -> *"];
        for deny in [
            "@local -> nas.home.lan",
            "@local -> *.home.lan",
            "@local -> *",
            "@local -> 10.8.4.0/24",
            "@local -> 10.0.0.0/8",
        ] {
            assert_eq!(
                judge(&all, &[deny], "nas.home.lan"),
                Err(Denial::Deny {
                    global: false,
                    index: 0
                }),
                "{deny}"
            );
        }
        // A deny elsewhere, on another port, or for another consumer leaves it alone.
        for deny in [
            "@local -> 192.168.0.0/16",
            "@local -> *.other.lan",
            "@local -> nas.home.lan:22",
            "alice -> *",
        ] {
            assert_eq!(judge(&all, &[deny], "nas.home.lan"), Ok(()), "{deny}");
        }
    }

    #[test]
    fn the_global_lists_judge_a_name_flow_too() {
        let offer = net("10.8.0.0/16");
        let flow = name_flow("nas.home.lan", 443, &offer);
        let grant = rules(&["@local -> *"]);
        let denies = Lists {
            allow: None,
            deny: rules(&["@local -> *.home.lan"]),
        };
        assert_eq!(
            evaluate_name(&grant, &[], &denies, &flow),
            Err(Denial::Deny {
                global: true,
                index: 0
            })
        );
        let allows = Lists {
            allow: Some(rules(&["@local -> 172.16.0.0/12"])),
            deny: vec![],
        };
        assert_eq!(
            evaluate_name(&grant, &[], &allows, &flow),
            Err(Denial::GlobalAllow)
        );
    }

    fn alice() -> Consumer<'static> {
        Consumer::Identity {
            name: "alice",
            address: Some("100.64.0.9".parse::<IpAddr>().unwrap()),
        }
    }

    fn ok(grant: &[&str], deny: &[&str], global: &Lists, f: &Flow) -> bool {
        evaluate(&rules(grant), &rules(deny), global, f).is_ok()
    }

    fn denial(grant: &[&str], deny: &[&str], global: &Lists, f: &Flow) -> String {
        evaluate(&rules(grant), &rules(deny), global, f)
            .unwrap_err()
            .to_string()
    }

    /// 0013 §10: `TO[:PORTS][/PROTO]`, with an optional `FROM ->`; a host is `/32`.
    #[test]
    fn the_compact_form_reads_and_prints() {
        for (text, shown) in [
            ("192.168.1.0/24", "192.168.1.0/24"),
            ("192.168.1.0/24:22,443/tcp", "192.168.1.0/24:22,443/tcp"),
            ("10.0.0.0/8/udp", "10.0.0.0/8/udp"),
            ("10.1.2.3:8000-8099", "10.1.2.3/32:8000-8099"),
            ("fd00::/8", "fd00::/8"),
            ("fd00::5/128:53/udp", "fd00::5/128:53/udp"),
            ("ops-* -> 10.0.0.0/8:22", "ops-* -> 10.0.0.0/8:22"),
            ("@local->10.0.0.0/8", "@local -> 10.0.0.0/8"),
            ("@any -> *", "@any -> *"),
            ("100.64.0.0/16 -> *:443/tcp", "100.64.0.0/16 -> *:443/tcp"),
        ] {
            assert_eq!(rule(text).to_string(), shown, "{text}");
            assert_eq!(rule(shown), rule(text), "{text}");
        }
    }

    /// Whole-octet wildcards are sugar for a CIDR; anything else fails the load.
    #[test]
    fn octet_wildcards_are_cidr_sugar() {
        for (text, cidr) in [
            ("10.*", "10.0.0.0/8"),
            ("10.*.*.*", "10.0.0.0/8"),
            ("10.1.*.*", "10.1.0.0/16"),
            ("192.168.1.*", "192.168.1.0/24"),
            ("192.168.*:22/tcp", "192.168.0.0/16:22/tcp"),
        ] {
            assert_eq!(rule(text), rule(cidr), "{text}");
            assert_eq!(rule(text).to_string(), rule(cidr).to_string(), "{text}");
        }
        for bad in [
            "10.*.1.*",
            "1*.2.3.4",
            "10.1.2.3.*",
            "300.*",
            "*.1",
            "fd00::*",
        ] {
            let err = bad.parse::<Rule>().unwrap_err();
            assert!(
                err.contains(&format!("invalid rule {bad:?}")),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn a_bad_rule_names_itself_and_why() {
        for (bad, why) in [
            ("", "no destination"),
            ("ops-* ->", "no destination"),
            ("10.0.0.0/8:", "ports"),
            ("10.0.0.0/8:0", "ports"),
            ("10.0.0.0/8:9-1", "ports"),
            ("10.0.0.0/8:22/icmp", "protocol"),
            ("10.0.0.1/8", "bits set beyond"),
            ("@nobody -> 10.0.0.0/8", "unknown source"),
            ("-> 10.0.0.0/8", "no source"),
            ("not a host", "expected a CIDR, an address or a host name"),
        ] {
            let err = bad.parse::<Rule>().unwrap_err();
            assert!(
                err.contains(&format!("invalid rule {bad:?}")),
                "{bad}: {err}"
            );
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    /// The JSON object form is the compact one's twin; unknown fields fail.
    #[test]
    fn the_json_form_matches_the_compact_form() {
        let json: Rule = serde_json::from_str(
            r#"{"from":"ops-*","to":"192.168.1.0/24","ports":"22,443","proto":"tcp"}"#,
        )
        .unwrap();
        assert_eq!(json, rule("ops-* -> 192.168.1.0/24:22,443/tcp"));
        let bare: Rule = serde_json::from_str(r#"{"to":"10.*"}"#).unwrap();
        assert_eq!(bare, rule("10.0.0.0/8"));
        for bad in [
            r#"{"to":"10.0.0.0/8","bogus":1}"#,
            r#"{"from":"a"}"#,
            r#"{"to":"10.*.1.*"}"#,
            r#"{"to":"10.0.0.0/8","ports":"x"}"#,
            r#"{"to":"10.0.0.0/8","proto":"icmp"}"#,
        ] {
            assert!(serde_json::from_str::<Rule>(bad).is_err(), "{bad}");
        }
        let lists: Lists =
            serde_json::from_str(r#"{"allow":[{"to":"10.*"}],"deny":[{"to":"10.1.*"}]}"#).unwrap();
        assert_eq!(
            (lists.allow.as_ref().map(Vec::len), lists.deny.len()),
            (Some(1), 1)
        );
        assert_eq!(
            serde_json::from_str::<Lists>("{}").unwrap(),
            Lists::default()
        );
        assert!(serde_json::from_str::<Lists>(r#"{"permit":[]}"#).is_err());
    }

    /// `*` any run of characters, `?` one, nothing else: no regexes.
    #[test]
    fn identity_globs_match_names_only() {
        for (pat, name, want) in [
            ("*", "alice", true),
            ("*", "", true),
            ("ops-*", "ops-1", true),
            ("ops-*", "ops-", true),
            ("ops-*", "dev-ops-1", false),
            ("a?ice", "alice", true),
            ("a?ice", "aice", false),
            ("*-gw", "office-gw", true),
            ("a*c*e", "abcde", true),
            ("a*c*e", "abde", false),
            ("a.c", "abc", false),
            ("[ab]", "a", false),
            ("alice", "alice", true),
            ("alice", "Alice", false),
        ] {
            assert_eq!(glob_match(pat, name), want, "{pat} vs {name:?}");
        }
    }

    /// Who a rule speaks for: `*` and globs are identities, `@local` the server's own
    /// proxies, `@any` all of them, a CIDR the consumer's pool address.
    #[test]
    fn a_source_selects_the_consumer() {
        fn tcp(c: Consumer<'_>) -> Flow<'_> {
            flow(c, "10.1.2.3:22", Proto::Tcp)
        }
        let global = Lists::default();
        let bob = Consumer::Identity {
            name: "bob",
            address: None,
        };
        for (grant, who, want) in [
            ("alice -> 10.0.0.0/8", alice(), true),
            ("alice -> 10.0.0.0/8", bob, false),
            ("10.0.0.0/8", bob, true),
            ("* -> 10.0.0.0/8", bob, true),
            ("* -> 10.0.0.0/8", Consumer::Local, false),
            ("@local -> 10.0.0.0/8", Consumer::Local, true),
            ("@local -> 10.0.0.0/8", alice(), false),
            ("@any -> 10.0.0.0/8", Consumer::Local, true),
            ("@any -> 10.0.0.0/8", bob, true),
            ("100.64.0.0/16 -> 10.0.0.0/8", alice(), true),
            ("100.65.0.0/16 -> 10.0.0.0/8", alice(), false),
            ("100.64.0.0/16 -> 10.0.0.0/8", bob, false),
            ("100.64.0.0/16 -> 10.0.0.0/8", Consumer::Local, false),
        ] {
            assert_eq!(
                ok(&[grant], &[], &global, &tcp(who)),
                want,
                "{grant} for {who:?}"
            );
        }
    }

    /// 0013 §10 step 2: internal addresses first. A wildcard, in a grant or a list, never
    /// reopens them; only a rule wholly inside the block names them, and the global allow
    /// list must name them too.
    #[test]
    fn internal_addresses_are_refused_before_any_list() {
        let global = Lists::default();
        let metadata = flow(alice(), "169.254.169.254:80", Proto::Tcp);
        let local = flow(alice(), "127.0.0.1:8080", Proto::Tcp);
        for broad in ["*", "0.0.0.0/0", "@any -> *", "169.254.0.0/15", "127.*"] {
            assert_eq!(
                denial(&[broad], &[], &global, &metadata),
                "internal address",
                "{broad}"
            );
        }
        assert!(ok(&["169.254.169.254/32"], &[], &global, &metadata));
        assert!(ok(&["127.0.0.0/8:8080"], &[], &global, &local));
        assert!(!ok(&["127.0.0.0/8:8081"], &[], &global, &local));
        let wide = Lists {
            allow: Some(rules(&["*"])),
            deny: vec![],
        };
        assert_eq!(
            denial(&["127.0.0.1/32"], &[], &wide, &local),
            "internal address",
            "a global `*` does not name 127.0.0.1"
        );
        let named = Lists {
            allow: Some(rules(&["127.0.0.1/32"])),
            deny: vec![],
        };
        assert!(ok(&["127.0.0.1/32"], &[], &named, &local));
        let v6 = flow(alice(), "[::1]:22", Proto::Tcp);
        let mapped = flow(alice(), "[::ffff:127.0.0.1]:22", Proto::Tcp);
        assert!(!ok(&["::/0"], &[], &global, &v6));
        assert!(ok(&["::1/128"], &[], &global, &v6));
        assert!(!ok(&["0.0.0.0/0"], &[], &global, &mapped));
    }

    /// Deny wins over every allow, the global deny first, then the identity's.
    #[test]
    fn deny_wins() {
        let to = flow(alice(), "192.168.1.1:22", Proto::Tcp);
        let global = Lists {
            allow: None,
            deny: rules(&["ops-* -> 192.168.9.0/24"]),
        };
        assert!(ok(&["192.168.0.0/16"], &[], &global, &to));
        assert_eq!(
            denial(&["192.168.0.0/16"], &["192.168.1.1/32"], &global, &to),
            "deny[0]"
        );
        assert_eq!(
            denial(
                &["192.168.0.0/16"],
                &["10.*", "192.168.1.*:22"],
                &global,
                &to
            ),
            "deny[1]"
        );
        assert!(ok(
            &["192.168.0.0/16"],
            &["192.168.1.1/32:443"],
            &global,
            &to
        ));
        assert!(ok(
            &["192.168.0.0/16"],
            &["192.168.1.1/32/udp"],
            &global,
            &to
        ));
        let global = Lists {
            allow: None,
            deny: rules(&["alice -> 192.168.1.*"]),
        };
        assert_eq!(
            denial(&["192.168.0.0/16"], &["10.*"], &global, &to),
            "global deny[0]"
        );
        let other = flow(
            Consumer::Identity {
                name: "carol",
                address: None,
            },
            "192.168.1.1:22",
            Proto::Tcp,
        );
        assert!(
            ok(&["192.168.0.0/16"], &[], &global, &other),
            "the deny names alice"
        );
    }

    /// Grant AND the global allow list when one exists; without one, only the grant.
    #[test]
    fn the_grant_and_the_global_allow_must_both_permit() {
        let to = |dst| flow(alice(), dst, Proto::Tcp);
        let none = Lists::default();
        assert!(ok(&["10.0.0.0/8"], &[], &none, &to("10.1.1.1:22")));
        assert_eq!(
            denial(&["10.0.0.0/8"], &[], &none, &to("11.1.1.1:22")),
            "no allow rule"
        );
        let global = Lists {
            allow: Some(rules(&["10.1.0.0/16"])),
            deny: vec![],
        };
        assert!(ok(&["10.0.0.0/8"], &[], &global, &to("10.1.1.1:22")));
        assert_eq!(
            denial(&["10.0.0.0/8"], &[], &global, &to("10.2.1.1:22")),
            "global allow list"
        );
        assert_eq!(
            denial(&["11.0.0.0/8"], &[], &global, &to("10.1.1.1:22")),
            "no allow rule"
        );
        let empty = Lists {
            allow: Some(vec![]),
            deny: vec![],
        };
        assert_eq!(
            denial(&["10.0.0.0/8"], &[], &empty, &to("10.1.1.1:22")),
            "global allow list"
        );
        assert_eq!(denial(&[], &[], &none, &to("10.1.1.1:22")), "no allow rule");
    }

    /// Ports and protocol are part of each rule's match: `:443/tcp` never admits UDP.
    #[test]
    fn ports_and_protocol_are_inside_each_rule() {
        let none = Lists::default();
        let grant = ["10.0.0.0/8:22,8000-8099/tcp", "10.9.0.0/16/udp"];
        for (dst, proto, want) in [
            ("10.1.1.1:22", Proto::Tcp, true),
            ("10.1.1.1:8050", Proto::Tcp, true),
            ("10.1.1.1:22", Proto::Udp, false),
            ("10.1.1.1:23", Proto::Tcp, false),
            ("10.9.1.1:1", Proto::Udp, true),
            ("10.9.1.1:1", Proto::Tcp, false),
            ("10.1.1.1:443", Proto::Tcp, false),
            ("10.1.1.1:1000", Proto::Tcp, false),
        ] {
            assert_eq!(
                ok(&grant, &[], &none, &flow(alice(), dst, proto)),
                want,
                "{dst} {proto}"
            );
        }
        assert_eq!(
            denial(
                &grant,
                &[],
                &none,
                &flow(alice(), "10.1.1.1:23", Proto::Tcp)
            ),
            "port/proto"
        );
        // A range covers privileged ports: a flow only dials out (crs-0q7l).
        assert!(ok(
            &["10.0.0.0/8:1-65535"],
            &[],
            &none,
            &flow(alice(), "10.1.1.1:443", Proto::Tcp)
        ));
        // Each rule is its own match: the port of one rule does not widen another.
        let mixed = ["10.0.0.0/8:22", "10.1.0.0/16:443"];
        assert!(!ok(
            &mixed,
            &[],
            &none,
            &flow(alice(), "10.2.0.1:443", Proto::Tcp)
        ));
        assert!(ok(
            &mixed,
            &[],
            &none,
            &flow(alice(), "10.1.0.1:443", Proto::Tcp)
        ));
        let _ = net("10.0.0.0/8");
    }

    /// `bob` may see every host of `lab`'s offer `offer` (crs-u66v).
    fn hub_all(reach: &[&str], deny: &[&str], global: &Lists, offer: &str) -> Result<(), Denial> {
        let bob = Consumer::Identity {
            name: "bob",
            address: None,
        };
        evaluate_hub_all(&rules(reach), &rules(deny), global, bob, "lab", &net(offer))
    }

    /// Crs-u66v: seeing every host of an offer takes one reach rule, and one global allow rule
    /// when there is a list, that each reach all of it, and no deny that touches it. Rules that
    /// only cover it together, `*` over internal addresses, and an IPv4 rule over IPv4-mapped
    /// ones do not count: what is not sure to be seen is not.
    #[test]
    fn seeing_all_of_an_offer_takes_one_rule_that_reaches_all_of_it() {
        let none = Lists::default();
        let lan = "192.168.1.0/24";
        assert_eq!(hub_all(&["lab -> 192.168.0.0/16"], &[], &none, lan), Ok(()));
        assert_eq!(hub_all(&["lab -> *"], &[], &none, lan), Ok(()));
        assert_eq!(
            hub_all(&["lab -> 192.168.1.16/28"], &[], &none, lan),
            Err(Denial::NoAllowRule)
        );
        assert_eq!(
            hub_all(
                &["lab -> 192.168.1.0/25", "lab -> 192.168.1.128/25"],
                &[],
                &none,
                lan
            ),
            Err(Denial::NoAllowRule),
            "two halves together"
        );
        assert_eq!(
            hub_all(&["lab -> *"], &["lab -> 192.168.1.66"], &none, lan),
            Err(Denial::Deny {
                global: false,
                index: 0
            })
        );
        let global = Lists {
            deny: rules(&["bob -> 192.168.1.66"]),
            ..Lists::default()
        };
        assert_eq!(
            hub_all(&["lab -> *"], &[], &global, lan),
            Err(Denial::Deny {
                global: true,
                index: 0
            })
        );
        let slice = Lists {
            allow: Some(rules(&["bob -> 192.168.1.16/28"])),
            ..Lists::default()
        };
        assert_eq!(
            hub_all(&["lab -> *"], &[], &slice, lan),
            Err(Denial::GlobalAllow)
        );
        assert_eq!(
            hub_all(&["lab -> *"], &[], &none, "169.254.0.0/16"),
            Err(Denial::NoAllowRule),
            "* reaches no internal address"
        );
        assert_eq!(
            hub_all(&["lab -> 169.254.0.0/16"], &[], &none, "169.254.0.0/16"),
            Ok(())
        );
        assert_eq!(
            hub_all(&["lab -> ::/0"], &[], &none, "::ffff:192.168.1.0/120"),
            Err(Denial::NoAllowRule),
            "::/0 reaches no IPv4-mapped address"
        );
    }
}
