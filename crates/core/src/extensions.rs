//! chisel-rs extension negotiation (decision 0005 §2, §4): the client's offer inside the
//! `config` JSON, the server's answer in the `config` success reply, and the agreed set.
//!
//! An extension takes part by adding a [`Capability`] to the lists the client and the server
//! build from their configs; everything else here is shared.
//!
//! [`Extensions`] is visible because `chisel_rs::client` re-exports it: use it from there.
//! The rest is internal, like everything else in this crate.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The top-level key of the offer in the `config` JSON, and of the answer in the reply.
#[doc(hidden)]
pub const KEY: &str = "ChiselRsExtensions";

/// The version of the offer/answer envelope itself (`V`).
#[doc(hidden)]
pub const ENVELOPE: u32 = 1;

/// One extension a peer implements, as negotiation sees it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// Short lowercase name, such as `identity` (§4).
    pub name: &'static str,
    /// Every version this peer implements.
    pub versions: &'static [u32],
    /// It uses SSH requests or channel types of its own, named `<name>@<domain>`, so it is
    /// agreed only with a domain (§4).
    pub wire_names: bool,
}

/// One peer's side of the negotiation: what it implements and its wire-name domain. A peer
/// without `--extended` has none, and negotiates nothing.
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Negotiation {
    pub capabilities: Vec<Capability>,
    /// `--extension-domain`; on a client, the domain it pins (§4).
    pub domain: Option<String>,
}

impl Negotiation {
    /// A handle's negotiation from its config: `None` without `extended`. An invalid domain is
    /// a config error (§4). [`require_extended`] has already checked the extension settings.
    pub fn from_config(
        extended: bool,
        domain: &str,
        capabilities: Vec<Capability>,
    ) -> Result<Option<Negotiation>, String> {
        if !extended {
            return Ok(None);
        }
        let domain = (!domain.is_empty()).then(|| domain.to_owned());
        if let Some(d) = &domain {
            validate_domain(d)?;
        }
        Ok(Some(Negotiation {
            capabilities,
            domain,
        }))
    }
}

/// Decision 0005 §1, §7: extension settings are valid only with extension mode on. `used`
/// names the extension settings given; the error names the first and `extended`, the name of
/// the switch (`extended` in a `Config`, `--extended` on the command line).
#[doc(hidden)]
pub fn require_extended(on: bool, used: &[&str], extended: &str) -> Result<(), String> {
    match used.first() {
        Some(setting) if !on => Err(format!("{setting} requires {extended}")),
        _ => Ok(()),
    }
}

/// Decision 0005 §4: an extension with wire names is agreed only with an extension domain, so
/// a setting that needs one is an error without it. `used` names the settings given that need
/// a domain; the error names the first and `domain`, the name of the domain setting.
#[doc(hidden)]
pub fn require_domain(has_domain: bool, used: &[&str], domain: &str) -> Result<(), String> {
    match used.first() {
        Some(setting) if !has_domain => Err(format!("{setting} requires {domain}")),
        _ => Ok(()),
    }
}

/// The client's offer: for each extension name, every version it implements.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    #[serde(rename = "V")]
    pub v: u32,
    #[serde(rename = "Offer")]
    pub offer: BTreeMap<String, Vec<u32>>,
    /// Per-extension data from the dialer, keyed by capability name (decision 0016 §3), as the
    /// answer's `Data` is the acceptor's.
    #[serde(rename = "Data", default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, serde_json::Value>,
}

impl Offer {
    /// The offer of a client implementing `capabilities`.
    pub fn of(capabilities: &[Capability]) -> Offer {
        Offer {
            v: ENVELOPE,
            offer: capabilities
                .iter()
                .map(|c| (c.name.to_owned(), c.versions.to_vec()))
                .collect(),
            data: BTreeMap::new(),
        }
    }

    /// The offer in a `config` request payload. `None` when there is none, or when it cannot
    /// be read: the server then answers as it would a plain client.
    pub fn from_config(payload: &[u8]) -> Option<Offer> {
        under_key(payload)
    }
}

/// The server's answer: at most one version per offered name, per-extension data, and the
/// server's domain.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    #[serde(rename = "V")]
    pub v: u32,
    #[serde(rename = "Accept")]
    pub accept: BTreeMap<String, u32>,
    /// Per-extension data, keyed by capability name; each extension defines its object
    /// (decision 0006 §6). The server fills it after [`Answer::select`].
    #[serde(rename = "Data", default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "Domain", default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl Answer {
    /// The server's choice for `offer`: for each of its `capabilities` that was offered, the
    /// highest version both sides implement. Without a `domain`, extensions that need wire
    /// names are left out (§4).
    pub fn select(offer: &Offer, capabilities: &[Capability], domain: Option<&str>) -> Answer {
        let accept = capabilities
            .iter()
            .filter(|c| domain.is_some() || !c.wire_names)
            .filter_map(|c| {
                let offered = offer.offer.get(c.name)?;
                let best = c.versions.iter().filter(|v| offered.contains(v)).max()?;
                Some((c.name.to_owned(), *best))
            })
            .collect();
        Answer {
            v: ENVELOPE,
            accept,
            data: BTreeMap::new(),
            domain: domain.map(str::to_owned),
        }
    }

    /// What this answer agrees.
    pub fn agreed(&self) -> Extensions {
        Extensions::of(self.clone(), |_| true)
    }

    /// The `config` success reply payload: `{"ChiselRsExtensions":{…}}`.
    pub fn encode(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Reply<'a> {
            #[serde(rename = "ChiselRsExtensions")]
            answer: &'a Answer,
        }
        serde_json::to_vec(&Reply { answer: self }).expect("serialises")
    }
}

/// What was agreed for one connection: each extension at one version, and the session's
/// wire-name domain. Empty is compatible mode, plain chisel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions {
    versions: BTreeMap<String, u32>,
    data: BTreeMap<String, serde_json::Value>,
    domain: Option<String>,
}

impl Extensions {
    /// The extensions `answer` agrees that `keep` keeps, with their data.
    fn of(answer: Answer, keep: impl Fn(&str) -> bool) -> Extensions {
        let versions: BTreeMap<String, u32> =
            answer.accept.into_iter().filter(|(n, _)| keep(n)).collect();
        let data = answer
            .data
            .into_iter()
            .filter(|(n, _)| versions.contains_key(n))
            .collect();
        Extensions {
            versions,
            data,
            domain: answer.domain,
        }
    }

    /// The server's data for agreed extension `name` (decision 0006 §6), as its JSON object.
    /// Internal: each extension shows its data through accessors of its own.
    #[doc(hidden)]
    pub fn data(&self, name: &str) -> Option<&serde_json::Value> {
        self.data.get(name)
    }

    /// The identity the server bound to this session's client key (decision 0006 §6); `None`
    /// for a session authenticated by password, or without `identity` agreed.
    pub fn identity(&self) -> Option<IdentityData> {
        let data = self.data(crate::identities::CAPABILITY.name)?;
        let data: IdentityData = serde_json::from_value(data.clone()).ok()?;
        // A bound identity names the key or the certificate that bound it.
        (!data.key.is_empty() || self.certificate_sha256().is_some()).then_some(data)
    }

    /// The `SHA256:` fingerprint of the client certificate that bound this session's identity
    /// (`identity` v2, decision 0006 §11.2); `None` for a key session.
    pub fn certificate_sha256(&self) -> Option<&str> {
        self.data(crate::identities::CAPABILITY.name)?
            .get("Cert")?
            .as_str()
    }

    /// The agreed version of extension `name`; `None` when it was not agreed.
    pub fn version(&self, name: &str) -> Option<u32> {
        self.versions.get(name).copied()
    }

    /// Nothing was agreed: compatible mode.
    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    /// The agreed extensions and their versions, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.versions.iter().map(|(n, v)| (n.as_str(), *v))
    }

    /// The domain for this session's wire names (`<name>@<domain>`), from the server.
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }
}

/// The identity a server bound to a session authenticated by key (decision 0006 §6): sent as
/// the answer's `Data.identity`, and read by [`Extensions::identity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityData {
    /// The identity's name, from the server's identities file.
    #[serde(rename = "Name")]
    pub name: String,
    /// The key's fingerprint, `SHA256:…` as `ssh-keygen -lf` prints it; empty, and left out,
    /// for a session that signed in by certificate alone (decision 0006 §11.2).
    #[serde(rename = "Key", default, skip_serializing_if = "String::is_empty")]
    pub key: String,
}

impl IdentityData {
    /// The value for the answer's `Data` map, under the `identity` capability's name.
    #[doc(hidden)]
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("strings serialise")
    }

    /// [`Self::to_value`], with `Cert` for a session its client certificate bound (decision
    /// 0006 §11.2). `Cert` is not a field: this struct's published fields cannot grow.
    #[doc(hidden)]
    pub fn to_value_bound(&self, sha256: Option<&str>) -> serde_json::Value {
        let mut value = self.to_value();
        if let Some(sha256) = sha256 {
            value["Cert"] = sha256.into();
        }
        value
    }
}

/// `name/version` pairs, as the logs show them: `identity/1, vpn/2`.
impl fmt::Display for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (name, v)) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{name}/{v}")?;
        }
        Ok(())
    }
}

/// How a client reads the answer to its offer.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No payload: Go chisel, or chisel-rs without `--extended`.
    NotNegotiated,
    /// A payload that is not a valid answer to this offer: use plain mode.
    Malformed,
    /// A valid answer (possibly accepting nothing).
    Agreed(Extensions),
    /// A valid answer whose domain is not the one the client pinned: the extensions that need
    /// wire names are dropped, the others kept.
    DomainMismatch {
        extensions: Extensions,
        answered: Option<String>,
    },
}

/// Read the `config` success payload `payload` as the answer to `offer`, made from this
/// client's `capabilities`. `pinned` is the client's own domain, if it set one.
#[doc(hidden)]
pub fn read_answer(
    payload: &[u8],
    offer: &Offer,
    capabilities: &[Capability],
    pinned: Option<&str>,
) -> Outcome {
    if payload.is_empty() {
        return Outcome::NotNegotiated;
    }
    let Some(answer) = parse_answer(payload) else {
        return Outcome::Malformed;
    };
    let capability = |name: &str| capabilities.iter().find(|c| c.name == name);
    for (name, v) in &answer.accept {
        let offered = offer.offer.get(name).is_some_and(|vs| vs.contains(v));
        let needs_domain = capability(name).is_none_or(|c| c.wire_names);
        if !offered || (needs_domain && answer.domain.is_none()) {
            return Outcome::Malformed;
        }
    }
    match pinned {
        Some(p) if answer.domain.as_deref() != Some(p) => {
            let answered = answer.domain.clone();
            let mut extensions =
                Extensions::of(answer, |n| capability(n).is_some_and(|c| !c.wire_names));
            extensions.domain = None;
            Outcome::DomainMismatch {
                extensions,
                answered,
            }
        }
        // Every accepted name was offered, so this client implements it.
        _ => Outcome::Agreed(Extensions::of(answer, |_| true)),
    }
}

/// The answer in `payload`, when it is one: the right envelope version and a valid domain.
fn parse_answer(payload: &[u8]) -> Option<Answer> {
    let answer: Answer = under_key(payload)?;
    let domain_ok = answer
        .domain
        .as_deref()
        .is_none_or(|d| validate_domain(d).is_ok());
    (answer.v == ENVELOPE && domain_ok).then_some(answer)
}

/// The envelope under [`KEY`] in the JSON object `payload`, when there is one that reads as a `T`.
fn under_key<T: serde::de::DeserializeOwned>(payload: &[u8]) -> Option<T> {
    let mut value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    serde_json::from_value(value.get_mut(KEY)?.take()).ok()
}

/// A short lowercase identifier (§4): `a-z`, digits and `-`, starting with a letter, at most
/// 32 bytes. Extension capability and wire names (0016 §3), counters and audit operations are
/// such names, and the CLI checks `--extension NAME` with it before the extension API sees it.
#[doc(hidden)]
pub fn is_identifier(s: &str) -> bool {
    s.len() <= 32
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// A wire-name domain (§4): dot-separated labels of ASCII letters, digits and `-`, each 1 to
/// 63 bytes and not starting or ending with `-`, at most 253 bytes in all. So no `@`.
#[doc(hidden)]
pub fn validate_domain(domain: &str) -> Result<(), String> {
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if domain.len() <= 253 && domain.split('.').all(label_ok) {
        Ok(())
    } else {
        Err(format!(
            "invalid extension domain {domain:?}: expected a hostname such as example.org"
        ))
    }
}
