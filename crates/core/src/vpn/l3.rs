//! The negotiation of the L3 packet mode (decision 0019 §3, §8, slice L1): the `vpn-l3`
//! capability, the [`Mode`] of a session, the client's [`Preference`] and the pure decisions
//! on both sides. No data path: nothing here carries a packet.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::extensions::Capability;

/// The `vpn-l3` extension (0019 §8): version 1. It has no wire names: the mode rides on
/// `vpn-setup@D`, so a peer without it never sees a change.
pub const CAPABILITY: Capability = Capability {
    name: "vpn-l3",
    versions: &[1],
    wire_names: false,
};

/// The name of the QUIC datagram lane an L3 session's packets ride (0019 §2).
pub const LANE: &str = "l3";

/// How a VPN session carries its traffic (0019 §1): fixed for the session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// 0007's stream mode: every flow is an SSH channel. The default, and the only mode a
    /// peer that does not know `Mode` can serve.
    #[default]
    Stream,
    /// Raw IP packets in QUIC datagrams.
    L3,
}

/// What a client wants of the L3 mode, from `--vpn-l3` (0019 §3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Preference {
    /// Stream mode, as before. The default.
    #[default]
    Off,
    /// L3 when it is available, else stream mode, with one log line.
    Auto,
    /// L3 or an error: nothing is routed without it.
    Strict,
}

impl FromStr for Preference {
    type Err = String;

    fn from_str(s: &str) -> Result<Preference, String> {
        match s {
            "off" => Ok(Preference::Off),
            "auto" => Ok(Preference::Auto),
            "strict" => Ok(Preference::Strict),
            _ => Err(format!("{s:?}: want off, auto or strict")),
        }
    }
}

impl fmt::Display for Preference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Preference::Off => "off",
            Preference::Auto => "auto",
            Preference::Strict => "strict",
        })
    }
}

/// A per-session rate for the L3 mode (0019 §6.6, an identity's `vpn.rate`): packets and
/// bytes a second, each optional; a burst of up to one second's worth passes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawRate")]
pub struct Rate {
    /// Packets a second; `None`: no limit.
    pub packets: Option<u64>,
    /// Bytes a second; `None`: no limit.
    pub bytes: Option<u64>,
}

/// A `vpn.rate` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRate {
    #[serde(default)]
    packets: Option<u64>,
    #[serde(default)]
    bytes: Option<u64>,
}

impl TryFrom<RawRate> for Rate {
    type Error = String;

    fn try_from(raw: RawRate) -> Result<Rate, String> {
        match (raw.packets, raw.bytes) {
            (None, None) => Err("a rate names packets, bytes or both".into()),
            (Some(0), _) | (_, Some(0)) => Err("a rate is at least 1 a second".into()),
            (packets, bytes) => Ok(Rate { packets, bytes }),
        }
    }
}

/// The log line of a fall back to stream mode (0019 §3).
pub fn fallback_note(why: &str) -> String {
    format!("L3 VPN unavailable (QUIC: {why}): using the stream mode")
}

/// The `Mode` a client puts in its `vpn-setup@D` request: `Some(L3)` only when it wants L3 and
/// QUIC is attached (`quic` is `Err(why)` when it is not). `None` is stream mode and sends
/// nothing new. Under `strict` an unavailable QUIC is the error (0019 §3).
pub fn request(preference: Preference, quic: Result<(), &str>) -> Result<Option<Mode>, String> {
    match (preference, quic) {
        (Preference::Off, _) => Ok(None),
        (_, Ok(())) => Ok(Some(Mode::L3)),
        (Preference::Auto, Err(_)) => Ok(None),
        (Preference::Strict, Err(why)) => Err(format!("L3 VPN unavailable (QUIC: {why})")),
    }
}

/// The `Mode` of a server's reply (0019 §8): none to a request that named none; to one that
/// did, the mode it grants, `L3` only when `served` (the server, the identity and the session
/// all opted in).
pub fn grant(requested: Option<Mode>, served: bool) -> Option<Mode> {
    requested.map(|mode| match mode {
        Mode::L3 if served => Mode::L3,
        _ => Mode::Stream,
    })
}

/// The mode a client settles on, from what it `requested` and what the server's reply said
/// (`None`: a peer that does not know the field). A request for L3 that was not granted is
/// stream mode under `auto` and an error under `strict` (0019 §3).
pub fn settle(
    preference: Preference,
    requested: Option<Mode>,
    reply: Option<Mode>,
) -> Result<Mode, String> {
    match (requested, reply) {
        (Some(Mode::L3), Some(Mode::L3)) => Ok(Mode::L3),
        (Some(Mode::L3), _) if preference == Preference::Strict => {
            Err("L3 VPN unavailable (the server did not grant it): nothing is routed".into())
        }
        _ => Ok(Mode::Stream),
    }
}
