//! The flow table of the stateful inbound rule (decision 0019 §6.5): bounded, with an idle
//! timeout per protocol and LRU eviction at a cap.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use super::header::{IcmpTypes, Parsed, TCP, Tuple};

/// The table's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most flows kept; at the cap the least recently used goes.
    pub max_flows: usize,
    /// Idle time after which a UDP or ICMP flow is forgotten (`CHISEL_UDP_DEADLINE`).
    pub udp_idle: Duration,
    /// Idle time after which a TCP flow is forgotten: two hours by default, the floor RFC 5382
    /// sets for NAT, so an idle ssh or database connection keeps its replies.
    pub tcp_idle: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_flows: 65_536,
            udp_idle: Duration::from_secs(15),
            tcp_idle: Duration::from_secs(7200),
        }
    }
}

#[derive(Debug)]
struct Entry {
    last: Instant,
    /// The flow's place in the recency order.
    seq: u64,
}

/// The flows a peer started, by the 5-tuple as the peer sends it (`src` is the peer's side).
#[derive(Debug)]
pub struct FlowTable {
    limits: Limits,
    flows: HashMap<Tuple, Entry>,
    /// Flows from least to most recently used.
    order: BTreeMap<u64, Tuple>,
    next_seq: u64,
}

impl FlowTable {
    /// An empty table.
    pub fn new(limits: Limits) -> FlowTable {
        FlowTable {
            limits,
            flows: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
        }
    }

    /// Records (or refreshes) the flow `packet`, from the peer, opens or continues. An ICMP
    /// message that is not an echo request opens nothing.
    pub fn outbound(&mut self, packet: &Parsed, now: Instant) {
        let Some(key) = outbound_key(packet) else {
            return;
        };
        if self.flows.contains_key(&key) {
            self.touch(key, now);
            return;
        }
        self.forget_expired_oldest(now);
        let cap = self.limits.max_flows.max(1);
        while self.flows.len() >= cap {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.flows.remove(&oldest);
        }
        self.touch(key, now);
    }

    /// Whether `packet`, toward the peer, replies to a live flow (or is an ICMP error about one);
    /// a reply refreshes the flow, an error does not.
    pub fn inbound(&mut self, packet: &Parsed, now: Instant) -> bool {
        let (key, refresh) = match (packet.quoted, packet.icmp) {
            (Some(quoted), _) => (quoted, false),
            (None, Some((ty, _))) if ty != IcmpTypes::of(packet.src.is_ipv6()).reply => {
                return false;
            }
            _ => (
                Tuple {
                    proto: packet.proto,
                    src: packet.dst,
                    src_port: packet.dst_port,
                    dst: packet.src,
                    dst_port: packet.src_port,
                },
                true,
            ),
        };
        self.live(key, refresh, now)
    }

    /// Whether `flow`, as the packet that opened it, is a live flow of the table; an expired
    /// one is forgotten, and a live one refreshed when `refresh`.
    pub fn live(&mut self, flow: Tuple, refresh: bool, now: Instant) -> bool {
        let Some(entry) = self.flows.get(&flow) else {
            return false;
        };
        if self.expired(flow.proto, entry.last, now) {
            self.remove(&flow);
            return false;
        }
        if refresh {
            self.touch(flow, now);
        }
        true
    }

    /// How many flows are kept (expired ones are forgotten when met, or on insertion).
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Whether no flow is kept.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn expired(&self, proto: u8, last: Instant, now: Instant) -> bool {
        let idle = if proto == TCP {
            self.limits.tcp_idle
        } else {
            self.limits.udp_idle
        };
        now.saturating_duration_since(last) >= idle
    }

    /// Marks `key` as used now, adding it if new.
    fn touch(&mut self, key: Tuple, now: Instant) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(old) = self.flows.insert(key, Entry { last: now, seq }) {
            self.order.remove(&old.seq);
        }
        self.order.insert(seq, key);
    }

    fn remove(&mut self, key: &Tuple) {
        if let Some(entry) = self.flows.remove(key) {
            self.order.remove(&entry.seq);
        }
    }

    /// Drops the expired flows at the cold end of the order, so a full table loses what is
    /// already dead before it loses a live flow.
    fn forget_expired_oldest(&mut self, now: Instant) {
        while let Some((_, key)) = self.order.first_key_value() {
            let key = *key;
            if !self.expired(key.proto, self.flows[&key].last, now) {
                break;
            }
            self.remove(&key);
        }
    }
}

/// The flow a packet from the peer belongs to; none for an ICMP message that is not an echo
/// request.
fn outbound_key(packet: &Parsed) -> Option<Tuple> {
    if let Some((ty, _)) = packet.icmp
        && ty != IcmpTypes::of(packet.src.is_ipv6()).request
    {
        return None;
    }
    Some(Tuple {
        proto: packet.proto,
        src: packet.src,
        src_port: packet.src_port,
        dst: packet.dst,
        dst_port: packet.dst_port,
    })
}
