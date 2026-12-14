//! The server's hub for discovery frames (decision 0013 §16.8): the offering client's relay
//! sends the answers it let through, the consumers that opted in receive them, and their
//! queries go back to the owners. It re-checks every frame, so a client that lies about what it
//! relays gets nothing across, and it never routes an answer to an owner or a query to a
//! consumer: one hop, by construction.

use std::sync::{Arc, Mutex};

use chisel_core::discovery::{
    Dropped, Kind, Services, addresses, decode_frame, mdns_answer, mdns_query, ssdp_answer,
    ssdp_query,
};
use chisel_core::offers::Offer;
use tokio::sync::mpsc;

use crate::identities::VpnGrant;

/// A live view of a consumer's grant, its policy and the global lists: the identities file as
/// of now, so a reload applies from the next frame.
pub(crate) type PolicyView = Arc<dyn Fn() -> Option<VpnGrant> + Send + Sync>;

/// What a frame did, for the log and the tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Delivered {
    /// How many peers it was sent to.
    pub to: usize,
    /// Why it went nowhere, when it did not.
    pub dropped: Option<Dropped>,
}

#[derive(Default)]
pub(crate) struct Hub {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next: u64,
    owners: Vec<Peer<()>>,
    consumers: Vec<Peer<PolicyView>>,
}

struct Peer<T> {
    id: u64,
    identity: String,
    frames: mpsc::Sender<Vec<u8>>,
    extra: T,
}

/// A peer's place in the hub, released when dropped.
pub(crate) struct Attached {
    hub: Arc<Hub>,
    id: u64,
}

impl Drop for Attached {
    fn drop(&mut self) {
        let mut state = self.hub.state.lock().unwrap();
        state.owners.retain(|p| p.id != self.id);
        state.consumers.retain(|p| p.id != self.id);
    }
}

impl Hub {
    /// `identity` as the owner of offers: queries for it arrive on `queries`.
    pub(crate) fn attach_owner(
        self: &Arc<Hub>,
        identity: &str,
        queries: mpsc::Sender<Vec<u8>>,
    ) -> Attached {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let id = state.next;
        state.owners.push(Peer {
            id,
            identity: identity.to_owned(),
            frames: queries,
            extra: (),
        });
        Attached {
            hub: self.clone(),
            id,
        }
    }

    /// `identity` as a consumer under `policy`: the answers it may see arrive on `frames`.
    pub(crate) fn attach_consumer(
        self: &Arc<Hub>,
        identity: &str,
        policy: PolicyView,
        frames: mpsc::Sender<Vec<u8>>,
    ) -> Attached {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let id = state.next;
        state.consumers.push(Peer {
            id,
            identity: identity.to_owned(),
            frames,
            extra: policy,
        });
        Attached {
            hub: self.clone(),
            id,
        }
    }

    /// A frame body from the owner `identity`, whose accepted offers are `offers`: sent to every
    /// consumer whose policy lets it see the frame's hosts.
    pub(crate) fn relay_answer(&self, identity: &str, offers: &[Offer], body: &[u8]) -> Delivered {
        let Some((kind, payload)) = decode_frame(body) else {
            return Delivered::dropped(Dropped::Malformed);
        };
        let offer = match answer_within(kind, payload, offers) {
            Ok(offer) => offer,
            Err(why) => return Delivered::dropped(why),
        };
        let hosts = addresses(kind, payload);
        let consumers: Vec<(String, mpsc::Sender<Vec<u8>>, PolicyView)> = self
            .state
            .lock()
            .unwrap()
            .consumers
            .iter()
            .filter(|c| c.identity != identity)
            .map(|c| (c.identity.clone(), c.frames.clone(), c.extra.clone()))
            .collect();
        let to = consumers
            .iter()
            .filter(|(name, _, view)| {
                view().is_some_and(|grant| {
                    let (consumer, global) = (grant.consumer(name), &*grant.global);
                    grant
                        .policy
                        .discovers(&consumer, global, identity, &offer.net)
                        && if hosts.is_empty() {
                            // An answer that names no host shows what all of the offer holds.
                            grant
                                .policy
                                .sees_all(&consumer, global, identity, &offer.net)
                        } else {
                            hosts
                                .iter()
                                .all(|ip| grant.policy.sees(&consumer, global, identity, *ip))
                        }
                })
            })
            .filter(|(_, frames, _)| frames.try_send(body.to_vec()).is_ok())
            .count();
        Delivered { to, dropped: None }
    }

    /// A frame body from the consumer `identity`: a query, sent to the owners it discovers and
    /// whose offers allow it. `offers` gives an owner's accepted offers.
    pub(crate) fn relay_query(
        &self,
        identity: &str,
        offers: &dyn Fn(&str) -> Vec<Offer>,
        body: &[u8],
    ) -> Delivered {
        let Some((kind, payload)) = decode_frame(body) else {
            return Delivered::dropped(Dropped::Malformed);
        };
        let (view, owners) = {
            let state = self.state.lock().unwrap();
            let Some(me) = state.consumers.iter().find(|c| c.identity == identity) else {
                return Delivered::default();
            };
            let owners: Vec<(String, mpsc::Sender<Vec<u8>>)> = state
                .owners
                .iter()
                .filter(|o| o.identity != identity)
                .map(|o| (o.identity.clone(), o.frames.clone()))
                .collect();
            (me.extra.clone(), owners)
        };
        let Some(grant) = view() else {
            return Delivered::default();
        };
        let consumer = grant.consumer(identity);
        let mut sent = Delivered::default();
        for (owner, queries) in owners {
            let held = offers(&owner);
            let verdict = query_within(kind, payload, &held).and_then(|offer| {
                grant
                    .policy
                    .discovers(&consumer, &grant.global, &owner, &offer.net)
                    .then_some(())
                    .ok_or(Dropped::NotAllowed)
            });
            match verdict {
                Ok(()) if queries.try_send(body.to_vec()).is_ok() => sent.to += 1,
                Ok(()) => {}
                Err(why) => sent.dropped = Some(why),
            }
        }
        if sent.to > 0 {
            sent.dropped = None;
        }
        sent
    }
}

impl Delivered {
    fn dropped(why: Dropped) -> Delivered {
        Delivered {
            to: 0,
            dropped: Some(why),
        }
    }
}

/// The first of `offers` that asked for `kind` and whose checks `check` passes, or why the
/// last one did not (`NotAllowed` when none asked for the kind).
fn first_offer(
    kind: Kind,
    offers: &[Offer],
    check: impl Fn(&Offer, &Services) -> Result<(), Dropped>,
) -> Result<&Offer, Dropped> {
    let mut last = Dropped::NotAllowed;
    for offer in offers {
        let Some(asked) = offer.discovery().filter(|d| d.kinds().contains(&kind)) else {
            continue;
        };
        match check(offer, &Services::new(asked.services())) {
            Ok(()) => return Ok(offer),
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// The offer an answer of `kind` is within: the owner's own checks, run again here.
fn answer_within<'a>(
    kind: Kind,
    payload: &[u8],
    offers: &'a [Offer],
) -> Result<&'a Offer, Dropped> {
    first_offer(kind, offers, |offer, services| match kind {
        Kind::Mdns => mdns_answer(payload, &offer.net, services).map(drop),
        Kind::Ssdp => ssdp_answer(payload, &offer.net, services).map(drop),
    })
}

/// The offer a query of `kind` may be sent to.
fn query_within<'a>(kind: Kind, payload: &[u8], offers: &'a [Offer]) -> Result<&'a Offer, Dropped> {
    first_offer(kind, offers, |_, services| match kind {
        Kind::Mdns => mdns_query(payload, services).map(drop),
        Kind::Ssdp => ssdp_query(payload, services).map(drop),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chisel_core::discovery::{encode_frame, samples};
    use chisel_core::policy::Lists;
    use chisel_core::vpn::VpnPolicy;

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn offer(text: &str) -> Offer {
        text.parse().unwrap()
    }

    /// A policy that reaches `lab` with discovery, minus the hosts in `deny`.
    fn reaching(opt_in: bool, deny: &[&str]) -> VpnPolicy {
        serde_json::from_value(serde_json::json!({
            "reach": [{"from": "lab", "to": "192.168.1.0/24", "discovery": opt_in}],
            "deny": deny.iter().map(|d| serde_json::json!({"to": d})).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    /// [`reaching`] under the global lists `global`, as the identities file has them now.
    fn viewing_under(opt_in: bool, deny: &[&str], global: Arc<Mutex<Lists>>) -> PolicyView {
        let policy = reaching(opt_in, deny);
        Arc::new(move || {
            Some(VpnGrant {
                policy: policy.clone(),
                addresses: None,
                global: Arc::new(global.lock().unwrap().clone()),
            })
        })
    }

    /// A policy that opts in to `lab`'s discovery through a `reach` rule to `to` only.
    fn viewing_only(to: &str) -> PolicyView {
        let policy: VpnPolicy = serde_json::from_value(serde_json::json!({
            "reach": [{"from": "lab", "to": to, "discovery": true}],
        }))
        .unwrap();
        Arc::new(move || {
            Some(VpnGrant {
                policy: policy.clone(),
                addresses: None,
                global: Arc::default(),
            })
        })
    }

    fn viewing(opt_in: bool, deny: &[&str]) -> PolicyView {
        viewing_under(opt_in, deny, Arc::default())
    }

    fn lists(json: &str) -> Arc<Mutex<Lists>> {
        Arc::new(Mutex::new(serde_json::from_str(json).unwrap()))
    }

    struct Wire {
        hub: Arc<Hub>,
        _held: Vec<Attached>,
        answers: Vec<(&'static str, mpsc::Receiver<Vec<u8>>)>,
        queries: mpsc::Receiver<Vec<u8>>,
    }

    /// The owner `lab` and each of `consumers`, a name and its view.
    fn wire_of(consumers: Vec<(&'static str, PolicyView)>) -> Wire {
        let hub = Arc::new(Hub::default());
        let (q_tx, queries) = mpsc::channel(8);
        let mut held = vec![hub.attach_owner("lab", q_tx)];
        let mut answers = Vec::new();
        for (who, view) in consumers {
            let (tx, rx) = mpsc::channel(8);
            held.push(hub.attach_consumer(who, view, tx));
            answers.push((who, rx));
        }
        Wire {
            hub,
            _held: held,
            answers,
            queries,
        }
    }

    /// The owner `lab` and the consumers `alice` (opted in), `bob` (not), and `carol` (opted in,
    /// with `192.168.1.66` denied).
    fn wire() -> Wire {
        wire_of(vec![
            ("alice", viewing(true, &[])),
            ("bob", viewing(false, &[])),
            ("carol", viewing(true, &["192.168.1.66/32"])),
        ])
    }

    fn lab_offers() -> Vec<Offer> {
        vec![offer("192.168.1.0/24~mdns,ssdp")]
    }

    fn answer(service: &str, host: &str) -> Vec<u8> {
        encode_frame(Kind::Mdns, &samples::mdns_answer(service, &[ip(host)]))
    }

    fn got(w: &mut Wire, who: &str) -> Option<Vec<u8>> {
        let (_, rx) = w.answers.iter_mut().find(|(n, _)| *n == who).unwrap();
        rx.try_recv().ok()
    }

    #[test]
    fn an_allowed_answer_reaches_the_consumers_that_opted_in_and_no_one_else() {
        let mut w = wire();
        let frame = answer("_ipp._tcp.local", "192.168.1.20");
        let sent = w.hub.relay_answer("lab", &lab_offers(), &frame);
        assert_eq!(
            sent,
            Delivered {
                to: 2,
                dropped: None
            }
        );
        assert_eq!(got(&mut w, "alice"), Some(frame.clone()));
        assert_eq!(got(&mut w, "carol"), Some(frame));
        assert_eq!(got(&mut w, "bob"), None, "bob never opted in");
    }

    #[test]
    fn a_service_type_the_offer_does_not_allow_is_dropped() {
        let mut w = wire();
        let sent = w.hub.relay_answer(
            "lab",
            &lab_offers(),
            &answer("_smb._tcp.local", "192.168.1.20"),
        );
        assert_eq!(
            sent,
            Delivered {
                to: 0,
                dropped: Some(Dropped::NotAllowed)
            }
        );
        assert_eq!(got(&mut w, "alice"), None);
    }

    #[test]
    fn an_address_outside_the_offer_is_dropped_whatever_the_owner_says() {
        let mut w = wire();
        let sent = w
            .hub
            .relay_answer("lab", &lab_offers(), &answer("_ipp._tcp.local", "10.0.0.5"));
        assert_eq!(
            sent,
            Delivered {
                to: 0,
                dropped: Some(Dropped::OutsideOffer)
            }
        );
        assert_eq!(got(&mut w, "alice"), None);
    }

    #[test]
    fn a_denied_host_is_hidden_from_the_consumer_whose_deny_covers_it() {
        let mut w = wire();
        let frame = answer("_ipp._tcp.local", "192.168.1.66");
        let sent = w.hub.relay_answer("lab", &lab_offers(), &frame);
        assert_eq!(sent.to, 1);
        assert_eq!(got(&mut w, "alice"), Some(frame));
        assert_eq!(got(&mut w, "carol"), None);
    }

    #[test]
    fn an_owner_without_discovery_or_a_frame_of_a_kind_it_did_not_ask_for_sends_nothing() {
        let mut w = wire();
        let frame = answer("_ipp._tcp.local", "192.168.1.20");
        let plain = [offer("192.168.1.0/24")];
        assert_eq!(w.hub.relay_answer("lab", &plain, &frame).to, 0);
        let mdns_only = [offer("192.168.1.0/24~mdns")];
        let notify = encode_frame(
            Kind::Ssdp,
            &samples::ssdp_notify("upnp:rootdevice", "http://192.168.1.9/d.xml"),
        );
        assert_eq!(w.hub.relay_answer("lab", &mdns_only, &notify).to, 0);
        assert_eq!(got(&mut w, "alice"), None);
    }

    #[test]
    fn an_owner_never_sends_to_itself_and_a_malformed_frame_goes_nowhere() {
        let hub = Arc::new(Hub::default());
        let (tx, mut rx) = mpsc::channel(8);
        let _own = hub.attach_consumer("lab", viewing(true, &[]), tx);
        let frame = answer("_ipp._tcp.local", "192.168.1.20");
        assert_eq!(hub.relay_answer("lab", &lab_offers(), &frame).to, 0);
        assert!(rx.try_recv().is_err());
        assert_eq!(hub.relay_answer("lab", &lab_offers(), &[9, 9]).to, 0);
    }

    fn offers_of(who: &str) -> Vec<Offer> {
        if who == "lab" {
            lab_offers()
        } else {
            Vec::new()
        }
    }

    #[test]
    fn a_query_reaches_the_owner_the_consumer_discovers_and_only_a_query_does() {
        let mut w = wire();
        let q = encode_frame(Kind::Mdns, &samples::mdns_query("_ipp._tcp.local"));
        assert_eq!(w.hub.relay_query("alice", &offers_of, &q).to, 1);
        assert_eq!(w.queries.try_recv().ok(), Some(q.clone()));
        assert_eq!(
            w.hub.relay_query("bob", &offers_of, &q).to,
            0,
            "not opted in"
        );
        let fake = answer("_ipp._tcp.local", "192.168.1.20");
        let sent = w.hub.relay_query("alice", &offers_of, &fake);
        assert_eq!(
            sent,
            Delivered {
                to: 0,
                dropped: Some(Dropped::WrongDirection)
            }
        );
        let smb = encode_frame(Kind::Mdns, &samples::mdns_query("_smb._tcp.local"));
        assert_eq!(w.hub.relay_query("alice", &offers_of, &smb).to, 0);
        assert!(w.queries.try_recv().is_err());
    }

    #[test]
    fn a_detached_peer_receives_nothing() {
        let mut w = wire();
        w._held.clear();
        let frame = answer("_ipp._tcp.local", "192.168.1.20");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 0);
    }

    /// Alice and dave opt in to `lab`'s discovery under the global lists `global`.
    fn two_under(global: &Arc<Mutex<Lists>>) -> Wire {
        wire_of(
            ["alice", "dave"]
                .map(|who| (who, viewing_under(true, &[], global.clone())))
                .into(),
        )
    }

    /// Crs-evv1, 0013 §16.2 and §10: a global deny hides a host from the consumer it names, as
    /// it refuses that consumer's hub flow to it (B-560); one naming only the owner hides
    /// nothing.
    #[test]
    fn a_global_deny_hides_a_host_from_the_consumer_it_names() {
        let global = lists(r#"{"deny": [{"from": "alice", "to": "192.168.1.66/32"}]}"#);
        let mut w = two_under(&global);
        let frame = answer("_ipp._tcp.local", "192.168.1.66");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 1);
        assert_eq!(got(&mut w, "alice"), None, "alice is denied the host");
        assert_eq!(got(&mut w, "dave"), Some(frame));
        *global.lock().unwrap() =
            serde_json::from_str(r#"{"deny": [{"from": "lab", "to": "*"}]}"#).unwrap();
        let frame = answer("_ipp._tcp.local", "192.168.1.66");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 2);
    }

    /// Crs-evv1: a global allow list, when there is one, must cover the host for the consumer.
    #[test]
    fn a_global_allow_list_bounds_the_hosts_a_consumer_sees() {
        let global = lists(r#"{"allow": [{"from": "dave", "to": "192.168.1.0/24"}]}"#);
        let mut w = two_under(&global);
        let frame = answer("_ipp._tcp.local", "192.168.1.20");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 1);
        assert_eq!(got(&mut w, "alice"), None, "not in the allow list");
        assert_eq!(got(&mut w, "dave"), Some(frame));
    }

    /// Crs-evv1: the hub reads the live lists for every frame, so a reload that adds a global
    /// deny hides the host from the next answer on, and one that drops it shows it again.
    #[test]
    fn a_reload_of_the_global_lists_hides_and_shows_a_host_again() {
        let global = lists("{}");
        let mut w = two_under(&global);
        let frame = answer("_ipp._tcp.local", "192.168.1.66");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 2);
        assert_eq!(got(&mut w, "alice"), Some(frame.clone()));
        *global.lock().unwrap() =
            serde_json::from_str(r#"{"deny": [{"from": "alice", "to": "192.168.1.66/32"}]}"#)
                .unwrap();
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 1);
        assert_eq!(got(&mut w, "alice"), None, "hidden after the reload");
        *global.lock().unwrap() = Lists::default();
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &frame).to, 2);
        assert_eq!(got(&mut w, "alice"), Some(frame));
    }

    /// Crs-evv1 (the `discovers` half): a consumer's query reaches no owner whose whole offer
    /// a global deny of that consumer covers, or that a global allow list leaves out; a deny
    /// of part of the offer still lets it ask for the rest.
    #[test]
    fn the_global_lists_bound_the_owners_a_consumers_query_reaches() {
        let q = encode_frame(Kind::Mdns, &samples::mdns_query("_ipp._tcp.local"));
        for (global, to) in [
            (
                r#"{"deny": [{"from": "alice", "to": "192.168.0.0/16"}]}"#,
                0,
            ),
            (r#"{"allow": [{"from": "alice", "to": "10.0.0.0/8"}]}"#, 0),
            (
                r#"{"deny": [{"from": "alice", "to": "192.168.1.66/32"}]}"#,
                1,
            ),
            (r#"{"deny": [{"from": "lab", "to": "*"}]}"#, 1),
        ] {
            let mut w = two_under(&lists(global));
            let sent = w.hub.relay_query("alice", &offers_of, &q);
            assert_eq!(sent.to, to, "{global}");
            assert_eq!(w.queries.try_recv().is_ok(), to == 1, "{global}");
            if to == 0 {
                assert_eq!(sent.dropped, Some(Dropped::NotAllowed), "{global}");
            }
        }
    }

    /// Crs-u66v: an answer with no A or AAAA record names no host, so the per-host check
    /// passes it vacuously. It reaches only a consumer that may see every host of the offer:
    /// not one whose `reach` rule, deny or global allow list leaves part of the offer out. An
    /// answer with an address in the part it sees still reaches it.
    #[test]
    fn an_answer_with_no_address_reaches_only_the_consumers_who_see_all_the_offer() {
        let slice = lists(r#"{"allow": [{"from": "dave", "to": "192.168.1.16/28"}]}"#);
        let mut w = wire_of(vec![
            ("alice", viewing(true, &[])),
            ("erin", viewing_only("192.168.1.16/28")),
            ("carol", viewing(true, &["192.168.1.66/32"])),
            ("dave", viewing_under(true, &[], slice)),
        ]);
        let bare = encode_frame(Kind::Mdns, &samples::mdns_answer("_ipp._tcp.local", &[]));
        let sent = w.hub.relay_answer("lab", &lab_offers(), &bare);
        assert_eq!(
            sent,
            Delivered {
                to: 1,
                dropped: None
            }
        );
        assert_eq!(
            got(&mut w, "alice"),
            Some(bare),
            "alice sees all of the offer"
        );
        for who in ["erin", "carol", "dave"] {
            assert_eq!(got(&mut w, who), None, "{who} sees only part of the offer");
        }
        let addressed = answer("_ipp._tcp.local", "192.168.1.20");
        assert_eq!(w.hub.relay_answer("lab", &lab_offers(), &addressed).to, 4);
    }
}
