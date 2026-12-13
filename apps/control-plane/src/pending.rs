//! What waits in memory for a moment: sign-in challenges (60 s) and browser requests waiting
//! for a CLI's approval (10 min). Neither outlives a restart, which only means asking again.

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::data::TenantScope;
use crate::ids::{OperatorId, SessionId, random_bytes, sha256_hex};
use crate::limits::Group;
use crate::login::CHALLENGE_TTL;

/// How long a browser request waits for its approval, in seconds.
pub const BROWSER_TTL: u64 = 600;
/// The code's alphabet: Crockford's base32, with no I, L, O or U to misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A challenge waiting for its signature.
#[derive(Clone, Debug)]
pub struct Challenge {
    pub tenant: String,
    pub operator: String,
    pub text: String,
    pub issued: u64,
    /// The addresses it was asked from.
    pub source: Group,
}

/// What a browser request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A new browser session.
    SignIn,
    /// A fresh `auth_time` for an existing browser session of this operator (step-up).
    StepUp {
        scope: TenantScope,
        session: SessionId,
        operator: OperatorId,
    },
}

/// A browser waiting for a CLI to approve it by code.
#[derive(Clone, Debug)]
pub struct BrowserRequest {
    /// The code the browser shows, `XXXX-XXXX`.
    pub code: String,
    pub address: String,
    /// The addresses it was asked from.
    pub source: Group,
    pub user_agent: String,
    pub created: u64,
    pub purpose: Purpose,
    /// Set while one approval is being carried out, so a second finds it taken.
    pub approving: bool,
    /// Once approved for sign-in: the new session's token, handed to the browser once.
    pub token: Option<String>,
}

/// The waiting room.
pub struct Pending {
    challenges: HashMap<String, Challenge>,
    /// Keyed by the hash of the browser's pending cookie.
    browsers: HashMap<String, BrowserRequest>,
    /// The most of each kind held at once.
    capacity: usize,
    /// The most of each kind one source holds at once.
    per_source: usize,
}

/// What waits: when it was made and where it was asked from.
trait Waiting {
    fn born(&self) -> u64;
    fn source(&self) -> Group;
}

impl Waiting for Challenge {
    fn born(&self) -> u64 {
        self.issued
    }

    fn source(&self) -> Group {
        self.source
    }
}

impl Waiting for BrowserRequest {
    fn born(&self) -> u64 {
        self.created
    }

    fn source(&self) -> Group {
        self.source
    }
}

/// Drops what has expired.
fn expire<V: Waiting>(map: &mut HashMap<String, V>, ttl: u64, now: u64) {
    map.retain(|_, v| v.born() + ttl >= now);
}

/// The key of the oldest entry `pick` takes.
fn oldest<V: Waiting>(map: &HashMap<String, V>, pick: impl Fn(&V) -> bool) -> Option<String> {
    map.iter()
        .filter(|(_, v)| pick(v))
        .min_by_key(|(_, v)| v.born())
        .map(|(k, _)| k.clone())
}

/// Makes room in `map` for one more entry from `source`: drops what has expired; then, while
/// `source` holds `per_source`, its own oldest; then, while `map` is full, the oldest entry of the
/// source that holds the most (of those, the one waiting longest). A flood from a few addresses
/// pushes out only its own entries, and a lone real sign-in goes only once every other source is
/// down to one entry too.
fn make_room<V: Waiting>(
    map: &mut HashMap<String, V>,
    source: Group,
    ttl: u64,
    now: u64,
    (capacity, per_source): (usize, usize),
) {
    expire(map, ttl, now);
    while map.values().filter(|v| v.source() == source).count() >= per_source {
        let Some(key) = oldest(map, |v| v.source() == source) else {
            break;
        };
        map.remove(&key);
    }
    while map.len() >= capacity {
        let mut held: HashMap<Group, (usize, u64)> = HashMap::new();
        for v in map.values() {
            let (count, first) = held.entry(v.source()).or_insert((0, u64::MAX));
            *count += 1;
            *first = (*first).min(v.born());
        }
        let Some(top) = held
            .into_iter()
            .max_by_key(|(_, (count, first))| (*count, Reverse(*first)))
            .map(|(group, _)| group)
        else {
            break;
        };
        let Some(key) = oldest(map, |v| v.source() == top) else {
            break;
        };
        map.remove(&key);
    }
}

impl Pending {
    /// An empty waiting room for at most `capacity` of each kind, of which one source holds at
    /// most `per_source`. A flood of unauthenticated requests fills it, and the entries of whoever
    /// holds the most give way, not the service's memory.
    pub fn new(capacity: usize, per_source: usize) -> Pending {
        Pending {
            challenges: HashMap::new(),
            browsers: HashMap::new(),
            capacity,
            per_source,
        }
    }

    fn bounds(&self) -> (usize, usize) {
        (self.capacity, self.per_source)
    }

    /// Keeps a challenge under a fresh id.
    pub fn add_challenge(&mut self, challenge: Challenge, now: u64) -> String {
        let bounds = self.bounds();
        make_room(
            &mut self.challenges,
            challenge.source,
            CHALLENGE_TTL,
            now,
            bounds,
        );
        let id = crate::ids::hex(&random_bytes::<16>());
        self.challenges.insert(id.clone(), challenge);
        id
    }

    /// The tenant the challenge `id` names, without taking it.
    pub fn challenge_tenant(&self, id: &str) -> Option<String> {
        self.challenges.get(id).map(|c| c.tenant.clone())
    }

    /// Takes the challenge `id`: used once, whether its answer is right or not.
    pub fn take_challenge(&mut self, id: &str, now: u64) -> Option<Challenge> {
        self.challenges
            .remove(id)
            .filter(|c| c.issued + CHALLENGE_TTL >= now)
    }

    /// Keeps a browser request; its secret (for the browser's cookie) and its code.
    pub fn add_browser(
        &mut self,
        (address, source): (String, Group),
        user_agent: String,
        purpose: Purpose,
        now: u64,
    ) -> (String, String) {
        let bounds = self.bounds();
        make_room(&mut self.browsers, source, BROWSER_TTL, now, bounds);
        let secret = crate::ids::secret();
        let code = loop {
            let code = new_code();
            if !self.browsers.values().any(|b| b.code == code) {
                break code;
            }
        };
        let request = BrowserRequest {
            code: code.clone(),
            address,
            source,
            user_agent,
            created: now,
            purpose,
            approving: false,
            token: None,
        };
        self.browsers.insert(sha256_hex(secret.as_bytes()), request);
        (secret, code)
    }

    /// The live request with `code`, by the hash of its secret.
    pub fn by_code(&mut self, code: &str, now: u64) -> Option<(&String, &mut BrowserRequest)> {
        expire(&mut self.browsers, BROWSER_TTL, now);
        self.browsers
            .iter_mut()
            .find(|(_, b)| b.code.eq_ignore_ascii_case(code))
    }

    /// The live request whose secret is `secret`.
    pub fn by_secret(&mut self, secret: &str, now: u64) -> Option<&mut BrowserRequest> {
        expire(&mut self.browsers, BROWSER_TTL, now);
        self.browsers.get_mut(&sha256_hex(secret.as_bytes()))
    }

    /// The request whose secret hashes to `key`, live or not.
    pub fn by_key(&mut self, key: &str) -> Option<&mut BrowserRequest> {
        self.browsers.get_mut(key)
    }

    /// Forgets the request whose secret hashes to `key`.
    pub fn remove_browser(&mut self, key: &str) {
        self.browsers.remove(key);
    }
}

/// A fresh `XXXX-XXXX` code: 40 random bits.
fn new_code() -> String {
    let bytes = random_bytes::<8>();
    let mut code: String = bytes
        .iter()
        .map(|b| ALPHABET[usize::from(b % 32)] as char)
        .collect();
    code.insert(4, '-');
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(source: u32, issued: u64) -> Challenge {
        Challenge {
            tenant: "alpha".into(),
            operator: "ann".into(),
            text: String::new(),
            issued,
            source: Group::V4(source),
        }
    }

    #[test]
    fn a_source_over_its_share_pushes_out_only_its_own_oldest() {
        let mut p = Pending::new(100, 3);
        let real = p.add_challenge(challenge(1, 0), 0);
        let mut flood = Vec::new();
        for n in 0..10 {
            flood.push(p.add_challenge(challenge(2, n), n));
        }
        assert_eq!(p.challenges.len(), 4);
        assert!(p.challenges.contains_key(&real));
        assert!(flood[7..].iter().all(|id| p.challenges.contains_key(id)));
    }

    #[test]
    fn a_full_room_pushes_out_whoever_holds_the_most() {
        let mut p = Pending::new(10, 3);
        let real = p.add_challenge(challenge(1, 0), 0);
        // Fifteen from five sprayed sources fill the room many times over.
        for n in 0..15 {
            p.add_challenge(challenge(100 + n / 3, 1), 1);
            assert!(p.challenges.len() <= 10);
        }
        assert!(
            p.take_challenge(&real, 1).is_some(),
            "a lone real challenge gave way while others held more"
        );
    }

    #[test]
    fn browser_requests_have_the_same_bounds() {
        let mut p = Pending::new(5, 2);
        let (real, _) = p.add_browser(
            ("a".into(), Group::V4(1)),
            String::new(),
            Purpose::SignIn,
            0,
        );
        for n in 0..30 {
            p.add_browser(
                ("b".into(), Group::V4(2 + n % 3)),
                String::new(),
                Purpose::SignIn,
                0,
            );
            assert!(p.browsers.len() <= 5);
        }
        assert!(p.by_secret(&real, 0).is_some());
    }

    #[test]
    fn a_full_room_of_single_entries_pushes_out_the_newest_not_the_oldest() {
        let mut p = Pending::new(10, 3);
        let real = p.add_challenge(challenge(1, 0), 0);
        for n in 0..50 {
            p.add_challenge(challenge(1000 + n, u64::from(1 + n)), u64::from(1 + n));
            assert!(p.challenges.len() <= 10);
        }
        assert!(
            p.take_challenge(&real, 51).is_some(),
            "a spray of one entry per address pushed out the oldest, real, challenge"
        );
    }

    #[test]
    fn a_slash_48_spray_counts_as_one_source() {
        let mut p = Pending::new(10, 3);
        let real = p.add_challenge(challenge(1, 0), 0);
        let slash_48: u64 = 0x2001_0db8_0001_0000;
        // All within the real challenge's 60 seconds.
        for n in 0..100u64 {
            let mut c = challenge(0, 1);
            c.source = Group::V6(slash_48 + n);
            p.add_challenge(c, 1);
        }
        assert!(
            p.challenges.len() <= 4,
            "one /48 holds {} challenges",
            p.challenges.len() - 1
        );
        assert!(p.take_challenge(&real, 1).is_some());
    }
}
