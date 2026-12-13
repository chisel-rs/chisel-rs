//! What waits in memory for a moment: sign-in challenges (60 s) and browser requests waiting
//! for a CLI's approval (10 min). Neither outlives a restart, which only means asking again.

use std::collections::HashMap;

use crate::data::TenantScope;
use crate::ids::{OperatorId, SessionId, random_bytes, sha256_hex};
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
    /// The most of each kind held at once: a flood of unauthenticated requests fills this, and
    /// the oldest give way, not the service's memory.
    capacity: usize,
}

/// Drops what has expired, then the oldest entries while `map` is full.
fn prune<V>(
    map: &mut HashMap<String, V>,
    born: impl Fn(&V) -> u64,
    ttl: u64,
    now: u64,
    capacity: usize,
) {
    map.retain(|_, v| born(v) + ttl >= now);
    while map.len() >= capacity {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| born(v))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
}

impl Pending {
    /// An empty waiting room for at most `capacity` of each kind.
    pub fn new(capacity: usize) -> Pending {
        Pending {
            challenges: HashMap::new(),
            browsers: HashMap::new(),
            capacity,
        }
    }

    /// Keeps a challenge under a fresh id.
    pub fn add_challenge(&mut self, challenge: Challenge, now: u64) -> String {
        prune(
            &mut self.challenges,
            |c| c.issued,
            CHALLENGE_TTL,
            now,
            self.capacity,
        );
        let id = crate::ids::hex(&random_bytes::<16>());
        self.challenges.insert(id.clone(), challenge);
        id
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
        address: String,
        user_agent: String,
        purpose: Purpose,
        now: u64,
    ) -> (String, String) {
        prune(
            &mut self.browsers,
            |b| b.created,
            BROWSER_TTL,
            now,
            self.capacity,
        );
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
        prune(
            &mut self.browsers,
            |b| b.created,
            BROWSER_TTL,
            now,
            self.capacity,
        );
        self.browsers
            .iter_mut()
            .find(|(_, b)| b.code.eq_ignore_ascii_case(code))
    }

    /// The live request whose secret is `secret`.
    pub fn by_secret(&mut self, secret: &str, now: u64) -> Option<&mut BrowserRequest> {
        prune(
            &mut self.browsers,
            |b| b.created,
            BROWSER_TTL,
            now,
            self.capacity,
        );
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
