//! Auto-join by enrolment token (decision 0015 §14), both sides.
//!
//! **The accepting side** ([`Accept`], `--fleet-accept-auto-join`): an enrolment is an ordinary
//! session to this server, signed in as the reserved user `chisel-join` with the token's secret,
//! as `chisel join` signs in for an invite (§16), or by the node's host key and its certificate
//! from the fleet CA (`--fleet-join-ca`, credential 2), that sends one `fleet-join@D` request
//! with the node's fleet, name and host key. The token store (`--fleet-tokens`), the CA, this
//! side's own host certificate (`--fleet-join-host-cert`) and the KRL (`--fleet-krl`) are read
//! at every check, so a change to any of them is live. Off by default; a refusal and the
//! setting itself are audited in this side's own append-only file.
//!
//! **The node side** ([`NodeJoin`], `--fleet-join` and `--fleet-trust`): the node checks the
//! token against its trust anchor before it sends anything, dials the accepting node the token
//! names (the dial is the caller's, so this crate needs no client), and writes the grant of
//! §14.4 into `joined.fleet.json` in its admin store. The grant itself is loaded with the
//! identities ([`crate::identities::JoinedSource`]) and bounded by the hub's limits at every use.

use std::collections::HashMap;
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chisel_core::control::safe_text;
use chisel_core::fleet::cert::{
    self, Certificate, MAX_CERTIFICATE_BYTES, Trust, credential_id, node_of, node_principal,
    parse_certificate, read_ca, read_trust,
};
use chisel_core::fleet::enrol::{
    Certified, Claim, JOINED_FILE, JoinAnswer, JoinRequest, Joined, MAX_ANCHOR_BYTES,
    MAX_JOINED_BYTES, MAX_TOKEN_BYTES, Refused, Rules, Token, Tokens, secret_id,
};
use chisel_core::fleet::krl::{Krl, Revoked};
use chisel_core::fleet::limits::Limits;
use chisel_core::identities::fingerprint;
use chisel_core::join::now;
use chisel_core::log::Logger;
use chisel_core::prefix::Prefix;
use russh::keys::ssh_key::certificate::CertType;
use serde_json::{Value, json};

use crate::admin::audit::Log;
use crate::log::info;

/// How many enrolment attempts one source address may make in a minute.
pub(crate) const ATTEMPTS_PER_MINUTE: u32 = 10;
/// The most sources the rate limit remembers; past it the oldest is forgotten.
pub(crate) const MAX_SOURCES: usize = 4096;
const WINDOW: Duration = Duration::from_secs(60);
/// The longest refusal reason or peer text logged.
const MAX_LOGGED: usize = 256;

/// The credential types the accepting side takes (`--fleet-join-credentials`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub token: bool,
    /// Fleet CA certificates (§14.3, credential 2): needs `--fleet-join-ca` and
    /// `--fleet-join-host-cert`.
    pub cert: bool,
}

impl Default for Credentials {
    fn default() -> Credentials {
        Credentials {
            token: true,
            cert: false,
        }
    }
}

impl Credentials {
    /// `token`, `cert` or both; none given is `token`.
    pub fn parse(list: &[String]) -> Result<Credentials, String> {
        if list.is_empty() {
            return Ok(Credentials::default());
        }
        let mut credentials = Credentials {
            token: false,
            cert: false,
        };
        for kind in list.iter().flat_map(|l| l.split(',')).map(str::trim) {
            match kind {
                "token" => credentials.token = true,
                "cert" => credentials.cert = true,
                other => {
                    return Err(format!(
                        "fleet join credentials: {:?} is not \"token\" or \"cert\"",
                        safe_text(other, 32)
                    ));
                }
            }
        }
        Ok(credentials)
    }

    fn names(&self) -> Vec<&'static str> {
        [(self.token, "token"), (self.cert, "cert")]
            .into_iter()
            .filter_map(|(on, name)| on.then_some(name))
            .collect()
    }
}

/// What `--fleet-accept-auto-join` and its settings give the accepting side.
pub(crate) struct AcceptSettings {
    /// `--fleet-accept-auto-join`: without it every attempt is refused (and audited).
    pub accept: bool,
    /// `--fleet-tokens`: the token store.
    pub tokens: String,
    /// This side's audit file (beside the token store unless set).
    pub audit: String,
    /// `--fleet-max-nodes`.
    pub max_nodes: Option<usize>,
    /// `--fleet-join-from`: the source ranges allowed; empty allows any.
    pub join_from: Vec<Prefix>,
    pub credentials: Credentials,
    /// `--fleet-join-confirm`.
    pub confirm: bool,
    /// The extension domain: the request is `fleet-join@<domain>`.
    pub domain: String,
    /// `--fleet-join-ca`: the fleet CA's public key file; empty: none.
    pub ca: String,
    /// `--fleet-join-host-cert`: this side's own host certificate from the CA, principal
    /// `<fleet>` for each fleet it serves, sent to a joining node in the answer.
    pub host_cert: String,
    /// `--fleet-krl`: the CA's key revocation list; empty: none.
    pub krl: String,
    /// This side's host public key line: its host certificate must certify it.
    pub host_key: String,
    pub log: Logger,
}

/// A certificate sign-in this side accepted: the node it names, its key and the certificate,
/// checked again when the request arrives.
#[derive(Debug, Clone)]
pub(crate) struct CertJoin {
    pub fleet: String,
    pub node: String,
    /// The certified key's fingerprint, which signed in.
    pub key: String,
    pub cert: Certificate,
}

/// What a refused certificate join tells the node: nothing more (the reason is audited).
const CERT_REFUSED: &str = "the enrolment was refused";

/// The accepting side of auto-join.
pub(crate) struct Accept {
    settings: AcceptSettings,
    tokens: Tokens,
    audit: Log,
    /// Attempts per source in the current window.
    attempts: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Accept {
    pub fn new(settings: AcceptSettings) -> Result<Accept, String> {
        let audit = Log::open(&settings.audit)?;
        let accept = Accept {
            tokens: Tokens::new(&settings.tokens),
            audit,
            attempts: Mutex::default(),
            settings,
        };
        let s = &accept.settings;
        info!(
            s.log,
            "Fleet auto-join: {} (tokens {}, audit {})",
            if s.accept { "accepted" } else { "off" },
            s.tokens,
            s.audit
        );
        accept.record(json!({
            "op": "accept-auto-join",
            "on": s.accept,
            "max_nodes": s.max_nodes,
            "join_from": s.join_from.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "credentials": s.credentials.names(),
            "confirm": s.confirm,
        }));
        Ok(accept)
    }

    fn record(&self, entry: Value) {
        if let Err(e) = self.audit.append(entry) {
            info!(
                self.settings.log,
                "Failed to write the fleet join audit: {e}"
            );
        }
    }

    /// Whether a node may enrol here by certificate: auto-join and the credential are on.
    pub fn takes_certificates(&self) -> bool {
        self.settings.accept && self.settings.credentials.cert
    }

    /// The wire name of the one request an enrolment session may send.
    pub fn request_name(&self) -> String {
        chisel_core::vpn::wire_name(chisel_core::join::REQUEST, &self.settings.domain)
    }

    /// Whether the store has the token of `secret`, in any state: such a sign-in is this side's,
    /// not an invite's.
    pub fn knows(&self, secret: &str) -> bool {
        !matches!(
            self.tokens.check(secret, now()),
            Err(Refused::Unknown | Refused::Store(_))
        )
    }

    /// Audits and logs a refusal of the attempt from `peer`; always `false`.
    fn refuse(&self, peer: &str, code: &str, reason: &str, token: Option<String>) -> bool {
        let mut entry = json!({"credential": "token"});
        if let Some(token) = token {
            entry["token"] = token.into();
        }
        self.refuse_with(peer, code, reason, entry)
    }

    /// A refusal of a certificate join from `peer`, with the certificate's id if there is one.
    fn refuse_cert(&self, peer: &str, code: &str, reason: &str, cert: Option<&Certificate>) {
        let mut entry = json!({"credential": "cert"});
        if let Some(cert) = cert {
            entry["certificate"] = credential_id(cert).into();
        }
        self.refuse_with(peer, code, reason, entry);
    }

    /// Audits and logs a refusal of the attempt from `peer`, its entry `fields` and the code
    /// and reason; always `false`.
    fn refuse_with(&self, peer: &str, code: &str, reason: &str, mut fields: Value) -> bool {
        info!(
            self.settings.log,
            "fleet join: refused: {} ({})",
            safe_text(reason, MAX_LOGGED),
            safe_text(peer, MAX_LOGGED)
        );
        for (key, value) in [
            ("op", json!("join")),
            ("result", json!("refused")),
            ("code", json!(code)),
            ("reason", json!(safe_text(reason, MAX_LOGGED))),
            ("address", json!(address(peer))),
        ] {
            fields[key] = value;
        }
        self.record(fields);
        false
    }

    /// The checks that come before the token: the setting, the credential type and the source
    /// range. `Err` holds the code and the reason.
    fn admissible(&self, peer: &str) -> Result<(), (&'static str, String)> {
        self.admissible_for(peer, "token", self.settings.credentials.token)
    }

    /// [`Accept::admissible`] for the credential type `kind`, which is on or not.
    fn admissible_for(
        &self,
        peer: &str,
        kind: &str,
        on: bool,
    ) -> Result<(), (&'static str, String)> {
        let s = &self.settings;
        if !s.accept {
            return Err((
                "auto-join",
                "auto-join is not accepted here (--fleet-accept-auto-join)".into(),
            ));
        }
        if !on {
            return Err((
                "credentials",
                format!("{kind} credentials are not accepted here (--fleet-join-credentials)"),
            ));
        }
        if !s.join_from.is_empty() {
            let ip = peer
                .parse::<SocketAddr>()
                .map(|a| a.ip())
                .or_else(|_| peer.parse::<IpAddr>());
            if !ip.is_ok_and(|ip| s.join_from.iter().any(|p| p.contains(ip))) {
                return Err((
                    "join-from",
                    "the source address is outside --fleet-join-from".into(),
                ));
            }
        }
        Ok(())
    }

    /// One more attempt from `peer`'s source (its IPv4 address, or its IPv6 /64): whether it
    /// is within the rate. A full table forgets its oldest source, so new ones still get in.
    pub(crate) fn within_rate(&self, peer: &str) -> bool {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let source = rate_source(peer);
        if attempts.len() >= MAX_SOURCES && !attempts.contains_key(&source) {
            attempts.retain(|_, (_, start)| now.duration_since(*start) < WINDOW);
            if attempts.len() >= MAX_SOURCES
                && let Some(oldest) = attempts
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(k, _)| k.clone())
            {
                attempts.remove(&oldest);
            }
        }
        let (count, start) = attempts.entry(source).or_insert((0, now));
        if now.duration_since(*start) >= WINDOW {
            (*count, *start) = (0, now);
        }
        *count += 1;
        *count <= ATTEMPTS_PER_MINUTE
    }

    /// A `chisel-join` sign-in from `peer`, when invites may also claim it: rate-limited
    /// first, then `None` if `invites` is set and the store does not know `secret` (the invite
    /// check's), else whether the token opens an enrolment.
    pub fn sign_in(&self, secret: &str, peer: &str, invites: bool) -> Option<bool> {
        if !invites {
            return Some(self.check(secret, peer));
        }
        if !self.within_rate(peer) {
            return Some(self.rate_limited(peer));
        }
        self.knows(secret).then(|| self.admit(secret, peer))
    }

    fn rate_limited(&self, peer: &str) -> bool {
        let reason = "too many enrolment attempts from this address";
        self.refuse(peer, "rate-limited", reason, None)
    }

    /// The sign-in check: whether `secret` opens a pending token for an enrolment from `peer`.
    /// The token stays pending until the request arrives.
    pub fn check(&self, secret: &str, peer: &str) -> bool {
        if !self.within_rate(peer) {
            return self.rate_limited(peer);
        }
        self.admit(secret, peer)
    }

    /// [`Accept::check`] past the rate limit.
    fn admit(&self, secret: &str, peer: &str) -> bool {
        if let Err((code, reason)) = self.admissible(peer) {
            return self.refuse(peer, code, &reason, None);
        }
        match self.tokens.check(secret, now()) {
            Ok(_) => true,
            Err(e) => {
                let id = (!matches!(e, Refused::Store(_))).then(|| secret_id(secret));
                self.refuse(peer, e.code(), &e.to_string(), id)
            }
        }
    }

    /// The enrolment request of a session signed in with `secret`: consumes the token for the
    /// node it names and pins its key. `Err` is the text the node is refused with.
    pub fn redeem(&self, secret: &str, payload: &[u8], peer: &str) -> Result<Vec<u8>, String> {
        if let Err((code, reason)) = self.admissible(peer) {
            self.refuse(peer, code, &reason, None);
            return Err(reason);
        }
        let id = secret_id(secret);
        let (request, key) = match JoinRequest::parse(payload) {
            Ok(parsed) => parsed,
            Err(e) => {
                let reason = format!("invalid join request: {e}");
                self.refuse(peer, "invalid", &reason, Some(id));
                return Err(reason);
            }
        };
        let claim = Claim {
            fleet: request.fleet.clone(),
            node: request.node.clone(),
            key: fingerprint(&key),
            address: address(peer),
        };
        let rules = Rules {
            max_nodes: self.settings.max_nodes,
            confirm: self.settings.confirm,
        };
        match self.tokens.consume(secret, now(), &claim, &rules) {
            Ok(consumed) => {
                let state = if consumed.pending {
                    "pending"
                } else {
                    "joined"
                };
                info!(
                    self.settings.log,
                    "fleet join: node {} of fleet {} joined ({state}) with token {}, key {} ({})",
                    claim.node,
                    claim.fleet,
                    consumed.id,
                    claim.key,
                    safe_text(peer, MAX_LOGGED)
                );
                self.record(json!({
                    "op": "join", "result": "ok", "credential": "token", "token": consumed.id,
                    "fleet": claim.fleet, "node": claim.node, "key": claim.key,
                    "address": claim.address, "role": consumed.role.as_str(), "state": state,
                }));
                let answer = JoinAnswer {
                    fleet: request.fleet,
                    node: request.node,
                    state: state.into(),
                    cert: None,
                };
                Ok(serde_json::to_vec(&answer).expect("plain data"))
            }
            Err(e) => {
                self.refuse(peer, e.code(), &e.to_string(), Some(id));
                Err(e.to_string())
            }
        }
    }
}

impl Accept {
    /// A sign-in as the reserved user by `cert` from `peer` (russh has checked that the peer
    /// holds its key): rate-limited first, then the setting, the credential type, the source
    /// range and every certificate check. `None` refuses it, and the refusal is audited.
    pub fn certificate_sign_in(&self, cert: &Certificate, peer: &str) -> Option<CertJoin> {
        if !self.within_rate(peer) {
            let reason = "too many enrolment attempts from this address";
            self.refuse_cert(peer, "rate-limited", reason, Some(cert));
            return None;
        }
        if let Err((code, reason)) =
            self.admissible_for(peer, "cert", self.settings.credentials.cert)
        {
            self.refuse_cert(peer, code, &reason, Some(cert));
            return None;
        }
        match self.check_certificate(cert) {
            Ok(join) => Some(join),
            Err((code, reason)) => {
                self.refuse_cert(peer, code, &reason, Some(cert));
                None
            }
        }
    }

    /// Every check of a node's certificate, against the CA, this side's fleets and the KRL as
    /// they are now. `Err` holds the code and the reason.
    fn check_certificate(&self, cert: &Certificate) -> Result<CertJoin, (&'static str, String)> {
        let s = &self.settings;
        let ca = read_bounded(&s.ca, MAX_CERTIFICATE_BYTES)
            .and_then(|text| read_ca(&text))
            .map_err(|e| ("ca", format!("--fleet-join-ca: {e}")))?;
        if cert.signature_key() != ca.key_data() {
            return Err(("ca", "the certificate is not from the fleet CA".into()));
        }
        let served = self.served_fleets(&ca)?;
        let named: Vec<_> = served
            .iter()
            .filter_map(|f| node_of(cert, f).ok())
            .collect();
        let [(fleet, node)] = named.as_slice() else {
            return Err((
                "certificate",
                format!(
                    "the certificate names no single node of the fleets served here ({})",
                    served.join(", ")
                ),
            ));
        };
        cert::check(
            cert,
            &ca,
            CertType::Host,
            &node_principal(fleet, node),
            now(),
        )
        .map_err(|e| ("certificate", e))?;
        if !s.krl.is_empty() {
            Krl::check_file(std::path::Path::new(&s.krl), cert).map_err(|e| match e {
                Revoked::Unreadable(_) => ("krl", e.to_string()),
                Revoked::Listed => ("revoked", e.to_string()),
            })?;
        }
        let key = russh::keys::PublicKey::from(cert.public_key().clone());
        Ok(CertJoin {
            fleet: fleet.clone(),
            node: node.clone(),
            key: fingerprint(&key),
            cert: cert.clone(),
        })
    }

    /// The fleets this side serves: the principals of its own host certificate, which must be
    /// from `ca`, for its host key and valid now.
    fn served_fleets(
        &self,
        ca: &russh::keys::PublicKey,
    ) -> Result<Vec<String>, (&'static str, String)> {
        let host = self.host_certificate()?;
        let ours = russh::keys::PublicKey::from_openssh(&self.settings.host_key)
            .is_ok_and(|key| key.key_data() == host.public_key());
        let fleets = cert::fleets_of(&host);
        let valid = fleets
            .first()
            .is_some_and(|fleet| cert::check(&host, ca, CertType::Host, fleet, now()).is_ok());
        if !ours || !valid {
            return Err((
                "host-cert",
                "--fleet-join-host-cert is not a valid host certificate from the fleet CA for \
                 this server's key"
                    .into(),
            ));
        }
        Ok(fleets)
    }

    fn host_certificate(&self) -> Result<Certificate, (&'static str, String)> {
        read_bounded(&self.settings.host_cert, MAX_CERTIFICATE_BYTES)
            .and_then(|text| parse_certificate(&text))
            .map_err(|e| ("host-cert", format!("--fleet-join-host-cert: {e}")))
    }

    /// The enrolment request of a session signed in by `join`: the request must name the node
    /// and the key the certificate does; the certificate is checked again, and the node is
    /// recorded under the limits a token join has. `Err` is all the node is told.
    pub fn redeem_certificate(
        &self,
        join: &CertJoin,
        payload: &[u8],
        peer: &str,
    ) -> Result<Vec<u8>, String> {
        let refuse = |code: &str, reason: &str| {
            self.refuse_cert(peer, code, reason, Some(&join.cert));
            CERT_REFUSED.to_owned()
        };
        if let Err((code, reason)) =
            self.admissible_for(peer, "cert", self.settings.credentials.cert)
        {
            return Err(refuse(code, &reason));
        }
        let (request, key) = JoinRequest::parse(payload)
            .map_err(|e| refuse("invalid", &format!("invalid join request: {e}")))?;
        if request.fleet != join.fleet || request.node != join.node {
            return Err(refuse(
                "mismatch",
                &format!(
                    "the request is for node {:?} of fleet {:?}, not the certificate's",
                    request.node, request.fleet
                ),
            ));
        }
        if fingerprint(&key) != join.key {
            return Err(refuse(
                "key",
                "the request names another key than the one that signed in",
            ));
        }
        self.check_certificate(&join.cert)
            .map_err(|(code, reason)| refuse(code, &reason))?;
        let host = self
            .host_certificate()
            .and_then(|c| c.to_openssh().map_err(|e| ("host-cert", e.to_string())))
            .map_err(|(code, reason)| refuse(code, &reason))?;
        let claim = Claim {
            fleet: join.fleet.clone(),
            node: join.node.clone(),
            key: join.key.clone(),
            address: address(peer),
        };
        let rules = Rules {
            max_nodes: self.settings.max_nodes,
            confirm: self.settings.confirm,
        };
        let id = credential_id(&join.cert);
        let pending = self
            .tokens
            .admit(&claim, &rules, &id, now())
            .map_err(|e| refuse(e.code(), &e.to_string()))?;
        let state = if pending { "pending" } else { "joined" };
        info!(
            self.settings.log,
            "fleet join: node {} of fleet {} joined ({state}) by certificate ({}), key {} ({})",
            claim.node,
            claim.fleet,
            id,
            claim.key,
            safe_text(peer, MAX_LOGGED)
        );
        self.record(json!({
            "op": "join", "result": "ok", "credential": "cert", "certificate": id,
            "fleet": claim.fleet, "node": claim.node, "key": claim.key,
            "address": claim.address, "state": state,
        }));
        let answer = JoinAnswer {
            fleet: claim.fleet,
            node: claim.node,
            state: state.into(),
            cert: Some(host),
        };
        Ok(serde_json::to_vec(&answer).expect("plain data"))
    }
}

/// The rate limit's key for `peer`: its IPv4 address, or its IPv6 /64, which one host often
/// holds whole.
fn rate_source(peer: &str) -> String {
    // `to_canonical`: an IPv4 client of a server on `[::]` (`::ffff:a.b.c.d`) is one IPv4
    // client, not one /64 of all of them.
    match peer.parse::<SocketAddr>().map(|a| a.ip().to_canonical()) {
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Ok(IpAddr::V6(ip)) => {
            let s = ip.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => address(peer),
    }
}

/// The address part of a peer's `ip:port`, as the audit records it.
fn address(peer: &str) -> String {
    match peer.parse::<SocketAddr>() {
        Ok(addr) => addr.ip().to_string(),
        Err(_) => safe_text(peer, MAX_LOGGED),
    }
}

/// What the node dials for a join: the accepting node the token names, its pinned host key, its
/// domain, the secret to sign in with as `chisel-join`, and the request body. A certificate join
/// has no pin and no secret: it signs in by the node's host key and `certificate`, and checks the
/// accepting node by the host certificate in its answer. Its `Debug` hides the secret.
pub struct Dial {
    pub url: String,
    pub fingerprint: String,
    pub domain: String,
    secret: String,
    pub payload: Vec<u8>,
    /// A certificate join: the node's certificate line, to sign in with by its host key.
    pub certificate: Option<String>,
}

impl Dial {
    /// The password of the enrolment sign-in.
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

impl std::fmt::Debug for Dial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dial")
            .field("url", &self.url)
            .field("fingerprint", &self.fingerprint)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// The node side of auto-join: what `--fleet-join` and its settings give it.
#[derive(Debug, Clone)]
pub struct NodeJoin {
    /// `--fleet-join`: the fleet this node consents to join.
    pub fleet: String,
    /// `--fleet-trust`: the anchor file.
    pub trust: String,
    /// `--admin-store`: the joined grant is written here.
    pub store: String,
    /// `--admin-limits`, if set.
    pub limits: Option<String>,
    /// `--admin-max-grant`.
    pub max_grant_days: u32,
    /// `--admin-audit`.
    pub audit: String,
    /// `--identities`: a local identity named like the joined grant would shadow it.
    pub identities: String,
    /// The node's host public key line: what the accepting side pins.
    pub host_key: String,
    /// `--fleet-join-cert`: the node's host certificate from the fleet CA; empty: none.
    pub cert: String,
    /// `--fleet-join-url`: the accepting node a certificate join dials.
    pub url: String,
    /// The extension domain: a certificate join's request is `fleet-join@<domain>`.
    pub domain: String,
}

impl NodeJoin {
    /// The node side of `config`: `None` without `fleet_join`. The settings are checked as
    /// [`crate::Server::new`] checks them, and the host key is loaded as it loads it.
    pub fn from_config(config: &crate::Config) -> Result<Option<NodeJoin>, crate::Error> {
        if config.fleet_join.is_empty() {
            return Ok(None);
        }
        chisel_core::extensions::require_extended(config.extended, &["fleet_join"], "extended")
            .map_err(crate::Error::Extension)?;
        crate::handle::check_fleet_settings(config).map_err(crate::Error::Extension)?;
        if config.identities.is_empty() {
            return Err(crate::Error::Extension("admin requires identities".into()));
        }
        let key = chisel_core::keys::server_key(
            Some(config.key_file.as_str()).filter(|k| !k.is_empty()),
            Some(config.key_seed.as_str()).filter(|k| !k.is_empty()),
            &|_| None,
        )
        .map_err(|e| crate::Error::Key(format!("server: {e}")))?;
        let host_key = key
            .ssh_key()
            .public_key()
            .to_openssh()
            .map_err(|e| crate::Error::Key(e.to_string()))?;
        Ok(Some(NodeJoin {
            fleet: config.fleet_join.clone(),
            trust: config.fleet_trust.clone(),
            store: crate::handle::admin_store(config),
            limits: Some(config.admin_limits.clone()).filter(|l| !l.is_empty()),
            max_grant_days: config.admin_max_grant,
            audit: crate::handle::admin_audit(config),
            identities: config.identities.clone(),
            host_key,
            cert: config.fleet_join_cert.clone(),
            url: config.fleet_join_url.clone(),
            domain: config.extension_domain.clone(),
        }))
    }

    /// The joined grant's file.
    pub fn joined_file(&self) -> String {
        format!("{}/{JOINED_FILE}", self.store)
    }

    /// Enrols this node with the token `text` (read from a file or standard input, never argv),
    /// dialling with `dial`. A node that already holds a valid joined grant for its fleet and
    /// anchor keeps it and does not look at the token, so a restart with a spent or expired
    /// token in its unit still starts joined. Otherwise the token is checked against the trust
    /// anchor first, and nothing is sent unless it holds. The join or its refusal is audited,
    /// with the token's id and never its secret.
    pub async fn enrol<F, Fut>(&self, text: &str, dial: F) -> Result<Joined, String>
    where
        F: FnOnce(Dial) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let id = Token::parse(text).ok().map(|t| t.id());
        let outcome = self.try_enrol(text, dial).await;
        self.audited(json!({"credential": "token", "token": id}), outcome)
    }

    /// Enrols this node by its certificate (`--fleet-join-cert`, §14.3 credential 2), dialling
    /// `--fleet-join-url` with `dial`, which answers the reply and the fingerprint of the host
    /// key it reached. As [`NodeJoin::enrol`], a node already joined keeps its grant and does
    /// not dial. Otherwise the certificate is checked against the CA anchor (for this node's
    /// fleet and its own host key) before anything is sent, and the accepting node's host
    /// certificate in the answer is checked against the CA and the key reached before the
    /// grant is written. The join or its refusal is audited with the certificate's id.
    pub async fn enrol_by_certificate<F, Fut>(&self, dial: F) -> Result<Joined, String>
    where
        F: FnOnce(Dial) -> Fut,
        Fut: Future<Output = Result<(Vec<u8>, String), String>>,
    {
        let id = read_bounded(&self.cert, MAX_CERTIFICATE_BYTES)
            .and_then(|text| parse_certificate(&text))
            .ok()
            .map(|cert| credential_id(&cert));
        let outcome = self.try_enrol_by_certificate(dial).await;
        self.audited(json!({"credential": "cert", "certificate": id}), outcome)
    }

    /// Audits a new join, or a refusal, in the admin audit with `fields`; a grant kept from an
    /// earlier join is not audited again.
    fn audited(
        &self,
        mut entry: Value,
        outcome: Result<(Joined, bool), String>,
    ) -> Result<Joined, String> {
        let audit = Log::open(&self.audit)?;
        entry["op"] = "join".into();
        entry["source"] = "join".into();
        entry["fleet"] = self.fleet.clone().into();
        match &outcome {
            Ok((joined, true)) => {
                entry["result"] = "ok".into();
                entry["anchor"] = joined.signer().into();
                entry["node"] = joined.node.clone().into();
                entry["role"] = joined.role.as_str().into();
                entry["scopes"] = json!(joined.scopes);
                entry["not_after"] = joined.not_after.to_string().into();
                entry["endpoint"] = safe_text(&joined.endpoint, MAX_LOGGED).into();
            }
            Ok((_, false)) => return outcome.map(|(joined, _)| joined),
            Err(e) => {
                entry["result"] = "refused".into();
                entry["reason"] = safe_text(e, MAX_LOGGED).into();
            }
        }
        audit
            .append(entry)
            .map_err(|e| format!("Failed to write the admin audit: {e}"))?;
        outcome.map(|(joined, _)| joined)
    }

    /// The trust anchor and the join limits as they are now.
    fn anchor_and_limits(&self) -> Result<(Trust, Limits), String> {
        let anchor = read_trust(&read_bounded(&self.trust, MAX_ANCHOR_BYTES)?)
            .map_err(|e| format!("--fleet-trust {}: {e}", self.trust))?;
        let limits = match &self.limits {
            // Only the join keys are read here: the hub refuses a `pull` it cannot act on.
            Some(path) => crate::admin::read_limits(path, true)?,
            None => Limits::default(),
        };
        Ok((anchor, limits))
    }

    /// The certificate join, and whether it is new.
    async fn try_enrol_by_certificate<F, Fut>(&self, dial: F) -> Result<(Joined, bool), String>
    where
        F: FnOnce(Dial) -> Fut,
        Fut: Future<Output = Result<(Vec<u8>, String), String>>,
    {
        let (anchor, limits) = self.anchor_and_limits()?;
        let Trust::Ca(ca) = &anchor else {
            return Err(
                "--fleet-trust is the admin's key, not a fleet CA: a certificate join needs \
                 `cert-authority <key>`"
                    .into(),
            );
        };
        if let Some(joined) = self.still_joined(&anchor, &limits) {
            return Ok((joined, false));
        }
        if self.url.is_empty() {
            return Err("a certificate join needs --fleet-join-url".into());
        }
        let text = read_bounded(&self.cert, MAX_CERTIFICATE_BYTES)
            .map_err(|e| format!("--fleet-join-cert: {e}"))?;
        let cert = parse_certificate(&text).map_err(|e| format!("--fleet-join-cert: {e}"))?;
        let own = russh::keys::PublicKey::from_openssh(&self.host_key)
            .map_err(|e| format!("the node's host key: {e}"))?;
        if cert.public_key() != own.key_data() {
            return Err("--fleet-join-cert certifies another key than this node's host key".into());
        }
        let (fleet, node) =
            node_of(&cert, &self.fleet).map_err(|e| format!("--fleet-join-cert: {e}"))?;
        cert::check(
            &cert,
            ca,
            CertType::Host,
            &node_principal(&fleet, &node),
            now(),
        )
        .map_err(|e| format!("--fleet-join-cert: {e}"))?;
        self.check_unshadowed()?;
        let request = JoinRequest {
            fleet: fleet.clone(),
            node: node.clone(),
            key: self.host_key.clone(),
        };
        let (reply, reached) = dial(Dial {
            url: self.url.clone(),
            fingerprint: String::new(),
            domain: self.domain.clone(),
            secret: String::new(),
            payload: serde_json::to_vec(&request).expect("plain data"),
            certificate: Some(text.trim().to_owned()),
        })
        .await?;
        let answer = JoinAnswer::parse(&reply)?;
        if answer.fleet != fleet || answer.node != node {
            return Err("the accepting node answered for another node".into());
        }
        let host = answer
            .cert
            .as_deref()
            .ok_or("the accepting node sent no host certificate")
            .and_then(|text| parse_certificate(text).map_err(|_| "its host certificate is damaged"))
            .map_err(|e| format!("cannot verify the accepting node: {e}"))?;
        cert::check(&host, ca, CertType::Host, &fleet, now())
            .map_err(|e| format!("the accepting node's host certificate: {e}"))?;
        let certified_key = fingerprint(&russh::keys::PublicKey::from(host.public_key().clone()));
        if certified_key != reached {
            return Err(format!(
                "the accepting node's host certificate is for {certified_key}, not the key \
                 reached ({})",
                safe_text(&reached, MAX_LOGGED)
            ));
        }
        let certified = Certified {
            fleet,
            node,
            ca: ca.to_openssh().map_err(|e| e.to_string())?,
            credential: credential_id(&cert),
            endpoint: self.url.clone(),
        };
        let joined = Joined::certified(
            &certified,
            &limits,
            self.max_grant_days,
            jiff::Timestamp::now(),
        );
        self.write_joined(&joined)?;
        Ok((joined, true))
    }

    fn write_joined(&self, joined: &Joined) -> Result<(), String> {
        chisel_core::fsperm::write_private_file(
            std::path::Path::new(&self.joined_file()),
            joined.to_json().as_bytes(),
        )
        .map_err(|e| format!("cannot write {}: {e}", self.joined_file()))
    }

    /// The join, and whether it is new.
    async fn try_enrol<F, Fut>(&self, text: &str, dial: F) -> Result<(Joined, bool), String>
    where
        F: FnOnce(Dial) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let (anchor, limits) = self.anchor_and_limits()?;
        if let Some(joined) = self.still_joined(&anchor, &limits) {
            return Ok((joined, false));
        }
        let Trust::Key(anchor) = anchor else {
            return Err(
                "--fleet-trust is a fleet CA, which signs no enrolment token: a CA joins by \
                 --fleet-join-cert"
                    .into(),
            );
        };
        if text.len() > MAX_TOKEN_BYTES {
            return Err(format!(
                "an enrolment token is at most {MAX_TOKEN_BYTES} bytes"
            ));
        }
        let token = Token::parse(text)?;
        token.verify(&anchor, &self.fleet, now())?;
        self.check_unshadowed()?;
        let request = JoinRequest {
            fleet: token.fleet.clone(),
            node: token.node.clone(),
            key: self.host_key.clone(),
        };
        let reply = dial(Dial {
            url: token.url.clone(),
            fingerprint: client_pin(&token.fingerprint),
            domain: token.domain.clone(),
            secret: token.secret().to_owned(),
            payload: serde_json::to_vec(&request).expect("plain data"),
            certificate: None,
        })
        .await?;
        let answer = JoinAnswer::parse(&reply)?;
        if answer.fleet != token.fleet || answer.node != token.node {
            return Err("the accepting node answered for another node".into());
        }
        let joined = Joined::new(&token, &limits, self.max_grant_days, jiff::Timestamp::now());
        self.write_joined(&joined)?;
        Ok((joined, true))
    }

    /// The joined grant already written, if it is for this fleet and `anchor` (its key, and
    /// whether it is a CA) and still alive under `limits` (its own end, and `join_max_days` from
    /// the join as the limits say now).
    fn still_joined(&self, anchor: &Trust, limits: &Limits) -> Option<Joined> {
        let bytes = read_bounded(&self.joined_file(), MAX_JOINED_BYTES).ok()?;
        let joined = Joined::parse(bytes.as_bytes()).ok()?;
        let now = jiff::Timestamp::now();
        let alive = joined
            .grant(limits, now)
            .not_after
            .is_some_and(|end| end > now);
        let ours = joined.signer() == anchor.fingerprint() && joined.ca == anchor.is_ca();
        (joined.fleet == self.fleet && ours && alive).then_some(joined)
    }

    /// Refuses the join when a local identity already has the joined grant's name: the local
    /// one would win, and the grant would never be used.
    fn check_unshadowed(&self) -> Result<(), String> {
        if self.identities.is_empty() {
            return Ok(());
        }
        let name = format!("fleet-{}", self.fleet);
        let text = read_bounded(&self.identities, MAX_IDENTITIES_BYTES)?;
        let local: serde_json::Map<String, Value> = serde_json::from_str(&text)
            .map_err(|e| format!("--identities {}: {e}", self.identities))?;
        if local.contains_key(&name) {
            return Err(format!(
                "the identities file {} already has an identity {name:?}, which would shadow \
                 the joined grant: rename or remove it to join fleet {:?}",
                self.identities, self.fleet
            ));
        }
        Ok(())
    }
}

/// The largest identities file read for the shadow check.
const MAX_IDENTITIES_BYTES: usize = 16 << 20;

/// A host key pin as a client's `fingerprint` takes it: a fleet file's `SHA256:<unpadded>` is
/// Go's padded base64; any other form is the client's to check.
fn client_pin(pin: &str) -> String {
    match pin.strip_prefix("SHA256:") {
        Some(base64) => {
            let mut padded = base64.to_owned();
            while padded.len() % 4 != 0 {
                padded.push('=');
            }
            padded
        }
        None => pin.to_owned(),
    }
}

/// The file at `path`, refused when longer than `max` bytes.
pub(crate) fn read_bounded(path: &str, max: usize) -> Result<String, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_string(&mut text))
        .map_err(|e| format!("{path}: {e}"))?;
    if text.len() > max {
        return Err(format!("{path} is longer than {max} bytes"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests;
