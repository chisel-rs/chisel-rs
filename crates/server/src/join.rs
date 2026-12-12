//! `--invites` (decision 0015 §16): the enrolment sessions of `chisel join`.

use std::sync::Arc;

use chisel_core::fsperm::replace_private;
use chisel_core::join::{Answer, Invites, Request, add_identity, now};
use chisel_core::log::Logger;

use crate::identities::Identities;
use crate::log::info;

/// What an inviting server redeems a token against.
#[derive(Debug)]
pub(crate) struct Joins {
    invites: Invites,
    /// The identities file a join writes, and the index reloaded from it.
    identities_file: String,
    identities: Arc<Identities>,
    /// The operator's domain: the request is `fleet-join@<domain>`.
    domain: String,
    log: Logger,
}

impl Joins {
    pub fn new(
        invites: &str,
        identities_file: &str,
        identities: Arc<Identities>,
        domain: &str,
        log: Logger,
    ) -> Joins {
        Joins {
            invites: Invites::new(invites),
            identities_file: identities_file.to_owned(),
            identities,
            domain: domain.to_owned(),
            log,
        }
    }

    /// The wire name of the one request an enrolment session may send.
    pub fn request_name(&self) -> String {
        chisel_core::vpn::wire_name(chisel_core::join::REQUEST, &self.domain)
    }

    /// Whether `secret` opens a pending invite; it stays pending until the key arrives.
    pub fn check(&self, secret: &str, peer: &str) -> bool {
        match self.invites.check(secret, now()) {
            Ok(_) => true,
            Err(e) => {
                info!(self.log, "join: refused: {e} ({peer})");
                false
            }
        }
    }

    /// Consumes the invite of `secret` and adds its identity with the key in `payload`;
    /// `Err` is the text the joining box is refused with.
    pub fn redeem(&self, secret: &str, payload: &[u8], peer: &str) -> Result<Vec<u8>, String> {
        let outcome = serde_json::from_slice::<Request>(payload)
            .map_err(|e| format!("invalid join request: {e}"))
            .and_then(|request| {
                self.invites.redeem(secret, now(), |name, grants| {
                    self.enrol(name, &request.key, grants)?;
                    Ok((request.key.clone(), grants.clone()))
                })
            });
        match outcome {
            Ok((name, (key, grants))) => {
                info!(
                    self.log,
                    "join: invite for {name:?} used: added key {} ({peer})",
                    fingerprint(&key)
                );
                let answer = Answer { name, grants };
                Ok(serde_json::to_vec(&answer).expect("plain data"))
            }
            Err(e) => {
                info!(self.log, "join: refused: {e} ({peer})");
                Err(e)
            }
        }
    }

    /// Writes the identity into the file and reloads the index, so the box can sign in at
    /// once. If the file as written does not load, the old one is put back.
    fn enrol(
        &self,
        name: &str,
        key: &str,
        grants: &chisel_core::join::Grants,
    ) -> Result<(), String> {
        // A symlinked file (a mounted secret) is written where it points.
        let path = std::fs::canonicalize(&self.identities_file)
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_else(|| self.identities_file.clone());
        let old = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read the identities file: {e}"))?;
        let new = add_identity(&old, name, key, grants)?;
        let write = |content: &str| {
            replace_private(std::path::Path::new(&path), content.as_bytes())
                .map_err(|e| format!("cannot write the identities file: {e}"))
        };
        write(&new)?;
        self.identities.reload().inspect_err(|_| {
            let _ = write(&old);
        })
    }
}

/// The key line's fingerprint, for the log; the line itself was just accepted.
fn fingerprint(line: &str) -> String {
    russh::keys::PublicKey::from_openssh(line)
        .map(|k| chisel_core::identities::fingerprint(&k))
        .unwrap_or_default()
}
