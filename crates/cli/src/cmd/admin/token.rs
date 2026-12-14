//! `chisel admin token`: enrolment tokens for auto-join (decision 0015 §14.3, crs-rdqf.9.1).
//!
//! The token store is the accepting node's `--fleet-tokens` file, read by that node at every
//! check, so a change here is live. `create` signs the token with the admin's key (the joining
//! node's `--fleet-trust` anchor) for the fleet file's fleet, writes it to a private file and
//! prints only its id: the secret is never on stdout, in argv or in the store, which keeps its
//! hash.

use std::io::Write;
use std::time::Duration;

use chisel_core::duration::parse_duration;
use chisel_core::fleet::enrol::{Claims, JoinRole, Token, Tokens};
use chisel_core::fleet::topology::FleetFile;
use chisel_core::join::{DEFAULT_TTL, now};
use chisel_rs::client::fleet::load_key;

use super::{AdminArgs, AdminOp, TokenOp};

/// Exit code when there was nothing to revoke or accept.
const NOTHING: u8 = 4;

/// Runs `chisel admin token`, printing to `out`; the exit code.
pub fn run(args: &AdminArgs, out: &mut dyn Write) -> Result<u8, String> {
    let AdminOp::Token { op } = &args.op else {
        return Err("not a token operation".into());
    };
    let shown = |e: std::io::Error| e.to_string();
    let need = |v: &Option<String>, flag: &str| {
        v.clone()
            .ok_or_else(|| format!("chisel admin token needs {flag}"))
    };
    // Every operation acts within the fleet file's fleet.
    let fleet = || -> Result<String, String> {
        let path = need(&args.fleet, "--fleet <file>")?;
        Ok(FleetFile::load(std::path::Path::new(&path))?.fleet)
    };
    match op {
        TokenOp::Create {
            node,
            role,
            ttl,
            tokens,
            url,
            fingerprint,
            out: file,
        } => {
            let fleet = fleet()?;
            let domain = need(&args.extension_domain, "--extension-domain <domain>")?;
            let key = load_key(&need(&args.key, "--key <file>")?)?;
            let role = match role {
                Some(r) => JoinRole::parse(r)?,
                None => JoinRole::Reader,
            };
            let ttl: Duration = match ttl {
                Some(t) => parse_duration(t).map_err(|e| format!("--ttl: {e}"))?,
                None => DEFAULT_TTL,
            };
            let made = Tokens::new(tokens).create(&fleet, node, role, ttl, now())?;
            let claims = Claims {
                url: url.clone(),
                fingerprint: fingerprint.clone(),
                domain,
                fleet: fleet.clone(),
                node: node.clone(),
                role,
                expires: made.expires,
            };
            let written = Token::mint(&key, claims, made.secret.clone()).and_then(|token| {
                chisel_core::fsperm::replace_private(
                    std::path::Path::new(file),
                    format!("{}\n", token.encode()).as_bytes(),
                )
                .map_err(|e| format!("--out {file}: {e}"))
            });
            if let Err(e) = written {
                // A token that never reached its file can never be used: take it back.
                let _ = Tokens::new(tokens).revoke(&fleet, &made.id);
                return Err(e);
            }
            writeln!(
                out,
                "token {} for node {node} of fleet {fleet} ({}), expiring in {}s (at {}): \
                 written to {file}",
                made.id,
                role.as_str(),
                ttl.as_secs(),
                made.expires
            )
            .map_err(shown)?;
            Ok(0)
        }
        TokenOp::Revoke { target, tokens } => {
            let any = Tokens::new(tokens).revoke(&fleet()?, target)?;
            writeln!(
                out,
                "{}",
                if any {
                    format!("revoked: {target}")
                } else {
                    format!("no pending token for {target}")
                }
            )
            .map_err(shown)?;
            Ok(if any { 0 } else { NOTHING })
        }
        TokenOp::List { tokens } => {
            let store = Tokens::new(tokens);
            for token in store.list()? {
                writeln!(out, "{}", super::ops::safe_value(token)).map_err(shown)?;
            }
            for node in store.nodes()? {
                let line = serde_json::to_value(&node).map_err(|e| e.to_string())?;
                writeln!(
                    out,
                    "{}",
                    super::ops::safe_value(serde_json::json!({"joined": line}))
                )
                .map_err(shown)?;
            }
            Ok(0)
        }
        TokenOp::Accept { node, tokens } => {
            let any = Tokens::new(tokens).accept(&fleet()?, node)?;
            writeln!(
                out,
                "{}",
                if any {
                    format!("accepted: {node}")
                } else {
                    format!("no pending node {node}")
                }
            )
            .map_err(shown)?;
            Ok(if any { 0 } else { NOTHING })
        }
    }
}

#[cfg(test)]
mod tests;
