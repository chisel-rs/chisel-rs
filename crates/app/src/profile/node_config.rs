//! A profile as the node config file of decision 0015 §17, and back: the `client` section,
//! without secrets. The file is untrusted input.

use std::collections::BTreeSet;

use chisel_core::control::safe_text;
use serde_json::{Map, Value, json};

use super::{Header, MAX_FILE_BYTES, MAX_NAME, MAX_REMOTES, Mapping, Profile};

/// Why a node config was not imported.
#[derive(Debug)]
pub enum ImportError {
    /// Larger than [`MAX_FILE_BYTES`]: not read.
    TooLarge,
    /// Malformed, or holding a setting a profile cannot hold.
    Invalid(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::TooLarge => write!(f, "node config is larger than {MAX_FILE_BYTES} bytes"),
            ImportError::Invalid(why) => write!(f, "cannot import the node config: {why}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// An imported profile, and the secret settings that were left out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub profile: Profile,
    /// The settings that hold a secret (`auth`, `identity`), which an import never takes:
    /// the user enters them in the app.
    pub skipped_secrets: Vec<String>,
    /// The settings an import never takes because they lower TLS (`tls-skip-verify` on) or
    /// name a local file for the app to read (`tls-ca`, `tls-cert`, `tls-key`): the user sets
    /// them in the app, deliberately.
    pub skipped_settings: Vec<String>,
}

/// The `client` settings that hold a secret.
const SECRET_SETTINGS: &[&str] = &["auth", "identity"];

/// Imports the `client` section of a node config file (decision 0015 §17) as a profile `id`
/// shown as `name`. The file is untrusted: bounded, strictly read (an unknown setting, or one a
/// profile does not hold, is refused rather than dropped), and its text checked like a
/// profile's; `name` goes through the safe-text path.
pub fn import_node_config(bytes: &[u8], id: &str, name: &str) -> Result<Imported, ImportError> {
    let bad = |why: String| ImportError::Invalid(why);
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|e| bad(format!("not JSON: {e}")))?;
    let file = value
        .as_object()
        .ok_or_else(|| bad("a node config is a JSON object".into()))?;
    for key in file.keys() {
        if !["client", "server", "public_url"].contains(&key.as_str()) {
            return Err(bad(format!(
                "unknown section {:?}",
                safe_text(key, MAX_NAME)
            )));
        }
    }
    let section = file
        .get("client")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("it has no client section".into()))?;
    let mut profile = Profile::new(id, &safe_text(name, MAX_NAME), "");
    let mut skipped = BTreeSet::new();
    let mut skipped_settings = BTreeSet::new();
    for (key, value) in section {
        let key = key.replace('_', "-");
        let text = || {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad(format!("{key} is not a string")))
        };
        let switch = || {
            value
                .as_bool()
                .ok_or_else(|| bad(format!("{key} is not true or false")))
        };
        let list = || -> Result<Vec<String>, ImportError> {
            let items = value
                .as_array()
                .ok_or_else(|| bad(format!("{key} is not a list")))?;
            if items.len() > MAX_REMOTES {
                return Err(bad(format!("{key} has more than {MAX_REMOTES} items")));
            }
            items
                .iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| bad(format!("{key} is not a list of strings")))
        };
        match key.as_str() {
            "server" => profile.server = text()?,
            "remotes" => {
                profile.remotes = list()?
                    .iter()
                    .map(|r| Mapping::parse(r))
                    .collect::<Result<_, _>>()
                    .map_err(bad)?;
            }
            "fingerprint" => profile.fingerprint = text()?,
            "proxy" => profile.proxy = text()?,
            "header" => {
                for header in list()? {
                    let (name, value) = header.split_once(':').ok_or_else(|| {
                        bad(format!(
                            "header {:?} has no ':'",
                            safe_text(&header, MAX_NAME)
                        ))
                    })?;
                    profile
                        .headers
                        .push(Header::plain(name.trim(), value.trim()));
                }
            }
            "hostname" => profile.headers.push(Header::plain("Host", text()?)),
            "tls-skip-verify" => {
                if switch()? {
                    skipped_settings.insert(key.clone());
                }
            }
            "tls-ca" | "tls-cert" | "tls-key" => {
                if !text()?.is_empty() {
                    skipped_settings.insert(key.clone());
                }
            }
            "sni" => profile.tls.server_name = text()?,
            "keepalive" => profile.keepalive = Some(text()?),
            "extended" => profile.extended = switch()?,
            "require-pq" => profile.require_pq = switch()?,
            secret if SECRET_SETTINGS.contains(&secret) => {
                skipped.insert(secret.to_owned());
            }
            other => {
                return Err(bad(format!(
                    "setting {:?} is not one a profile holds",
                    safe_text(other, MAX_NAME)
                )));
            }
        }
    }
    profile.check().map_err(|e| bad(e.to_string()))?;
    Ok(Imported {
        profile,
        skipped_secrets: skipped.into_iter().collect(),
        skipped_settings: skipped_settings.into_iter().collect(),
    })
}

/// The profile as a node config file (decision 0015 §17): its `client` section, with the
/// settings that differ from the defaults, and no secret (no `auth`, no `identity`, no secret
/// header, no proxy credentials).
pub fn export_node_config(profile: &Profile) -> Value {
    let mut client = Map::new();
    let mut put = |key: &str, value: Value| {
        client.insert(key.to_owned(), value);
    };
    put("server", json!(profile.server));
    if !profile.remotes.is_empty() {
        let remotes: Vec<String> = profile.remotes.iter().map(Mapping::encode).collect();
        put("remotes", json!(remotes));
    }
    let texts = [
        ("fingerprint", &profile.fingerprint),
        ("proxy", &profile.proxy),
        ("tls-ca", &profile.tls.ca),
        ("tls-cert", &profile.tls.cert),
        ("tls-key", &profile.tls.key),
        ("sni", &profile.tls.server_name),
    ];
    for (key, text) in texts {
        if !text.is_empty() {
            put(key, json!(text));
        }
    }
    let headers: Vec<String> = profile
        .headers
        .iter()
        .filter_map(|h| {
            Some(format!(
                "{}: {}",
                h.name,
                h.value.as_ref().filter(|_| !h.secret)?
            ))
        })
        .collect();
    if !headers.is_empty() {
        put("header", json!(headers));
    }
    if let Some(k) = &profile.keepalive {
        put("keepalive", json!(k));
    }
    for (key, on) in [
        ("tls-skip-verify", profile.tls.skip_verify),
        ("extended", profile.extended),
        ("require-pq", profile.require_pq),
    ] {
        if on {
            put(key, json!(true));
        }
    }
    json!({ "client": client })
}
