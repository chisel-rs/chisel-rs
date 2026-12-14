//! Decision 0011 §8: the client's local control socket (`chisel client --control <path>`) and
//! its thin client (`chisel mapping --control <path> add|remove|list`).
//!
//! The socket speaks newline-delimited JSON, one reply line per request line, with 0010's
//! control-API names:
//!
//! - `{"cmd":"mapping.add","id":"web","remote":"R:…","replace":false}` →
//!   `{"ok":true,"mapping":{…}}`
//! - `{"cmd":"mapping.remove","id":"web","drain":"0s"}` → `{"ok":true,"closed":0}`
//! - `{"cmd":"mapping.list"}` → `{"ok":true,"mappings":[{…}]}`
//!
//! A mapping is `{"id","remote","state":"active"|"failed","reason"?,"bound"?}`. A failure is
//! `{"ok":false,"error":{"code","text"}}`, with the wire's refusal codes (0011 §4), plus
//! `not-negotiated` and `connection` from the client, and `bad-request` for a line that is no
//! request.

#[cfg(any(windows, test))]
mod pipe;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
#[allow(unsafe_code)] // the pipe's security descriptor and token calls; docs/security/unsafe.md
mod windows;
#[cfg(unix)]
pub use unix::Control;
#[cfg(windows)]
pub use windows::Control;

use std::sync::Arc;
use std::time::Duration;

use chisel_core::duration::parse_duration;
use chisel_rs::client::{Client, Error, Mapping, MappingError, MappingState, MappingStats};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

/// A request line.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd")]
enum Request {
    #[serde(rename = "mapping.add")]
    Add {
        id: String,
        remote: String,
        #[serde(default)]
        replace: bool,
    },
    #[serde(rename = "mapping.remove")]
    Remove {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drain: Option<String>,
    },
    #[serde(rename = "mapping.list")]
    List,
}

/// A mapping in a reply.
#[derive(Debug, Serialize, Deserialize)]
struct Listed {
    id: Option<String>,
    remote: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound: Option<String>,
}

impl From<MappingStats> for Listed {
    fn from(s: MappingStats) -> Listed {
        let (state, reason) = match s.state {
            MappingState::Active => ("active", None),
            MappingState::Failed(why) => ("failed", Some(why)),
            _ => ("unknown", None),
        };
        Listed {
            id: s.id,
            remote: s.remote,
            state: state.into(),
            reason,
            bound: s.bound,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Failure {
    code: String,
    text: String,
}

/// A reply line.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mapping: Option<Listed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mappings: Option<Vec<Listed>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<Failure>,
}

impl Reply {
    fn failed(code: &str, text: impl Into<String>) -> Reply {
        Reply {
            error: Some(Failure {
                code: code.into(),
                text: text.into(),
            }),
            ..Reply::default()
        }
    }
}

impl From<Error> for Reply {
    fn from(e: Error) -> Reply {
        let code = match &e {
            Error::Mapping(m) => match m {
                MappingError::NotNegotiated(_) => "not-negotiated",
                MappingError::Denied(_) => "denied",
                MappingError::Duplicate => "duplicate",
                MappingError::NotFound => "not-found",
                MappingError::Limit => "limit",
                MappingError::RateLimited => "rate",
                MappingError::Invalid(_) => "invalid",
                MappingError::BindFailed(_) => "bind-failed",
                MappingError::Unsupported(_) => "unsupported",
                MappingError::Connection(_) => "connection",
                _ => "error",
            },
            _ => "error",
        };
        Reply::failed(code, e.to_string())
    }
}

/// Answer one request line.
async fn answer(client: &Client, line: &str) -> Reply {
    let request = match serde_json::from_str::<Request>(line) {
        Ok(r) => r,
        Err(e) => return Reply::failed("bad-request", e.to_string()),
    };
    let done = |mapping: MappingStats| Reply {
        ok: true,
        mapping: Some(mapping.into()),
        ..Reply::default()
    };
    match request {
        Request::Add {
            id,
            remote,
            replace,
        } => {
            let m = Mapping::new(id, remote);
            let result = match replace {
                true => client.replace_mapping(m).await,
                false => client.add_mapping(m).await,
            };
            result.map_or_else(Reply::from, done)
        }
        Request::Remove { id, drain } => {
            let drain = match drain.as_deref().map(parse_duration).transpose() {
                Ok(d) => d.unwrap_or(Duration::ZERO),
                Err(e) => return Reply::failed("bad-request", format!("drain: {e}")),
            };
            match client.remove_mapping(&id, drain).await {
                Ok(closed) => Reply {
                    ok: true,
                    closed: Some(closed),
                    ..Reply::default()
                },
                Err(e) => e.into(),
            }
        }
        Request::List => Reply {
            ok: true,
            mappings: Some(client.mappings().into_iter().map(Listed::from).collect()),
            ..Reply::default()
        },
    }
}

/// One connection: a reply line per request line, until the peer hangs up.
async fn session<S>(conn: S, client: Arc<Client>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read, mut write) = tokio::io::split(conn);
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let reply = answer(&client, &line).await;
        let mut out = serde_json::to_string(&reply).expect("a reply serialises");
        out.push('\n');
        if write.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
}

#[cfg(unix)]
pub(crate) fn connect(path: &str) -> Result<std::os::unix::net::UnixStream, String> {
    std::os::unix::net::UnixStream::connect(path).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub(crate) use windows::connect;

#[cfg(unix)]
pub(crate) use unix::connect_owned;

/// On Windows the pipe is reached by name, not by a path another user could plant a pipe at;
/// a check of who serves it is a follow-on.
#[cfg(windows)]
pub(crate) use windows::connect as connect_owned;

#[cfg(not(any(unix, windows)))]
fn connect(_: &str) -> Result<std::fs::File, String> {
    Err("--control is not supported on this platform".into())
}

/// `chisel mapping`: change a running client's dynamic mappings through its control socket.
#[derive(Args, Debug)]
pub struct MappingArgs {
    /// The client's control socket (its `--control`).
    #[arg(long)]
    pub control: String,
    #[command(subcommand)]
    pub op: Op,
}

#[derive(Subcommand, Debug)]
pub enum Op {
    /// Adds a mapping: `add <id> <remote>`; `--replace` changes an existing one.
    Add {
        #[arg(long)]
        replace: bool,
        id: String,
        remote: String,
    },
    /// Removes a mapping.
    Remove {
        /// How long live connections may finish (only 0s for now).
        #[arg(long)]
        drain: Option<String>,
        id: String,
    },
    /// Lists the client's mappings.
    List,
}

/// Run `chisel mapping`: one request, its reply printed on stdout, a refusal as the error.
pub fn run(args: MappingArgs) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};
    let request = match args.op {
        Op::Add {
            replace,
            id,
            remote,
        } => Request::Add {
            id,
            remote,
            replace,
        },
        Op::Remove { drain, id } => Request::Remove { id, drain },
        Op::List => Request::List,
    };
    let fail = |e: &dyn std::fmt::Display| format!("control socket {}: {e}", args.control);
    let mut conn = connect(&args.control).map_err(|e| fail(&e))?;
    let mut line = serde_json::to_string(&request).expect("a request serialises");
    line.push('\n');
    conn.write_all(line.as_bytes()).map_err(|e| fail(&e))?;
    let mut reply = String::new();
    BufReader::new(conn)
        .read_line(&mut reply)
        .map_err(|e| fail(&e))?;
    let reply: Reply = serde_json::from_str(&reply).map_err(|e| fail(&e))?;
    if let Some(e) = reply.error {
        return Err(format!("{}: {}", e.code.replace('-', " "), e.text));
    }
    let print = |m: &Listed| {
        let mut line = format!(
            "{}\t{}\t{}",
            m.id.as_deref().unwrap_or("-"),
            m.remote,
            m.state
        );
        if let Some(r) = &m.reason {
            line.push_str(&format!(": {r}"));
        }
        if let Some(b) = &m.bound {
            line.push_str(&format!("\tbound {b}"));
        }
        println!("{line}");
    };
    reply.mapping.iter().for_each(print);
    reply.mappings.iter().flatten().for_each(print);
    if let Some(n) = reply.closed {
        println!("removed, {n} connection(s) closed");
    }
    Ok(())
}
