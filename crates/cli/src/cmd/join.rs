//! `chisel join` and `chisel key send`: the new box's half of a join (decision 0015 §16). Only
//! the public key ever leaves it.

use std::path::{Path, PathBuf};

use chisel_core::join::{Answer, Token};
use chisel_rs::client::{Client, Config};
use clap::{Args, Subcommand};
use serde_json::json;

use super::{block_on, config_file};

/// The local port a box that may reach networks serves SOCKS5 on, unless `--socks` says.
const DEFAULT_SOCKS: &str = "127.0.0.1:1080";

/// The TLS and key-exchange choices of an enrolment.
#[derive(Args, Debug, Clone, Default)]
pub struct Transport {
    /// Use only post-quantum key exchange.
    #[arg(long)]
    pub require_pq: bool,
    /// A CA bundle to check the server's TLS certificate with.
    #[arg(long)]
    pub tls_ca: Option<String>,
    /// Accept any TLS certificate; the server's SSH fingerprint is still checked.
    #[arg(long)]
    pub tls_skip_verify: bool,
}

/// A token as typed. Its `Debug` hides it, so a parsed command can be printed.
#[derive(Clone)]
pub struct Secret(pub String);

impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Join a server with the token `chisel invite` printed.
#[derive(Args, Debug, Clone, Default)]
#[command(override_usage = "chisel join <token> [options]")]
pub struct JoinArgs {
    /// The token (`-` reads it from standard input).
    #[arg(env = "CHISEL_JOIN_TOKEN", hide_env_values = true)]
    pub token: Option<Secret>,
    /// This box's private key; made if the file does not exist.
    #[arg(long)]
    pub identity: Option<String>,
    /// A network to offer to the others (repeatable): nothing is offered without it.
    #[arg(long, value_name = "NET")]
    pub offer: Vec<String>,
    /// Where to serve SOCKS5 into the networks this box may reach.
    #[arg(long, value_name = "ADDR:PORT")]
    pub socks: Option<String>,
    /// The config file to write (default: ~/.config/chisel/config.json).
    #[arg(long)]
    pub config: Option<String>,
    /// Replace the client settings the config file already has.
    #[arg(long)]
    pub force: bool,
    #[command(flatten)]
    pub transport: Transport,
}

#[derive(Subcommand, Debug, Clone)]
pub enum KeyCommand {
    /// Send this box's public key to a server, authorised by an invite token
    Send(SendArgs),
}

#[derive(Args, Debug, Clone)]
pub struct SendArgs {
    /// The token (`-` reads it from standard input).
    #[arg(env = "CHISEL_JOIN_TOKEN", hide_env_values = true)]
    pub token: Option<Secret>,
    /// The private key whose public half to send.
    #[arg(long)]
    pub identity: String,
    #[command(flatten)]
    pub transport: Transport,
}

/// The token, from the argument, `$CHISEL_JOIN_TOKEN` or standard input.
fn read_token(given: Option<&Secret>) -> Result<Token, String> {
    match given.map(|secret| secret.0.as_str()) {
        Some("-") => {
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            Token::parse(&line)
        }
        Some(text) => Token::parse(text),
        None => Err("a token is needed: run `chisel invite <name>` on the server".into()),
    }
}

/// Sends the public key `public` to the token's server and returns what it was granted.
fn enrol(token: &Token, public: String, transport: &Transport) -> Result<Answer, String> {
    let mut config = Config::default();
    config.server = token.url.clone();
    config.fingerprint = token.fingerprint.clone();
    config.auth = format!("{}:{}", chisel_core::join::JOIN_USER, token.secret);
    config.extended = true;
    config.extension_domain = token.domain.clone();
    config.require_pq = transport.require_pq;
    config.tls.ca = transport.tls_ca.clone().unwrap_or_default();
    config.tls.skip_verify = transport.tls_skip_verify;
    let mut reply = String::new();
    block_on(async {
        reply = Client::new(config)?.enrol(&public).await?;
        Ok::<_, chisel_rs::client::Error>(())
    })?;
    serde_json::from_str(&reply).map_err(|e| format!("invalid answer from the server: {e}"))
}

/// The public line of the private key at `path`, making the key first if there is none.
pub fn public_key(path: &Path) -> Result<String, String> {
    let name = path.display();
    if !path.exists() {
        let key = chisel_core::join::new_client_key("chisel join")?;
        config_file::write_private_file(path, &key)?;
        eprintln!("Made a new key: {name}");
    }
    let private = std::fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))?;
    chisel_core::join::public_line(&private).map_err(|e| format!("{name}: {e}"))
}

pub fn run(args: JoinArgs) -> Result<(), String> {
    let token = read_token(args.token.as_ref())?;
    let config = config_file::target(args.config.as_deref())?;
    let identity = match &args.identity {
        Some(path) => PathBuf::from(path),
        None => config.with_file_name("id_ed25519"),
    };
    let identity = std::path::absolute(identity).map_err(|e| e.to_string())?;
    // Checked before the token is spent.
    config_file::free_for_client(&config, &token.url, args.force)?;
    let public = public_key(&identity)?;
    let answer = enrol(&token, public, &args.transport)?;
    let mut client = json!({
        "server": token.url,
        "extended": true,
        "extension_domain": token.domain,
        "fingerprint": token.fingerprint,
        "identity": identity.display().to_string(),
    });
    let may_reach = !answer.grants.reach.is_empty() || !answer.grants.allow.is_empty();
    let socks = args
        .socks
        .clone()
        .or_else(|| may_reach.then(|| DEFAULT_SOCKS.to_owned()));
    if let Some(socks) = &socks {
        client["vpn_socks"] = json!(socks);
    }
    if !args.offer.is_empty() {
        client["vpn_offer"] = json!(args.offer);
    }
    if args.transport.require_pq {
        client["require_pq"] = json!(true);
    }
    if let Some(ca) = &args.transport.tls_ca {
        client["tls_ca"] = json!(ca);
    }
    if args.transport.tls_skip_verify {
        client["tls_skip_verify"] = json!(true);
    }
    config_file::save_value(&config, "client", client)?;
    println!("Joined {} as {:?}.", token.url, answer.name);
    println!("Settings written to {}", config.display());
    if let Some(socks) = &socks {
        println!("SOCKS5 into the networks you may reach: {socks}");
    }
    if args.offer.is_empty() && !answer.grants.offer.is_empty() {
        println!(
            "The server lets you offer {}. Nothing is offered until you add it to \"vpn_offer\".",
            answer.grants.offer.join(", ")
        );
    }
    println!("Start it with: chisel client");
    Ok(())
}

pub fn run_key(command: KeyCommand) -> Result<(), String> {
    let KeyCommand::Send(args) = command;
    let token = read_token(args.token.as_ref())?;
    let path = Path::new(&args.identity);
    if !path.exists() {
        return Err(format!("{}: no such key", args.identity));
    }
    let answer = enrol(&token, public_key(path)?, &args.transport)?;
    println!("{} now knows this key as {:?}.", token.url, answer.name);
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    /// The token is a secret: no parsed command may print it.
    #[test]
    fn a_parsed_command_never_prints_its_token() {
        for line in [
            &["chisel", "join", "S3CRET"][..],
            &["chisel", "key", "send", "S3CRET", "--identity", "k"],
            &["chisel", "setup", "--token", "S3CRET"],
        ] {
            let cli = crate::cli::Cli::try_parse_from(line).unwrap();
            let printed = format!("{cli:?}").contains("S3CRET");
            assert!(!printed, "{} prints its token", line[1]);
        }
    }
}
