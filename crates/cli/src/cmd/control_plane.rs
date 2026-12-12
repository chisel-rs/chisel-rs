//! `chisel control`: the CLI's side of the control plane (decision 0023 §4). `chisel control
//! login` signs in with an SSH key or an OpenSSH certificate, and `--approve` signs a browser in
//! (or refreshes its step-up) after showing the operator which browser asked.

use std::io::Write;
use std::path::{Path, PathBuf};

use chisel_client::control::{Api, Reply};
use chisel_core::control::{
    Expected, KeyFile, Origin, Session, Signer, check_challenge, read_certificate, read_session,
    refused_message, session_path, write_session,
};
use clap::{Args, Subcommand};
use serde_json::json;

use super::{block_on, config_file};

#[derive(Subcommand, Debug, Clone)]
pub enum ControlCommand {
    /// Signs in to a control plane with an SSH key, or approves a browser's sign-in
    Login(LoginArgs),
}

/// Sign in to a control plane, or approve the browser showing a code.
#[derive(Args, Debug, Clone)]
#[command(
    override_usage = "chisel control login <URL> --tenant <NAME> --operator <NAME> --key <FILE> [options]\n       \
                      chisel control login <URL> --approve <CODE> [options]"
)]
pub struct LoginArgs {
    /// The control plane's address, https://host[:port]. The CLI signs only a challenge that
    /// names this origin.
    pub url: String,
    /// The tenant to sign in to.
    #[arg(long, value_name = "NAME", required_unless_present = "approve")]
    pub tenant: Option<String>,
    /// The operator to sign in as.
    #[arg(long, value_name = "NAME", required_unless_present = "approve")]
    pub operator: Option<String>,
    /// The OpenSSH private key to sign with (unencrypted).
    #[arg(long, value_name = "FILE", required_unless_present = "approve")]
    pub key: Option<String>,
    /// An OpenSSH user certificate for --key, signed by one of the tenant's CAs.
    #[arg(long, value_name = "FILE")]
    pub certificate: Option<String>,
    /// Approve the browser showing this code, after showing which browser asked.
    #[arg(long, value_name = "CODE", conflicts_with_all = ["tenant", "operator", "key", "certificate"])]
    pub approve: Option<String>,
    /// A CA bundle to check the service's TLS certificate with, instead of the system's.
    #[arg(long, value_name = "FILE")]
    pub tls_ca: Option<String>,
}

/// Runs a `chisel control` command.
pub fn run(command: ControlCommand) -> Result<(), String> {
    let ControlCommand::Login(args) = command;
    let origin = Origin::parse(&args.url)?;
    match &args.approve {
        Some(code) => approve(&origin, code, args.tls_ca.as_deref()),
        None => login(&origin, &args),
    }
}

/// Now, in Unix seconds.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The session file for `origin`, under the same config directory as `chisel setup`'s file.
fn session_file(origin: &Origin) -> Result<PathBuf, String> {
    let base = config_file::config_dir(&|k| std::env::var(k).ok())
        .ok_or("no home directory to keep the session in")?;
    Ok(session_path(&base, origin))
}

/// Text from the service, made safe to print: no control characters to drive the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// A string field of an answer.
fn field<'r>(reply: &'r Reply, name: &str, origin: &Origin) -> Result<&'r str, String> {
    reply.body[name]
        .as_str()
        .ok_or_else(|| format!("{origin} answered without {name:?}"))
}

/// `chisel control login URL --tenant T --operator O --key FILE [--certificate FILE]`.
fn login(origin: &Origin, args: &LoginArgs) -> Result<(), String> {
    let (Some(tenant), Some(operator), Some(key)) = (&args.tenant, &args.operator, &args.key)
    else {
        return Err("give --tenant, --operator and --key (or --approve)".into());
    };
    let signer = KeyFile::load(Path::new(key))?;
    let certificate = args
        .certificate
        .as_deref()
        .map(|path| read_certificate(Path::new(path), &signer.public_key()))
        .transpose()?;
    let path = session_file(origin)?;
    let expected = Expected {
        origin,
        tenant,
        operator,
    };
    block_on(async {
        let api = Api::new(origin, args.tls_ca.as_deref())?;
        let asked = json!({"tenant": tenant, "operator": operator});
        let reply = api.post("/api/v1/login/challenge", None, &asked).await?;
        if reply.status != 200 {
            return Err(format!(
                "{origin} refused to issue a challenge: {}",
                reply.error()
            ));
        }
        let id = field(&reply, "id", origin)?;
        let challenge = field(&reply, "challenge", origin)?;
        let namespace = field(&reply, "namespace", origin)?;
        let checked =
            check_challenge(challenge, namespace, expected, now()).map_err(|e| e.to_string())?;
        println!("Signing in to {origin} as {tenant}/{operator}");
        println!("  key:       {}", signer.fingerprint());
        if certificate.is_some() {
            println!("  with its certificate");
        }
        println!("  namespace: {namespace}");
        let signature = signer.sign(namespace, challenge.as_bytes())?;
        let mut answer = json!({"id": id, "signature": signature});
        if let Some(certificate) = &certificate {
            answer["certificate"] = json!(certificate);
        }
        let reply = api.post("/api/v1/login", None, &answer).await?;
        if reply.error_code() == Some("sign-in-refused") {
            return Err(refused_message(expected, checked.time, now()));
        }
        if reply.status != 200 {
            return Err(format!("{origin} refused the sign-in: {}", reply.error()));
        }
        let token = field(&reply, "token", origin)?.to_owned();
        let expires = reply.body["expires"]
            .as_u64()
            .ok_or_else(|| format!("{origin} answered without \"expires\""))?;
        let session = Session {
            origin: origin.to_string(),
            tenant: tenant.clone(),
            operator: operator.clone(),
            token,
            expires,
        };
        write_session(&path, &session)
            .map_err(|e| format!("cannot keep the session in {}: {e}", path.display()))?;
        let hours = expires.saturating_sub(now()).div_ceil(3600);
        println!(
            "Signed in for {hours} hours; the session is kept in {}",
            path.display()
        );
        Ok(())
    })
}

/// A browser's code as the sign-in page shows it: letters, digits and `-`.
fn check_code(code: &str) -> Result<(), String> {
    let valid = !code.is_empty()
        && code.len() <= 32
        && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(format!("{code:?} is not a sign-in code"))
    }
}

/// `chisel control login URL --approve CODE`: shows which browser asked, for what, and approves
/// it only on the operator's yes.
fn approve(origin: &Origin, code: &str, tls_ca: Option<&str>) -> Result<(), String> {
    check_code(code)?;
    let session = read_session(&session_file(origin)?, origin, now())?;
    let token = session.token.as_str();
    let api = Api::new(origin, tls_ca)?;
    let request = block_on(api.get(&format!("/api/v1/browser/requests/{code}"), Some(token)))?;
    match request.status {
        200 => {}
        401 => return Err(session_gone(origin)),
        404 => {
            return Err(format!(
                "no browser is waiting at {origin} with code {code}: it expired, or it is \
                 another operator's"
            ));
        }
        _ => return Err(format!("{origin} refused: {}", request.error())),
    }
    let what = match field(&request, "purpose", origin)? {
        "sign-in" => "sign in to",
        "step-up" => "refresh its step-up at",
        other => {
            return Err(format!(
                "{origin} asked for an unknown approval {:?}",
                printable(other)
            ));
        }
    };
    let address = printable(field(&request, "address", origin)?);
    let agent = printable(field(&request, "user_agent", origin)?);
    println!(
        "A browser asks to {what} {origin} as {}/{}:",
        session.tenant, session.operator
    );
    println!("  address: {address}");
    println!("  browser: {agent}");
    println!("  code:    {code}");
    println!("Approve only if this is your browser and you have just asked.");
    print!("Approve? [y/N] ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err("not approved".into());
    }
    let reply = block_on(api.post(
        "/api/v1/browser/approve",
        Some(token),
        &json!({"code": code}),
    ))?;
    match reply.status {
        200 => {
            println!("Approved.");
            Ok(())
        }
        401 => Err(session_gone(origin)),
        _ => Err(format!("{origin} refused the approval: {}", reply.error())),
    }
}

fn session_gone(origin: &Origin) -> String {
    format!("the session for {origin} is no longer valid: run `chisel control login` again")
}
