//! `chisel control`: the CLI's side of the control plane (decision 0023 §4). `chisel control
//! login` signs in with an SSH key or an OpenSSH certificate, and `--approve` signs a browser in
//! (or refreshes its step-up) after showing the operator which browser asked.

use clap::{Args, Subcommand};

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
    let _ = args;
    Err("not implemented".into())
}
