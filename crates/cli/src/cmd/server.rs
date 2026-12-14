//! `chisel server`: the flags, `main.go`'s env fallbacks and process concerns (keygen, pid
//! file, signals) around the [`Server`] handle. Flag names match the Go original's.

use chisel_rs::server::{Config, Server};

use super::{block_on, non_empty, wait_or_interrupt};
use clap::Args;

/// Run chisel in server mode.
#[derive(Args, Debug, Clone, Default)]
#[command(override_usage = "chisel server [options]")]
pub struct ServerArgs {
    /// Read settings from this config file (decision 0015 §17); flags win.
    #[arg(long)]
    pub config: Option<String>,
    /// HTTP listening host (defaults to $HOST, else 0.0.0.0).
    #[arg(long, env = "HOST")]
    pub host: Option<String>,
    /// HTTP listening port (defaults to $PORT, else 8080).
    #[arg(long, short, env = "PORT")]
    pub port: Option<String>,
    /// Path to write a newly generated PEM-encoded SSH private key ("-" for stdout).
    #[arg(long)]
    pub keygen: Option<String>,
    /// (deprecated, use --keygen and --keyfile) Seed for the ECDSA key pair ($CHISEL_KEY).
    #[arg(long)]
    pub key: Option<String>,
    /// Path to a PEM-encoded SSH private key, or the inline "ck-" key ($CHISEL_KEY_FILE).
    #[arg(long)]
    pub keyfile: Option<String>,
    /// Path to a users.json file of `{"<user:pass>": ["<addr-regex>", ...]}`.
    #[arg(long)]
    pub authfile: Option<String>,
    /// A single user with full access, "<user:pass>" ($AUTH).
    #[arg(long, env = "AUTH")]
    pub auth: Option<String>,
    /// Another HTTP server to proxy ordinary HTTP requests to.
    #[arg(long)]
    pub backend: Option<String>,
    /// Allow clients to access the internal SOCKS5 proxy.
    #[arg(long)]
    pub socks5: bool,
    /// Allow clients to specify reverse port forwarding remotes.
    #[arg(long)]
    pub reverse: bool,
    /// Keepalive interval with a unit, e.g. '5s' or '2m' (default 25s; 0s disables).
    #[arg(long, default_value = "25s")]
    pub keepalive: String,
    /// Enable TLS with this PEM private key (requires --tls-cert).
    #[arg(long)]
    pub tls_key: Option<String>,
    /// Enable TLS with this PEM certificate (requires --tls-key).
    #[arg(long)]
    pub tls_cert: Option<String>,
    /// Enable TLS with an automatic LetsEncrypt certificate (repeatable).
    #[arg(long)]
    pub tls_domain: Vec<String>,
    /// PEM CA bundle (file or directory) used to validate client certificates (mutual TLS).
    #[arg(long)]
    pub tls_ca: Option<String>,
    /// Alias for --backend.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Generate pid file in the current working directory.
    #[arg(long)]
    pub pid: bool,
    /// Enable verbose logging.
    #[arg(long, short)]
    pub verbose: bool,
    /// chisel-rs extension mode: negotiate extensions beyond Go chisel with the peer.
    #[arg(long)]
    pub extended: bool,
    /// The domain of extensions' wire names (decision 0005 §4); needs `--extended`.
    #[arg(long)]
    pub extension_domain: Option<String>,
    /// Path to a key identities file (decision 0006); requires --extended.
    #[arg(long)]
    pub identities: Option<String>,
    /// Let new boxes join with a `chisel invite` token (decision 0015 §16): the pending
    /// invites file. Requires --extended, --identities and --extension-domain.
    #[arg(long)]
    pub invites: Option<String>,
    /// Turn off dynamic port mappings (decision 0011); requires --extended.
    #[arg(long)]
    pub no_mappings: bool,
    /// Dynamic mappings across all sessions (default 1024); requires --extended.
    #[arg(long)]
    pub mappings_max: Option<usize>,
    /// Let mapping rules' port ranges include ports below 1024; requires --extended.
    #[arg(long)]
    pub mappings_allow_privileged: bool,
    /// Append every mapping and extension audit event to this file as a JSON line; requires
    /// --extended.
    #[arg(long)]
    pub audit: Option<String>,
    /// The older name of --audit; requires --extended.
    #[arg(long)]
    pub mappings_audit: Option<String>,
    /// Failed logins tolerated per address or username before backoff (default 5, 0 = off);
    /// requires --extended.
    #[arg(long)]
    pub login_throttle: Option<u32>,
    /// Unauthenticated connections one address may hold (default 32, 0 = no cap); requires
    /// --extended.
    #[arg(long)]
    pub max_unauthenticated: Option<usize>,
    /// VPN mode (decision 0007); requires --extended.
    #[arg(long)]
    pub vpn: bool,
    /// The VPN address pool: an IPv4 and/or an IPv6 prefix (repeatable); requires --vpn.
    #[arg(long)]
    pub vpn_pool: Vec<String>,
    /// A resolver for VPN clients (repeatable); requires --vpn.
    #[arg(long)]
    pub vpn_dns: Vec<String>,
    /// A JSON file of allow and deny rules for every identity's VPN flows and mappings
    /// (decision 0013 §10), reloaded with the identities; requires --identities.
    #[arg(long)]
    pub vpn_policy: Option<String>,
    /// Accept network offers from VPN clients (decision 0013); requires --vpn.
    #[arg(long)]
    pub vpn_offer: bool,
    /// Offer the L3 packet mode to VPN clients (decision 0019); an identity also needs
    /// `"l3": true` in its `vpn` entry, and the client `--vpn-l3`. Negotiation only for now: no
    /// packet is carried in the mode. Requires --vpn.
    #[arg(long)]
    pub vpn_l3: bool,
    /// The L3 mode's device: the descriptor of an open TUN (without packet information) that
    /// a launcher or the TUN helper's client passed down. Linux, built with the `vpn`
    /// feature. Its addresses and routes are yours to set. Requires --vpn-l3.
    #[arg(long)]
    pub vpn_tun_fd: Option<i32>,
    /// The TUN helper's socket: the server opens the L3 mode's TUN through it and routes the
    /// VPN pool into it. Linux, built with the `vpn` feature. Requires --vpn-l3; not with
    /// --vpn-tun-fd.
    #[arg(long, value_name = "SOCKET")]
    pub vpn_helper: Option<String>,
    /// Have the TUN helper forward the L3 mode's TUN and masquerade the pool's IPv4 prefix out
    /// of this interface; the helper must allow it (--allow-nat, --nat-out). Requires
    /// --vpn-helper.
    #[arg(long, value_name = "IFACE")]
    pub vpn_l3_nat: Option<String>,
    /// Serve a SOCKS5 proxy into the offered networks on `[ADDR:]PORT`; requires --vpn-offer.
    #[arg(long)]
    pub vpn_offer_socks: Option<String>,
    /// Serve an HTTP CONNECT proxy into the offered networks on `[ADDR:]PORT`; requires
    /// --vpn-offer.
    #[arg(long)]
    pub vpn_offer_http: Option<String>,
    /// What the proxies may reach, as `TO[:PORTS][/PROTO]` (repeatable); requires --vpn-offer.
    #[arg(long)]
    pub vpn_offer_local: Vec<String>,
    /// A JSON file of named proxy consumers, each with a password and its own rules; requires
    /// --vpn-offer.
    #[arg(long)]
    pub vpn_offer_consumers: Option<String>,
    /// Concurrent TCP flows per offering identity; requires --vpn-offer.
    #[arg(long)]
    pub vpn_offer_max_flows: Option<usize>,
    /// How long an offer is held after its owner leaves, e.g. `10m`; requires --vpn-offer.
    #[arg(long)]
    pub vpn_offer_hold: Option<String>,
    /// Offer only hybrid post-quantum key exchange, in SSH and in TLS; requires --extended.
    #[arg(long)]
    pub require_pq: bool,
    /// Serve the node admin API (decision 0015); requires --extended ($CHISEL_ADMIN).
    #[arg(long)]
    pub admin: bool,
    /// A display label for this node in the admin API; requires --admin.
    #[arg(long)]
    pub admin_name: Option<String>,
    /// The longest an admin grant may last, in days (default 30); requires --admin.
    #[arg(long)]
    pub admin_max_grant: Option<u32>,
    /// The admin audit file (default beside --identities); requires --admin.
    #[arg(long)]
    pub admin_audit: Option<String>,
    /// The node's admin limits file: scopes, ceilings, approvals (decision 0015 §7); requires
    /// --admin.
    #[arg(long)]
    pub admin_limits: Option<String>,
    /// The node's generation store of applied bundles (default beside --identities); requires
    /// --admin.
    #[arg(long)]
    pub admin_store: Option<String>,
    /// While this file exists, the node refuses every apply (decision 0015 §7); requires
    /// --admin.
    #[arg(long)]
    pub admin_freeze_file: Option<String>,
    /// The node's own admin listener, `PORT` (loopback) or `IP:PORT`, serving only the admin
    /// API, for when no server or direct path reaches the node; implies --admin.
    #[arg(long)]
    pub admin_listen: Option<String>,
    /// Consent to join this fleet by enrolment token (decision 0015 §14); implies --admin
    /// ($CHISEL_FLEET_JOIN).
    #[arg(long)]
    pub fleet_join: Option<String>,
    /// The trust anchor: the fleet admin's public key file, the only signer of a token;
    /// requires --fleet-join ($CHISEL_FLEET_TRUST).
    #[arg(long)]
    pub fleet_trust: Option<String>,
    /// Enrol at start with the token in this file (`-`: standard input), never on the command
    /// line; requires --fleet-join.
    #[arg(long)]
    pub fleet_join_token: Option<String>,
    /// Enrol at start by this node's host certificate from the fleet CA (principal
    /// `<fleet>/<node>`) instead of a token; requires --fleet-join and --fleet-join-url
    /// ($CHISEL_FLEET_JOIN_CERT).
    #[arg(long)]
    pub fleet_join_cert: Option<String>,
    /// The accepting node a certificate enrolment dials; requires --fleet-join-cert
    /// ($CHISEL_FLEET_JOIN_URL).
    #[arg(long)]
    pub fleet_join_url: Option<String>,
    /// The token store of the node that takes enrolments (`chisel admin token`); requires
    /// --extension-domain.
    #[arg(long)]
    pub fleet_tokens: Option<String>,
    /// Take enrolments (off by default, audited either way); requires --fleet-tokens.
    #[arg(long)]
    pub fleet_accept_auto_join: bool,
    /// The most nodes that may join; requires --fleet-tokens.
    #[arg(long)]
    pub fleet_max_nodes: Option<usize>,
    /// A source range enrolments may come from (CIDR, repeatable); requires --fleet-tokens.
    #[arg(long)]
    pub fleet_join_from: Vec<String>,
    /// The credential types taken: `token` (default) or `cert`; requires --fleet-tokens.
    #[arg(long)]
    pub fleet_join_credentials: Vec<String>,
    /// Hold each joined node until `chisel admin token accept`; requires --fleet-tokens.
    #[arg(long)]
    pub fleet_join_confirm: bool,
    /// The fleet CA public key that node certificates must be signed by, for `cert`
    /// enrolments; never the bundle-signing key; requires --fleet-tokens.
    #[arg(long)]
    pub fleet_join_ca: Option<String>,
    /// This node's own host certificate from the fleet CA (principal `<fleet>`), sent to
    /// enrolling nodes; requires --fleet-join-ca.
    #[arg(long)]
    pub fleet_join_host_cert: Option<String>,
    /// An OpenSSH KRL of revoked certificates, read at every check: node certificates where
    /// enrolments are taken, admin login certificates on a joined node; unreadable refuses
    /// every certificate; requires --fleet-tokens or --fleet-join.
    #[arg(long)]
    pub fleet_krl: Option<String>,
    /// Serve a QUIC data path on the UDP port with the TCP port's number; requires --extended
    /// and --extension-domain.
    #[arg(long)]
    pub quic: bool,
    /// The host:port clients should use for QUIC when the UDP port is published elsewhere;
    /// requires --quic.
    #[arg(long)]
    pub quic_advertise: Option<String>,
    /// Trust the system roots for client certificates instead of --tls-ca (`system`); requires
    /// --extended.
    #[arg(long)]
    pub tls_client_roots: Option<String>,
    /// `--extension` and `--extension-settings` (decision 0016 §8).
    #[command(flatten)]
    pub ext: super::ext::ExtArgs,
}

impl ServerArgs {
    /// The QUIC flags given (decision 0008, amendment 1): extension flags with wire names.
    fn quic_flags(&self) -> Vec<&'static str> {
        given(&[
            (self.quic, "--quic"),
            (self.quic_advertise.is_some(), "--quic-advertise"),
        ])
    }

    /// The first usage error of these flags: an extension flag without `--extended` (decision
    /// 0005 §1), a VPN or offer flag without what it needs, a wire-named one without a domain.
    pub fn usage_errors(&self) -> Result<(), String> {
        super::require_extended(self.extended, &self.extension_flags())
            .and_then(|()| self.ext.usage_errors())
            .and_then(|()| self.ext.own_flag_errors(self.extended))
            .and_then(|()| self.vpn_flags_need_vpn())
            .and_then(|()| self.offer_flags_need_offer())
            .and_then(|()| self.flags_need_domain())
    }

    /// The extension flags given, as `--name` (decision 0005 §1): each is valid only with
    /// `--extended`. Each extension adds its own.
    pub fn extension_flags(&self) -> Vec<&'static str> {
        let mut used = given(&[
            (self.extension_domain.is_some(), "--extension-domain"),
            (self.identities.is_some(), "--identities"),
            (self.invites.is_some(), "--invites"),
            (self.no_mappings, "--no-mappings"),
            (self.mappings_max.is_some(), "--mappings-max"),
            (
                self.mappings_allow_privileged,
                "--mappings-allow-privileged",
            ),
            (self.audit.is_some(), "--audit"),
            (self.mappings_audit.is_some(), "--mappings-audit"),
            (self.login_throttle.is_some(), "--login-throttle"),
            (self.max_unauthenticated.is_some(), "--max-unauthenticated"),
            (self.vpn, "--vpn"),
            (!self.vpn_pool.is_empty(), "--vpn-pool"),
            (!self.vpn_dns.is_empty(), "--vpn-dns"),
            (self.vpn_policy.is_some(), "--vpn-policy"),
            (self.vpn_l3, "--vpn-l3"),
            (self.vpn_tun_fd.is_some(), "--vpn-tun-fd"),
            (self.vpn_helper.is_some(), "--vpn-helper"),
            (self.vpn_l3_nat.is_some(), "--vpn-l3-nat"),
            (self.admin, "--admin"),
            (self.admin_name.is_some(), "--admin-name"),
            (self.admin_max_grant.is_some(), "--admin-max-grant"),
            (self.admin_audit.is_some(), "--admin-audit"),
            (self.admin_limits.is_some(), "--admin-limits"),
            (self.admin_store.is_some(), "--admin-store"),
            (self.admin_freeze_file.is_some(), "--admin-freeze-file"),
            (self.admin_listen.is_some(), "--admin-listen"),
            (self.fleet_join.is_some(), "--fleet-join"),
            (self.fleet_trust.is_some(), "--fleet-trust"),
            (self.fleet_join_token.is_some(), "--fleet-join-token"),
            (self.fleet_join_cert.is_some(), "--fleet-join-cert"),
            (self.fleet_join_url.is_some(), "--fleet-join-url"),
            (self.fleet_tokens.is_some(), "--fleet-tokens"),
            (self.fleet_accept_auto_join, "--fleet-accept-auto-join"),
            (self.fleet_max_nodes.is_some(), "--fleet-max-nodes"),
            (!self.fleet_join_from.is_empty(), "--fleet-join-from"),
            (
                !self.fleet_join_credentials.is_empty(),
                "--fleet-join-credentials",
            ),
            (self.fleet_join_confirm, "--fleet-join-confirm"),
            (self.fleet_join_ca.is_some(), "--fleet-join-ca"),
            (
                self.fleet_join_host_cert.is_some(),
                "--fleet-join-host-cert",
            ),
            (self.fleet_krl.is_some(), "--fleet-krl"),
            (self.require_pq, "--require-pq"),
        ]);
        used.extend(self.quic_flags());
        used.extend(given(&[(
            self.tls_client_roots.is_some(),
            "--tls-client-roots",
        )]));
        used.extend(self.offer_flags());
        used.extend(given(&self.ext.flags()));
        used
    }

    /// The extension flags given whose extension has wire names, so they need an
    /// `--extension-domain` (decision 0005 §4). Each such extension adds its own.
    fn domain_flags(&self) -> Vec<&'static str> {
        let mut used = given(&[
            (self.mappings_max.is_some(), "--mappings-max"),
            (
                self.mappings_allow_privileged,
                "--mappings-allow-privileged",
            ),
            (self.mappings_audit.is_some(), "--mappings-audit"),
            (self.vpn, "--vpn"),
        ]);
        used.extend(self.offer_flags());
        used.extend(self.quic_flags());
        if self.invites.is_some() {
            used.push("--invites");
        }
        if self.fleet_tokens.is_some() {
            used.push("--fleet-tokens");
        }
        used
    }

    /// A flag that needs `--extension-domain` without it (or with an empty one): a usage
    /// error naming the first.
    fn flags_need_domain(&self) -> Result<(), String> {
        let has_domain = self
            .extension_domain
            .as_deref()
            .is_some_and(|d| !d.is_empty());
        chisel_core::extensions::require_domain(
            has_domain,
            &self.domain_flags(),
            "--extension-domain",
        )
        .map_err(|m| format!("flag {m}"))
    }

    /// The `--vpn-offer-hold` duration, when given.
    pub fn offer_hold(&self) -> Result<Option<std::time::Duration>, String> {
        self.vpn_offer_hold
            .as_deref()
            .map(chisel_core::duration::parse_duration)
            .transpose()
            .map_err(|e| format!("invalid value for flag --vpn-offer-hold: {e}"))
    }

    /// The offer flags given (decision 0013), as `--name`, `--vpn-offer` first.
    fn offer_flags(&self) -> Vec<&'static str> {
        given(&[
            (self.vpn_offer, "--vpn-offer"),
            (self.vpn_offer_socks.is_some(), "--vpn-offer-socks"),
            (self.vpn_offer_http.is_some(), "--vpn-offer-http"),
            (!self.vpn_offer_local.is_empty(), "--vpn-offer-local"),
            (self.vpn_offer_consumers.is_some(), "--vpn-offer-consumers"),
            (self.vpn_offer_max_flows.is_some(), "--vpn-offer-max-flows"),
            (self.vpn_offer_hold.is_some(), "--vpn-offer-hold"),
        ])
    }

    /// The `--vpn-offer-*` flags without `--vpn-offer`: a usage error naming the first.
    fn offer_flags_need_offer(&self) -> Result<(), String> {
        match self.offer_flags().iter().find(|f| **f != "--vpn-offer") {
            Some(flag) if !self.vpn_offer => Err(format!("flag {flag} requires --vpn-offer")),
            _ => Ok(()),
        }
    }

    /// `--vpn-pool` and `--vpn-dns` without `--vpn`: a usage error naming the first.
    fn vpn_flags_need_vpn(&self) -> Result<(), String> {
        if self.vpn_tun_fd.is_some() && !self.vpn_l3 {
            return Err("flag --vpn-tun-fd requires --vpn-l3".into());
        }
        if self.vpn_helper.is_some() {
            if !self.vpn_l3 {
                return Err("flag --vpn-helper requires --vpn-l3".into());
            }
            if self.vpn_tun_fd.is_some() {
                return Err("flags --vpn-helper and --vpn-tun-fd cannot be used together".into());
            }
        }
        if let Some(oif) = &self.vpn_l3_nat {
            if self.vpn_helper.is_none() {
                return Err("flag --vpn-l3-nat requires --vpn-helper".into());
            }
            if !plain_interface(oif) {
                return Err(format!(
                    "flag --vpn-l3-nat: invalid interface {oif:?}: at most 15 letters, digits, - _ ."
                ));
            }
        }
        let given = [
            (!self.vpn_pool.is_empty(), "--vpn-pool"),
            (!self.vpn_dns.is_empty(), "--vpn-dns"),
            (self.vpn_offer, "--vpn-offer"),
            (self.vpn_l3, "--vpn-l3"),
        ];
        match given.iter().find(|(set, _)| *set) {
            Some((_, flag)) if !self.vpn => Err(format!("flag {flag} requires --vpn")),
            _ => Ok(()),
        }
    }
}

/// Whether `name` is a plain interface name, as the TUN helper takes one: at most 15 letters,
/// digits, `-`, `_` and `.`, and not `.` or `..`.
fn plain_interface(name: &str) -> bool {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    plain && !name.is_empty() && name.len() <= 15 && name != "." && name != ".."
}

/// Go's defaults: `--host`/`$HOST` else 0.0.0.0, `--port`/`$PORT` else 8080.
fn listen_addr(args: &ServerArgs) -> (String, String) {
    let or_default =
        |v: &Option<String>, default: &str| non_empty(v.as_deref()).unwrap_or(default).to_owned();
    (
        or_default(&args.host, "0.0.0.0"),
        or_default(&args.port, "8080"),
    )
}

/// The names of the flags that were given, in the table's order.
fn given(flags: &[(bool, &'static str)]) -> Vec<&'static str> {
    flags
        .iter()
        .filter_map(|&(given, flag)| given.then_some(flag))
        .collect()
}

/// Whether an on/off environment variable turns its setting on.
fn is_on(value: &str) -> bool {
    !["", "0", "false"].contains(&value)
}

/// The library config for `args`, with `main.go`'s `$CHISEL_KEY_FILE` / `$CHISEL_KEY`
/// fallbacks (`main.go:198-203`) read through `env`. `--proxy` is `--backend`'s alias
/// (`server.go:121-134`).
fn config(
    args: &ServerArgs,
    keepalive: std::time::Duration,
    env: &dyn Fn(&str) -> Option<String>,
) -> Config {
    let or_env = |flag: &Option<String>, var: &str| match non_empty(flag.as_deref()) {
        Some(v) => v.to_owned(),
        None => env(var).unwrap_or_default(),
    };
    let mut config = Config::default();
    config.key_seed = or_env(&args.key, "CHISEL_KEY");
    config.key_file = or_env(&args.keyfile, "CHISEL_KEY_FILE");
    config.auth_file = args.authfile.clone().unwrap_or_default();
    config.auth = args.auth.clone().unwrap_or_default();
    config.backend = [&args.backend, &args.proxy]
        .into_iter()
        .find_map(|v| non_empty(v.as_deref()))
        .unwrap_or_default()
        .to_owned();
    config.socks5 = args.socks5;
    config.reverse = args.reverse;
    config.keepalive = keepalive;
    config.tls.key = args.tls_key.clone().unwrap_or_default();
    config.tls.cert = args.tls_cert.clone().unwrap_or_default();
    config.tls.domains = args.tls_domain.clone();
    config.tls.ca = args.tls_ca.clone().unwrap_or_default();
    config.tls.client_roots = args.tls_client_roots.clone().unwrap_or_default();
    config.verbose = args.verbose;
    config.extended = args.extended;
    config.extension_domain = args.extension_domain.clone().unwrap_or_default();
    config.identities = args.identities.clone().unwrap_or_default();
    config.invites = args.invites.clone().unwrap_or_default();
    config.no_mappings = args.no_mappings;
    if let Some(max) = args.mappings_max {
        config.mappings_max = max;
    }
    config.mappings_allow_privileged = args.mappings_allow_privileged;
    config.audit = args.audit.clone().unwrap_or_default();
    config.mappings_audit = args.mappings_audit.clone().unwrap_or_default();
    if let Some(n) = args.login_throttle {
        config.login_throttle = n;
    }
    if let Some(n) = args.max_unauthenticated {
        config.max_unauthenticated = n;
    }
    config.vpn = args.vpn;
    config.require_pq = args.require_pq;
    // `--admin-listen` implies `--admin` (0015 §2).
    config.admin =
        args.admin || args.admin_listen.is_some() || env("CHISEL_ADMIN").is_some_and(|v| is_on(&v));
    config.admin_listen = args.admin_listen.clone().unwrap_or_default();
    config.admin_name = args.admin_name.clone().unwrap_or_default();
    if let Some(days) = args.admin_max_grant {
        config.admin_max_grant = days;
    }
    config.admin_audit = args.admin_audit.clone().unwrap_or_default();
    config.admin_limits = args.admin_limits.clone().unwrap_or_default();
    config.admin_store = args.admin_store.clone().unwrap_or_default();
    config.admin_freeze_file = args.admin_freeze_file.clone().unwrap_or_default();
    config.fleet_join = or_env(&args.fleet_join, "CHISEL_FLEET_JOIN");
    config.fleet_trust = or_env(&args.fleet_trust, "CHISEL_FLEET_TRUST");
    config.fleet_join_cert = or_env(&args.fleet_join_cert, "CHISEL_FLEET_JOIN_CERT");
    config.fleet_join_url = or_env(&args.fleet_join_url, "CHISEL_FLEET_JOIN_URL");
    // Consenting to join a fleet is consenting to its admin API (§14.1).
    config.admin |= !config.fleet_join.is_empty();
    config.fleet_tokens = args.fleet_tokens.clone().unwrap_or_default();
    config.fleet_accept_auto_join = args.fleet_accept_auto_join;
    config.fleet_max_nodes = args.fleet_max_nodes.unwrap_or_default();
    config.fleet_join_from = args.fleet_join_from.clone();
    config.fleet_join_credentials = args.fleet_join_credentials.clone();
    config.fleet_join_confirm = args.fleet_join_confirm;
    config.fleet_join_ca = args.fleet_join_ca.clone().unwrap_or_default();
    config.fleet_join_host_cert = args.fleet_join_host_cert.clone().unwrap_or_default();
    config.fleet_krl = args.fleet_krl.clone().unwrap_or_default();
    config.quic = args.quic;
    config.quic_advertise = args.quic_advertise.clone().unwrap_or_default();
    config.vpn_pool = args.vpn_pool.clone();
    config.vpn_dns = args.vpn_dns.clone();
    config.vpn_policy = args.vpn_policy.clone().unwrap_or_default();
    config.vpn_offer = args.vpn_offer;
    config.vpn_l3 = args.vpn_l3;
    config.vpn_offer_socks = args.vpn_offer_socks.clone().unwrap_or_default();
    config.vpn_offer_http = args.vpn_offer_http.clone().unwrap_or_default();
    config.vpn_offer_local = args.vpn_offer_local.clone();
    config.vpn_offer_consumers = args.vpn_offer_consumers.clone().unwrap_or_default();
    if let Some(max) = args.vpn_offer_max_flows {
        config.vpn_offer_max_flows = max;
    }
    config
}

/// Go main.go:181-184: only the `--key` flag warns (not `$CHISEL_KEY`), without a prefix.
fn warn_key_deprecated(args: &ServerArgs) {
    if args.key.as_deref().is_none_or(str::is_empty) {
        return;
    }
    chisel_core::log::print_stamped(
        "Option `--key` is deprecated and will be removed in a future version of chisel.",
    );
    chisel_core::log::print_stamped(
        "Please use `chisel server --keygen /file/path`, followed by `chisel server --keyfile /file/path` to specify the SSH private key",
    );
}

/// Run the server: resolve the host key, listen, and serve until SIGINT/SIGTERM.
pub fn run(args: ServerArgs, registry: &super::ext::Registry) -> Result<(), String> {
    // Like Go, --keygen runs before env fallbacks, so $CHISEL_KEY never seeds it.
    if let Some(path) = args.keygen.as_deref().filter(|p| !p.is_empty()) {
        let seed = args.key.as_deref().unwrap_or_default();
        return chisel_core::keys::generate_key_file(path, seed, &mut std::io::stdout());
    }
    warn_key_deprecated(&args);
    super::warnings::warn_server(&args);
    let keepalive = chisel_core::duration::parse_duration(&args.keepalive)
        .map_err(|e| format!("invalid value for flag --keepalive: {e}"))?;
    let mut config = config(&args, keepalive, &|k| std::env::var(k).ok());
    args.ext.apply(registry, &mut config)?;
    if let Some(hold) = args.offer_hold()? {
        config.vpn_offer_hold = hold;
    }
    let (host, port) = listen_addr(&args);
    block_on(async {
        // Held while the server runs: the tasks that carry the TUN's packets.
        let _tun = tun_device(args.vpn_tun_fd, &mut config)?;
        // Held while the server runs: the helper removes its routes and rules when it goes.
        let mut l3 = l3_helper(args.vpn_helper.as_deref(), &mut config)?;
        match join_credential(&args, &config)? {
            Some(JoinCredential::Token(path)) => enrol(&config, &path).await?,
            Some(JoinCredential::Certificate) => enrol_by_certificate(&config).await?,
            None => {}
        }
        let server = Server::new(config).map_err(|e| e.to_string())?;
        if let Some(l3) = l3.as_mut() {
            let pool = server
                .vpn_pool()
                .ok_or("flag --vpn-helper needs the VPN pool of --vpn")?;
            l3.egress(&pool, args.vpn_l3_nat.as_deref())?;
        }
        if args.pid {
            chisel_core::pid::write_pid_file()?;
        }
        server
            .start(&host, &port)
            .await
            .map_err(|e| e.to_string())?;
        let interrupt = chisel_core::signal::install();
        // The helper guards the device's forwarding only while its connection lives: if it goes,
        // the server stops, and the device goes with its descriptor.
        let helper_lost = async {
            match l3.as_ref() {
                Some(l3) => l3.lost().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            served = wait_or_interrupt(interrupt, || server.wait(), || server.shutdown()) => {
                served.map_err(|e| e.to_string())
            }
            why = helper_lost => {
                server.shutdown();
                let _ = server.wait().await;
                Err(why)
            }
        }
    })
}

/// The token of `--fleet-join-token`: from the file at `path`, or standard input for `-`,
/// within bounds (decision 0015 §14.3).
fn read_join_token(path: &str) -> Result<String, String> {
    use chisel_core::fleet::enrol::MAX_TOKEN_BYTES;
    use std::io::Read;
    let fail = |e: &dyn std::fmt::Display| format!("--fleet-join-token {path}: {e}");
    let mut text = String::new();
    let limit = MAX_TOKEN_BYTES as u64 + 1;
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(limit)
            .read_to_string(&mut text)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(limit).read_to_string(&mut text))
    }
    .map_err(|e| fail(&e))?;
    if text.len() > MAX_TOKEN_BYTES {
        return Err(fail(&format!("longer than {MAX_TOKEN_BYTES} bytes")));
    }
    Ok(text.trim().to_owned())
}

/// `--fleet-join-token`: enrols this node with the token's accepting node before the server
/// starts, so it starts with the joined grant (decision 0015 §14). A node already joined keeps
/// its grant whatever the token says now; a refused enrolment is logged (and audited by
/// [`chisel_rs::server::NodeJoin::enrol`]) and the node starts without the grant. Only a
/// setting that cannot work stops the start.
async fn enrol(config: &Config, path: &str) -> Result<(), String> {
    let join = chisel_rs::server::NodeJoin::from_config(config)
        .map_err(|e| e.to_string())?
        .ok_or("flag --fleet-join-token requires --fleet-join")?;
    let text = match read_join_token(path) {
        Ok(text) => text,
        Err(e) => {
            chisel_core::log::print_stamped(&not_joined(&join.fleet, &e));
            return Ok(());
        }
    };
    let joined = join
        .enrol(&text, |dial| async move {
            let mut client = join_client(config, &dial);
            client.fingerprint = dial.fingerprint.clone();
            client.auth = format!("{}:{}", chisel_core::join::JOIN_USER, dial.secret());
            chisel_rs::client::Client::new(client)
                .map_err(|e| e.to_string())?
                .join_fleet(&dial.payload)
                .await
                .map_err(|e| e.to_string())
        })
        .await;
    report(&join.fleet, joined);
    Ok(())
}

/// How this node enrols at start (decision 0015 §14.3): by the token file of
/// `--fleet-join-token` or by the certificate of `--fleet-join-cert`.
#[derive(Debug, PartialEq)]
enum JoinCredential {
    Token(String),
    Certificate,
}

/// The one enrolment credential given, if any: a token and a certificate together are refused,
/// so a node never falls back from one to the other.
fn join_credential(args: &ServerArgs, config: &Config) -> Result<Option<JoinCredential>, String> {
    match (
        args.fleet_join_token.as_deref(),
        config.fleet_join_cert.is_empty(),
    ) {
        (Some(_), false) => Err(
            "enrol by one credential: give --fleet-join-token or --fleet-join-cert, not both"
                .into(),
        ),
        (Some(path), true) => Ok(Some(JoinCredential::Token(path.to_owned()))),
        (None, false) => Ok(Some(JoinCredential::Certificate)),
        (None, true) => Ok(None),
    }
}

/// `--fleet-join-cert`: enrols this node by its host certificate from the fleet CA before the
/// server starts (decision 0015 §14.3, credential 2), signing in with its own host key. As
/// [`enrol`], a refused enrolment is logged (and audited by
/// [`chisel_rs::server::NodeJoin::enrol_by_certificate`]) and the node starts without the grant.
async fn enrol_by_certificate(config: &Config) -> Result<(), String> {
    let join = chisel_rs::server::NodeJoin::from_config(config)
        .map_err(|e| e.to_string())?
        .ok_or("flag --fleet-join-cert requires --fleet-join")?;
    // The key `Server::new` loads: the certificate is for it.
    let key = chisel_core::keys::server_key(
        Some(config.key_file.as_str()).filter(|k| !k.is_empty()),
        Some(config.key_seed.as_str()).filter(|k| !k.is_empty()),
        &|_| None,
    )
    .map_err(|e| format!("server: {e}"))?
    .ssh_key()
    .clone();
    let joined = join
        .enrol_by_certificate(|dial| async move {
            let certificate = dial
                .certificate
                .as_deref()
                .ok_or("no certificate to send")?;
            chisel_rs::client::Client::new(join_client(config, &dial))
                .map_err(|e| e.to_string())?
                .join_fleet_certified(&dial.payload, key, certificate)
                .await
                .map_err(|e| e.to_string())
        })
        .await;
    report(&join.fleet, joined);
    Ok(())
}

/// The client an enrolment dials `dial` with, under this server's TLS and PQ settings.
fn join_client(config: &Config, dial: &chisel_rs::server::Dial) -> chisel_rs::client::Config {
    let mut client = chisel_rs::client::Config::default();
    client.server = dial.url.clone();
    client.extended = true;
    client.extension_domain = dial.domain.clone();
    client.tls.ca = config.tls.ca.clone();
    client.require_pq = config.require_pq;
    client
}

/// Logs an enrolment's outcome: the grant this node starts with, or why it starts without one.
fn report(fleet: &str, joined: Result<chisel_core::fleet::enrol::Joined, String>) {
    chisel_core::log::print_stamped(&match joined {
        Ok(joined) => format!(
            "Joined fleet {} as {} ({}, until {})",
            joined.fleet,
            joined.node,
            joined.role.as_str(),
            joined.not_after
        ),
        Err(e) => not_joined(fleet, &e),
    });
}

/// The log line of an enrolment that did not happen.
fn not_joined(fleet: &str, why: &str) -> String {
    format!("Not joined to fleet {fleet}: {why}; starting without the joined grant")
}

/// The L3 device's name when the server opens it through the TUN helper (`--vpn-helper`).
#[cfg(all(feature = "vpn", target_os = "linux"))]
const L3_TUN: &str = "chisel-l3";
/// Its MTU: each session's lane narrows its own to its datagram budget.
#[cfg(all(feature = "vpn", target_os = "linux"))]
const L3_TUN_MTU: usize = 1500;

/// `--vpn-helper`: the L3 device the TUN helper opened, the connection that holds its routes
/// and rules (they go when it closes), and the tasks that carry its packets.
#[cfg(all(feature = "vpn", target_os = "linux"))]
pub struct L3Helper<T = chisel_rs::client::vpn::TunTasks> {
    helper: chisel_rs::client::vpn::TunHelper,
    _tasks: T,
}

#[cfg(all(feature = "vpn", target_os = "linux"))]
impl L3Helper {
    /// Open the L3 device through `helper`; its packet device, for the server's config.
    fn open(
        helper: chisel_rs::client::vpn::TunHelper,
    ) -> Result<(L3Helper, chisel_rs::server::PacketDevice), String> {
        L3Helper::open_with(helper, |fd| {
            chisel_rs::client::vpn::Tun::from_fd(L3_TUN, L3_TUN_MTU, fd)?.into_device(1024)
        })
    }
}

#[cfg(all(feature = "vpn", target_os = "linux"))]
impl<T> L3Helper<T> {
    /// Open the L3 device through `helper`, and `adopt` the descriptor it hands over: the
    /// packet device, and what carries its packets for as long as the server runs.
    fn open_with(
        mut helper: chisel_rs::client::vpn::TunHelper,
        adopt: impl FnOnce(
            std::os::fd::OwnedFd,
        ) -> std::io::Result<(chisel_rs::server::PacketDevice, T)>,
    ) -> Result<(L3Helper<T>, chisel_rs::server::PacketDevice), String> {
        let fd = helper.open_tun(L3_TUN, L3_TUN_MTU).map_err(helper_failed)?;
        let (device, tasks) = adopt(fd).map_err(helper_failed)?;
        let l3 = L3Helper {
            helper,
            _tasks: tasks,
        };
        Ok((l3, device))
    }

    /// Resolves, with the server's error, once the helper's connection closes (start it after
    /// [`L3Helper::egress`]).
    fn lost(&self) -> impl std::future::Future<Output = String> + use<T> {
        let closed = self.helper.closed();
        async move {
            match closed {
                Ok(closed) => closed.await,
                Err(e) => {
                    return helper_failed(format!("cannot watch the helper's connection: {e}"));
                }
            }
            helper_failed(
                "the TUN helper's connection closed: stopping, since the helper no longer guards \
                 the L3 device's forwarding",
            )
        }
    }

    /// Route the pool into the device and, with `--vpn-l3-nat`, have the helper forward the
    /// device and masquerade the pool's IPv4 prefix out of `nat` (decision 0019 §4).
    fn egress(
        &mut self,
        pool: &chisel_core::vpn::pool::Pool,
        nat: Option<&str>,
    ) -> Result<(), String> {
        let helper = &mut self.helper;
        helper.add_route(L3_TUN, pool.v4).map_err(helper_failed)?;
        helper.add_route(L3_TUN, pool.v6).map_err(helper_failed)?;
        if let Some(oif) = nat {
            helper.forward(L3_TUN, true).map_err(helper_failed)?;
            helper.nat(L3_TUN, pool.v4, oif).map_err(helper_failed)?;
        }
        Ok(())
    }
}

/// A `--vpn-helper` step's failure, as the server reports it.
#[cfg(all(feature = "vpn", target_os = "linux"))]
fn helper_failed(e: impl std::fmt::Display) -> String {
    format!("--vpn-helper: {e}")
}

/// `--vpn-helper` needs Linux and a build with the `vpn` feature: without them there is never
/// one.
#[cfg(not(all(feature = "vpn", target_os = "linux")))]
pub enum L3Helper {}

#[cfg(not(all(feature = "vpn", target_os = "linux")))]
impl L3Helper {
    fn egress(
        &mut self,
        _pool: &chisel_core::vpn::pool::Pool,
        _nat: Option<&str>,
    ) -> Result<(), String> {
        match *self {}
    }

    fn lost(&self) -> std::future::Ready<String> {
        match *self {}
    }
}

/// `--vpn-helper SOCKET`: the L3 device, opened through the TUN helper, becomes the config's.
#[cfg(all(feature = "vpn", target_os = "linux"))]
fn l3_helper(socket: Option<&str>, config: &mut Config) -> Result<Option<L3Helper>, String> {
    let Some(socket) = socket else {
        return Ok(None);
    };
    let helper = chisel_rs::client::vpn::TunHelper::connect(socket)
        .map_err(|e| format!("--vpn-helper {socket}: {e}"))?;
    let (l3, device) = L3Helper::open(helper)?;
    config.vpn_device = Some(device);
    Ok(Some(l3))
}

#[cfg(not(all(feature = "vpn", target_os = "linux")))]
fn l3_helper(socket: Option<&str>, _config: &mut Config) -> Result<Option<L3Helper>, String> {
    match socket {
        Some(_) => {
            Err("flag --vpn-helper needs Linux and a chisel built with the vpn feature".into())
        }
        None => Ok(None),
    }
}

/// `--vpn-tun-fd`: the TUN as the server's L3 device, and the tasks that carry its packets.
#[cfg(all(feature = "vpn", target_os = "linux"))]
fn tun_device(
    fd: Option<i32>,
    config: &mut Config,
) -> Result<Option<chisel_rs::client::vpn::TunTasks>, String> {
    let Some(fd) = fd else {
        return Ok(None);
    };
    let tun = chisel_rs::client::vpn::Tun::from_inherited_fd(fd).map_err(|e| e.to_string())?;
    let (device, tasks) = tun
        .into_device(1024)
        .map_err(|e| format!("TUN fd {fd}: {e}"))?;
    config.vpn_device = Some(device);
    Ok(Some(tasks))
}

/// `--vpn-tun-fd` needs Linux and a build with the `vpn` feature.
#[cfg(not(all(feature = "vpn", target_os = "linux")))]
fn tun_device(fd: Option<i32>, _config: &mut Config) -> Result<Option<()>, String> {
    match fd {
        Some(_) => {
            Err("flag --vpn-tun-fd needs Linux and a chisel built with the vpn feature".into())
        }
        None => Ok(None),
    }
}

#[cfg(all(test, feature = "vpn", target_os = "linux"))]
mod helper_tests {
    use super::*;
    use chisel_core::vpn::pool::Pool;
    use chisel_rs::client::vpn::TunHelper;
    use chisel_rs::server::{DeviceEnd, PacketDevice, packet_device};
    use chisel_tun_helper::nat::{Host, Rules};
    use chisel_tun_helper::protocol::{Cidr, Frames};
    use chisel_tun_helper::server::{Backend, Policy, serve_connection};
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// A helper backend that records what it is asked, and hands out one end of a socketpair
    /// as the TUN.
    #[derive(Clone, Default)]
    struct Recorded {
        calls: Arc<Mutex<Vec<String>>>,
        tuns: Arc<Mutex<Vec<UnixDatagram>>>,
    }

    impl Recorded {
        fn push(&self, call: String) -> io::Result<()> {
            self.calls.lock().unwrap().push(call);
            Ok(())
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Backend for Recorded {
        fn open_tun(&mut self, name: &str, mtu: u32, _frames: Frames) -> io::Result<OwnedFd> {
            self.push(format!("open-tun {name} {mtu}"))?;
            let (kernel, ours) = UnixDatagram::pair()?;
            self.tuns.lock().unwrap().push(kernel);
            Ok(ours.into())
        }
        fn add_addr(&mut self, name: &str, addr: IpAddr, len: u8) -> io::Result<()> {
            self.push(format!("addr {name} {addr}/{len}"))
        }
        fn add_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
            self.push(format!("route-add {name} {prefix}"))
        }
        fn del_route(&mut self, name: &str, prefix: Cidr) -> io::Result<()> {
            self.push(format!("route-del {name} {prefix}"))
        }
        fn forwarding(&mut self, _name: &str) -> io::Result<bool> {
            Ok(false)
        }
        fn set_forwarding(&mut self, name: &str, on: bool) -> io::Result<()> {
            self.push(format!(
                "forwarding {name} {}",
                if on { "on" } else { "off" }
            ))
        }
        fn apply_nat(&mut self, rules: &Rules) -> io::Result<()> {
            let entries: Vec<String> = rules
                .entries
                .iter()
                .map(|e| format!("nat {} {} {}", e.tun, e.prefix, e.oif))
                .chain(rules.forwarded.iter().map(|tun| format!("hold {tun}")))
                .collect();
            match entries.is_empty() {
                true => self.push("nat none".into()),
                false => self.push(entries.join(", ")),
            }
        }
    }

    /// A helper connection served under a policy that allows NAT or not.
    fn served(allow_nat: bool) -> (TunHelper, Recorded, thread::JoinHandle<()>) {
        let (client, server) = UnixStream::pair().unwrap();
        let me = std::fs::metadata("/proc/self").unwrap().uid();
        let mut policy = Policy::new(vec![me]);
        if allow_nat {
            policy.allow_nat = vec!["100.64.0.0/10".parse().unwrap()];
            policy.nat_out = vec!["eth0".into()];
        }
        let recorded = Recorded::default();
        let mut backend = recorded.clone();
        let done = thread::spawn(move || {
            let _ = serve_connection(server, &policy, &Host::default(), &mut backend);
        });
        (TunHelper::from_stream(client), recorded, done)
    }

    /// Open through `helper`, adopting its descriptor as a stand-in device: the test's
    /// descriptor is no TUN, which `Tun::from_fd` would refuse.
    fn opened(helper: TunHelper) -> (L3Helper<(OwnedFd, DeviceEnd)>, PacketDevice) {
        L3Helper::open_with(helper, |fd| {
            let (device, end) = packet_device(16);
            Ok((device, (fd, end)))
        })
        .unwrap()
    }

    fn pool() -> Pool {
        Pool {
            v4: "100.64.0.0/16".parse().unwrap(),
            v6: "fd00:1::/48".parse().unwrap(),
        }
    }

    const OPENED_AND_ROUTED: [&str; 3] = [
        "open-tun chisel-l3 1500",
        "route-add chisel-l3 100.64.0.0/16",
        "route-add chisel-l3 fd00:1::/48",
    ];

    /// Decision 0019 §4 (slice L4): `--vpn-helper` opens the L3 device through the helper and
    /// routes the pool into it; forwarding and the masquerade are asked for only with
    /// `--vpn-l3-nat`, and they go when the server lets go of the helper.
    #[tokio::test]
    async fn the_helper_opens_the_device_routes_the_pool_and_nats_only_when_asked() {
        let (helper, recorded, done) = served(true);
        let (mut l3, _device) = opened(helper);
        l3.egress(&pool(), None).unwrap();
        assert_eq!(recorded.calls(), OPENED_AND_ROUTED);
        drop(l3);
        done.join().unwrap();

        let (helper, recorded, done) = served(true);
        let (mut l3, _device) = opened(helper);
        l3.egress(&pool(), Some("eth0")).unwrap();
        let mut expected: Vec<&str> = OPENED_AND_ROUTED.to_vec();
        // The table holds the device to its masquerades before it forwards, and has the
        // masquerade before eth0 is switched on (T-L3-5).
        expected.extend([
            "hold chisel-l3",
            "forwarding chisel-l3 on",
            "nat chisel-l3 100.64.0.0/16 eth0, hold chisel-l3",
            "forwarding eth0 on",
        ]);
        assert_eq!(recorded.calls(), expected);
        drop(l3);
        done.join().unwrap();
        let after = recorded.calls();
        for undone in [
            "forwarding chisel-l3 off",
            "forwarding eth0 off",
            "nat none",
        ] {
            assert!(after.iter().any(|c| c == undone), "{undone}: {after:?}");
        }
    }

    /// crs-rqvn review: the helper guards the device's forwarding only while its connection
    /// lives. The server hears when it goes (so it can stop, closing the device), and hears
    /// nothing while it stays.
    #[tokio::test]
    async fn the_server_hears_when_the_helper_goes() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let (helper, _recorded, done) = served(true);
        let (l3, _device) = opened(helper);
        let quiet = tokio::time::timeout(Duration::from_millis(200), l3.lost()).await;
        assert!(quiet.is_err(), "a live helper is not lost: {quiet:?}");
        drop(l3);
        done.join().unwrap();

        // A helper that hands over the device, then dies.
        let (client, mut server) = UnixStream::pair().unwrap();
        let dies = thread::spawn(move || {
            let mut line = [0u8; 64];
            let n = server.read(&mut line).unwrap();
            assert!(line[..n].starts_with(b"open-tun "));
            let (tun, _kernel) = UnixDatagram::pair().unwrap();
            chisel_tun_helper::fdpass::send_with_fd(&server, b"ok\n", tun.as_raw_fd()).unwrap();
        });
        let (l3, _device) = opened(TunHelper::from_stream(client));
        dies.join().unwrap();
        let why = tokio::time::timeout(Duration::from_secs(5), l3.lost())
            .await
            .expect("the server hears the helper go");
        assert!(
            why.contains("--vpn-helper") && why.contains("closed"),
            "{why}"
        );
    }

    /// A helper started without `--allow-nat` refuses the masquerade, and the server's error
    /// says why.
    #[tokio::test]
    async fn a_helper_without_allow_nat_refuses_and_the_server_says_why() {
        let (helper, _recorded, done) = served(false);
        let (mut l3, _device) = opened(helper);
        let error = l3.egress(&pool(), Some("eth0")).unwrap_err();
        assert!(error.contains("--allow-nat"), "{error}");
        drop(l3);
        done.join().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decision 0006 §3: `--identities` is an extension flag and reaches `Config.identities`.
    #[test]
    fn identities_is_an_extension_flag_passed_to_the_config() {
        assert!(ServerArgs::default().extension_flags().is_empty());
        let args = ServerArgs {
            extended: true,
            identities: Some("ids.json".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--identities"]);
        let config = config(&args, std::time::Duration::ZERO, &|_| None);
        assert_eq!(config.identities, "ids.json");
    }

    /// Decision 0019 §8: `--vpn-l3` is an extension flag, reaches `Config.vpn_l3`, is off by
    /// default and needs `--vpn`.
    #[test]
    fn vpn_l3_is_an_extension_flag_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            vpn_l3: true,
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--vpn", "--vpn-l3"]);
        assert_eq!(args.vpn_flags_need_vpn(), Ok(()));
        assert!(config(&args, std::time::Duration::ZERO, &|_| None).vpn_l3);
        let off = ServerArgs {
            vpn: true,
            ..ServerArgs::default()
        };
        assert!(!config(&off, std::time::Duration::ZERO, &|_| None).vpn_l3);
        let alone = ServerArgs {
            vpn_l3: true,
            ..ServerArgs::default()
        };
        assert_eq!(
            alone.vpn_flags_need_vpn(),
            Err("flag --vpn-l3 requires --vpn".into())
        );
    }

    /// Decision 0019 §4: `--vpn-tun-fd` is the L3 mode's device on the server: an extension
    /// flag that needs `--vpn-l3`.
    #[test]
    fn vpn_tun_fd_is_an_extension_flag_that_needs_vpn_l3() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            vpn_l3: true,
            vpn_tun_fd: Some(3),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            ["--vpn", "--vpn-l3", "--vpn-tun-fd"]
        );
        assert_eq!(args.vpn_flags_need_vpn(), Ok(()));
        let alone = ServerArgs {
            vpn: true,
            vpn_tun_fd: Some(3),
            ..ServerArgs::default()
        };
        assert_eq!(
            alone.vpn_flags_need_vpn(),
            Err("flag --vpn-tun-fd requires --vpn-l3".into())
        );
    }

    /// Decision 0019 §4 (slice L4): `--vpn-helper` and `--vpn-l3-nat` are extension flags; the
    /// first needs --vpn-l3 and not --vpn-tun-fd, the second --vpn-helper and a plain
    /// interface name.
    #[test]
    fn vpn_helper_and_vpn_l3_nat_are_extension_flags_with_their_needs() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            vpn_l3: true,
            vpn_helper: Some("/run/chisel-tun-helper/helper.sock".into()),
            vpn_l3_nat: Some("eth0".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            ["--vpn", "--vpn-l3", "--vpn-helper", "--vpn-l3-nat"]
        );
        assert_eq!(args.vpn_flags_need_vpn(), Ok(()));
        let with = |change: fn(&mut ServerArgs)| {
            let mut changed = args.clone();
            change(&mut changed);
            changed.vpn_flags_need_vpn()
        };
        assert_eq!(
            with(|a| a.vpn_l3 = false),
            Err("flag --vpn-helper requires --vpn-l3".into())
        );
        assert_eq!(
            with(|a| a.vpn_tun_fd = Some(3)),
            Err("flags --vpn-helper and --vpn-tun-fd cannot be used together".into())
        );
        assert_eq!(
            with(|a| a.vpn_helper = None),
            Err("flag --vpn-l3-nat requires --vpn-helper".into())
        );
        let bad = with(|a| a.vpn_l3_nat = Some("eth*".into())).unwrap_err();
        assert!(bad.contains("interface"), "{bad}");
    }

    /// Decision 0007 §2.4: `--vpn` is an extension flag and reaches `Config.vpn`.
    #[test]
    fn vpn_is_an_extension_flag_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--vpn"]);
        assert!(config(&args, std::time::Duration::ZERO, &|_| None).vpn);
    }

    /// Decision 0007 §3: `--vpn-pool` and `--vpn-dns` are extension flags that also need
    /// `--vpn`, repeatable, and reach the config.
    #[test]
    fn vpn_pool_and_dns_flags_reach_the_config() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            vpn_pool: vec!["10.9.0.0/16".into(), "fd00:9::/48".into()],
            vpn_dns: vec!["10.0.0.53".into()],
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--vpn", "--vpn-pool", "--vpn-dns"]);
        assert_eq!(args.vpn_flags_need_vpn(), Ok(()));
        let config = config_of(&args);
        assert_eq!(config.vpn_pool, ["10.9.0.0/16", "fd00:9::/48"]);
        assert_eq!(config.vpn_dns, ["10.0.0.53"]);
        let without = ServerArgs { vpn: false, ..args };
        assert_eq!(
            without.vpn_flags_need_vpn(),
            Err("flag --vpn-pool requires --vpn".to_string())
        );
    }

    /// 0013 §10: `--vpn-policy FILE` is an extension flag and reaches the config.
    #[test]
    fn vpn_policy_is_an_extension_flag_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            identities: Some("ids.json".into()),
            vpn_policy: Some("policy.json".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--identities", "--vpn-policy"]);
        assert_eq!(config_of(&args).vpn_policy, "policy.json");
        assert_eq!(config_of(&ServerArgs::default()).vpn_policy, "");
    }

    /// Decision 0013 §5, §8: `--vpn-offer` and its settings are extension flags that reach the
    /// config, and the settings need `--vpn-offer`.
    #[test]
    fn vpn_offer_flags_reach_the_config_and_need_vpn_offer() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            vpn_offer: true,
            vpn_offer_socks: Some("127.0.0.1:1080".into()),
            vpn_offer_http: Some("8080".into()),
            vpn_offer_local: vec!["192.168.1.0/24:22/tcp".into()],
            vpn_offer_consumers: Some("consumers.json".into()),
            vpn_offer_max_flows: Some(5),
            vpn_offer_hold: Some("2m".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            [
                "--vpn",
                "--vpn-offer",
                "--vpn-offer-socks",
                "--vpn-offer-http",
                "--vpn-offer-local",
                "--vpn-offer-consumers",
                "--vpn-offer-max-flows",
                "--vpn-offer-hold"
            ]
        );
        assert_eq!(args.offer_flags_need_offer(), Ok(()));
        let config = config_of(&args);
        assert!(config.vpn_offer);
        assert_eq!(config.vpn_offer_socks, "127.0.0.1:1080");
        assert_eq!(config.vpn_offer_http, "8080");
        assert_eq!(config.vpn_offer_local, ["192.168.1.0/24:22/tcp"]);
        assert_eq!(config.vpn_offer_consumers, "consumers.json");
        assert_eq!(config.vpn_offer_max_flows, 5);
        assert_eq!(
            args.offer_hold(),
            Ok(Some(std::time::Duration::from_secs(120)))
        );
        let without = ServerArgs {
            vpn_offer: false,
            ..args
        };
        assert_eq!(
            without.offer_flags_need_offer(),
            Err("flag --vpn-offer-socks requires --vpn-offer".to_string())
        );
        let bad = ServerArgs {
            vpn_offer_hold: Some("soon".into()),
            ..ServerArgs::default()
        };
        assert!(bad.offer_hold().unwrap_err().contains("--vpn-offer-hold"));
    }

    /// Decision 0013: the offer flags are on the server's extension screen.
    #[test]
    fn server_extension_help_lists_the_vpn_offer_flags() {
        let help = include_str!("../help/server-extensions.txt");
        for flag in [
            "--vpn-offer ",
            "--vpn-offer-socks",
            "--vpn-offer-http",
            "--vpn-offer-local",
            "--vpn-offer-consumers",
            "--vpn-offer-max-flows",
            "--vpn-offer-hold",
        ] {
            assert!(help.contains(flag), "{flag} is not in the help");
        }
    }

    /// Decision 0005 §4: `--vpn` has wire names, so it needs `--extension-domain`; a usage
    /// error otherwise, like `--extended`.
    #[test]
    fn flags_with_wire_names_need_an_extension_domain() {
        let args = ServerArgs {
            extended: true,
            vpn: true,
            ..ServerArgs::default()
        };
        assert_eq!(
            args.flags_need_domain(),
            Err("flag --vpn requires --extension-domain".to_string())
        );
        let empty = ServerArgs {
            extension_domain: Some(String::new()),
            ..args.clone()
        };
        assert!(
            empty.flags_need_domain().is_err(),
            "an empty domain is none"
        );
        let with = ServerArgs {
            extension_domain: Some("chisel.example".into()),
            ..args
        };
        assert_eq!(with.flags_need_domain(), Ok(()));
        assert_eq!(ServerArgs::default().flags_need_domain(), Ok(()));
    }

    /// Decision 0011: the mapping flags are extension flags and reach the config.
    #[test]
    fn mapping_flags_are_extension_flags_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            no_mappings: true,
            mappings_max: Some(7),
            mappings_allow_privileged: true,
            mappings_audit: Some("audit.jsonl".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            [
                "--no-mappings",
                "--mappings-max",
                "--mappings-allow-privileged",
                "--mappings-audit"
            ]
        );
        let config = config(&args, std::time::Duration::ZERO, &|_| None);
        assert!(config.no_mappings && config.mappings_allow_privileged);
        assert_eq!(config.mappings_max, 7);
        assert_eq!(config.mappings_audit, "audit.jsonl");
        let default = config_of(&ServerArgs::default());
        assert_eq!(default.mappings_max, 1024);
    }

    /// 0016 Q3: `--audit` is the one audit file; it needs no extension domain.
    #[test]
    fn audit_sets_the_config_and_needs_only_extended() {
        let args = ServerArgs {
            audit: Some("audit.jsonl".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--audit"]);
        assert!(args.domain_flags().is_empty());
        assert_eq!(config_of(&args).audit, "audit.jsonl");
    }

    /// B-204: the login-throttle flags are extension flags and reach the config.
    #[test]
    fn login_throttle_flags_are_extension_flags_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            login_throttle: Some(3),
            max_unauthenticated: Some(9),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            ["--login-throttle", "--max-unauthenticated"]
        );
        let config = config_of(&args);
        assert_eq!((config.login_throttle, config.max_unauthenticated), (3, 9));
        let default = config_of(&ServerArgs::default());
        assert_eq!(
            (default.login_throttle, default.max_unauthenticated),
            (5, 32)
        );
    }

    /// Decision 0015 §14, §15: the auto-join flags are extension flags passed to the config;
    /// `--fleet-join` implies `--admin`; `$CHISEL_FLEET_JOIN` and `$CHISEL_FLEET_TRUST` are
    /// read; `--fleet-tokens` needs a domain.
    #[test]
    fn fleet_flags_are_extension_flags_passed_to_the_config() {
        let args = ServerArgs {
            fleet_join: Some("home".into()),
            fleet_trust: Some("anchor.pub".into()),
            fleet_join_token: Some("token.txt".into()),
            fleet_tokens: Some("tokens.json".into()),
            fleet_accept_auto_join: true,
            fleet_max_nodes: Some(5),
            fleet_join_from: vec!["10.0.0.0/8".into()],
            fleet_join_credentials: vec!["token".into()],
            fleet_join_confirm: true,
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            [
                "--fleet-join",
                "--fleet-trust",
                "--fleet-join-token",
                "--fleet-tokens",
                "--fleet-accept-auto-join",
                "--fleet-max-nodes",
                "--fleet-join-from",
                "--fleet-join-credentials",
                "--fleet-join-confirm"
            ]
        );
        assert!(
            args.flags_need_domain()
                .unwrap_err()
                .contains("--fleet-tokens")
        );
        let config = config_of(&args);
        assert!(config.admin, "--fleet-join implies --admin");
        assert_eq!(config.fleet_join, "home");
        assert_eq!(config.fleet_trust, "anchor.pub");
        assert_eq!(config.fleet_tokens, "tokens.json");
        assert!(config.fleet_accept_auto_join);
        assert_eq!(config.fleet_max_nodes, 5);
        assert_eq!(config.fleet_join_from, ["10.0.0.0/8"]);
        assert_eq!(config.fleet_join_credentials, ["token"]);
        assert!(config.fleet_join_confirm);
        let off = config_of(&ServerArgs::default());
        assert!(!off.admin && !off.fleet_accept_auto_join && off.fleet_join.is_empty());
        let env = super::config(
            &ServerArgs::default(),
            std::time::Duration::ZERO,
            &|k| match k {
                "CHISEL_FLEET_JOIN" => Some("home".to_owned()),
                "CHISEL_FLEET_TRUST" => Some("anchor.pub".to_owned()),
                _ => None,
            },
        );
        assert_eq!(
            (env.fleet_join.as_str(), env.fleet_trust.as_str()),
            ("home", "anchor.pub")
        );
        assert!(env.admin);
    }

    /// Decision 0015 §14: a refused enrolment (here an expired token) is logged and audited, and
    /// the node starts without the joined grant rather than not at all.
    #[tokio::test]
    async fn a_refused_enrolment_does_not_stop_the_start() {
        use chisel_core::fleet::enrol::{Claims, JoinRole, Token};
        let dir = std::env::temp_dir().join(format!("chisel-enrol-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let admin = chisel_test_keys::ed25519();
        std::fs::write(at("anchor.pub"), admin.public_key().to_openssh().unwrap()).unwrap();
        std::fs::write(at("identities.json"), "{}").unwrap();
        let expired = Token::mint(
            &admin,
            Claims {
                url: "https://hub.example.org".into(),
                fingerprint: "SHA256:UTXqlGzLMuawGSLz8jz6ubSy1JvHYqHJBQ5eXIixnC4".into(),
                domain: "example.org".into(),
                fleet: "home".into(),
                node: "edge-1".into(),
                role: JoinRole::Reader,
                expires: 1,
            },
            "an-expired-secret".into(),
        )
        .unwrap();
        std::fs::write(at("edge-1.token"), expired.encode()).unwrap();
        let mut config = Config::default();
        config.key_seed = "enrol-start".into();
        config.extended = true;
        config.extension_domain = "example.org".into();
        config.identities = at("identities.json");
        config.admin = true;
        config.admin_store = at("fleet.d");
        config.fleet_join = "home".into();
        config.fleet_trust = at("anchor.pub");
        super::enrol(&config, &at("edge-1.token"))
            .await
            .expect("the start goes on");
        let audit = std::fs::read_to_string(at("identities.json.admin-audit.jsonl")).unwrap();
        assert!(audit.contains("\"refused\""), "{audit}");
        assert!(audit.contains("expired"), "{audit}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Decision 0015 §14.3, credential 2: the certificate flags are extension flags passed to
    /// the config; `$CHISEL_FLEET_JOIN_CERT` and `$CHISEL_FLEET_JOIN_URL` are read.
    #[test]
    fn fleet_certificate_flags_are_extension_flags_passed_to_the_config() {
        let args = ServerArgs {
            fleet_join: Some("home".into()),
            fleet_trust: Some("ca.pub".into()),
            fleet_join_cert: Some("node-cert.pub".into()),
            fleet_join_url: Some("https://hub.example.org".into()),
            fleet_tokens: Some("tokens.json".into()),
            fleet_join_ca: Some("fleet-ca.pub".into()),
            fleet_join_host_cert: Some("host-cert.pub".into()),
            fleet_krl: Some("fleet.krl".into()),
            ..ServerArgs::default()
        };
        let flags = args.extension_flags();
        for flag in [
            "--fleet-join-cert",
            "--fleet-join-url",
            "--fleet-join-ca",
            "--fleet-join-host-cert",
            "--fleet-krl",
        ] {
            assert!(flags.contains(&flag), "{flag}: {flags:?}");
        }
        let config = config_of(&args);
        assert_eq!(config.fleet_join_cert, "node-cert.pub");
        assert_eq!(config.fleet_join_url, "https://hub.example.org");
        assert_eq!(config.fleet_join_ca, "fleet-ca.pub");
        assert_eq!(config.fleet_join_host_cert, "host-cert.pub");
        assert_eq!(config.fleet_krl, "fleet.krl");
        let env = super::config(
            &ServerArgs::default(),
            std::time::Duration::ZERO,
            &|k| match k {
                "CHISEL_FLEET_JOIN_CERT" => Some("node-cert.pub".to_owned()),
                "CHISEL_FLEET_JOIN_URL" => Some("https://hub.example.org".to_owned()),
                _ => None,
            },
        );
        assert_eq!(env.fleet_join_cert, "node-cert.pub");
        assert_eq!(env.fleet_join_url, "https://hub.example.org");
    }

    /// A node enrols by one credential: a token and a certificate together are refused, as is
    /// neither when one is needed.
    #[test]
    fn a_node_enrols_by_one_credential() {
        let both = ServerArgs {
            fleet_join_token: Some("token.txt".into()),
            fleet_join_cert: Some("node-cert.pub".into()),
            ..ServerArgs::default()
        };
        let err = super::join_credential(&both, &config_of(&both)).unwrap_err();
        assert!(err.contains("one"), "{err}");
        let cert = ServerArgs {
            fleet_join_cert: Some("node-cert.pub".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            super::join_credential(&cert, &config_of(&cert)),
            Ok(Some(super::JoinCredential::Certificate))
        );
        let token = ServerArgs {
            fleet_join_token: Some("token.txt".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            super::join_credential(&token, &config_of(&token)),
            Ok(Some(super::JoinCredential::Token("token.txt".into())))
        );
        let none = ServerArgs::default();
        assert_eq!(super::join_credential(&none, &config_of(&none)), Ok(None));
    }

    /// Decision 0015 §14.3, credential 2: a refused certificate enrolment (a certificate from
    /// another CA than the anchor) is logged and audited, and the node starts without the
    /// grant rather than not at all.
    #[tokio::test]
    async fn a_refused_certificate_enrolment_does_not_stop_the_start() {
        let dir =
            std::env::temp_dir().join(format!("chisel-enrol-cert-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let (ca, stranger) = (chisel_test_keys::ed25519(), chisel_test_keys::ed25519());
        let ca_line = ca.public_key().to_openssh().unwrap();
        std::fs::write(at("anchor.pub"), format!("cert-authority {ca_line}")).unwrap();
        std::fs::write(at("identities.json"), "{}").unwrap();
        let host = chisel_core::keys::PrivateKey::from_seed(b"enrol-cert-start").host_key();
        let cert = chisel_test_keys::host_certificate(
            &stranger,
            host.ssh_key().public_key(),
            "home/edge-1",
        );
        std::fs::write(at("edge-1-cert.pub"), cert).unwrap();
        let mut config = Config::default();
        config.key_seed = "enrol-cert-start".into();
        config.extended = true;
        config.extension_domain = "example.org".into();
        config.identities = at("identities.json");
        config.admin = true;
        config.admin_store = at("fleet.d");
        config.fleet_join = "home".into();
        config.fleet_trust = at("anchor.pub");
        config.fleet_join_cert = at("edge-1-cert.pub");
        config.fleet_join_url = "http://127.0.0.1:9".into();
        super::enrol_by_certificate(&config)
            .await
            .expect("the start goes on");
        let audit = std::fs::read_to_string(at("identities.json.admin-audit.jsonl")).unwrap();
        assert!(audit.contains("\"refused\""), "{audit}");
        assert!(audit.contains("\"cert\""), "{audit}");
        assert!(!std::path::Path::new(&at("fleet.d/joined.fleet.json")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Decision 0015 §14.3: the token is read from a file or standard input, never argv, and
    /// within bounds.
    #[test]
    fn the_join_token_is_read_from_a_file_within_bounds() {
        let dir = std::env::temp_dir().join(format!("chisel-join-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token.txt");
        std::fs::write(&path, "chisel-fleet-1:abc\n").unwrap();
        assert_eq!(
            super::read_join_token(path.to_str().unwrap()).unwrap(),
            "chisel-fleet-1:abc"
        );
        std::fs::write(
            &path,
            "x".repeat(chisel_core::fleet::enrol::MAX_TOKEN_BYTES + 2),
        )
        .unwrap();
        assert!(super::read_join_token(path.to_str().unwrap()).is_err());
        assert!(super::read_join_token(dir.join("missing").to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Decision 0015 §2, §15: `--admin` and its settings are extension flags passed to the
    /// config, and `$CHISEL_ADMIN` turns `--admin` on.
    #[test]
    fn admin_flags_are_extension_flags_passed_to_the_config() {
        let args = ServerArgs {
            admin: true,
            admin_name: Some("gw-a".into()),
            admin_max_grant: Some(7),
            admin_audit: Some("audit.jsonl".into()),
            admin_limits: Some("limits.json".into()),
            admin_store: Some("fleet.d".into()),
            admin_freeze_file: Some("freeze".into()),
            ..ServerArgs::default()
        };
        assert_eq!(
            args.extension_flags(),
            [
                "--admin",
                "--admin-name",
                "--admin-max-grant",
                "--admin-audit",
                "--admin-limits",
                "--admin-store",
                "--admin-freeze-file"
            ]
        );
        let config = config_of(&args);
        assert!(config.admin);
        assert_eq!(config.admin_name, "gw-a");
        assert_eq!(config.admin_max_grant, 7);
        assert_eq!(config.admin_audit, "audit.jsonl");
        assert_eq!(config.admin_limits, "limits.json");
        assert_eq!(config.admin_store, "fleet.d");
        assert_eq!(config.admin_freeze_file, "freeze");
        let off = config_of(&ServerArgs::default());
        assert!(!off.admin);
        assert_eq!(off.admin_max_grant, 30);
        let env = super::config(&ServerArgs::default(), std::time::Duration::ZERO, &|k| {
            (k == "CHISEL_ADMIN").then(|| "1".to_owned())
        });
        assert!(env.admin);
    }

    /// Decision 0015 §2, 0017 §3.7 route 3: `--admin-listen` is an extension flag, reaches the
    /// config, and implies `--admin`.
    #[test]
    fn admin_listen_is_an_extension_flag_that_implies_admin() {
        let args = ServerArgs {
            admin_listen: Some("9443".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--admin-listen"]);
        let config = config_of(&args);
        assert_eq!(config.admin_listen, "9443");
        assert!(config.admin, "--admin-listen implies --admin");
        assert_eq!(config_of(&ServerArgs::default()).admin_listen, "");
    }

    /// crs-nuc5: `--require-pq` is an extension flag (decision 0005 §1: it has no Go
    /// counterpart) and reaches the config; the library field itself needs no `extended`.
    #[test]
    fn require_pq_is_an_extension_flag_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            require_pq: true,
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--require-pq"]);
        assert!(config_of(&args).require_pq);
        assert!(!config_of(&ServerArgs::default()).require_pq);
    }

    /// crs-10g.10: `--quic` and `--quic-advertise` are extension flags with wire names, so
    /// they need `--extension-domain`, and reach the config.
    #[test]
    fn quic_flags_are_extension_flags_that_need_the_domain() {
        let args = ServerArgs {
            extended: true,
            quic: true,
            quic_advertise: Some("example.org:443".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--quic", "--quic-advertise"]);
        assert_eq!(
            args.flags_need_domain().unwrap_err(),
            "flag --quic requires --extension-domain"
        );
        let args = ServerArgs {
            extension_domain: Some("example.org".into()),
            ..args
        };
        assert!(args.flags_need_domain().is_ok());
        let config = config_of(&args);
        assert!(config.quic);
        assert_eq!(config.quic_advertise, "example.org:443");
        let off = config_of(&ServerArgs::default());
        assert!(!off.quic && off.quic_advertise.is_empty());
    }

    /// crs-d222 (decision 0006 §11.6a): `--tls-client-roots` is an extension flag, with no Go
    /// counterpart, that reaches the TLS config; the only value is `system`.
    #[test]
    fn tls_client_roots_is_an_extension_flag_passed_to_the_config() {
        let args = ServerArgs {
            extended: true,
            tls_client_roots: Some("system".into()),
            ..ServerArgs::default()
        };
        assert_eq!(args.extension_flags(), ["--tls-client-roots"]);
        assert_eq!(config_of(&args).tls.client_roots, "system");
        assert_eq!(config_of(&ServerArgs::default()).tls.client_roots, "");
    }

    fn config_of(args: &ServerArgs) -> Config {
        config(args, std::time::Duration::ZERO, &|_| None)
    }
}
