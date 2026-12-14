//! `chisel client`: the flags, `--header`/`--hostname`/`--sni` and process concerns (pid
//! file, signals) around the [`Client`] handle. Flag names match the Go original's.

use std::net::SocketAddr;
use std::time::Duration;

use chisel_core::duration::parse_duration;
use chisel_rs::client::vpn::{L3Preference, Offer, Route, RouteError, VpnConfig};
use chisel_rs::client::{Client, Config};
use clap::Args;

use super::{chain, headers, wait_or_interrupt};

/// Run chisel in client mode.
#[derive(Args, Debug, Clone)]
#[command(override_usage = "chisel client [options] <server> <remote> [remote] ...")]
pub struct ClientArgs {
    /// Read settings from this config file (decision 0015 §17); flags win.
    #[arg(long)]
    pub config: Option<String>,
    /// URL of the chisel server.
    #[arg(value_name = "server")]
    pub server: String,
    /// Remotes tunneled through the server, e.g. 3000, 3000:google.com:80, R:2222:localhost:22.
    #[arg(value_name = "remote", required_unless_present_any = ["vpn_socks", "vpn_http", "vpn_tun_fd", "vpn_helper", "vpn_offer", "control"])]
    pub remotes: Vec<String>,
    /// Fingerprint of the server's public key for host-key validation.
    #[arg(long)]
    pub fingerprint: Option<String>,
    /// `<user>:<pass>` credentials (`$AUTH`).
    #[arg(long, env = "AUTH")]
    pub auth: Option<String>,
    /// Keepalive interval with a unit, e.g. '5s' or '2m' (default 25s; 0s disables).
    #[arg(long, default_value = "25s")]
    pub keepalive: String,
    /// Maximum number of retries before exiting (default unlimited).
    #[arg(long, default_value_t = -1, allow_negative_numbers = true)]
    pub max_retry_count: i64,
    /// Minimum wait before retrying after a disconnection (default 1s).
    #[arg(long, default_value = "1s")]
    pub min_retry_interval: String,
    /// Maximum wait before retrying after a disconnection (default 5m).
    #[arg(long, default_value = "5m")]
    pub max_retry_interval: String,
    /// HTTP CONNECT or SOCKS5 proxy used to reach the server.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Skip server TLS certificate verification.
    #[arg(long)]
    pub tls_skip_verify: bool,
    /// Root certificate bundle used to verify the server.
    #[arg(long)]
    pub tls_ca: Option<String>,
    /// PEM client certificate (mutual TLS).
    #[arg(long)]
    pub tls_cert: Option<String>,
    /// PEM client private key (mutual TLS).
    #[arg(long)]
    pub tls_key: Option<String>,
    /// Enable verbose logging.
    #[arg(long, short)]
    pub verbose: bool,
    /// Custom header "Name: Value" (repeatable).
    #[arg(long)]
    pub header: Vec<String>,
    /// Set the 'Host' header (defaults to the host in the server URL).
    #[arg(long)]
    pub hostname: Option<String>,
    /// Override the TLS server name (defaults to the hostname).
    #[arg(long)]
    pub sni: Option<String>,
    /// Generate pid file in the current working directory.
    #[arg(long)]
    pub pid: bool,
    /// chisel-rs extension mode: negotiate extensions beyond Go chisel with the peer.
    #[arg(long)]
    pub extended: bool,
    /// The domain of extensions' wire names (decision 0005 §4); needs `--extended`.
    #[arg(long)]
    pub extension_domain: Option<String>,
    /// One-command chain (decision 0012): jump hops `url1,url2`, or `@file`; needs `--extended`.
    #[arg(long)]
    pub chain: Option<String>,
    /// The client key for public-key authentication: a path, or the key itself
    /// (`$CHISEL_IDENTITY`). Needs `--extended` (decision 0006 §3).
    #[arg(long, env = "CHISEL_IDENTITY")]
    pub identity: Option<String>,
    /// VPN userspace mode (decision 0007): a local SOCKS5 proxy into the VPN on this address
    /// (a bare port listens on 127.0.0.1). Needs `--extended`.
    #[arg(long)]
    pub vpn_socks: Option<String>,
    /// VPN userspace mode: a local HTTP proxy (for `CONNECT`) into the VPN on this address (a
    /// bare port listens on 127.0.0.1). Needs `--extended`.
    #[arg(long)]
    pub vpn_http: Option<String>,
    /// A network to reach through the VPN (repeatable); none asks for all the server allows.
    /// Needs `--vpn-socks` or `--vpn-http`.
    #[arg(long)]
    pub vpn_route: Vec<String>,
    /// VPN over a TUN device: the descriptor of an open TUN (without packet information) that
    /// a launcher or the TUN helper's client passed down. Linux, built with the `vpn`
    /// feature. Needs `--extended`.
    #[arg(long)]
    pub vpn_tun_fd: Option<i32>,
    /// VPN over a TUN the TUN helper opens (decision 0019 §4): the helper's socket. The TUN
    /// (`chisel-vpn`) takes the addresses and routes the server grants, less the client's own
    /// path to the server, which never enters it. Linux, built with the `vpn` feature. Needs
    /// `--extended`; not with `--vpn-tun-fd`, `--vpn-socks` or `--vpn-http`.
    #[arg(long, value_name = "SOCKET")]
    pub vpn_helper: Option<String>,
    /// A network to offer to the server, as `NET[:PORTS][/PROTO][@RESOLVER+DOMAIN][~KIND[=TYPE]]`
    /// (repeatable): the server's proxies and other VPN clients may then reach it through this
    /// client (decision 0013). `~mdns,ssdp` asks for the discovery relay, off unless the server's
    /// rule allows it. `REAL=NET` offers the local network REAL under the range NET, so two sites
    /// with the same LAN can both be offered. Needs `--extended`.
    #[arg(long)]
    pub vpn_offer: Vec<String>,
    /// Consume discovery: the IPv4 address of the local interface to put the offering clients'
    /// mDNS and SSDP answers on, and to hear local queries on (decision 0013 §16). Needs a VPN
    /// (`--vpn-socks`, `--vpn-http` or `--vpn-tun-fd`) and a `reach` rule with `discovery`.
    #[arg(long, value_name = "ADDR")]
    pub vpn_discover: Option<String>,
    /// Ask for the L3 packet mode (decision 0019): `off` (the default) never asks, `auto` asks
    /// when QUIC is attached and otherwise keeps the stream mode, `strict` fails the VPN
    /// instead. Needs a VPN, `--quic`, and a server with `--vpn-l3` and `vpn.l3` for the
    /// identity. Negotiation only for now: no packet is carried in the mode yet. Needs
    /// `--extended`.
    #[arg(long, value_name = "off|auto|strict")]
    pub vpn_l3: Option<L3Preference>,
    /// Serve the mapping operations on this Unix socket (decision 0011 §8), for
    /// `chisel mapping`; needs `--extended`.
    #[arg(long)]
    pub control: Option<String>,
    /// Offer only hybrid post-quantum key exchange, in SSH and in TLS; needs `--extended`.
    #[arg(long)]
    pub require_pq: bool,
    /// Ask the server for a QUIC data path; needs `--extended`.
    #[arg(long)]
    pub quic: bool,
    /// The node's own admin listener (decision 0015 §2): a server's flag for now, refused here
    /// until a client can be an admin target (crs-099z).
    #[arg(long)]
    pub admin_listen: Option<String>,
    /// `--extension` and `--extension-settings` (decision 0016 §8).
    #[command(flatten)]
    pub ext: super::ext::ExtArgs,
}

impl ClientArgs {
    /// The first usage error of these flags: an extension flag without `--extended` (decision
    /// 0005 §1), a VPN flag without what it needs, or `--admin-listen`.
    pub fn usage_errors(&self) -> Result<(), String> {
        super::require_extended(self.extended, &self.extension_flags())
            .and_then(|()| self.ext.usage_errors())
            .and_then(|()| self.vpn_flags_need_vpn_socks())
            .and_then(|()| self.admin_listen_needs_an_admin_target())
    }

    /// The extension flags given, as `--name` (decision 0005 §1): each is valid only with
    /// `--extended`. Each extension adds its own.
    pub fn extension_flags(&self) -> Vec<&'static str> {
        [
            (self.extension_domain.is_some(), "--extension-domain"),
            (self.chain.is_some(), "--chain"),
            (self.identity.is_some(), "--identity"),
            (self.vpn_socks.is_some(), "--vpn-socks"),
            (self.vpn_http.is_some(), "--vpn-http"),
            (!self.vpn_route.is_empty(), "--vpn-route"),
            (self.vpn_tun_fd.is_some(), "--vpn-tun-fd"),
            (self.vpn_helper.is_some(), "--vpn-helper"),
            (!self.vpn_offer.is_empty(), "--vpn-offer"),
            (self.vpn_discover.is_some(), "--vpn-discover"),
            (self.vpn_l3.is_some(), "--vpn-l3"),
            (self.control.is_some(), "--control"),
            (self.require_pq, "--require-pq"),
            (self.quic, "--quic"),
            (self.admin_listen.is_some(), "--admin-listen"),
        ]
        .into_iter()
        .chain(self.ext.flags())
        .filter_map(|(given, flag)| given.then_some(flag))
        .collect()
    }

    /// Whether the offers are all this client was asked to do: no remote, proxy or control
    /// socket. Then a client none of whose offers stands has nothing to do (decision 0013 §7).
    fn offers_only(&self) -> bool {
        !self.vpn_offer.is_empty()
            && self.remotes.is_empty()
            && self.vpn_socks.is_none()
            && self.vpn_http.is_none()
            && !self.tun()
            && self.control.is_none()
    }

    /// Whether the VPN runs over a TUN: one a launcher opened (`--vpn-tun-fd`) or one the
    /// helper opens (`--vpn-helper`).
    fn tun(&self) -> bool {
        self.vpn_tun_fd.is_some() || self.vpn_helper.is_some()
    }

    /// Whether the VPN is all this client was asked to do: a proxy or a TUN descriptor, and no
    /// remote, control socket or offer. Then a VPN that cannot be set up leaves it nothing to
    /// do (decision 0007 §10, answer 4).
    fn vpn_only(&self) -> bool {
        (self.vpn_socks.is_some() || self.vpn_http.is_some() || self.tun())
            && self.remotes.is_empty()
            && self.vpn_offer.is_empty()
            && self.control.is_none()
    }

    /// `--vpn-route` without a way to carry the VPN (`--vpn-socks`, `--vpn-http` or
    /// `--vpn-tun-fd`), and `--vpn-tun-fd` beside the proxies: usage errors.
    /// `--admin-listen` on a client (0017 §3.8: a node of either role): refused, with the
    /// reason, while a client has no admin API to serve on it (crs-099z).
    fn admin_listen_needs_an_admin_target(&self) -> Result<(), String> {
        match self.admin_listen {
            Some(_) => Err(
                "flag --admin-listen is a chisel server flag for now: a client is not \
                 an admin target yet (crs-099z)"
                    .into(),
            ),
            None => Ok(()),
        }
    }

    fn vpn_flags_need_vpn_socks(&self) -> Result<(), String> {
        let proxies = self.vpn_socks.is_some() || self.vpn_http.is_some();
        if self.vpn_helper.is_some() {
            if self.vpn_tun_fd.is_some() {
                return Err("flags --vpn-helper and --vpn-tun-fd cannot be used together".into());
            }
            if proxies {
                return Err(
                    "flag --vpn-helper cannot be used with --vpn-socks or --vpn-http".into(),
                );
            }
        }
        if self.vpn_tun_fd.is_some() && proxies {
            return Err("flag --vpn-tun-fd cannot be used with --vpn-socks or --vpn-http".into());
        }
        if self.vpn_discover.is_some() && !proxies && !self.tun() {
            return Err(
                "flag --vpn-discover requires --vpn-socks, --vpn-http or --vpn-tun-fd".into(),
            );
        }
        if !self.vpn_route.is_empty() && !proxies && !self.tun() {
            return Err("flag --vpn-route requires --vpn-socks or --vpn-http".into());
        }
        if self.vpn_l3.is_some() && !proxies && !self.tun() && self.vpn_offer.is_empty() {
            return Err(
                "flag --vpn-l3 requires --vpn-socks, --vpn-http, --vpn-tun-fd or --vpn-offer"
                    .into(),
            );
        }
        Ok(())
    }
}

/// The networks of `--vpn-route`, each a usage error naming the flag when it is not one.
fn routes(args: &ClientArgs) -> Result<Vec<Route>, String> {
    args.vpn_route
        .iter()
        .map(|r| {
            r.parse()
                .map_err(|e: RouteError| format!("invalid value for flag --vpn-route: {e}"))
        })
        .collect()
}

/// The networks of `--vpn-offer`, each a usage error naming the flag when it is not one.
fn offers(args: &ClientArgs) -> Result<Vec<Offer>, String> {
    args.vpn_offer
        .iter()
        .map(|o| {
            o.parse()
                .map_err(|e: String| format!("invalid value for flag --vpn-offer: {e}"))
        })
        .collect()
}

/// The interface of `--vpn-discover`, a usage error naming the flag when it is not an IPv4
/// address.
fn discover(args: &ClientArgs) -> Result<Option<std::net::Ipv4Addr>, String> {
    args.vpn_discover
        .as_deref()
        .map(|a| {
            a.parse().map_err(|_| {
                format!("invalid value for flag --vpn-discover: {a:?}: not an IPv4 address")
            })
        })
        .transpose()
}

/// The VPN of `--vpn-socks`, `--vpn-route` and `--vpn-offer`, or `None` without a proxy or an
/// offer. (`--vpn-tun-fd`'s is
/// made by [`tun_vpn`], which needs the runtime.)
fn vpn_config(args: &ClientArgs) -> Result<Option<VpnConfig>, String> {
    if args.vpn_socks.is_none() && args.vpn_http.is_none() && args.vpn_offer.is_empty() {
        return Ok(None);
    }
    let invalid = |flag: &str, why: String| format!("invalid value for flag {flag}: {why}");
    let listen = |flag: &str, value: &Option<String>| -> Result<Option<SocketAddr>, String> {
        let Some(value) = value else {
            return Ok(None);
        };
        match value.parse::<u16>() {
            Ok(port) => Ok(Some(SocketAddr::from(([127, 0, 0, 1], port)))),
            Err(_) => value
                .parse()
                .map(Some)
                .map_err(|_| invalid(flag, format!("{value:?}: not a port or an address:port"))),
        }
    };
    let mut vpn = VpnConfig::default();
    vpn.socks = listen("--vpn-socks", &args.vpn_socks)?;
    vpn.http = listen("--vpn-http", &args.vpn_http)?;
    vpn.routes = routes(args)?;
    vpn.offers = offers(args)?;
    vpn.discover = discover(args)?;
    vpn.l3 = args.vpn_l3.unwrap_or_default();
    Ok(Some(vpn))
}

/// Run the client, reconnecting per `--max-retry-count`, until SIGINT/SIGTERM.
pub fn run(args: ClientArgs, registry: &super::ext::Registry) -> Result<(), String> {
    // Go parses the durations while parsing flags, so a bad value fails first.
    let keepalive = parse_duration(&args.keepalive)
        .map_err(|e| format!("invalid value for flag --keepalive: {e}"))?;
    let min_retry_interval = parse_interval(&args.min_retry_interval)?;
    let max_retry_interval = parse_interval(&args.max_retry_interval)?;
    // Inside the runtime, which the TUN's packet tasks need.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let _entered = runtime.enter();
    let (vpn, tun) = match tun_vpn(&args)? {
        Some((vpn, held)) => (Some(vpn), Some(held)),
        None => (vpn_config(&args)?, None),
    };
    let ends_when = EndsWhen {
        offers_only: args.offers_only(),
        vpn_only: args.vpn_only(),
    };
    super::warnings::warn_client(&args);
    let mut headers = headers::parse_headers(&args.header)?;
    let server_name =
        headers::apply_hostname(&mut headers, args.hostname.as_deref(), args.sni.as_deref());
    let mut config = Config::default();
    config.server = args.server;
    config.remotes = args.remotes;
    config.fingerprint = args.fingerprint.unwrap_or_default();
    config.auth = args.auth.unwrap_or_default();
    config.keepalive = keepalive;
    // A negative count (the default -1) retries forever.
    config.max_retry_count = u32::try_from(args.max_retry_count).ok();
    config.min_retry_interval = min_retry_interval;
    config.max_retry_interval = max_retry_interval;
    config.proxy = args.proxy.unwrap_or_default();
    config.headers = headers;
    config.tls.skip_verify = args.tls_skip_verify;
    config.tls.ca = args.tls_ca.unwrap_or_default();
    config.tls.cert = args.tls_cert.unwrap_or_default();
    config.tls.key = args.tls_key.unwrap_or_default();
    config.tls.server_name = server_name;
    config.verbose = args.verbose;
    config.extended = args.extended;
    config.extension_domain = args.extension_domain.clone().unwrap_or_default();
    if let Some(spec) = &args.chain {
        let inherited = chain::Inherited {
            tls_ca: &config.tls.ca,
            tls_skip_verify: config.tls.skip_verify,
        };
        config.chain = chain::hops(spec, inherited, &|name| std::env::var(name).ok())?;
    }
    config.identity = args.identity.unwrap_or_default();
    config.vpn = vpn;
    config.require_pq = args.require_pq;
    config.quic = args.quic;
    args.ext.apply(registry, &mut config)?;
    let client = std::sync::Arc::new(Client::new(config).map_err(|e| e.to_string())?);
    // Go writes it after building the client, before connecting (main.go:356).
    if args.pid {
        chisel_core::pid::write_pid_file()?;
    }
    // Held to here: the packet tasks of `--vpn-tun-fd` stop when it ends, and so does the
    // TUN of `--vpn-helper`, whose routes the helper removes when its connection closes.
    let follow = follow_grants(std::sync::Arc::clone(&client), tun);
    runtime
        .block_on(serve(client, args.control, ends_when, follow))
        .map_err(|e| e.to_string())
}

/// What a VPN over a TUN holds while the client runs: the tasks that carry the TUN's packets,
/// and with `--vpn-helper`, the helper's connection that holds the TUN's routes.
#[cfg(all(feature = "vpn", target_os = "linux"))]
enum TunHeld {
    Fd {
        _tasks: chisel_rs::client::vpn::TunTasks,
    },
    Helper(super::client_tun::ClientTun),
}

/// The VPN of `--vpn-tun-fd` or `--vpn-helper`, with what carries its TUN's packets, or
/// `None` without either. Its `--vpn-route`s are the networks asked for.
#[cfg(all(feature = "vpn", target_os = "linux"))]
fn tun_vpn(args: &ClientArgs) -> Result<Option<(VpnConfig, TunHeld)>, String> {
    use chisel_rs::client::vpn::{Tun, TunHelper};
    let (device, held) = if let Some(fd) = args.vpn_tun_fd {
        let tun = Tun::from_inherited_fd(fd).map_err(|e| e.to_string())?;
        let (device, tasks) = tun
            .into_device(256)
            .map_err(|e| format!("TUN fd {fd}: {e}"))?;
        (device, TunHeld::Fd { _tasks: tasks })
    } else if let Some(socket) = &args.vpn_helper {
        let helper =
            TunHelper::connect(socket).map_err(|e| format!("--vpn-helper {socket:?}: {e}"))?;
        let (tun, device) = super::client_tun::ClientTun::open(helper)?;
        (device, TunHeld::Helper(tun))
    } else {
        return Ok(None);
    };
    let mut vpn = VpnConfig::new(device);
    if matches!(held, TunHeld::Helper(_)) {
        vpn.mtu = super::client_tun::CLIENT_TUN_MTU;
    }
    vpn.routes = routes(args)?;
    vpn.discover = discover(args)?;
    vpn.offers = offers(args)?;
    vpn.l3 = args.vpn_l3.unwrap_or_default();
    Ok(Some((vpn, held)))
}

/// `--vpn-tun-fd` and `--vpn-helper` need Linux and a build with the `vpn` feature.
#[cfg(not(all(feature = "vpn", target_os = "linux")))]
fn tun_vpn(args: &ClientArgs) -> Result<Option<(VpnConfig, ())>, String> {
    let flag = match (&args.vpn_tun_fd, &args.vpn_helper) {
        (Some(_), _) => "--vpn-tun-fd",
        (None, Some(_)) => "--vpn-helper",
        (None, None) => return Ok(None),
    };
    Err(format!(
        "flag {flag} needs Linux and a chisel built with the vpn feature"
    ))
}

/// With `--vpn-helper`, give its TUN each grant's addresses and routes, less the client's
/// own path to the server, again whenever that path changes; resolves, with the reason, once
/// the TUN cannot follow (the helper refused or went). Otherwise never resolves.
#[cfg(all(feature = "vpn", target_os = "linux"))]
fn follow_grants(
    client: std::sync::Arc<Client>,
    held: Option<TunHeld>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = String> + Send>> {
    let Some(TunHeld::Helper(tun)) = held else {
        // The packet tasks of `--vpn-tun-fd` live as long as this future.
        return Box::pin(async move {
            let _held = held;
            std::future::pending().await
        });
    };
    Box::pin(super::client_tun::follow(client, tun))
}

#[cfg(not(all(feature = "vpn", target_os = "linux")))]
fn follow_grants(
    _client: std::sync::Arc<Client>,
    _held: Option<()>,
) -> std::future::Pending<String> {
    std::future::pending()
}

/// What a client was asked to do beyond keeping its connection, which decides when failing at
/// it ends the command.
struct EndsWhen {
    /// Only offers: the command ends once no offer stands.
    offers_only: bool,
    /// Only the VPN: the command ends once the VPN cannot be set up.
    vpn_only: bool,
}

/// Start `client` (and its `--control` socket), then run until it ends or is interrupted.
/// With `offers_only`, it ends with an error as soon as the server's answer leaves no offer
/// standing; with `vpn_only`, as soon as the VPN cannot be set up.
async fn serve(
    client: std::sync::Arc<Client>,
    control_path: Option<String>,
    ends_when: EndsWhen,
    tun: impl std::future::Future<Output = String>,
) -> Result<(), Error> {
    let interrupt = chisel_core::signal::install();
    // Bound before connecting, so a bad path fails at start-up; removed at exit.
    let _control = match &control_path {
        Some(path) => Some(control(path, &client)?),
        None => None,
    };
    client.start().await?;
    let run =
        async { Ok(wait_or_interrupt(interrupt, || client.wait(), || client.close()).await?) };
    // A TUN that cannot follow the grant ends the command, whatever else it does.
    let run = end_with(&client, run, tun, Error::Vpn);
    if ends_when.offers_only {
        end_with(&client, run, no_offer_stands(&client), Error::Offers).await
    } else if ends_when.vpn_only {
        end_with(&client, run, vpn_unavailable(&client), Error::Vpn).await
    } else {
        run.await
    }
}

/// Runs `run`, but closes `client` and ends with `error(why)` if `why` resolves first.
async fn end_with(
    client: &Client,
    run: impl std::future::Future<Output = Result<(), Error>>,
    why: impl std::future::Future<Output = String>,
    error: fn(String) -> Error,
) -> Result<(), Error> {
    tokio::select! {
        result = run => result,
        why = why => {
            client.close();
            Err(error(why))
        }
    }
}

/// Resolves, with the reason, once the server has answered this client's VPN request with
/// a refusal or no VPN: it is in the log already.
async fn vpn_unavailable(client: &Client) -> String {
    loop {
        if let Some(Err(e)) = client.vpn() {
            return format!("VPN: {e}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Resolves, with the reason, once the server has answered this client's offers and accepted
/// none (or refused the request): the refusals are in the log already.
async fn no_offer_stands(client: &Client) -> String {
    loop {
        match client.offers() {
            Some(Ok(status)) if status.accepted.is_empty() => {
                return "no offer was accepted".into();
            }
            Some(Err(e)) => return e.to_string(),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// Serve `--control` for `client`; the returned guard stops it and removes the socket.
#[cfg(any(unix, windows))]
fn control(path: &str, client: &std::sync::Arc<Client>) -> Result<ControlTask, Error> {
    let control = super::control::Control::bind(path).map_err(Error::Control)?;
    Ok(ControlTask(tokio::spawn(
        control.serve(std::sync::Arc::clone(client)),
    )))
}

#[cfg(not(any(unix, windows)))]
fn control(_: &str, _: &std::sync::Arc<Client>) -> Result<ControlTask, Error> {
    Err(Error::Control(
        "--control needs a Unix socket or a Windows named pipe: not supported on this platform"
            .into(),
    ))
}

/// Aborts the control server when dropped, which drops its socket file.
struct ControlTask(tokio::task::JoinHandle<()>);

impl Drop for ControlTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Why the client command stopped: the client's error, or its control socket's.
enum Error {
    Client(chisel_rs::client::Error),
    Control(String),
    Offers(String),
    Vpn(String),
}

impl From<chisel_rs::client::Error> for Error {
    fn from(e: chisel_rs::client::Error) -> Error {
        Error::Client(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Client(e) => e.fmt(f),
            Error::Control(m) | Error::Offers(m) | Error::Vpn(m) => f.write_str(m),
        }
    }
}

/// A `--min-retry-interval` / `--max-retry-interval` value; the error is Go's flag-parse text.
fn parse_interval(value: &str) -> Result<Duration, String> {
    parse_duration(value).map_err(|e| format!("chisel client: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ClientArgs` as `chisel client` parses them.
    fn parse(args: &[&str]) -> Result<ClientArgs, clap::Error> {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: ClientArgs,
        }
        <Cli as clap::Parser>::try_parse_from(std::iter::once("client").chain(args.iter().copied()))
            .map(|c| c.args)
    }

    /// crs-ovga: the VPN is all the client was asked to do only with a proxy or a TUN and no
    /// remote, control socket or offer; anything else keeps it running when the VPN fails.
    #[test]
    fn the_vpn_is_all_that_was_asked_only_without_anything_else() {
        let only = |flags: &[&str]| {
            let mut args = vec!["--extended", "http://x"];
            args.extend_from_slice(flags);
            parse(&args).unwrap().vpn_only()
        };
        assert!(only(&["--vpn-socks", "1080"]));
        assert!(only(&["--vpn-http", "8080"]));
        assert!(only(&["--vpn-tun-fd", "3"]));
        assert!(!only(&["3000"]));
        assert!(!only(&["--vpn-socks", "1080", "3000"]));
        assert!(!only(&["--vpn-socks", "1080", "--control", "/tmp/c"]));
        assert!(!only(&["--vpn-socks", "1080", "--vpn-offer", "10.0.0.0/8"]));
    }

    /// crs-10g.3: `--vpn-socks` is userspace mode; a bare port listens on loopback.
    #[test]
    fn vpn_socks_is_userspace_mode_with_its_routes() {
        let args = parse(&[
            "--extended",
            "--vpn-socks",
            "1080",
            "--vpn-route",
            "10.0.0.0/8",
            "--vpn-route",
            "fd00::/8",
            "http://x",
        ])
        .unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        assert_eq!(vpn.socks, Some("127.0.0.1:1080".parse().unwrap()));
        let routes: Vec<String> = vpn.routes.iter().map(|r| r.to_string()).collect();
        assert_eq!(routes, ["10.0.0.0/8", "fd00::/8"]);
        assert!(vpn.device.is_none(), "no device in userspace mode");
        let args = parse(&["--extended", "--vpn-socks", "0.0.0.0:1080", "http://x"]).unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        assert_eq!(vpn.socks, Some("0.0.0.0:1080".parse().unwrap()));
        assert!(vpn.routes.is_empty());
        assert!(
            vpn_config(&parse(&["http://x", "1"]).unwrap())
                .unwrap()
                .is_none()
        );
    }

    /// Decision 0013 §3: `--vpn-offer` is repeatable, makes the client's VPN (offers need
    /// one) and needs no remote, a proxy or a route.
    #[test]
    fn vpn_offer_is_a_vpn_with_offers_and_needs_no_remote() {
        let args = parse(&[
            "--extended",
            "--vpn-offer",
            "192.168.1.0/24:22,443/tcp",
            "--vpn-offer",
            "10.9.0.0/16",
            "http://x",
        ])
        .unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        let offers: Vec<String> = vpn.offers.iter().map(|o| o.to_string()).collect();
        assert_eq!(offers, ["192.168.1.0/24:22,443/tcp", "10.9.0.0/16"]);
        assert_eq!((vpn.socks, vpn.http), (None, None));
        assert_eq!(args.extension_flags(), ["--vpn-offer"]);
        assert_eq!(args.vpn_flags_need_vpn_socks(), Ok(()));
    }

    /// Decision 0019 §8: `--vpn-l3 off|auto|strict` is an extension flag that reaches the VPN;
    /// without it the VPN does not ask for L3, and it needs a VPN to carry.
    #[test]
    fn vpn_l3_is_an_extension_flag_passed_to_the_vpn() {
        use chisel_rs::client::vpn::L3Preference;
        let plain = parse(&["--extended", "--vpn-socks", "1080", "http://x"]).unwrap();
        assert_eq!(vpn_config(&plain).unwrap().unwrap().l3, L3Preference::Off);
        for (value, want) in [
            ("off", L3Preference::Off),
            ("auto", L3Preference::Auto),
            ("strict", L3Preference::Strict),
        ] {
            let args = parse(&[
                "--extended",
                "--vpn-socks",
                "1080",
                "--vpn-l3",
                value,
                "http://x",
            ])
            .unwrap();
            assert_eq!(args.extension_flags(), ["--vpn-socks", "--vpn-l3"]);
            assert_eq!(vpn_config(&args).unwrap().unwrap().l3, want, "{value}");
            assert_eq!(args.vpn_flags_need_vpn_socks(), Ok(()));
        }
        assert!(parse(&["--vpn-l3", "maybe", "http://x"]).is_err());
        let alone = parse(&["--extended", "--vpn-l3", "auto", "http://x", "1"]).unwrap();
        assert_eq!(
            alone.vpn_flags_need_vpn_socks(),
            Err(
                "flag --vpn-l3 requires --vpn-socks, --vpn-http, --vpn-tun-fd or --vpn-offer"
                    .into()
            )
        );
    }

    /// 0013 §16.2: the offer's discovery suffix reads at the command line.
    #[test]
    fn a_vpn_offer_can_ask_for_discovery() {
        let args = parse(&[
            "--extended",
            "--vpn-offer",
            "192.168.1.0/24~mdns=_ipp._tcp",
            "http://x",
        ])
        .unwrap();
        let offers = offers(&args).unwrap();
        assert_eq!(offers[0].to_string(), "192.168.1.0/24~mdns=_ipp._tcp");
    }

    /// An offer that does not parse names its flag.
    #[test]
    fn a_bad_vpn_offer_names_its_flag() {
        let args = parse(&["--vpn-offer", "192.168.1.5/24", "http://x"]).unwrap();
        let err = vpn_config(&args).unwrap_err();
        assert!(
            err.starts_with("invalid value for flag --vpn-offer: "),
            "{err}"
        );
    }

    /// 0013 §16: `--vpn-discover` takes the address of an interface, and needs a VPN to carry
    /// the frames and `--extended`.
    #[test]
    fn vpn_discover_names_an_interface_and_needs_a_vpn() {
        let args = parse(&[
            "--extended",
            "--vpn-socks",
            "1080",
            "--vpn-discover",
            "192.168.1.5",
            "http://x",
        ])
        .unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        assert_eq!(vpn.discover, Some("192.168.1.5".parse().unwrap()));
        assert_eq!(args.extension_flags(), ["--vpn-socks", "--vpn-discover"]);
        assert_eq!(args.vpn_flags_need_vpn_socks(), Ok(()));
        let args = parse(&[
            "--extended",
            "--vpn-discover",
            "192.168.1.5",
            "http://x",
            "1",
        ])
        .unwrap();
        assert_eq!(
            args.vpn_flags_need_vpn_socks(),
            Err("flag --vpn-discover requires --vpn-socks, --vpn-http or --vpn-tun-fd".into())
        );
        let args = parse(&[
            "--extended",
            "--vpn-socks",
            "1080",
            "--vpn-discover",
            "fe80::1",
            "http://x",
        ])
        .unwrap();
        let err = vpn_config(&args).unwrap_err();
        assert!(
            err.starts_with("invalid value for flag --vpn-discover: "),
            "{err}"
        );
    }

    /// crs-javd: `--vpn-helper SOCKET` is a VPN over a TUN the helper opens, as
    /// `--vpn-tun-fd` is over one a launcher opened: an extension flag that needs no remote,
    /// carries routes, discovery and the L3 mode, and stands alone or beside neither the
    /// proxies nor `--vpn-tun-fd`.
    #[test]
    fn vpn_helper_is_a_vpn_over_a_tun_the_helper_opens() {
        const SOCKET: &str = "/run/chisel-tun-helper/helper.sock";
        let args = parse(&["--extended", "--vpn-helper", SOCKET, "http://x"]).unwrap();
        assert_eq!(args.vpn_helper.as_deref(), Some(SOCKET));
        assert_eq!(args.extension_flags(), ["--vpn-helper"]);
        assert_eq!(args.usage_errors(), Ok(()));
        assert!(args.vpn_only());
        assert!(
            vpn_config(&args).unwrap().is_none(),
            "the helper's VPN is made at run time"
        );
        let args = parse(&[
            "--extended",
            "--vpn-helper",
            SOCKET,
            "--vpn-route",
            "10.0.0.0/8",
            "--vpn-discover",
            "192.168.1.5",
            "--vpn-l3",
            "auto",
            "http://x",
        ])
        .unwrap();
        assert_eq!(args.usage_errors(), Ok(()));
        for (other, value, error) in [
            (
                "--vpn-tun-fd",
                "3",
                "flags --vpn-helper and --vpn-tun-fd cannot be used together",
            ),
            (
                "--vpn-socks",
                "1080",
                "flag --vpn-helper cannot be used with --vpn-socks or --vpn-http",
            ),
            (
                "--vpn-http",
                "8118",
                "flag --vpn-helper cannot be used with --vpn-socks or --vpn-http",
            ),
        ] {
            let args = parse(&[
                "--extended",
                "--vpn-helper",
                SOCKET,
                other,
                value,
                "http://x",
            ])
            .unwrap();
            assert_eq!(args.usage_errors(), Err(error.into()), "{other}");
        }
        let args = parse(&["--vpn-helper", SOCKET, "http://x"]).unwrap();
        assert!(args.usage_errors().unwrap_err().contains("--vpn-helper"));
    }

    /// A VPN needs no remotes; without one, a remote is still required (Go).
    #[test]
    fn vpn_socks_needs_no_remote() {
        assert!(parse(&["--extended", "--vpn-socks", "1080", "http://x"]).is_ok());
        assert!(parse(&["--extended", "--vpn-http", "8118", "http://x"]).is_ok());
        assert!(parse(&["http://x"]).is_err());
    }

    /// Decision 0011 §8: mappings are added through `--control`, so a client with it needs no
    /// static remote; without any of the three, a remote is still required (Go).
    #[test]
    fn control_needs_no_remote() {
        assert!(parse(&["--extended", "--control", "c.sock", "http://x"]).is_ok());
        assert!(parse(&["--control", "c.sock", "http://x"]).is_ok()); // --extended is checked later
        assert!(parse(&["http://x"]).is_err());
    }

    /// crs-10g.3: `--vpn-http` is userspace mode with an HTTP proxy, beside or instead of
    /// SOCKS5.
    #[test]
    fn vpn_http_is_userspace_mode_with_an_http_proxy() {
        let args = parse(&["--extended", "--vpn-http", "8118", "http://x"]).unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        assert_eq!(vpn.http, Some("127.0.0.1:8118".parse().unwrap()));
        assert_eq!(vpn.socks, None);
        let args = parse(&[
            "--extended",
            "--vpn-socks",
            "1080",
            "--vpn-http",
            "0.0.0.0:8118",
            "http://x",
        ])
        .unwrap();
        let vpn = vpn_config(&args).unwrap().expect("a VPN");
        assert_eq!(vpn.socks, Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(vpn.http, Some("0.0.0.0:8118".parse().unwrap()));
        let err = vpn_config(&parse(&["--vpn-http", "nowhere", "http://x"]).unwrap()).unwrap_err();
        assert_eq!(
            err,
            "invalid value for flag --vpn-http: \"nowhere\": not a port or an address:port"
        );
    }

    #[test]
    fn bad_vpn_values_name_their_flag() {
        let err = |a: &[&str]| vpn_config(&parse(a).unwrap()).unwrap_err();
        assert_eq!(
            err(&["--vpn-socks", "nowhere", "http://x"]),
            "invalid value for flag --vpn-socks: \"nowhere\": not a port or an address:port"
        );
        assert_eq!(
            err(&[
                "--vpn-socks",
                "1080",
                "--vpn-route",
                "10.0.0.1/8",
                "http://x"
            ]),
            "invalid value for flag --vpn-route: invalid prefix \"10.0.0.1/8\": address has \
             bits set beyond the prefix length"
        );
    }

    /// crs-nuc5: `--require-pq` is an extension flag and reaches the config.
    #[test]
    fn require_pq_is_an_extension_flag_passed_to_the_config() {
        let args = parse(&["--extended", "--require-pq", "http://x", "1"]).unwrap();
        assert_eq!(args.extension_flags(), ["--require-pq"]);
        assert!(args.require_pq);
        let args = parse(&["http://x", "1"]).unwrap();
        assert!(!args.require_pq);
        assert!(args.extension_flags().is_empty());
    }

    /// crs-rdqf.9.5 (0015 §2, 0017 §3.8): `--admin-listen` is an extension flag on a client too,
    /// and refused there with a reason that names the work that will let it, never taken and
    /// ignored.
    #[test]
    fn admin_listen_on_a_client_is_refused_with_its_reason() {
        let args = parse(&["--extended", "--admin-listen", "9443", "http://x", "1"]).unwrap();
        assert_eq!(args.extension_flags(), ["--admin-listen"]);
        let refused = args.admin_listen_needs_an_admin_target().unwrap_err();
        assert!(refused.starts_with("flag --admin-listen "), "{refused}");
        assert!(refused.contains("chisel server"), "{refused}");
        assert!(refused.contains("crs-099z"), "{refused}");
        let args = parse(&["http://x", "1"]).unwrap();
        assert_eq!(args.admin_listen_needs_an_admin_target(), Ok(()));
    }

    /// crs-10g.10: `--quic` is an extension flag (decision 0008, amendment 1: off by default)
    /// and reaches the config.
    #[test]
    fn quic_is_an_extension_flag_passed_to_the_config() {
        let args = parse(&["--extended", "--quic", "http://x", "1"]).unwrap();
        assert_eq!(args.extension_flags(), ["--quic"]);
        assert!(args.quic);
        let args = parse(&["http://x", "1"]).unwrap();
        assert!(!args.quic);
        assert!(args.extension_flags().is_empty());
    }

    /// The VPN flags are extension flags, and routes need the proxy.
    #[test]
    fn vpn_flags_are_extension_flags() {
        let args = parse(&[
            "--vpn-socks",
            "1080",
            "--vpn-http",
            "8118",
            "--vpn-route",
            "10.0.0.0/8",
            "http://x",
        ])
        .unwrap();
        assert_eq!(
            args.extension_flags(),
            ["--vpn-socks", "--vpn-http", "--vpn-route"]
        );
        let args = parse(&["--extended", "--vpn-route", "10.0.0.0/8", "http://x", "1"]).unwrap();
        assert_eq!(
            args.vpn_flags_need_vpn_socks(),
            Err("flag --vpn-route requires --vpn-socks or --vpn-http".to_owned())
        );
        let args = parse(&["--extended", "--vpn-socks", "1080", "http://x"]).unwrap();
        assert_eq!(args.vpn_flags_need_vpn_socks(), Ok(()));
        let args = parse(&[
            "--extended",
            "--vpn-http",
            "8118",
            "--vpn-route",
            "10.0.0.0/8",
            "http://x",
        ])
        .unwrap();
        assert_eq!(args.vpn_flags_need_vpn_socks(), Ok(()));
    }

    #[test]
    fn retry_intervals_parse_like_go_flags() {
        assert_eq!(parse_interval("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_interval("0s"), Ok(Duration::ZERO));
        assert!(
            parse_interval("soon")
                .unwrap_err()
                .starts_with("chisel client: ")
        );
    }
}
