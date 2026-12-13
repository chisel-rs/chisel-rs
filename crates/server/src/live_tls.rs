//! The server's own TLS material (`--tls-cert`, `--tls-key`, `--tls-ca`), reloaded live
//! (crs-3j2z): new handshakes use what the files hold now, sessions already up carry on. A pair
//! or bundle that does not load is logged and the previous one stays.

use std::sync::{Arc, RwLock};

use chisel_core::log::Logger;
use chisel_core::tls::ClientTrust;
use tokio_rustls::TlsAcceptor;

use crate::handle::Trust;
use crate::log::info;
use chisel_core::watch::watch_file;

/// The acceptor for `--tls-cert`/`--tls-key`, swapped whole by [`LiveTls::reload`].
pub struct LiveTls {
    current: RwLock<TlsAcceptor>,
    key: String,
    cert: String,
    trust: Trust,
    require_pq: bool,
    log: Logger,
}

impl LiveTls {
    /// Read the files; `Err` is the fatal start-up message.
    pub fn load(
        key: &str,
        cert: &str,
        trust: Trust,
        require_pq: bool,
        log: &Logger,
    ) -> Result<LiveTls, String> {
        let live = LiveTls {
            current: RwLock::new(acceptor(key, cert, &trust, require_pq)?),
            key: key.to_owned(),
            cert: cert.to_owned(),
            trust,
            require_pq,
            log: log.clone(),
        };
        if let Trust::Ca(ca) = &live.trust {
            info!(log, "Loaded CA path: {ca}");
        }
        Ok(live)
    }

    /// The acceptor for the next handshake.
    pub fn acceptor(&self) -> TlsAcceptor {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Re-read the files. On error the previous acceptor stays.
    pub fn reload(&self) -> Result<(), String> {
        let next = acceptor(&self.key, &self.cert, &self.trust, self.require_pq)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = next;
        Ok(())
    }

    /// Reload whenever the certificate, the key or the CA changes, until the task is
    /// dropped. The files of a new pair rarely change at the same instant: the reload that
    /// sees the first alone fails (the key does not match) and the next one succeeds.
    pub fn watch(self: Arc<Self>) -> impl Future<Output = ()> + Send + 'static {
        let watching = |path: String| {
            let live = self.clone();
            watch_file(path.clone(), move || match live.reload() {
                Ok(()) => info!(live.log, "TLS material reloaded after a change to {path}"),
                Err(e) => info!(live.log, "Failed to reload the TLS material: {e}"),
            })
        };
        let (cert, key) = (watching(self.cert.clone()), watching(self.key.clone()));
        let ca = match &self.trust {
            Trust::Ca(ca) => Some(watching(ca.clone())),
            _ => None,
        };
        async move {
            tokio::join!(cert, key, async {
                match ca {
                    Some(ca) => ca.await,
                    None => std::future::pending().await,
                }
            });
        }
    }
}

fn acceptor(key: &str, cert: &str, trust: &Trust, require_pq: bool) -> Result<TlsAcceptor, String> {
    let trust = match trust {
        Trust::Ca(ca) => ClientTrust::Ca(ca),
        Trust::System => ClientTrust::system(),
        Trust::Pins(identities) => {
            let identities = identities.clone();
            ClientTrust::Pins(Arc::new(move |cert| identities.pinned(cert)))
        }
        Trust::None => ClientTrust::None,
    };
    chisel_core::tls::server_config_trust(key, cert, trust, require_pq).map(TlsAcceptor::from)
}
