//! The control plane's API over HTTPS, for `chisel control` (decision 0023 §4, crs-jnep.25):
//! JSON requests through [`chisel_tunnel::https`], on the TLS client `wss://` uses, always
//! verifying the service's certificate (the system's roots, or `--tls-ca`).

use std::sync::Arc;
use std::time::Duration;

use chisel_core::control::Origin;
use chisel_core::log::{LogSink, Logger};
use chisel_tunnel::https;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;

use crate::tls::{TlsOptions, client_config};

/// The largest answer read from the service.
pub const MAX_RESPONSE: usize = 64 * 1024;

/// How long one request may take, connecting included.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// An answer: its status and its JSON body (`null` when empty).
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
}

impl Reply {
    /// The service's refusal code, from `{"error":{"code","text"}}`.
    pub fn error_code(&self) -> Option<&str> {
        self.body["error"]["code"].as_str()
    }

    /// The service's refusal, for the operator: its text, else its status.
    pub fn error(&self) -> String {
        match self.body["error"]["text"].as_str() {
            Some(text) => format!("{text} ({})", self.error_code().unwrap_or("error")),
            None => format!("status {}", self.status),
        }
    }
}

/// The API of the control plane at one origin.
pub struct Api<'a> {
    origin: &'a Origin,
    config: Arc<ClientConfig>,
}

impl<'a> Api<'a> {
    /// Checks the service's certificate against `tls_ca`, or the system's roots.
    pub fn new(origin: &'a Origin, tls_ca: Option<&str>) -> Result<Api<'a>, String> {
        let quiet = Logger::new("control", false, Some(LogSink::new(|_| {})));
        let options = TlsOptions {
            ca: tls_ca,
            ..TlsOptions::default()
        };
        Ok(Api {
            origin,
            config: client_config(options, &quiet)?,
        })
    }

    /// `GET path`.
    pub async fn get(&self, path: &str, bearer: Option<&str>) -> Result<Reply, String> {
        self.call("GET", path, bearer, None).await
    }

    /// `POST path` with a JSON body.
    pub async fn post(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: &Value,
    ) -> Result<Reply, String> {
        self.call("POST", path, bearer, Some(body)).await
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Reply, String> {
        let origin = self.origin;
        let authorization = bearer.map(|token| format!("Bearer {token}"));
        let headers: Vec<(&str, &str)> = authorization
            .iter()
            .map(|value| ("Authorization", value.as_str()))
            .collect();
        let text = body.map(Value::to_string).unwrap_or_default();
        let request = https::Request {
            method,
            host: origin.authority(),
            path,
            headers: &headers,
            body: text.as_bytes(),
            content_type: body.map(|_| "application/json"),
        };
        let name =
            ServerName::try_from(origin.host().to_owned()).map_err(|e| format!("{origin}: {e}"))?;
        let exchange = async {
            let tcp = TcpStream::connect(origin.dial()).await?;
            https::request(
                tcp,
                name,
                Arc::clone(&self.config),
                &request,
                MAX_RESPONSE,
                TIMEOUT,
            )
            .await
        };
        let response = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| format!("{origin}: no answer within {TIMEOUT:?}"))?
            .map_err(|e| format!("{origin}: {e}"))?;
        let body = if response.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&response.body).map_err(|_| {
                format!(
                    "{origin} answered status {} with something that is not JSON",
                    response.status
                )
            })?
        };
        Ok(Reply {
            status: response.status,
            body,
        })
    }
}
