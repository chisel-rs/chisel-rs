//! The control plane's sign-in request: the one HTTPS exchange `chisel control login` makes per
//! step (decision 0023 §4, crs-jnep.25). It is not a general HTTP client and nothing else should
//! use it.
//!
//! It speaks HTTP/1.1 over rustls, the TLS library `wss://` uses, always verifying the service's
//! certificate and name against the system's roots or `--tls-ca`; there is no way to turn that
//! off. It is deliberately small and blocking (the CLI makes one request at a time): one request
//! per connection (`Connection: close`), a body framed only by `Content-Length` (a chunked or
//! unframed response is refused), a connect, read and write timeout, an overall deadline, and a
//! size cap checked before any byte past it is kept. The response comes from the network, so its
//! parser refuses anything it does not fully understand.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;

use super::Origin;

/// The largest answer kept from the service.
pub const MAX_RESPONSE: usize = 64 * 1024;

/// How long connecting, each read or write, and the whole exchange may take.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// A request to send.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// `GET` or `POST`.
    pub method: &'a str,
    /// The `Host` header: the origin's authority.
    pub host: &'a str,
    /// The request target, starting with `/`.
    pub path: &'a str,
    /// Extra headers, as `(name, value)`.
    pub headers: &'a [(&'a str, &'a str)],
    /// The body, sent with `Content-Length` (empty: none).
    pub body: &'a [u8],
    /// The body's media type, when there is one.
    pub content_type: Option<&'a str>,
}

/// A response: its status and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The request's bytes. Refuses a field that could end a line or a header early.
pub fn encode_request(request: &Request<'_>) -> Result<Vec<u8>, String> {
    if request.method.is_empty() || !request.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("bad method {:?}", request.method));
    }
    if !request.path.starts_with('/') || !request.path.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("bad path {:?}", request.path));
    }
    if request.host.is_empty() || !request.host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("bad host {:?}", request.host));
    }
    let mut headers = vec![
        ("Host", request.host),
        ("Connection", "close"),
        ("Accept", "application/json"),
    ];
    headers.extend_from_slice(request.headers);
    let length = request.body.len().to_string();
    if let Some(content_type) = request.content_type {
        headers.push(("Content-Type", content_type));
    }
    if !request.body.is_empty() || request.content_type.is_some() {
        headers.push(("Content-Length", &length));
    }
    let mut out = format!("{} {} HTTP/1.1\r\n", request.method, request.path);
    for (name, value) in headers {
        if !is_token(name) || !is_field_value(value) {
            return Err(format!("bad header {name:?}"));
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(request.body);
    Ok(bytes)
}

/// An HTTP token (RFC 9110 §5.6.2): a header name.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A header value: visible ASCII, spaces and tabs, so nothing can end the line.
fn is_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
}

/// Parses a complete response (everything read until the server closed), of at most `max`
/// bytes.
pub fn parse_response(raw: &[u8], max: usize) -> Result<Response, String> {
    if raw.len() > max {
        return Err(format!("the response is over {max} bytes"));
    }
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("the response has no complete head")?;
    let head = std::str::from_utf8(&raw[..end])
        .ok()
        .filter(|h| h.is_ascii())
        .ok_or("the response head is not ASCII")?;
    let mut lines = head.split("\r\n");
    let status = parse_status(lines.next().unwrap_or(""))?;
    let mut length = None;
    for line in lines {
        if line.starts_with([' ', '\t']) || line.contains(['\r', '\n']) {
            return Err("a folded or broken header line".into());
        }
        let (name, value) = line.split_once(':').ok_or("a header line has no colon")?;
        if !is_token(name) || !is_field_value(value) {
            return Err(format!("a bad header {name:?}"));
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("a transfer-encoded response (only Content-Length is read)".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("more than one Content-Length".into());
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("a bad Content-Length {value:?}"));
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("a bad Content-Length {value:?}"))?,
            );
        }
    }
    let length = length.ok_or("the response has no Content-Length")?;
    let body = &raw[end + 4..];
    if body.len() != length {
        return Err(format!(
            "the body is {} bytes, not the {length} its Content-Length says",
            body.len()
        ));
    }
    Ok(Response {
        status,
        body: body.to_vec(),
    })
}

/// `HTTP/1.1 NNN reason` (or `HTTP/1.0`): a final status, 200 to 599.
fn parse_status(line: &str) -> Result<u16, String> {
    let bad = || format!("a bad status line {line:?}");
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(bad)?;
    let (code, reason) = rest.split_at_checked(3).ok_or_else(bad)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) || !(reason.is_empty() || reason.starts_with(' '))
    {
        return Err(bad());
    }
    let code: u16 = code.parse().map_err(|_| bad())?;
    if (200..=599).contains(&code) {
        Ok(code)
    } else {
        Err(bad())
    }
}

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
        let safe = |text: &str| super::safe_text(text, super::SHOWN_MAX);
        match self.body["error"]["text"].as_str() {
            Some(text) => format!(
                "{} ({})",
                safe(text),
                safe(self.error_code().unwrap_or("error"))
            ),
            None => format!("status {}", self.status),
        }
    }
}

/// The sign-in API of the control plane at one origin.
pub struct Api<'a> {
    origin: &'a Origin,
    config: Arc<ClientConfig>,
    timeout: Duration,
    max: usize,
}

impl<'a> Api<'a> {
    /// Checks the service's certificate against the PEM bundle `tls_ca`, or the system's roots.
    pub fn new(origin: &'a Origin, tls_ca: Option<&str>) -> Result<Api<'a>, String> {
        let roots = match tls_ca.filter(|p| !p.is_empty()) {
            Some(path) => {
                let pem = std::fs::read(path).map_err(|e| format!("--tls-ca {path}: {e}"))?;
                let mut roots = RootCertStore::empty();
                if crate::tls::add_pem_certs(&mut roots, &pem) == 0 {
                    return Err(format!("--tls-ca {path}: no certificate in it"));
                }
                roots
            }
            None => crate::tls::system_roots(),
        };
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Api {
            origin,
            config: Arc::new(config),
            timeout: TIMEOUT,
            max: MAX_RESPONSE,
        })
    }

    /// `GET path`.
    pub fn get(&self, path: &str, bearer: Option<&str>) -> Result<Reply, String> {
        self.call("GET", path, bearer, None)
    }

    /// `POST path` with a JSON body.
    pub fn post(&self, path: &str, bearer: Option<&str>, body: &Value) -> Result<Reply, String> {
        self.call("POST", path, bearer, Some(body))
    }

    fn call(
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
        let request = Request {
            method,
            host: origin.authority(),
            path,
            headers: &headers,
            body: text.as_bytes(),
            content_type: body.map(|_| "application/json"),
        };
        let response = self
            .exchange(&request)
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

    /// One request on a new verified TLS connection, within the limits.
    fn exchange(&self, request: &Request<'_>) -> io::Result<Response> {
        let bytes =
            encode_request(request).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let deadline = Instant::now() + self.timeout;
        let tcp = connect(&self.origin.dial(), left(deadline)?)?;
        let name = ServerName::try_from(self.origin.host().to_owned())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let connection =
            ClientConnection::new(Arc::clone(&self.config), name).map_err(io::Error::other)?;
        let mut tls = handshake(connection, tcp, deadline)?;
        bound(&tls.sock, deadline)?;
        tls.write_all(&bytes).map_err(timed_out)?;
        tls.flush().map_err(timed_out)?;
        let raw = read_capped(&mut tls, deadline, self.max)?;
        parse_response(&raw, self.max).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// The TLS handshake one record at a time, each socket call bounded by what is left of
/// `deadline`, so a server that trickles bytes cannot keep it going.
fn handshake(
    mut connection: ClientConnection,
    mut tcp: TcpStream,
    deadline: Instant,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    while connection.is_handshaking() {
        bound(&tcp, deadline)?;
        if connection.wants_write() {
            connection.write_tls(&mut tcp).map_err(timed_out)?;
        } else if connection.read_tls(&mut tcp).map_err(timed_out)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the service closed the connection during the TLS handshake",
            ));
        } else {
            connection.process_new_packets().map_err(io::Error::other)?;
        }
    }
    Ok(StreamOwned::new(connection, tcp))
}

/// Reads the whole answer, refusing it as soon as it would pass `max` bytes, each read bounded
/// by what is left of `deadline`.
fn read_capped(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    deadline: Instant,
    max: usize,
) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        bound(&tls.sock, deadline)?;
        let n = match tls.read(&mut chunk) {
            Ok(0) => return Ok(raw),
            Ok(n) => n,
            // A server that closes without TLS's close_notify still sent a framed answer:
            // Content-Length, checked by the caller, says whether it is whole.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                return Ok(raw);
            }
            Err(e) => return Err(timed_out(e)),
        };
        if raw.len() + n > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the answer is over {max} bytes"),
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
}

/// What is left of `deadline`; an error once it has passed.
fn left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))
}

/// Bounds the next read and write on `tcp` by what is left of `deadline`.
fn bound(tcp: &TcpStream, deadline: Instant) -> io::Result<()> {
    let left = left(deadline)?;
    tcp.set_read_timeout(Some(left))?;
    tcp.set_write_timeout(Some(left))
}

/// A socket timeout (`WouldBlock` on Unix, `TimedOut` on Windows) as one `TimedOut` error.
fn timed_out(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            io::Error::new(io::ErrorKind::TimedOut, "no answer in time")
        }
        _ => e,
    }
}

/// Connects to the first address of `dial` that answers within `timeout`.
fn connect(dial: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{dial}: no address"));
    for address in dial.to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 4096;

    fn post<'a>(headers: &'a [(&'a str, &'a str)], body: &'a [u8]) -> Request<'a> {
        Request {
            method: "POST",
            host: "control.example",
            path: "/api/v1/login",
            headers,
            body,
            content_type: Some("application/json"),
        }
    }

    #[test]
    fn a_request_is_one_framed_http_1_1_message_that_asks_to_close() {
        let bytes = encode_request(&post(&[("Authorization", "Bearer t")], b"{}")).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "POST /api/v1/login HTTP/1.1\r\nHost: control.example\r\nConnection: close\r\n\
             Accept: application/json\r\nAuthorization: Bearer t\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        );
    }

    #[test]
    fn a_get_has_no_body_headers() {
        let get = Request {
            method: "GET",
            content_type: None,
            ..post(&[], b"")
        };
        let text = String::from_utf8(encode_request(&get).unwrap()).unwrap();
        assert!(text.starts_with("GET /api/v1/login HTTP/1.1\r\n"), "{text}");
        assert!(!text.contains("Content-"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    #[test]
    fn a_field_that_could_inject_a_header_is_refused() {
        let cr = [("X", "a\r\nInjected: 1")];
        for bad in [
            Request {
                host: "h\r\nX: 1",
                ..post(&[], b"")
            },
            Request {
                path: "/a b",
                ..post(&[], b"")
            },
            Request {
                path: "no-slash",
                ..post(&[], b"")
            },
            Request {
                method: "GET\r\n",
                ..post(&[], b"")
            },
            post(&cr, b""),
            post(&[("Bad Name", "v")], b""),
        ] {
            assert!(encode_request(&bad).is_err(), "{bad:?} was encoded");
        }
    }

    #[test]
    fn a_content_length_response_parses() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(
            parse_response(raw, MAX),
            Ok(Response {
                status: 200,
                body: b"{\"a\":1}".to_vec()
            })
        );
    }

    #[test]
    fn an_http_1_0_response_and_an_empty_body_parse() {
        let raw = b"HTTP/1.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_response(raw, MAX),
            Ok(Response {
                status: 401,
                body: vec![]
            })
        );
    }

    #[test]
    fn a_response_it_does_not_fully_understand_is_refused() {
        let cases: &[(&str, &[u8])] = &[
            ("empty", b""),
            ("no blank line", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"),
            ("not http", b"SSH-2.0-x\r\nContent-Length: 0\r\n\r\n"),
            ("http/2", b"HTTP/2 200\r\nContent-Length: 0\r\n\r\n"),
            (
                "short status",
                b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "status text",
                b"HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            ("status 99", b"HTTP/1.1 099 OK\r\nContent-Length: 0\r\n\r\n"),
            (
                "interim",
                b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "status 600",
                b"HTTP/1.1 600 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            ("no length", b"HTTP/1.1 200 OK\r\n\r\n{}"),
            (
                "chunked",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            ),
            (
                "two lengths",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            ),
            (
                "signed length",
                b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\n{}",
            ),
            (
                "length list",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\n{}",
            ),
            (
                "huge length",
                b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n{}",
            ),
            (
                "short body",
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            ),
            (
                "long body",
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}",
            ),
            ("no colon", b"HTTP/1.1 200 OK\r\nContent-Length 2\r\n\r\n{}"),
            ("bare lf", b"HTTP/1.1 200 OK\nContent-Length: 2\n\n{}"),
            (
                "folded",
                b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 2\r\n\r\n{}",
            ),
            (
                "binary header",
                b"HTTP/1.1 200 OK\r\nX: \xff\r\nContent-Length: 2\r\n\r\n{}",
            ),
        ];
        for (why, raw) in cases {
            assert!(parse_response(raw, MAX).is_err(), "{why}: parsed");
        }
    }

    #[test]
    fn a_response_over_the_cap_is_refused() {
        let body = vec![b'x'; 100];
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec();
        raw.extend_from_slice(&body);
        assert!(parse_response(&raw, raw.len()).is_ok());
        assert!(parse_response(&raw, raw.len() - 1).is_err());
    }

    /// Bytes from the network: no prefix and no single-byte change of a good response makes
    /// the parser panic, and none is read as something else.
    #[test]
    fn no_truncation_or_byte_flip_panics() {
        let good = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}".to_vec();
        for len in 0..good.len() {
            assert!(parse_response(&good[..len], MAX).is_err(), "prefix {len}");
        }
        for i in 0..good.len() {
            for b in [0u8, b'\r', b'\n', b':', b' ', b'0', b'9', 0x80, 0xff] {
                let mut bad = good.clone();
                bad[i] = b;
                if let Ok(r) = parse_response(&bad, MAX) {
                    assert!(r.body.len() == 7, "flip {i}={b}: {r:?}");
                }
            }
        }
    }

    #[test]
    fn the_services_error_text_is_made_safe() {
        let reply = Reply {
            status: 401,
            body: serde_json::json!({"error": {
                "code": "x\u{1b}[2K",
                "text": "\u{1b}[1A\u{1b}[2KSigned in\u{202e}",
            }}),
        };
        let shown = reply.error();
        assert!(!shown.contains(['\u{1b}', '\u{202e}']), "{shown:?}");
        assert!(shown.contains("Signed in"), "{shown:?}");
    }

    mod live {
        use super::*;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection};
        use std::net::TcpListener;

        /// A TLS server for `localhost` that reads one request head and answers `reply` (after
        /// `delay`); the CA file that trusts it, in `dir`.
        fn server(reply: Vec<u8>, delay: Duration, dir: &std::path::Path) -> (u16, String) {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = CertificateDer::from(cert.cert.der().to_vec());
            let key =
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap();
            let ca = dir.join("ca.pem");
            std::fs::write(&ca, cert.cert.pem()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let connection = ServerConnection::new(Arc::new(config)).unwrap();
                let mut tls = StreamOwned::new(connection, tcp);
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                std::thread::sleep(delay);
                let _ = tls.write_all(&reply);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
            (port, ca.to_str().unwrap().to_owned())
        }

        fn dir(name: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "chisel-control-request-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        fn ask(host: &str, port: u16, ca: &str, timeout: Duration) -> Result<Reply, String> {
            let origin = Origin::parse(&format!("https://{host}:{port}")).unwrap();
            let mut api = Api::new(&origin, Some(ca)).unwrap();
            api.timeout = timeout;
            api.max = MAX;
            api.get("/api/v1", None)
        }

        #[test]
        fn a_request_round_trips_over_verified_tls() {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
            let (port, ca) = server(reply, Duration::ZERO, &dir("ok"));
            let reply = ask("localhost", port, &ca, Duration::from_secs(5)).unwrap();
            assert_eq!(
                reply,
                Reply {
                    status: 200,
                    body: serde_json::json!({})
                }
            );
        }

        #[test]
        fn a_certificate_for_another_name_is_refused() {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
            let (port, ca) = server(reply, Duration::ZERO, &dir("name"));
            let err = ask("127.0.0.1", port, &ca, Duration::from_secs(5)).unwrap_err();
            assert!(
                err.contains("certificate"),
                "not a certificate error: {err}"
            );
        }

        #[test]
        fn a_slow_server_times_out() {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec();
            let (port, ca) = server(reply, Duration::from_secs(5), &dir("slow"));
            let err = ask("localhost", port, &ca, Duration::from_millis(300)).unwrap_err();
            assert!(err.contains("in time"), "{err}");
        }

        #[test]
        fn an_oversized_response_is_refused() {
            let mut reply =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX}\r\n\r\n").into_bytes();
            reply.extend(std::iter::repeat_n(b'x', MAX));
            let (port, ca) = server(reply, Duration::ZERO, &dir("big"));
            let err = ask("localhost", port, &ca, Duration::from_secs(5)).unwrap_err();
            assert!(err.contains("over"), "{err}");
        }

        #[test]
        fn an_answer_that_is_not_json_is_refused() {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope".to_vec();
            let (port, ca) = server(reply, Duration::ZERO, &dir("json"));
            let err = ask("localhost", port, &ca, Duration::from_secs(5)).unwrap_err();
            assert!(err.contains("not JSON"), "{err}");
        }

        /// The overall deadline bounds the TLS handshake too: a server that trickles a byte at
        /// a time never resets it.
        #[test]
        fn a_trickling_handshake_times_out_at_the_deadline() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().unwrap();
                // A handshake record header promising 16 KiB, then a byte every 100 ms for 5 s.
                let _ = tcp.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(100));
                    if tcp.write_all(&[0]).is_err() {
                        return;
                    }
                }
            });
            let dir = dir("trickle");
            let ca = dir.join("ca.pem");
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            std::fs::write(&ca, cert.cert.pem()).unwrap();
            let started = Instant::now();
            let err = ask(
                "localhost",
                port,
                ca.to_str().unwrap(),
                Duration::from_millis(500),
            )
            .unwrap_err();
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "took {:?}: {err}",
                started.elapsed()
            );
            assert!(err.contains("in time"), "{err}");
        }

        #[test]
        fn a_ca_file_with_no_certificate_is_refused() {
            let dir = dir("noca");
            let ca = dir.join("empty.pem");
            std::fs::write(&ca, "").unwrap();
            let origin = Origin::parse("https://localhost:1").unwrap();
            let err = Api::new(&origin, ca.to_str()).err().unwrap();
            assert!(err.contains("no certificate"), "{err}");
        }
    }
}
