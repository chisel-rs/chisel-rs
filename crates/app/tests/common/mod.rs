//! What the app's integration tests share.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chisel_app::app::{Access, App};
use chisel_app::engine::{Engine, EngineOptions};
use serde_json::{Value, json};

/// A fingerprint no test server has.
pub const FP: &str = "6Cs6lU7uGNeSAnIcBMsVJrL5IkoL3FzE5fWFUSqT6vE=";

/// A loopback port nothing listens on just now.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An engine that samples its counters every 50 ms, so a test sees them soon.
pub fn engine() -> Engine {
    Engine::new(EngineOptions {
        sample_every: Duration::from_millis(50),
        ..EngineOptions::default()
    })
}

/// A TCP mapping from loopback `local` to loopback `target`, as the control API writes it.
pub fn mapping(local: u16, target: u16) -> Value {
    json!({
        "local_host": "127.0.0.1", "local_port": local.to_string(), "local_proto": "tcp",
        "remote_host": "127.0.0.1", "remote_port": target.to_string(), "remote_proto": "tcp",
        "socks": false, "udpsocks": false, "reverse": false, "stdio": false
    })
}

/// The profile `office` of `server` (pinned to `fingerprint`), signing in as alice, with a
/// secret header, mapping `local` to `target`, as the control API writes it.
pub fn profile(server: &str, fingerprint: &str, local: u16, target: u16) -> Value {
    json!({
        "id": "office", "name": "Office", "server": server, "fingerprint": fingerprint,
        "user": "alice", "proxy": "", "proxy_user": null,
        "headers": [{ "name": "X-Token", "value": null, "secret": true }],
        "tls": { "skip_verify": false, "ca": "", "cert": "", "key": "", "server_name": "" },
        "remotes": [mapping(local, target)], "keepalive": null, "extended": false,
        "require_pq": false, "identity": false, "auto_connect": false, "engine_host": "in-process"
    })
}

/// A directory of its own under the system's temporary directory, removed when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("chisel-app-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The profile file's place in it.
    pub fn file(&self) -> PathBuf {
        self.0.join("profiles.json")
    }

    /// Every file's bytes in it, as text: what a scan for a secret reads.
    pub fn all_text(&self) -> String {
        let mut text = String::new();
        for entry in std::fs::read_dir(&self.0).unwrap() {
            let path = entry.unwrap().path();
            text.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
        }
        text
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The response to `request` (an object without `v` and `id`, which are added), as JSON, from
/// a caller with `access`.
pub async fn call_as(app: &App, mut request: Value, access: Access) -> Value {
    request["v"] = json!(1);
    request["id"] = json!(9);
    let response = app
        .handle_json_as(request.to_string().as_bytes(), access)
        .await;
    let response = serde_json::to_value(&response).unwrap();
    assert_eq!(response["id"], 9, "{response}");
    response
}

/// [`call_as`] with full access.
pub async fn call(app: &App, request: Value) -> Value {
    call_as(app, request, Access::Full).await
}

/// A response's answer; fails the test on a refusal.
pub fn ok(response: &Value) -> &Value {
    response
        .get("ok")
        .unwrap_or_else(|| panic!("refused: {response}"))
}

/// A refusal's code; fails the test on an answer.
pub fn refused(response: &Value) -> &str {
    response["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("not refused: {response}"))
}
