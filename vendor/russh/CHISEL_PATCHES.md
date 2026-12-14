# Chisel patches to russh

Base: russh **0.65.4** (crates.io, unmodified), minus `examples/` and `benches/`
(and their `[[example]]`/`[[bench]]` entries in `Cargo.toml`). This is the single
russh used by every chisel-rs crate (the workspace's crates).
It is published on crates.io as `chisel-rs-russh` (its lib is still `russh`), see
`docs/publishing.md`; the manifest changes for that are package metadata only, plus an
empty `[workspace]` table so cargo never looks for a workspace above it (crs-4vzw).
`chisel-rs-russh` 0.65.4 carried patches 1 to 12; 0.65.5 (chisel-rs 0.2.0) adds 13 to 16.
0.65.6 (chisel-rs 0.4.0) adds 17.
0.65.7 (chisel-rs 0.5.0) adds 18.
The fork's version is no longer russh's: its patch number goes up with each republish.
The base and the patches it carries are named in its `description`, kept up to date as patches
are added.
From the rebase onto russh 0.66.0, the fork is versioned `<upstream>-chisel.<n>` (for example
`0.66.0-chisel.1`), pinned exactly; see crs-uwd8.

Every chisel change is listed below with the test that drives it, so each can be
upstreamed on its own. Patched sites are marked `CHISEL PATCH` in the source.

## Patches

### 1. Banner `SSH-chisel-v3-` (`src/ssh_read.rs`)
chisel's Go server/client send `SSH-chisel-v3-server` / `SSH-chisel-v3-client`; stock russh
only accepts `SSH-2.0-` / `SSH-1.99-` and fails the handshake. Both prefixes of
the chisel dialect are accepted. Test: `ssh_read::tests::test_ssh_id_chisel_v3`.

### 2. Server hook for unknown channel types, keeping the extra data
(`src/parsing.rs`, `src/server/encrypted.rs`, `src/server/mod.rs`, `src/client/encrypted.rs`)
chisel opens channel type `chisel` whose extra data is the raw remote string.
Stock russh drops the data and answers `SSH_OPEN_UNKNOWN_CHANNEL_TYPE`.
- `ChannelType::Unknown { typ, data }` keeps the raw bytes after the channel-open header.
- New `server::Handler::channel_open_unknown(channel, typ, data, reply, session)`;
  default rejects with `UnknownChannelType` (stock behaviour).

Tests: conformance `go-rust` / `rust-rust` combos (every forward test: stock Go chisel client -> russh server -> echo), e.g. `TestReverse` for the server-opened channels.

### 3. Server hook for unknown global requests with a reply payload
(`src/server/encrypted.rs`, `src/server/session.rs`, `src/server/mod.rs`)
Stock russh answers any unknown global request with a bare `REQUEST_FAILURE`.
chisel's `config` handshake needs success/failure *with a payload* (the failure
payload is the error text, `server_handler.go:105`), and `ping` must be answered
with `pong` (`tunnel_out_ssh.go:21`).
- New `server::GlobalRequestReply::{Success(Vec<u8>), Failure(Vec<u8>)}`.
- New `server::Handler::global_request_unknown(name, data, session)`; default is an
  empty `Failure` (stock behaviour). `data` is the raw request payload.
- New `Session::request_success_with(&[u8])` / `request_failure_with(&[u8])`.

Tests: `crates/server/src/handshake.rs` `reverse_needs_the_flag` (the failure payload) and conformance `TestServerSendsKeepalivePings` (`go-rust`, stock Go client; `ping` -> `pong`).

### 4. Server-initiated custom channels (`server::Handle::channel_open_custom`)
(`src/server/session.rs`)
chisel reverse tunnels (`R:` remotes) have the *server* open `chisel` channels to the
client, with the destination as extra data (`tunnel_in_proxy.go:174`). Stock russh only
opens session/x11/forwarded-tcpip/... channels from the server.
- New `server::Handle::channel_open_custom(kind, extra) -> Channel<Msg>` and
  `server::Session::channel_open_custom(kind, extra) -> ChannelId`.

Test: conformance `TestReverse` (`go-rust`, `rust-rust`; stock Go client) and `crates/server/src/session.rs` (`channel_open_custom`).

### 5. Client global request with a reply payload (`client::Handle::global_request`)
(`src/client/mod.rs`, `src/client/encrypted.rs`, `src/client/session.rs`, `src/session.rs`, `src/lib_inner.rs`)
chisel's `config` handshake is a global request with a raw JSON payload; the Go server
replies success, or failure *with the error text as payload* (`server_handler.go:105`).
Stock `send_global_request` loses the failure payload, and the client's
`REQUEST_FAILURE` handler even rejects it as trailing bytes (`ensure_end`).
- New `GlobalRequestReply::{Success(Vec<u8>), Failure(Vec<u8>)}` at the crate root
  (the server hook of patch 3 re-exports it as `server::GlobalRequestReply`).
- New `client::Handle::global_request(name, data) -> GlobalRequestReply`.
- A custom request's `REQUEST_FAILURE` keeps its payload; every other request still
  rejects trailing bytes. `send_global_request` keeps its API (failure -> `RequestDenied`).

### 6. Client custom channel open with extra data (`client::Handle::channel_open_custom`)
(`src/client/mod.rs`, `src/client/session.rs`)
chisel opens channel type `chisel` with the remote string as extra data.
- New `client::Handle::channel_open_custom(kind, extra) -> Channel<Msg>` and
  `client::Session::channel_open_custom(kind, extra) -> ChannelId`.

### 7. Client hook for server-opened channels of unknown type, with extra data
(`src/client/encrypted.rs`, `src/client/mod.rs`)
Reverse tunnels: the Go server opens `chisel` channels to the client. Stock
`server_channel_open_unknown` does not expose the extra data.
- New `client::Handler::server_channel_open_custom(channel, typ, data, reply, session)`.
  Its default keeps the stock flow (`should_accept_unknown_server_channel` ->
  `server_channel_open_unknown`, else reject `UnknownChannelType`).

Tests for 5-7: `crates/cli/tests/go_server.rs`
`rust_client_roundtrips_through_go_server` (patches 1, 5, 6; stock Go server),
`rust_client_reads_config_error_text_from_go_server` (5),
`rust_client_serves_server_opened_chisel_channels` (7; Go server `--reverse`).

### 8. Server global request with a reply payload (`server::Handle::global_request`)
(`src/server/session.rs`, `src/server/encrypted.rs`)
chisel's keepalive: the Go server (and client) send a `ping` global request every
`--keepalive` and expect `pong` (`share/tunnel/tunnel.go` `keepAlivePing`). Stock russh
servers can only send `keepalive@openssh.com`, which a Go peer ignores (no reply, so the
ping never completes). Mirror of patch 5 for the server side.
- New `server::Handle::global_request(name, data) -> GlobalRequestReply` and
  `server::Session::send_global_request`; the peer's success/failure payload is kept
  (a custom request's `REQUEST_FAILURE` may carry trailing bytes).

Test: conformance `TestServerSendsKeepalivePings` / `TestServerClosesSessionOnPingTimeout`
(stock Go client, `go-rust` and `rust-rust`).

### 9. Client keeps the description of a refused channel open (`src/client/encrypted.rs`)
`client::Handle::channel_open_custom` failed with a bare `ChannelOpenFailure` reason code,
dropping the description. chisel's Go server puts the dial error there
(`tunnel_out_ssh.go:70`, e.g. `dial tcp 10.0.0.1:81: i/o timeout`) and Go clients log it.
The error is now `ChannelOpenFailure::Other { code, reason: description }`, the code
being the wire code.

Test: conformance `TestDialTimeoutRejectsUnreachableTarget` (`rust-go`, `rust-rust`).

### 10. Client reports why the session ended even when the shutdown fails (`src/client/mod.rs`)
`Session::run` shut the write half down with `?` before telling `Handler::disconnected` how
the session ended, so after a connection reset (where the shutdown fails too) the handler
never heard the real error. The shutdown error is now only returned for a clean end; an
error end reaches `disconnected(DisconnectReason::Error(..))` first. Go logs
`Connection error: <cause>` for these.

Test: conformance `TestClientLogsConnectionErrorOnReset` (`rust-go`, `rust-rust`).

### 11. One packet per write (`src/sshbuffer.rs`)
russh queues many packets and wrote them with one `write_all`; chisel's websocket turns each write into a
message, so messages straddled packets. `PacketWriter` records packet ends and `flush_into` writes
one packet per `write_all`, as Go's transport does. Test: `sshbuffer::flush_into_writes_one_packet_per_write`.

### 12. Flush the SSH id (`src/server/mod.rs`, `src/client/mod.rs`)
The id line was written with `write_all` and no flush, which a buffering transport (chisel's websocket)
holds back. Flushing it lets the transport stop flushing every write. Test: the conformance handshake
combos (`go-rust`, `rust-go`, `rust-rust`) and `ws::tests::write_does_not_flush`.

### 13. Client hook for unknown global requests with a reply payload
(`src/client/mod.rs`, `src/client/encrypted.rs`)
The chisel server's keepalive sends a `ping` global request to the client and Go's peer answers
success with payload `pong` (`share/tunnel/tunnel_out_ssh.go:18-27`). Stock russh clients answer
any global request other than `keepalive*` and `hostkeys-00@openssh.com` with a bare
`REQUEST_FAILURE` and give the handler no say. Mirror of patch 3 for the client side.
- New `client::Handler::global_request_unknown(name, data, session) -> GlobalRequestReply`;
  `data` is the raw request payload. The reply is sent if the server asked for one, payload
  included. The default logs the request and answers an empty `Failure` (stock behaviour).

Tests: `tests::channels::test_client_answers_unknown_global_request` and
`test_client_refuses_unknown_global_request_by_default` (loopback russh server, using patch 8),
and conformance `TestClientAnswersServerPingWithPong` (`rust-go`, `rust-rust`; a Go fake server
pings the client).

### 14. Server host key signer hook (`src/server/mod.rs`, `src/server/kex.rs`)
`server::Config::host_key_signer` (default `None`) signs the key exchange hash in place of russh's
own signing; returning `None` falls back to it. ssh-key's ECDSA signing rebuilds a `SigningKey` from
the private scalar on every call, which derives the public point (a P-256 scalar multiplication) on
top of the signature's own, all in pure Rust, on every connection. chisel signs its P-256 host keys
with a ring key pair prepared once (`chisel_core::keys::HostKey::signer`), with a random
nonce like Go's `crypto/ecdsa`. The signature format on the wire is unchanged. Test:
`session::tests::key_exchange_signs_through_the_host_key_signer` (chisel-rs-server) and
`host_key_signatures_are_randomized_like_gos_and_verify` (chisel-rs-core `tests/keys.rs`), and
`tests/test_host_key_signer.rs` here.

### 15. Server keeps the description of a refused channel open (`src/server/encrypted.rs`)
Patch 9's fix on the server side. `server::Handle::channel_open_custom` failed with a bare
`ChannelOpenFailure` reason code, dropping the description, so a reverse remote's listening proxy
could not log Go's `Stream error: ssh: rejected: connect failed ("dial tcp ...")`
(`tunnel_in_proxy.go:176`). The error is now `ChannelOpenFailure::Other { code, reason: description }`.

Test: conformance `TestServerLogsStreamErrorWhenTheReverseTargetRefuses` (`go-rust`, `rust-rust`).

### 16. No timer sleep for a rejection wait that is already over (`src/server/encrypted.rs`)
`reject_auth_request` always awaited `sleep_until(until)`. tokio rounds a deadline up to its next
1 ms tick, so even a zero wait (chisel sets `auth_rejection_time_initial` to zero, as Go's server
refuses at once) slept up to 1 ms. Every Go client meets it, because Go's client opens with a `none`
attempt: on hosted runners the refusal took 1.10 ms against Go's 0.04 ms (crs-byw4). It now
sleeps only while the deadline is ahead. Test: chisel-rs-server
`session::tests::go_clients_opening_none_attempt_is_refused_without_delay`.

### 17. Server hook for the agreed key exchange (`src/server/mod.rs`)
The client already has `client::Handler::kex_done(shared_secret, names, session)`; the server had
nothing, so a chisel server could not say which key exchange a session negotiated. New
`server::Handler::kex_done(names, session)` (default: nothing) runs after each completed key
exchange, the initial one and every rekey, with the agreed `Names`; the shared secret is left out,
as no server code needs it. chisel logs the agreed exchange at connect (`--require-pq`, crs-nuc5).
Released in 0.65.6. Test:
`tests/test_server_kex_done.rs`.

### 18. A peer-opened channel knows the peer's number for it (`Channel::peer_id`)
(`src/channels/mod.rs`, `src/server/encrypted.rs`, `src/client/encrypted.rs`)
Each end numbers a channel on its own, and the numbers drift apart when both ends open
channels at once. chisel names a datagram flow's QUIC lane by the number its opener gave the
SSH channel (decision 0018 §7), so the other end needs that number; russh kept it internally.
`Channel::peer_id()` is the opener's number for a channel the peer opened (the server's hook
for client channels, the client's hook for server channels), and `None` for one this end opened.
Test: `tests/test_peer_channel_id.rs`.

## Running the suite

`cargo test` in `vendor/russh` runs in CI (`.github/workflows/rust.yml`, job `russh`). The agent
tests spawn `ssh-agent` (openssh-client) and `russh_matches_openssh`
(`tests/auth_agent_req_channel_reply.rs`) runs `/usr/sbin/sshd -i` (openssh-server); both are
installed there. Nothing is skipped: the 8 ignored doctests in `src/server/mod.rs` are upstream's
` ```ignore ` snippets of handler bodies, not tests. The `keys::load_public_key` doctest reads
`../files/id_ed25519.pub`, upstream's repository layout; that fixture is
`vendor/files/id_ed25519.pub` (a throwaway public key, not part of the published crate).

Two upstream tests differ from 0.65.4, test-only (not `CHISEL PATCH`es, russh is unchanged).
Keep them when rebasing onto a newer russh, or drop each once its fix is upstream:
- `tests/test_contention.rs` binds its listeners before anything connects to them (the forwarded
  one before the server answers `tcpip_forward`, on a port the server picks), where upstream's could
  connect before the bind (crs-amf, upstream report crs-xaa).
- The ssh-agent tests (`test_client_agent*` and the agent certificate tests in `src/keys/mod.rs`
  and `src/tests.rs`) spawn the agent through `src/test_agent.rs`, which retries the connect until
  the agent accepts. Upstream's waited only for the socket file, which ssh-agent creates at `bind`,
  before it `listen`s, so a connect could be refused (crs-kb92).
