# 0009: HTTP/3 MASQUE transport (CONNECT-UDP, CONNECT-IP) as an extension (v0.8)

Status: proposed (bead crs-10g.13, epic crs-10g), scheduled for release v0.8 (the maintainer,
2026-12-12; [decision log](#decision-log)). Design only; the orchestrator reviews it before a spike or any
implementation.

Builds on [0005](0005-extension-mode.md) (extension mode and the capability offer: extensions
only add) and [0006](0006-client-key-identity.md) (ed25519 client identity and the per-identity
ACL). It is the sibling of decision 0008 (the custom QUIC data path, crs-10g.10), which is being
written in parallel. Where this document compares with 0008 it uses the design sketched on
crs-10g.10, and the comparison should be rechecked once 0008 is merged. Protocol sections (§)
refer to [protocol.md](../protocol.md).

## Context

Every chisel tunnel today rides one TCP connection: HTTP, a WebSocket, then SSH (§2 to §5). That
is what makes chisel reachable through almost any proxy. It is also why UDP and VPN traffic over
chisel is TCP-over-TCP: one lost segment stalls every flow, and an inner TCP connection's
congestion control fights the outer one.

MASQUE is the IETF's answer to the same problem for proxies. It runs over HTTP/3, so over QUIC
and UDP:

| Piece | What it does | Spec |
|---|---|---|
| HTTP/3 | HTTP over QUIC. The classic `CONNECT` method tunnels a **TCP** connection over one bidirectional stream. | RFC 9114 §4.4 |
| Extended CONNECT | `CONNECT` with a `:protocol` pseudo-header, enabled by `SETTINGS_ENABLE_CONNECT_PROTOCOL`. | RFC 9220 (HTTP/3), RFC 8441 (HTTP/2) |
| HTTP Datagrams and the Capsule Protocol | Unreliable datagrams tied to a request stream. In HTTP/3 they ride QUIC DATAGRAM frames (RFC 9221), prefixed with the request's quarter stream ID. Over HTTP/2 or HTTP/1.1 they fall back to `DATAGRAM` capsules on the stream (reliable). `Capsule-Protocol: ?1` marks the stream. | RFC 9297 |
| CONNECT-UDP | `:protocol = connect-udp`, URI template `/.well-known/masque/udp/{target_host}/{target_port}/`. One request proxies **one UDP 4-tuple**. Each datagram is a context ID (0 = UDP payload) and the payload. | RFC 9298 |
| CONNECT-IP | `:protocol = connect-ip`, template `/.well-known/masque/ip/{target}/{ipproto}/`. Carries **IP packets**, so it is a VPN. Capsules `ADDRESS_ASSIGN`, `ADDRESS_REQUEST` and `ROUTE_ADVERTISEMENT` configure it. | RFC 9484 |

This is what Apple's iCloud Private Relay and Cloudflare's WARP use. To a middlebox, a MASQUE
connection is ordinary HTTP/3 (ALPN `h3`) on UDP/443.

The maintainer asked (crs-10g.13) whether chisel-rs should offer MASQUE as a standards-based
alternative or companion to 0008, which carries chisel's own framing over QUIC after setting it
up through the SSH session. The constraints come from 0005 and 0006:

- off by default, opt-in with `--extended`, negotiated, and never sent to a Go peer;
- it only adds things, and never changes `config`, `ping` or the `chisel` channel;
- extension features are granted to **key identities** only, from the identities file
  (0006 §8), and revoking a key closes everything that identity has open (0006 §5).

## Decision

### 1. Shape: MASQUE as a second data path, set up through the chisel session

**The chisel connection (WebSocket plus SSH) stays the control plane. MASQUE is an optional data
path beside it.**

1. The client connects as today. With `--extended --masque` it offers `masque` in `config`
   (0005 §2).
2. The server (`--extended --masque`), for a key-identity session that is allowed to use it,
   accepts and returns how to reach its HTTP/3 endpoint, in the answer's `Data` (0006 §6):

   ```json
   {"ChiselRsExtensions":{"V":1,"Accept":{"identity":1,"masque":1},
     "Data":{"masque":{"Port":443,"CertSha256":"<hex>","Token":"<base64url>","Expires":"2026-12-03T05:00:00Z"}}}}
   ```

3. The client opens one QUIC connection to that port with ALPN `h3`, verifies the server
   certificate (§4), and sends standard MASQUE requests carrying the token (§3).
4. Flows move onto MASQUE as it comes up (§5). The SSH session stays open and keeps doing
   `ping`, revocation and everything MASQUE does not cover.

What maps onto MASQUE, and what stays on SSH:

| chisel remote | On MASQUE | Notes |
|---|---|---|
| forward UDP (`…/udp`) | CONNECT-UDP, one request per (local socket, target) | the main win: no UDP-in-TCP |
| VPN mode (crs-10g.2) | CONNECT-IP | needs VPN's address and route model (crs-10g.2.4) |
| forward TCP | classic `CONNECT` (RFC 9114 §4.4), one stream per connection | optional, phase 2: removes head-of-line blocking between TCP tunnels |
| SOCKS (`socks`) | the SOCKS front stays on the client; CONNECT or CONNECT-UDP per request | phase 2, follows forward TCP and UDP |
| reverse (`R:…`), stdio | **stays on SSH** | MASQUE has no standard server-initiated tunnel (the UDP "listen" and bind work is still a draft) |

Why not a stand-alone MASQUE client that never opens the WebSocket: chisel's value is reaching a
server through anything, and the WebSocket path is what does that. Bootstrapping through it gives
MASQUE the same trust root (the host-key fingerprint) and the same identity, opens no new
unauthenticated surface, and makes fallback free (§5). A stand-alone path is the
generic-proxy question (§6).

### 2. Rust stack: quinn plus the h3 crates, with a narrow escape hatch

Facts as of 2026-12 (crates.io and the projects' READMEs):

| | quinn + h3 + h3-quinn + h3-datagram | quiche / tokio-quiche (Cloudflare) |
|---|---|---|
| QUIC | quinn 0.11.12 (2026-09), the most used Rust QUIC (about 465 M downloads) | quiche 0.30.1 (2026-11), production at Cloudflare |
| HTTP/3 | h3 0.0.8, h3-quinn 0.0.10, h3-datagram 0.0.2, all last released 2025-05. The README says "still very experimental" and the API may change. | built in |
| Datagrams, extended CONNECT | h3-datagram implements RFC 9297; extended CONNECT is in h3 | built in |
| TLS | **rustls**, which chisel-rs already uses (aws-lc-rs provider) | BoringSSL through `boring-sys`: a second TLS stack, `cmake` at build time, NASM on Windows |
| Licence | MIT / Apache-2.0 (quinn), MIT (h3) | BSD-2-Clause |
| Fits our targets (musl, Windows, macOS, Android, iOS) | pure Rust, like the rest of chisel-rs | C and C++ toolchain on every target |
| Shared with 0008 | yes, 0008's sketch already uses quinn | no |

There is no usable MASQUE crate. The `masque` name on crates.io is a yanked 0.0.0 placeholder.
The MASQUE layer itself is small, and we write it: URI templates, the CONNECT-UDP and CONNECT-IP
request rules, the capsule codec, context IDs, the CONNECT-IP address and route state.

**Recommendation: quinn + h3 + h3-quinn + h3-datagram,** behind a cargo feature `masque` in the
server and client crates, on in release builds.

- **One TLS stack and one QUIC stack.** The same rustls policy as today (decision 0003), the same
  quinn endpoint, certificate and congestion controller as 0008, and pure Rust on every target
  the GUI and mobile work needs (crs-10g.8, crs-10g.12).
- **The licences are permissive** and compatible with chisel-rs's MIT and Apache crates.
- **Dependency weight:** quinn is already on 0008's path. h3, h3-quinn and h3-datagram are small,
  and the only new transitive dependencies are QPACK and HTTP types (`http`, `bytes`). No C
  toolchain.
- **The risk is h3's maturity,** and it is the first thing the spike tests (§10 step 1):
  extended CONNECT with datagrams, interop against masque-go both ways, and a fuzzed capsule
  parser. Mitigations, in order:
  1. pin exact versions and vendor a patched copy if we must, as we did for russh
     (`vendor/russh`, decision 0001);
  2. a **narrow HTTP/3** of our own on top of quinn. MASQUE needs only SETTINGS, one HEADERS
     exchange per request with a static QPACK table, the capsule stream and datagrams, which is a
     few hundred lines, not a general HTTP/3 stack;
  3. tokio-quiche, accepting the second TLS stack and C build. This is the least preferred.

### 3. Identity and authentication on HTTP/3

**v1: a token issued over the SSH session, sent as a bearer credential on every MASQUE request.**

- The server mints the token when it accepts `masque`: 32 random bytes, base64url. It is bound to
  the SSH session (session number, identity name, key fingerprint) and valid while that session
  lives, with an expiry for clean-up. It is never written to a log; logs show a short hash.
- The client sends `Authorization: Bearer <token>` on each extended CONNECT. The server checks it
  in constant time, maps it to the session's identity, and treats the QUIC connection as that
  identity's from then on. A request with no token, or a token from another session, is refused
  (§6, probe resistance).
- **Only key identities** (0006 §8): a password session is never offered `masque`. The ACL is the
  identity's existing permissions, with no new grammar for UDP:
  - **CONNECT-UDP** to `host:port` is allowed if and only if the identity's `remotes` would allow
    the equivalent forward remote `host:port/udp`, matched on the same `UserAddr()` string
    (§4.2). So the same rule governs a UDP remote on SSH and on MASQUE.
  - **CONNECT TCP** (phase 2) uses `remotes` the same way, with `host:port`.
  - **CONNECT-IP** uses the identity's `vpn` permission (crs-10g.2.4: assigned addresses and
    allowed routes). The server assigns addresses with `ADDRESS_ASSIGN` from that permission, and
    drops packets whose source is not an assigned address.
- **Revocation and session end.** When the SSH session closes, or 0006 revocation closes it, the
  server closes that identity's QUIC connection (HTTP/3 `GOAWAY`, then a connection close) and
  forgets the token. MASQUE never outlives the session that authorised it.
- **Reconnect.** If the QUIC connection is lost while the session lives (QUIC migration handles a
  NAT rebinding without this), the client asks for a fresh token with the global request
  `masque-token@<domain>` (0005 §4 naming; the domain is 0005's open question). The reply carries
  the same `Data` object. The old token is invalidated.

**Later: the client key directly, with no SSH session.** The Concealed HTTP Authentication
scheme (RFC 9729) signs a TLS keying-material exporter with a key the server knows. With the
0006 ed25519 key this would authenticate an HTTP/3 connection on its own, and it is designed so
that a server can stay silent to anyone without a key. It is the natural credential for the
generic mode (§6). It is not in v1, because v1 always has the SSH session, which is simpler and
already authenticated.

### 4. The server's certificate and endpoint

- **Port:** the server's port number on UDP by default (HTTP/3 normally shares the TCP port
  number), or `--masque-port`. Same bind address as `--host`.
- **Certificate:**
  - With `--tls-cert`/`--tls-key` or `--tls-domain` (ACME), the HTTP/3 endpoint uses the **same**
    certificate. A client verifies it the usual way, and third-party clients can too (§6).
  - Without TLS (a plain `ws://` server, common behind a reverse proxy), the server generates a
    self-signed certificate at start-up and sends its SHA-256 in the `masque` answer
    (`CertSha256`). The client **pins** exactly that hash for this connection. Trust then comes
    from the SSH host key (`--fingerprint`), which authenticated the answer, the same model as
    WebTransport's certificate hashes.
  - The client always pins when `CertSha256` is present, even if WebPKI would also accept the
    certificate. That way a TLS-terminating proxy in front of the server cannot substitute itself.
- **QUIC settings:** quinn's defaults, with DATAGRAM frames enabled, path-MTU discovery on, and
  idle timeout and keep-alive tied to `--keepalive` (§8 of protocol.md). BBR or the default Cubic
  is a measurement for the Bench plan (§8), shared with 0008.

### 5. Fallback to the WebSocket path

UDP/443 is blocked or throttled on many corporate and hotel networks. **The WebSocket path is
always first and always works. MASQUE is an upgrade, never a dependency.**

- **Start on SSH, then move.** New flows start on the SSH path at once, as today, while the
  client brings MASQUE up in the background. Once the QUIC handshake and a first extended CONNECT
  succeed, *new* UDP flows and the VPN packet path use MASQUE. A flow never moves between paths
  mid-life, except the VPN, which can switch because its packets are independent.
- **Give up quickly and quietly.** If the QUIC handshake does not finish within 3 s (an initial
  value to tune in the Bench plan), the client logs at info
  `MASQUE unreachable (UDP blocked?): using the WebSocket path` and keeps going on SSH. It retries
  with the reconnect backoff (`--max-retry-interval`).
- **Fall back on loss of the path.** If the QUIC connection dies, flows on it end the way a
  closed UDP flow ends today, new flows go to SSH, and the client retries in the background.
- **MTU.** QUIC needs at least 1200-byte datagrams. CONNECT-IP must carry IPv6's minimum
  1280-byte packets plus the QUIC and datagram overhead, so it needs a path MTU of about 1350 or
  more (RFC 9484's MTU rules). If path-MTU discovery cannot reach that, the VPN stays on SSH and
  the client says why. CONNECT-UDP drops a datagram too large for the path (as UDP would), and
  counts it.
- **Not MASQUE over HTTP/2.** RFC 9297 and RFC 9298 allow MASQUE over HTTP/2 with capsules. For
  a chisel client that would be a second TCP path next to the one we already have, with the same
  TCP-over-TCP problem. It is useful only for third-party clients (§6, later phase).

### 6. Generic MASQUE proxy for third-party clients: not in v1

The question is whether chisel-rs should also serve MASQUE to clients that are not chisel, for
example Apple's relay support in the Network Extension framework, quic-go's masque-go and
connect-ip-go, or other standard clients, with no chisel session to issue tokens.

**Recommendation: design for it, ship it later, behind its own flag** (`--masque-public`, which
needs `--extended --masque`), only after the session-bootstrapped mode has run for a while. The
reasons are security:

- **Open-proxy abuse.** A MASQUE endpoint that proxies to arbitrary destinations is an open proxy
  if authentication slips. Generic mode must never allow anonymous use. Every request is
  authenticated by a key identity: Concealed auth with the ed25519 key (RFC 9729), or a TLS client
  certificate mapped to an identity.
- **Server-side request forgery.** CONNECT-UDP and CONNECT-IP reach whatever the server can reach:
  loopback, link-local, cloud metadata (`169.254.169.254`), private ranges. chisel already lets
  authorised users reach those through remotes, but a public MASQUE endpoint invites far more
  probing. The default egress policy in generic mode denies loopback, link-local and metadata
  addresses unless the identity's ACL names them explicitly.
- **Reflection and amplification.** A UDP proxy can be used to reflect traffic at a victim. There
  are per-identity limits on concurrent flows and on datagram rate, and nothing is proxied before
  authentication.
- **Spoofing on CONNECT-IP.** The server enforces the assigned source address on every packet
  (§3), as RFC 9484 requires.
- **Probing and fingerprinting.** An unauthenticated request gets exactly what the chisel server's
  HTTP surface gives on TCP today: a 404, or the `--backend` response proxied over HTTP/3. It
  never gets a MASQUE-specific error. With Concealed auth, the server can stay silent to anyone
  without a key.
- **Advertising.** Generic mode can add `Alt-Svc: h3=":443"` to the TCP side's HTTP responses so
  standard clients find it. Session mode never advertises: the endpoint is announced only inside
  SSH.

Generic mode would also need MASQUE over HTTP/2 as its fallback (standard clients expect it when
UDP is blocked), and a WebPKI certificate. Both are part of that later phase.

### 7. Interop testing against existing MASQUE implementations

Interop is the point of choosing a standard, so it is tested from the first spike:

- **quic-go/masque-go** (CONNECT-UDP client and proxy, MIT) and **quic-go/connect-ip-go**
  (CONNECT-IP client and proxy, MIT). They are Go, so they build in the existing CI toolchain.
  They go in a new package `conformance/ext/masque/`, which imports them and **no chisel
  packages** (AGENTS.md: the conformance module stays black-box). Tests:
  - the masque-go client against the chisel-rs server's HTTP/3 endpoint, with a token obtained by
    a chisel-rs client session (the test reads it through a test-only hook), doing CONNECT-UDP to
    an echo server;
  - the chisel-rs MASQUE client code against the masque-go proxy (a test binary in the
    chisel-rs workspace pointed at the proxy), CONNECT-UDP to the same echo;
  - the same pair for CONNECT-IP with connect-ip-go, once VPN mode exists.
- **Later, optional:** Google QUICHE's `masque_client` and `masque_server`, which implement
  CONNECT-UDP and CONNECT-IP. Building them needs Bazel, so they run in a manual or nightly job,
  not in every PR.
- The interop lane is its own expectations family, `conformance/expectations/ext/masque.txt`,
  kept sorted and only growing like the others (0005 §6).

### 8. Bench plan (GitHub-hosted runners only)

Benchmarks run only on GitHub-hosted runners (bench.yml, never the shared laptop), and record
into the bench-results history (pf-rbf). Additions:

- **Modes:** `ssh` (today's path), `masque` (this design) and `quic` (0008), for the same
  chisel-rs client and server. Plus `masque-go` (the quic-go proxy and client) as an outside
  reference for what a mature MASQUE stack achieves on the same runner.
- **Workloads:**
  - UDP echo round-trip latency (median, p95);
  - UDP bulk throughput and datagram loss;
  - once VPN mode exists, TCP bulk *through* the VPN (CONNECT-IP versus VPN over SSH), which is
    the TCP-over-TCP case MASQUE exists to fix;
  - connection set-up: time to the first CONNECT-UDP datagram, including the bootstrap over SSH.
- **Network conditions:** the runner's loopback shaped with `tc netem` (sudo is available on
  hosted runners): no impairment; 50 ms RTT; 50 ms with 1 % loss; 50 ms with 5 % loss.
  Loss is where QUIC should beat TCP-over-TCP, and where the numbers matter.
- **Costs:** client and server CPU per GB (userspace QUIC costs more CPU than kernel TCP; quinn's
  UDP GSO and GRO on Linux narrow the gap) and peak RSS, as Bench already reports.
- Results feed the VPN comparison bead (crs-10g.11).

### 9. Test plan

- **Parity suite unchanged,** and it passes in the 0005 `EXTENDED=1` lane. `masque` changes
  nothing unless it is negotiated.
- **Unit tests** (a `chisel-rs-masque` module or crate):
  - URI templates: parse and build the RFC 9298 and RFC 9484 templates, including IPv6 targets
    and percent-encoding, against the RFCs' examples;
  - capsule codec: varint lengths, unknown capsule types skipped, truncated input, and
    `ADDRESS_ASSIGN`, `ADDRESS_REQUEST` and `ROUTE_ADVERTISEMENT` round trips;
  - datagram framing: context ID 0, unknown context IDs dropped;
  - tokens: generation, constant-time check, binding to a session, expiry, invalidation on
    refresh;
  - the ACL mapping from CONNECT-UDP to `remotes`, with the same fixtures as the authfile tests;
  - the CONNECT-IP source-address check.
- **Fuzzing:** the capsule and URI-template parsers under cargo-fuzz, run briefly in CI and longer
  in a manual job.
- **Extension suite** (`conformance/ext/`), **rust-rust:**
  - UDP remote over MASQUE: round trip, and the log line that says which path it took;
  - fallback with UDP blocked (the test points the client at a closed UDP port): the flow works
    over SSH within the 3 s budget, and the log says so;
  - path loss mid-session: new flows move to SSH;
  - an ACL refusal gives HTTP 403 and an audit log line; a missing or foreign token gives the
    probe response (§6);
  - token refresh after reconnect;
  - revocation (0006 §5) closes the QUIC connection;
  - a password session is never offered `masque`;
  - an MTU too small for CONNECT-IP keeps the VPN on SSH.
- **Extension suite, Go fallback:** a rust-go client with `--extended --masque` against a Go
  server negotiates nothing, logs the compatible-mode line, and sends no UDP to the server's
  port. go-rust: a Go client never sees any of it.
- **Interop** (§7) and **Bench** (§8) as above.

### 10. Phasing (after acceptance)

1. **Spike** (go/no-go for h3): quinn + h3 + h3-datagram, CONNECT-UDP to an echo server, interop
   with masque-go both ways, and the capsule fuzzer. If h3 fails, try the narrow HTTP/3 (§2)
   before quiche.
2. **Session-bootstrapped CONNECT-UDP:** the `masque` capability, tokens, the pinned certificate,
   fallback and the ACL mapping. UDP remotes move to MASQUE.
3. **CONNECT-IP** for VPN mode, after crs-10g.2's packet path and address model exist.
4. **Optional:** classic `CONNECT` for TCP remotes, and SOCKS on top. Only if Bench shows a gain
   over SSH for TCP.
5. **Later:** generic mode (§6): Concealed auth or client certificates, the egress policy, HTTP/2
   fallback and `Alt-Svc`.

## Comparison with 0008 (custom QUIC data path)

Both designs bootstrap from the SSH session (the endpoint, a pinned certificate and a one-time
token), use quinn, fall back to the WebSocket path, and carry UDP and VPN packets in QUIC
datagrams. The differences are in what goes over the QUIC connection:

| | 0008: chisel framing over QUIC | 0009: MASQUE over HTTP/3 |
|---|---|---|
| On the wire | a custom ALPN; streams carry tunnels with a small chisel header | ALPN `h3`; standard HTTP/3 requests |
| What it covers | everything chisel does, including reverse remotes, which can be server-opened streams | UDP, IP and (classic CONNECT) TCP; **not** reverse remotes, which stay on SSH |
| To a middlebox | QUIC with an unknown ALPN | ordinary HTTP/3, and it can share UDP/443 with a real HTTP/3 site behind the same front |
| Third-party clients | none | standard MASQUE clients (generic mode, §6) |
| Code we own | small, all ours, no HTTP layer | MASQUE layer (small) plus h3 (experimental, external) or a narrow HTTP/3 |
| Per-packet overhead | a few bytes | a quarter stream ID and context ID (2 to 3 bytes); QPACK headers once per flow, not per packet |
| Dependency risk | quinn only | quinn and the h3 crates |

**When each wins:**

- **Chisel client to chisel server, full feature set, least code:** 0008. Its custom framing
  covers reverse tunnels and anything a future extension adds, and it carries no HTTP layer.
- **Networks that allow only "web-looking" UDP, or tolerate unknown QUIC poorly:** 0009. Being
  HTTP/3 to an observer is the one property 0008 cannot have without becoming MASQUE.
- **Interoperability** (Apple relay clients, quic-go tools, other MASQUE proxies and clients):
  only 0009.
- **Raw performance:** expected to be about equal, because the transport, congestion control and
  datagrams are the same. The Bench plan (§8) runs both under the same netem conditions to check.

**Are both worth having?** Yes, but as **two ALPNs on one QUIC layer, not two transports.** The
expensive parts are shared: the quinn endpoint and certificate, the bootstrap answer
(`Port`/`CertSha256`/`Token`), tokens tied to the session and to revocation, happy-eyeballs
fallback, datagram plumbing and MTU handling, and the Bench harness. So the recommended order
is:

1. build that shared layer with 0008's framing first, because it covers every chisel feature
   with the least external risk;
2. add MASQUE as a second ALPN (`h3`) on the same endpoint, for UDP and VPN first, when blending
   in or interop is wanted, and once the h3 spike passes;
3. keep generic mode (§6) as a separate, later decision.

If only one can be built, it should be 0008 for chisel-to-chisel use, unless interop or looking
like HTTP/3 is a hard requirement. That is a product question for the maintainer (open
question 1).

## Consequences

- chisel-rs gets a standards-based fast path for UDP and VPN that looks like HTTP/3 and can
  interoperate, without giving up the WebSocket path's reachability: that path stays the control
  plane and the fallback.
- No new trust root and no unauthenticated proxying in v1: the endpoint, certificate pin and
  token all come over the authenticated SSH session, and only key identities get them.
- Identity, ACLs and revocation are 0006's. CONNECT-UDP reuses `remotes`, and CONNECT-IP reuses
  VPN's `vpn` permission. No new permission grammar.
- Costs:
  - a dependency on the experimental h3 crates (mitigated by the spike, pinning, a vendored copy
    or the narrow HTTP/3);
  - a UDP listener on the server when `--masque` is on;
  - one more mode in Bench and an interop lane in CI;
  - QUIC's higher CPU cost per byte than kernel TCP, to be measured.

## Open questions for review

1. **Product:** is interop or blending in as HTTP/3 a requirement? If not, 0008 alone may be
   enough, and MASQUE waits (see "Are both worth having?").
2. **Flag names:** `--masque` and `--masque-port` (server and client), and `--masque-public` for
   generic mode later. All are valid only with `--extended` (0005 §1).
3. The `masque-token@<domain>` wire name waits on 0005's domain question.
4. Should forward TCP ever move to MASQUE `CONNECT` (phase 4), or stay on SSH for good? This
   design waits for Bench.
5. The fallback handshake budget: 3 s to start with. Should it adapt, for example remembering per
   network that UDP is blocked?
6. Congestion control: quinn's default versus BBR, decided jointly with 0008 from the Bench
   results.

## Decision log

| Date | Question | Decision (the maintainer) |
|---|---|---|
| 2026-12-12 | 1. Product: when is MASQUE wanted | MASQUE moves to release v0.8. |
| 2026-12-12 | 2 to 6 | Not decided: they stay open. |
