# 0008: A QUIC data path, set up through the chisel session (v0.3)

Status: proposed (bead crs-10g.10, epic crs-10g). Design only; the orchestrator reviews it before
any spike or implementation. **Amendment 1 (v0.5)** at the end of this file revises §2 (crypto
provider), §3 and §9 (roles, `--require-pq`, certificate rotation) and the implementation order. It builds on [0005](0005-extension-mode.md) (extension mode and
capability negotiation) and on client key identity (0006, crs-10g.6, under review), and it is
compared throughout with the HTTP/3 MASQUE idea (crs-10g.13).

Go source references are relative to `upstream/chisel/`; protocol sections (§) refer to
[protocol.md](../protocol.md).

## Context

chisel carries everything over one TCP connection: HTTP upgrade → WebSocket → SSH → one SSH channel
per tunnelled connection (§1, §5). That is chisel's strength (one TCP port, works through HTTP
proxies and TLS-terminating fronts, nothing new to open on a firewall), and also its main
structural cost:

- **TCP-over-TCP.** A tunnelled TCP connection runs its own congestion control and
  retransmission inside the outer TCP connection's. Under loss the two loops fight: the outer
  connection retransmits and stalls, the inner one sees the stall as more loss and backs off too.
  UDP forwarding (§6) and the planned VPN mode (crs-10g.2) suffer most, because their payload was
  never meant to be delivered reliably and in order.
- **Head-of-line blocking across tunnels.** One lost TCP segment on the outer connection stalls
  every SSH channel behind it, not just the one whose bytes were lost.
- **No connection migration.** When the client's address changes (Wi-Fi to cellular, a NAT
  rebinding), the TCP connection dies, and with it every tunnel. The client reconnects and
  re-binds (its retry loop, §9), and every tunnelled connection is lost.

The maintainer's idea (crs-10g.10): keep the existing chisel connection as the **control plane**
(it already solves reachability, authentication and identity), and negotiate a QUIC connection over
UDP as the **data plane**, falling back to the existing path when UDP does not get through.

Constraints, from 0005 and the epic:

1. Off by default; only with `--extended` on both sides, negotiated, never visible to a Go peer.
2. No new trust root and no new authentication scheme: whatever the SSH session established
   (host key pinned by `--fingerprint`, the user or key identity, its ACL) is what the QUIC path
   gets.
3. The same engine on every platform (epic notes): the data plane must live in the library
   (decision 0004), not in a CLI-only layer, so the VPN adapters (crs-10g.2) use it unchanged.

## Decision

### 1. The control plane stays as it is; `quic` is an extension

The client connects exactly as today: HTTP upgrade, WebSocket, SSH key exchange, authentication
(password or 0006 key identity), `config`. In the `config` offer (0005 §2) an extended client that
wants the data plane adds:

```json
"ChiselRsExtensions":{"V":1,"Offer":{"quic":[1]}}
```

The server accepts `quic` at version 1 only when it is `--extended` **and** has a QUIC listener
(§2), and, per identity, only when the ACL allows it (§9). Nothing else in the handshake changes.
The SSH session stays up for the life of the connection: it carries the endpoint advertisement,
token refresh and keepalives, and it is the fallback data path.

**Why not QUIC from the first packet** (no WebSocket at all, like a WireGuard-style transport):
because the control plane is exactly what makes chisel usable where UDP is not. A client that starts
over WebSocket always gets a working session, learns whether the server offers QUIC only after the
host key is verified, and can fall back with no extra configuration. It also keeps one identity and
one ACL system, and one place where `--fingerprint` is checked. The cost is one extra connection
setup (§6): the QUIC handshake runs after the SSH handshake, not instead of it.

### 2. Server: the UDP listener

- `chisel server --extended --quic` binds a UDP socket on the **same port number** as the TCP
  listener (`--host`/`--port`), so one firewall rule pair (`tcp/N`, `udp/N`) covers both, and
  `443` serves both chisel and QUIC like an HTTP/3 server does. `--quic-listen <host:port>`
  overrides the bind address; `--quic-advertise <host:port>` overrides what is advertised (§3),
  for servers behind NAT or a UDP load balancer.
  With `--port 0` the **UDP side picks** the port and TCP takes the same number (another pair
  is tried when TCP's is taken): Windows reserves port ranges per protocol, so the UDP twin of a
  TCP-chosen port can be forbidden (os error 10013), while a port the OS gave UDP is usable
  (crs-xr0u). A port that was named is bound as given, TCP first.
- **TLS for QUIC** uses a self-signed certificate generated at startup (`rcgen`, already a
  dependency for ACME), ECDSA P-256. It is never trusted through a CA: clients pin its hash (§4).
  It is regenerated on every start, so no key material is stored for it.
- ALPN `chisel-rs/1` (§8 discusses what that reveals).
- **Crypto provider: ring.** QUIC needs randomness on every connection (connection IDs, TLS key
  shares, stateless reset tokens, the token in §4). crs-mle found that aws-lc's DRBG seeds from CPU
  jitter entropy on first use, a fixed 25–50 ms of CPU per process, and that ring with
  `getrandom` avoids it. quinn's rustls integration is used with the **ring** provider
  (`rustls::crypto::ring`), which is already in the tree (`chisel-rs-core` signs host keys with
  it). The websocket path keeps its current provider. The Bench plan (§11) checks both.
- The listener accepts QUIC Initials from anyone, as the TCP port accepts HTTP from anyone. What
  an unauthenticated peer can reach is bounded in §4 and §9.

### 3. Endpoint advertisement over the authenticated SSH channel

After `config` has agreed `quic/1`, the client sends one SSH global request with `want_reply`:

```
quic-endpoint@<domain>        (payload `serves-streams`, or empty: crs-3c3m)
```

The payload says that the client accepts the streams the server opens (reverse remotes); without it
the server opens none.

`<domain>` is 0005's open question (§4 there); this design uses whatever is chosen. The server
replies **success** with a JSON payload:

```json
{"Addr":"203.0.113.7:443","CertSha256":"<64 hex>","Token":"<base64url, 32 random bytes>","Expires":30}
```

- `Addr` is `--quic-advertise` if set. Otherwise it is `:<port>` (the UDP port, never empty: the
  client cannot know it otherwise), which means: **the host the client
  already used to reach the server, with the QUIC port**. The server cannot know its own public
  address behind NAT, a reverse proxy or a load balancer, but the client always knows which name
  it dialled. Defaulting to it is right for the common case (one host, one IP) and never leaks
  internal addresses.
- `CertSha256` is the SHA-256 of the DER certificate the QUIC listener presents.
- `Token` is a fresh, random, **single-use** value, valid for `Expires` seconds (default 30), and
  **bound to this SSH session** on the server: the server keeps `token → session` in memory only.
- A failure reply means "not now" (no listener, policy). The client then stays on the websocket path
  and logs why (§7).
- The request can be repeated, for example to reconnect after the QUIC connection is lost (§6).
  Each reply carries a new token, and only one outstanding token per session is honoured.

Why a global request and not the `config` answer: the `Accept` object in 0005 is a name → version
map shared by every extension, and tokens must be short-lived and renewable without a new session.
Why not a channel: the exchange is one request, one reply; a global request with `want_reply` fits
exactly, and both peers are chisel-rs (the request is only sent once `quic` is agreed).

### 4. The client connects, pinning the hash, and presents the token

1. The client opens a quinn endpoint on an ephemeral UDP port and connects to `Addr` with
   server name `chisel` (unused for trust) and ALPN `chisel-rs/1`.
2. **Certificate pinning**: a custom rustls `ServerCertVerifier` accepts exactly one certificate,
   the one whose SHA-256 matches `CertSha256`, and checks the TLS 1.3 handshake signature against it
   as usual. No CA store, no name check, no expiry check (the certificate is ephemeral and its hash
   arrived over an authenticated channel). This is the WebRTC pattern (fingerprint in the signalling
   channel). **There is no new trust root**: the hash is only as trusted as the SSH session it came
   through, which the client already trusts because of `--fingerprint` (§3.3 of protocol.md).
3. **Token**: as soon as the handshake completes, the client opens the first bidirectional stream,
   the **attach stream**, and writes the token. The server looks it up, removes it (single use),
   checks expiry, and attaches the QUIC connection to that SSH session. The server answers on the
   same stream with one status byte (0 = attached) and keeps the stream open as the control stream
   for this QUIC connection.
4. Until the attach succeeds the server accepts **no other stream and no datagram** on that
   connection, and it closes any connection that has not attached within 5 seconds of the handshake
   (or presents a wrong, used or expired token) with an application error code.

So an unauthenticated UDP peer can reach: QUIC packet parsing, the TLS 1.3 handshake with the
ephemeral certificate, and one token comparison. Nothing that opens a tunnel, resolves a name or
dials a target.

Considered and not chosen:

- **Client authentication by TLS client certificate** (the 0006 ed25519 key as a raw public key).
  It would make the QUIC connection self-authenticating. But password users have no key, the SSH
  session already authenticated the client, and a token bound to that session ties the two
  connections together in a way a key alone cannot (a key identity can have several sessions).
  It stays a possible later addition, if QUIC connections ever need to outlive the session (§6).
- **Putting the token in the QUIC Initial** (QUIC's own `NEW_TOKEN`/Retry token field). That field is
  for address validation and is reused across connections. Mixing chisel authorisation into it
  would make the server parse an authorisation secret before the handshake, without TLS.

### 5. What runs over QUIC

The SSH session's semantics are kept, with QUIC carrying the bytes:

| Traffic | Today | Over QUIC |
|---|---|---|
| A tunnelled TCP connection (forward or reverse remote, SOCKS CONNECT) | one SSH `chisel` channel | one QUIC **bidirectional stream** |
| UDP remotes (§6) | one SSH channel per remote, gob frames | QUIC **datagrams** with a flow id |
| SOCKS UDP ASSOCIATE (§7.2) | one SSH channel, length-prefixed frames | datagrams with a flow id |
| VPN IP packets (crs-10g.2) | the VPN packet channel over SSH | datagrams with a flow id |
| `config`, keepalive, endpoint/token refresh, flow setup | SSH | **stays on SSH** |

**Streams.** Either side may open a stream (the client for forward remotes, the server for reverse
remotes, as with SSH channels today). The first bytes are a small header: a varint length and the
same destination string the `chisel` channel carries as extra data (§5.2). The receiving side runs
**the same exit-node decision procedure** as for a channel (§5.3: ACL, SOCKS, dial before accept)
and answers with one status byte and, on refusal, Go's reject text (the strings in §9 of
protocol.md), so the entry side logs the same `Stream error: …` lines as today. After that the
stream is a plain byte pipe, copied with `stats::copy_both` and logged by `pipe_remote` /
`counted_pipe`, exactly as on the websocket path. One implementation of tunnel behaviour, two
transports.

**Datagrams.** A UDP or VPN flow is first set up over the attach stream (the control stream): the
entry side asks for `flow <id> → <destination>`, the exit side runs the exit decision procedure and
answers. Each datagram is then `varint flow-id | payload`. No gob, no per-packet destination
string: this is where the QUIC path saves most bytes and CPU compared to §6. Flow limits and idle
expiry keep their existing settings (`CHISEL_UDP_MAX_CONNS`, `CHISEL_UDP_DEADLINE`).

QUIC datagrams (RFC 9221) are unreliable and unordered. That is exactly UDP's contract, so the inner
protocol keeps its own loss recovery and there is no retransmission inside retransmission.
They are congestion-controlled with the rest of the connection.

**Which path does a tunnel use?** When a QUIC connection is attached, **new** tunnels and flows use
it. Tunnels already open stay where they are until they end: no mid-stream switching, which would
need sequence numbers and buffering of its own. If the QUIC connection is lost, new tunnels go over
SSH until it is back (§6).

### 6. Lifecycle: connect, migrate, reconnect, fall back

- **Start.** The client brings up the session as today, sends the endpoint request, and attempts
  QUIC in the background with a 3-second deadline (QUIC handshake and attach). Tunnels opened
  before QUIC is attached use SSH. The client does not delay the first tunnel waiting for QUIC:
  `connect_ms` must not regress (§11).
- **Migration.** QUIC connection migration (RFC 9000 §9) is left on in quinn: when the client's
  address or port changes (NAT rebinding, network switch), the connection, and every tunnel on it,
  survives, after path validation. This is the main user-visible gain for mobile clients
  (crs-10g.12).
- **The control plane does not migrate.** The websocket/SSH connection is TCP; it dies on an
  address change. In v1, **the QUIC connection's lifetime is bounded by the SSH session's**: when
  the session ends, the server closes the attached QUIC connection, and the client's normal
  reconnect loop (§9 of protocol.md) brings both back. Keeping QUIC tunnels alive across an SSH
  reconnect ("re-attach" with a resumption token, so migration helps even when TCP breaks) is the
  natural v2, and the reason the attach step is separate from the handshake. It is left out of v1
  to keep one owner for every tunnel's state.
- **Losing QUIC** (idle timeout, path failure, server restart of the listener): the client logs it,
  routes new tunnels over SSH, and retries with its usual backoff, asking for a fresh token each
  time.
- **Fallback when UDP is blocked** is the same path: the initial attempt times out, the client logs
  `QUIC unavailable (…): using the websocket path`, and everything works as it does without the
  extension. The client stops retrying QUIC after a few failures in a row (exponential backoff
  capped at 5 minutes), so a network that never passes UDP costs nothing but an occasional probe.
- **Keepalive.** quinn's `keep_alive_interval` at 15 s, `max_idle_timeout` at 60 s, so NAT
  mappings stay open (many home and carrier NATs expire idle UDP mappings in about 30 s, well below
  the 2 minutes RFC 4787 asks for) and a dead path is noticed within a minute.

### 7. What is logged

Following 0005 §3 (once per connection, at info, on the client):

- `QUIC data path: connected to 203.0.113.7:443` / `QUIC data path: lost (…), using the websocket
  path` / `QUIC unavailable (timeout after 3s): using the websocket path`.
- The server, per session: `session#N: QUIC attached from 198.51.100.4:51234`, and at info a
  rejected attach (bad, reused or expired token), since that is either a bug or someone probing.
- Tunnel lines (`conn#N: Open`, `Close (sent … received …)`, `Stream error: …`) are the same on both
  transports, with ` (quic)` appended to `Open` at debug level so the path is visible when
  debugging.

### 8. NAT, firewalls, middleboxes and MTU

- **Client NAT**: QUIC from the client is ordinary outbound UDP, like DNS or HTTP/3. It works behind
  every common NAT, with the keepalive in §6. No hole punching is needed: the server is reachable
  (the client just reached it over TCP).
- **Server side**: needs `udp/<port>` open and forwarded. Behind a reverse proxy or TLS-terminating
  front that only speaks TCP (a common chisel deployment), QUIC is simply unavailable and the
  fallback applies. `--quic-advertise` covers a server whose UDP is published on another address.
- **UDP-blocking networks.** Many corporate and some public networks block UDP except DNS, or
  block UDP/443 to push browsers back to TCP. The fallback is designed for this and is silent apart
  from the one log line.
- **Fingerprinting.** ALPN `chisel-rs/1` in the clear ClientHello identifies the traffic as chisel-rs
  QUIC to any observer, where the websocket path over TLS looks like any HTTPS site. Using `h3` as the
  ALPN without speaking HTTP/3 would be a disguise that breaks against any HTTP/3-aware middlebox.
  The honest alternative for traffic that must look like HTTP/3 is MASQUE (§10). This is stated as a
  property, not fixed in v1.
- **MTU.** QUIC requires paths to carry 1200-byte UDP payloads and quinn starts there, then raises
  the packet size with path MTU discovery (DPLPMTUD) up to its configured ceiling (1452 by default,
  which fits a 1500-byte Ethernet path with IPv6).
  - The largest datagram that fits is `Connection::max_datagram_size()`, which moves with the
    discovered MTU (about 1150 bytes at the minimum, 1400 at the default ceiling, after QUIC and
    flow-id overhead).
  - **UDP forwarding**: a datagram larger than the current maximum is dropped and counted, logged
    once per flow at debug level. That is what an IP path with that MTU would do; UDP applications
    already handle it. The websocket path keeps carrying large UDP payloads (`CHISEL_UDP_MAX_SIZE`,
    default 9012) for flows set up there.
  - **VPN**: the tunnel interface MTU is set from the datagram budget when the VPN starts (not
    above `max_datagram_size() − flow overhead`, and at least 1280 for IPv6). If the path cannot
    carry 1280-byte inner packets, the VPN uses the websocket path for that session and says so.
    Fragmenting inner packets over several datagrams is not done: it would reintroduce the
    loss amplification QUIC is meant to remove.
- **Congestion control: CUBIC** (quinn's default) for v1. It is what kernel TCP uses by default on
  Linux, so tunnelled traffic competes fairly with other flows and behaves predictably. quinn also
  ships BBR, marked experimental; it can do better on lossy long-distance paths, and is offered as a
  `--quic-congestion bbr` option once the Bench (§11) shows it is worth it. NewReno is not offered.

### 9. Threat model

Assets: what the SSH session protects today (tunnel contents, the ACL decision, the credentials),
plus the new UDP listener's availability.

| Threat | Mitigation |
|---|---|
| An on-path attacker impersonates the QUIC server | The certificate hash arrives over the SSH session, which is authenticated by the host key (`--fingerprint`). A different certificate fails the pin. Without `--fingerprint` the client accepts any host key, as Go's does (§3.3 of protocol.md); QUIC then inherits exactly that trust, never more. Deployments that care pin the host key, and the QUIC certificate is pinned through it. |
| An attacker connects to the QUIC listener without a session | They can complete a TLS handshake with the ephemeral certificate and nothing else: no stream or datagram is processed before a valid token attaches the connection (§4), and a connection that does not attach in 5 s is closed. |
| Token theft or replay | Tokens are single-use, expire in 30 s, are bound to one session, and travel only inside SSH and then inside the QUIC TLS connection. A stolen token can at most attach to the session it was issued for, which a holder of the SSH session could do anyway. |
| Using the QUIC path to bypass the ACL | Streams and flows run the same exit decision procedure (§5) against the session's user or identity. QUIC adds a transport, not a policy. Whether an identity may use QUIC at all is one more permission (`quic`) next to the others the extension designs add to the authfile/identities file. |
| UDP reflection and amplification (spoofed source addresses) | QUIC's anti-amplification limit (a server sends at most 3× what it received to an unvalidated address, RFC 9000 §8). Under load, or always with `--quic-retry`, the server answers Initials with a stateless Retry, so a spoofed source cannot even make it keep state. |
| Resource exhaustion on the listener | Limits on concurrent unattached connections (default 64) and per-source handshake rate; connections are cheap to refuse before attach. |
| A peer that is not extended (Go chisel) | It never sees any of this: no `quic` offer is sent without `--extended`, the endpoint request only after `quic` is agreed, and a Go server never answers an offer (0005). A Go client never learns of the listener. |
| Downgrade by blocking UDP | Not prevented, by design: the fallback is the existing, equally secure websocket path. Only performance changes. |
| Fingerprinting of chisel-rs QUIC | Accepted (§8). Deployments that need traffic to look like HTTP/3 should use MASQUE. |

The UDP listener is new attack surface: quinn, rustls and our attach code run on unauthenticated
input. It is opt-in (`--quic`), covered by fuzzing of the attach-stream parser, and gets the same
dependency-update policy as the rest (Dependabot, yanked-crate check).

### 10. Compared with MASQUE (HTTP/3 CONNECT-UDP / CONNECT-IP, crs-10g.13)

Both run over QUIC and get the same transport benefits: no TCP-over-TCP, independent streams,
datagrams, migration. They differ in what sits on top.

| | Custom QUIC data path (this) | MASQUE |
|---|---|---|
| Stack | quinn only | quinn + h3 + HTTP Datagrams/Capsules (`h3-datagram`), or quiche; the Rust h3 datagram support is younger |
| Control plane, auth, ACL | reuses the chisel session as is | HTTP/3 needs its own auth: headers carrying a token from the chisel session, or client certificates |
| TCP tunnels | streams | CONNECT over HTTP/3 (one request per tunnel) |
| UDP and VPN | datagrams with a 1-byte flow id | CONNECT-UDP (RFC 9298) per flow; CONNECT-IP (RFC 9484) for a VPN, with address and route assignment in capsules |
| Per-packet overhead | flow-id varint | quarter-stream-id + context-id varints, plus HTTP framing on streams |
| On the wire | ALPN `chisel-rs/1`: identifiable | ALPN `h3`: looks like ordinary HTTP/3 (like iCloud Private Relay, Cloudflare WARP) |
| Interoperability | chisel-rs ↔ chisel-rs only | third-party MASQUE clients and proxies |
| Fallback when UDP is blocked | the websocket path | the websocket path, or HTTP/2 extended CONNECT (RFC 8441, with capsules) |

**When each wins.**

- **Custom QUIC wins** when what matters is chisel-rs talking to chisel-rs as simply and cheaply as
  possible: least code (one transport under the existing tunnel logic), no second auth scheme,
  the smallest per-packet overhead, and a VPN that reuses crs-10g.2's packet interface unchanged.
  That is the v0.3 goal.
- **MASQUE wins** when the traffic must look like ordinary HTTP/3, when third-party clients should
  be able to use a chisel-rs server (or chisel-rs a third-party MASQUE proxy), or when standards
  conformance is itself the requirement. It costs an HTTP/3 stack, a second auth mapping and more
  framing.

**Recommendation**: build the custom QUIC data path first, behind an internal transport trait
(open a stream to a destination, send and receive datagrams for a flow) that the tunnel and VPN code
use. MASQUE can then be a second implementation of the same trait, or a front that terminates
MASQUE and feeds the same engine, without touching tunnel logic. The VPN benchmark (crs-10g.11)
compares all three paths.

### 11. Bench plan (GitHub-hosted runners only)

Go has no QUIC path, so these are **rust-rust only**, comparing transports within each run, as the
existing Bench compares combos within a run:

- A `transport` input on the Bench workflow (`ws` default, `quic`, `both`). With `both`, each round
  runs rust-rust over websocket and rust-rust over QUIC back to back, and the report adds a
  `quic / ws` ratio column next to the existing ones.
- **Metrics**: the existing ones (connect_ms, latency median and p95, throughput 1/10/100 MB,
  concurrent, CPU and RSS on both sides), plus **UDP forwarding** throughput and loss over a UDP
  remote, and time to the first QUIC-carried tunnel (QUIC attaches after the session, §6).
- **Impaired paths**, where QUIC is expected to win: the runner's loopback shaped with `tc netem`
  (the runners allow `sudo`) at 0.5 % and 2 % loss and 50 ms RTT. Throughput per stream with 50
  concurrent streams shows head-of-line blocking directly. Clean loopback is expected to favour the
  websocket path slightly (QUIC does packetisation and AEAD per packet in user space).
- **Crypto provider check**: one run with quinn on aws-lc-rs as well as ring, comparing server and
  client CPU, to confirm the provider choice in §2 with numbers.
- Ratios within each run, at least two runs per comparison, never measured on the laptop.

### 12. Test plan

- **Unit** (Rust):
  - the pinning verifier accepts exactly the advertised certificate and rejects a different one, a
    malformed hash and a valid CA-signed certificate;
  - the token store: single use, expiry, binding to a session, one outstanding token per session;
  - the stream header and status codec, the flow-id datagram codec, the endpoint JSON;
  - MTU policy (drop and count over-size UDP datagrams; VPN MTU selection and websocket fallback).
- **Extension suite** (`conformance/ext/`, 0005 §6), rust-rust:
  - tunnels of every kind (forward, reverse, SOCKS, UDP, `udpsocks`) work over QUIC, with the same
    log lines as on websocket (the existing parity assertions, re-run with `--quic`);
  - **fallback**: the server advertises a port where nothing answers (or the test drops UDP),
    everything works over websocket, the fallback line is logged, and the first tunnel is not
    delayed;
  - **losing QUIC** mid-session (the server closes the QUIC connection): open tunnels on it end,
    new ones go over websocket, QUIC comes back on retry;
  - **attach security**: a wrong token, a reused token, an expired token and no token are refused
    and logged; streams opened before attach are refused;
  - **pinning**: a server presenting a different certificate is refused by the client;
  - **ACL**: a denied destination is refused identically over both transports; an identity without
    the `quic` permission is not offered the endpoint.
- **Extension suite**, go-rust and rust-go (`TestExtFallback…`): an extended Rust peer with `--quic`
  facing Go behaves exactly like plain chisel. No offer is answered, no endpoint request is sent, and
  no UDP packet is sent to or accepted from the Go side.
- **Extended-but-alone lane** (0005 §5): unchanged expectations; `--quic` requires `--extended`.
- **Migration**: an integration test that rebinds the client endpoint to a new local UDP socket
  (`Endpoint::rebind`) mid-transfer and checks the transfer completes. A real network switch is out
  of scope for CI.
- **Fuzzing**: the attach-stream and datagram parsers get `cargo fuzz` targets, since they read
  unauthenticated or peer-controlled input.

## Consequences

- chisel-rs gets a UDP data plane without a second identity system, a second ACL or a new trust
  root: everything hangs off the authenticated SSH session.
- Tunnel behaviour stays in one implementation: QUIC is a transport under it, selected per tunnel.
  The parity suite and the default mode are unaffected.
- New costs: a UDP listener (attack surface, firewall configuration), quinn and its dependencies
  (no new crypto provider: ring is already in the tree), one more global request and one more
  permission, an extra Bench lane, and two transports to keep behaviourally identical (the
  extension suite's "same assertions on both transports" is what holds that).
- MASQUE remains possible on top of the same transport trait, so starting here does not close that
  door.

## Open questions for review

1. The domain for `quic-endpoint@<domain>` (0005's open question 2).
2. Default port: the same number as the TCP listener (recommended here), or a separate default.
3. Whether v1 should already keep QUIC tunnels across an SSH reconnect (re-attach), which makes
   migration useful even when the control plane's TCP connection breaks. Recommended for v2.
4. Whether the server should always send Retry (`--quic-retry`), at the cost of one round trip per
   QUIC connection, or only under load (recommended).
5. Whether the VPN (crs-10g.2) should *require* the QUIC path when it is available, or treat it as
   an optimisation like every other tunnel. Recommended: an optimisation, with the MTU rule in §8.

## Implementation order (after acceptance)

1. The transport trait in the tunnel crate, with the websocket/SSH implementation behind it and no
   behaviour change (parity suite and Bench unchanged).
2. Server: `--quic`, the listener, the certificate, the token store, `quic-endpoint@…`, the attach
   stream. Client: the pinning verifier, attach, background connect and fallback. Streams only.
3. Datagrams: flow setup on the control stream, UDP remotes and `udpsocks` over QUIC, the MTU policy.
4. The Bench `transport` input and the netem runs; decide the congestion-control and provider
   defaults from them.
5. VPN over QUIC (with crs-10g.2.2), then re-attach (v2), then MASQUE (crs-10g.13) as a second
   transport if it is pursued.

## Amendment 1 (v0.5): the maintainer's rules, applied

Added 2026-12-09 (bead crs-10g.10, v0.5). 0008 predates five maintainer rules and one sibling design;
this section checks the decision against each and changes it where it must. Where it says nothing, the
text above stands. Related: [0017](0017-role-symmetry.md) (role symmetry, proposed), crs-agsy (the direct
peer-to-peer path), [crypto.md](../security/crypto.md) §5 and behaviour rows B-360 to B-362 (`--require-pq`).

### A1. Always encrypted and authenticated (checked, no change)

There is no plaintext path, and no way to configure one:

- Every QUIC connection is TLS 1.3 (RFC 9001). QUIC has no null cipher and no "TLS off" mode, and the
  quinn configs the code builds contain no knob for either. The attach stream, every tunnel stream and
  every datagram are protected by the connection's keys.
- The **only** certificate verifier is the pinning one of §4. There is no `--quic-insecure`, no
  CA-store mode and no "accept any certificate" option, unlike `--tls-skip-verify` on the websocket path.
  An unpinned or mismatching certificate is a failed handshake, not a downgrade.
- **No new trust root.** Everything the QUIC path trusts arrived inside the authenticated SSH session:
  the endpoint, the certificate hash and the single-use, session-bound token (§3). The certificate is
  self-signed and ephemeral; its hash, not a CA, is what is trusted, and the hash is only as trusted as
  the host key the client pinned with `--fingerprint`.
- The one thing that is not encrypted by QUIC is what no TLS 1.3 connection hides: the ClientHello (ALPN
  `chisel-rs/1`, §8) and QUIC's connection-ID and packet-number framing. Nothing secret is in them: the
  token is sent only on the attach stream, after the handshake.
- A peer that cannot do QUIC, or a network that blocks it, gets the websocket path, which is also encrypted
  and authenticated. "Falls back" never means "falls back to something weaker".

**Question A1.1: should the attach proof be bound to the TLS session** (an HMAC of the token under a TLS
exporter secret, RFC 9266 style, instead of sending the token itself)? **Recommendation: no.** The
client has already verified the server's pinned certificate before it sends the token, so the token goes
only to the server whose key the SSH session named. An exporter-bound proof adds code on both sides to
defend against an attacker who already holds the certificate's private key, who could do worse anyway.

### A2. `--require-pq` applies to QUIC's TLS, which changes the crypto provider (revises §2)

0008 §2 chose ring as quinn's provider, to avoid the CPU cost of aws-lc's one-time entropy seeding
(crs-mle). **ring has no ML-KEM groups**; the hybrid groups come only from aws-lc-rs, which is the
provider the websocket TLS already uses for them (B-360). So ring cannot honour `--require-pq`, and
would also make QUIC classical by default where the websocket path prefers a hybrid (crypto.md §5).

**Decision: quinn runs on the aws-lc-rs provider.** Specifically:

- The QUIC TLS configs (server and client) are built from the same group policy as the websocket ones
  (`chisel_core::tls`): hybrids first (`X25519MLKEM768`, `secp256r1MLKEM768`), classical groups after,
  TLS 1.3 only, and with `--require-pq` **only** the two hybrids, so a peer without ML-KEM fails the
  QUIC handshake. The QUIC path then falls back to the websocket path and says why
  (`QUIC unavailable (…): using the websocket path`); a `--require-pq` side that cannot get a PQ QUIC
  handshake never uses a classical one, and the websocket path it falls back to is itself held to
  `--require-pq` by B-360.
- This **supersedes the ring choice** in §2. The crs-mle cost is a fixed 25 to 50 ms of CPU, once per
  process, and only a process that enables `--quic` pays it, and only if it had not already (a TLS
  server, or any aws-lc user in the process, already has). The Bench plan's provider check (§11) stays,
  now measuring the ring/aws-lc difference as a cost of the PQ default, not as a way to choose.
- The negotiated group is logged like B-362 (`QUIC key exchange group: <group>`, info with `--extended`)
  when quinn exposes it. If it does not, the line says what was configured (`hybrids only` or
  `hybrids preferred`), and the unit test pins the config, as B-360's tests do.

**Question A2.1: ring for the default and aws-lc only with `--require-pq`?** **Recommendation: no.** Two
providers in one process make two behaviours to test, and the default would be classical for QUIC where
it is hybrid for everything else. One provider, one policy.

### A3. Role symmetry: either peer can offer the QUIC endpoint (revises §3)

0008 wrote "the server offers, the client connects". Under [0017](0017-role-symmetry.md) the transport
roles (dialer, acceptor) and the session roles (peer) are separate, and a client may accept and a server
may dial. The QUIC mechanism is defined on **session peers**, not on SSH roles:

- The **requester** sends `quic-endpoint@<domain>`; the **offerer** replies with the endpoint, hash and
  token. The requester is the peer that will open the QUIC connection (it runs the quinn client); the
  offerer is the peer that holds the UDP listener (it runs the quinn server). Either peer may be either.
  Today, and in the first slice, the SSH dialer is the requester and the SSH acceptor the offerer, which
  is every session that exists until 0017's dial and accept flags land.
- **A peer is an offerer only when it listens**: a node with `--quic` has a UDP listener and offers; a
  node without one answers a request with a failure ("not now", §3). A NAT'd node simply never offers.
  When both peers can offer, the SSH dialer requests first and the acceptor's request while one is
  pending or attached is answered with a failure: one QUIC connection per session.
- `Addr` when the offerer sets none: **the host the requester used to reach it**, when the requester
  dialled (§3, unchanged). When the requester is the SSH acceptor it did not dial and knows only the
  other end's TCP source address: it uses that IP with the QUIC port. Behind NAT or a UDP load balancer
  the offerer sets `--quic-advertise`, as in §2.
- **The performer's policy decides** (0017 §2): the offerer's own policy governs who may attach to its
  listener and what streams may do; the exit decision procedure of §5 runs on the peer that performs the
  action, with that peer's files. QUIC adds no policy of its own.
- The code is written peer-neutral (a `QuicLink` that is told its role), so 0017's B5 makes a dialing
  server and an accepting client work without touching the QUIC code.

**Question A3.1: does the requester have to be the SSH dialer?** **Recommendation: no, but the first slice
implements only that case**, and tests the neutral parts (token store, codec, verifier) in isolation, so
nothing built now has to change when the other direction is wired.

### A4. Defaults off, with easy overrides (checked, with one decision)

- **Off by default at every level**: nothing listens and nothing is offered without `--extended` **and**
  `--quic`; `--quic` without `--extended` is an error (`flag --quic requires --extended`, the 0005 §1
  rule), and without an extension domain too (wire names, 0005 §4). `Config.quic` (library) is `false`.
- **Easy to raise**: `--quic` alone is enough: it binds UDP on the TCP port (§2), advertises the host the
  peer dialled, and uses a generated certificate. The other flags (`--quic-listen`, `--quic-advertise`,
  `--quic-retry`, `--quic-congestion`) are all optional refinements.
- **Easy to tighten**: `--quic` is the node-wide switch, and leaving it off is the tightening. A
  per-identity switch comes with the identities file work, not before.

**Question A4.1: is `quic` a per-identity permission** (§9 says "one more permission next to the
others")? **Recommendation: a node-level switch for v0.5, with an optional per-identity `"quic": false`
deny later.** QUIC is a transport, not a feature: every stream and flow still passes the identity's own
ACL, so QUIC grants no reach. A default-deny permission would make `--quic` useless for password users
for no gain in safety; a per-identity deny covers the operator who wants to exclude an identity. The
identities file rejects unknown fields, so the field lands with its own bead, not the first slice.

### A5. Live reload for what QUIC adds

QUIC adds **no file**. The things it adds reload as follows:

- **The certificate** rotates: a fresh one every 24 hours (and on `--quic` start), installed with
  quinn's `Endpoint::set_server_config`, so new handshakes use the new certificate while attached
  connections keep running. The advertised hash is always the current certificate's; a token issued
  against the previous certificate stays valid for its 30 seconds, so the server keeps the previous
  certificate for one token lifetime (a client that fetched the hash just before a rotation still
  connects).
- **Revocation** is the existing one: a removed or changed identity closes its sessions (0006 §5), and
  closing a session closes its attached QUIC connection (§6). No QUIC-specific revocation exists, so none
  can lag.
- **Settings** (`--quic-advertise`, `--quic-retry`, limits) are flags. They follow the flag-reload story
  of crs-3j2z when flags reload; QUIC invents no mechanism of its own. The listen address changes only
  with a restart, like the TCP one.

**Question A5.1: rotation period.** **Recommendation: 24 hours,** with the previous certificate kept for
one token lifetime. It is short enough that a leaked certificate key (memory disclosure) expires on its
own, long enough that nobody sees churn.

### A6. The direct peer-to-peer path (crs-agsy) is a later extension of the same mechanism

The direct path is the same exchange between two non-server nodes, with the chisel session as the
introducer. The first slice reserves what it needs and builds none of it:

- **Same primitives.** A node that can be reached (IPv6, an open port, hole-punched) is an offerer; the
  node that wants to reach it is a requester. The endpoint, the certificate hash and the token are
  minted by the offerer and **relayed** by the server between two authenticated sessions
  (`quic-introduce`, version 2 of `quic`). The transport is the same QUIC, the same pinning verifier,
  the same attach stream, and the same aws-lc provider and `--require-pq` rule: a direct path is exactly
  as encrypted and as post-quantum as the relayed one.
- **Reserved now, so v2 is not a break**: the endpoint JSON ignores unknown fields; the attach stream
  begins with a **version byte (`1`) and a purpose byte (`0` = attach to this session)**, where a later
  purpose is "attach to an introduced peer"; the status reply is one byte with codes reserved for
  "refused" and "busy".
- **Policy stays on a party the operator trusts.** Once packets go node to node the server no longer sees
  them, so per-flow checks cannot run there. The design keeps the control where it can be: the introduction
  is a request to the server, checked against the requester's grant (who may reach whom, the same lists as
  0013 §10), audited, revocable (revoking the session ends the introduction's validity), and the offerer
  applies its own policy to what arrives. A grant that allows nothing introduces nothing. That is crs-agsy's
  record to write; this one only keeps the door open.
- **Hole punching** (simultaneous open through each node's server-reflexive address) needs a second
  datagram-level exchange and is out of scope here; nothing in the attach design prevents it.

**Question A6.1: does the first slice include any introduction code?** **Recommendation: no, only the
reserved bytes and the neutral `QuicLink`.**

### A7. The questions of 0008 that this amendment answers

1. The domain for `quic-endpoint@<domain>`: the runtime domain of 0005 §4 (`--extension-domain`), like
   every other wire name. Settled by the implementation of 0005.
2. Default port: **the same number as the TCP listener**, as recommended.
3. Re-attach across an SSH reconnect: **still v2**.
4. Retry: **only under load**, as recommended; `--quic-retry` forces it.
5. The VPN: **an optimisation**, with the MTU rule of §8, as recommended.

### A8. Implementation order, revised

1. **Slice 1 (bead crs-10g.10, this amendment's first code)**: the `quic` capability (version 1, wire
   names), the `quic-endpoint` global request and its reply, the token store, the pinning verifier, the
   server's QUIC listener with attach-before-use, the client's connect and attach, on quinn with the
   aws-lc provider and the `--require-pq` policy. Streams carry **nothing** yet: the attach stream is the
   only stream, and any other stream or datagram is refused (§4.4). Rows B-410 upward.
2. **Slice 2**: data streams (§5): header, exit decision procedure, status byte, `pipe_remote`; tunnels use
   QUIC once attached, fall back on loss (§6).
3. **Slice 3**: datagrams, flow setup, the MTU policy (§8), UDP remotes and `udpsocks` over QUIC.
4. **Slice 4**: certificate rotation (A5), `--quic-retry`, limits, the extension-lane suite's fallback and
   attach-security tests; the Bench `transport` input and the netem runs (§11).
5. 0008's steps 5 onwards: VPN over QUIC, re-attach (v2), then the direct path (crs-agsy, A6) and MASQUE
   (crs-10g.13).

### A9. Threat model

New rows for `docs/security/threat-model.md` (§4.2 gets a "QUIC data path" subsection with slice 1):

| ID | Threat | Mitigation |
|---|---|---|
| T-QUIC-1 | **S**: an impersonated QUIC server | pinned certificate hash from the SSH session (§4, A1); no other verifier exists |
| T-QUIC-2 | **E**: a connection uses the QUIC path without a session | attach-before-use; a wrong, used, expired or absent token closes it; 5 s attach deadline (§4) |
| T-QUIC-3 | **I**: a classical handshake where PQ was required | `--require-pq` restricts the QUIC TLS groups to the hybrids (A2); no fallback to a classical QUIC |
| T-QUIC-4 | **D**: unauthenticated UDP floods | the unattached-connection cap and anti-amplification (§9); Retry under load |
| T-QUIC-5 | **T**: token replay or theft | single-use, 30 s, session-bound, one outstanding per session (§3) |
