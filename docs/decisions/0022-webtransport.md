# 0022: A WebTransport endpoint, so web pages can join a node over HTTP/3 (v0.5)

Status: proposed (bead crs-2zg5). Design only: no code until the maintainer accepts it.

Builds on [0005](0005-extension-mode.md) (extension mode), [0006](0006-client-key-identity.md)
(key identities and their ACL), [0008](0008-quic-data-path.md) (the QUIC listener, the ephemeral
certificate, the single-use token and the stream and datagram framing) and
[0009](0009-masque.md) (MASQUE, the other user of HTTP/3). Protocol sections (§) refer to
[protocol.md](../protocol.md). Facts about crates, browsers and the draft were checked on
2026-12-12; what could not be checked says so.

## Context

A web page cannot open a UDP socket or a raw QUIC connection, and a chisel client cannot run in it
today. Low-latency real-time browser apps (audio, input and sensor streams to a nearby node) use
WebRTC for that, with its signalling and NAT machinery, although the node they talk to is a server
they can already reach.

**WebTransport** is the one QUIC API a page has: a session over HTTP/3, opened with an extended
CONNECT (RFC 9220), carrying bidirectional and unidirectional streams and unreliable datagrams
(RFC 9297). It is an IETF draft, not an RFC:
[draft-ietf-webtrans-http3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/) is at -17
(2 November 2026, working group last call), and the
[W3C API](https://www.w3.org/TR/webtransport/) is a Candidate Recommendation (30 July 2026).

Constraints:

- off by default, `--extended` only, never visible to a Go peer, the Go wire unchanged;
- the same identity and ACL as a chisel session, deny by default (0006 §8);
- no password in a URL, and no secret anywhere a log or a proxy keeps URLs.

## Decision

### 1. Shape: one UDP port, two ALPNs, one HTTP/3 layer

**The server's QUIC listener (0008 §2) also serves HTTP/3.** `chisel server --extended
--webtransport` binds it (the same socket when `--quic` is on too; `--webtransport` alone binds it
without offering chisel's data path). The listener's ALPN list is `chisel-rs/1` (only with
`--quic`) and `h3` (only with `--webtransport`, and later `--masque`). After the handshake the
negotiated ALPN picks the handler:

| ALPN | Handler | First thing required |
|---|---|---|
| `chisel-rs/1` | 0008's attach (unchanged) | a session token on the attach stream |
| `h3` | the HTTP/3 layer | an extended CONNECT, dispatched on `:protocol` |

`:protocol` then picks the feature: `webtransport` or `webtransport-h3` here; `connect-udp` and
`connect-ip` for MASQUE (0009). **There is one HTTP/3 layer for both**, because the server has
sent its SETTINGS before it knows which the peer wants, so two HTTP/3 stacks cannot share an ALPN.
Anything else on `h3` gets 404 and nothing more.

Path: `/.well-known/chisel-rs/webtransport/v1`. It holds no secret. Another path is 404. The `v1`
versions the framing of §2.

**What HTTP/3 needs that 0008 does not,** so slice 1 sets it per connection once the ALPN is
known: unidirectional streams (today the listener allows none; the control and QPACK streams need
at least three) and DATAGRAM frames. Whether browsers accept the limit being raised after the
handshake, or need it in the transport parameters, is for the interop test.

**Limits are separate per ALPN.** `h3` gets its own cap on unattached connections (default 64), so
browsers and scanners cannot use up the slots chisel clients attach through (T-QUIC-4).

**SETTINGS.** No version of the draft is spoken by every browser, so the server advertises the
union and accepts both `:protocol` values:

| Setting | Code point | Value | For |
|---|---|---|---|
| `ENABLE_CONNECT_PROTOCOL` | `0x08` | 1 | RFC 9220 |
| `H3_DATAGRAM` | `0x33`, and the old `0xffd277` | 1 | RFC 9297, and Chrome's older code point |
| `ENABLE_WEBTRANSPORT`, old max sessions | `0x2b603742`, `0x2b603743` | 1 | draft-02 |
| max sessions (draft-07) | `0xc671706a` | 1 | reported as what Safari needs ([h3#347](https://github.com/hyperium/h3/issues/347)) |
| `SETTINGS_WT_ENABLED` (draft-17) | `0x20b8933b` | 1 | current draft |

The server does **not** advertise the draft's flow-control settings, since it does not implement
those capsules, and allows one WebTransport session per connection. QUIC's own limits apply.

**A known gap: `RESET_STREAM_AT`.** Draft-17 requires the reliable-reset frame for stream resets.
quinn 0.11.12 does not have it (open upstream:
[quinn#2954](https://github.com/quinn-rs/quinn/pull/2954),
[quinn#3081](https://github.com/quinn-rs/quinn/pull/3081)), so no quinn-based server can be fully
conforming to -17 today. Without it, a reset sent very early may lose the header that ties the
stream to its session; the server then only has a stream it cannot place, and drops it.

### 2. What a page gets, and how it maps onto remotes

A page is a **leaf**: it opens tunnels out through the node, like the entry side of a forward
remote. It is not a chisel peer: no SSH, no `config`, no listeners.

| chisel remote | In the page | Framing |
|---|---|---|
| forward TCP `host:port` | one bidirectional stream per connection | 0008's stream header |
| forward UDP `host:port/udp` | datagrams, one flow id per destination | 0008's flow setup (B-417) |
| `socks`, `udpsocks` | refused: the page names each destination itself | |
| reverse `R:…`, `stdio` | not in v1 (below) | |

**Attach.** After `transport.ready`, the page opens the first bidirectional stream and writes
`[version=1][purpose=0][32-byte token]`, the bytes 0008's attach stream uses. The server answers
one status byte (0 = attached) and keeps the stream open as the control stream. Before that it
accepts no other stream and no datagram, and it closes a session that has not attached within 5 s.

**TCP.** The page opens a stream and writes `u16 length | "host:port"`. The server runs the exit
side's decision procedure (§5.3: ACL, then dial before accept) and answers `0`, after which the
stream is a plain byte pipe, or `1 | u16 length | reason` with Go's refusal text. Logs and stats
lines are those of any tunnel.

**UDP.** The page writes the same header with `host:port/udp`. The answer is `0 | u32 flow-id`.
Each datagram is then `u32 flow-id | payload`, both ways (the browser adds HTTP's quarter stream
ID itself). The setup stream stays open for the flow's life; closing it ends the flow. A payload
larger than `transport.datagrams.maxDatagramSize` minus 4 cannot be sent, and one too large from
the target is dropped and counted (B-418). `CHISEL_UDP_DEADLINE` and a per-session flow limit
apply.

This is the framing chisel-rs already uses between its own peers (B-415 to B-418), so the exit
side is one implementation. It becomes a **public** format once a page depends on it: that is why
the path carries `v1`.

**The ACL** is the intersection of two things, both checked on the server for every open:

1. the identity's live `remotes`, matched on the same `UserAddr()` string as a forward remote, so
   one rule governs SSH, QUIC, MASQUE and a page;
2. the token's **scope** (§4): an exact list of destinations.

**Reverse remotes** (the server opens a stream or sends datagrams to the page) are possible in
WebTransport, since a page can accept incoming streams. v1 leaves them out: they need a listener on
the server whose lifetime and ownership follow a page that comes and goes, and no use has asked for
it yet. The attach stream's purpose byte and the version in the path leave room.

**Role symmetry (0017).** The endpoint belongs to whichever node runs the QUIC listener and holds
the identities; today only a server does, and a client with `--accept` gets the same code when 0017
lands. The token request is sent by whichever peer holds a session with that node. The one stated
asymmetry is the page: a browser can neither listen nor dial a raw socket, so it is only ever the
entry end.

### 3. The certificate

A page can trust the node in two ways. **The default is the operator's WebPKI certificate when
there is one, and an ephemeral certificate pinned by hash otherwise**, as 0009 §4 does for MASQUE.

**Operator certificate (`--tls-cert`/`--tls-key` or `--tls-domain`).** Presented for `h3` when
the SNI matches. The page passes no hashes. `--webtransport-cert ephemeral` overrides.

**Ephemeral certificate and `serverCertificateHashes`.** The browser rules (W3C §6.9) are: X.509v3,
current time inside the validity period, a validity period of **no more than two weeks** (MDN says
"less than 2 weeks"), a key that includes ECDSA P-256, no RSA, and a SHA-256 hash of the
certificate. The option needs a dedicated connection (`allowPooling` false, the default).

0008's certificate is already ephemeral, self-signed ECDSA P-256. **One thing does not fit:** it is
built with rcgen's default validity, which spans centuries, and a browser rejects that. So:

- `not_before` = now minus 1 hour (clock skew), `not_after` = `not_before` plus **13 days**;
- rotated **every 24 hours** (0008 amendment 1, A5, not built yet; this is its first user);
- the next certificate is generated one period ahead, and the mint reply carries **both** hashes,
  `current` and `next`, so a page that got them just before a rotation still connects
  (`serverCertificateHashes` is a list);
- one certificate serves `chisel-rs/1` and `h3`: chisel clients pin the hash and ignore validity,
  so they are unaffected, and they keep being told the current hash;
- the TLS config picks the certificate by ALPN and SNI, so `chisel-rs/1` always gets the
  ephemeral one, even with an operator certificate.

**The hash reaches the page over an authenticated channel:** the mint reply travels inside the SSH
session (host key pinned by `--fingerprint`) to the app's backend, which gives it to its page over
HTTPS. The page trusts the node exactly as far as it trusts the origin that served it. **The server
never serves the hash on an unauthenticated HTTP path.**

**`--require-pq`** restricts `h3` to the hybrid groups, as for the rest of the listener (0008 A2).
A browser that offers none over QUIC fails the handshake. Which browser versions offer them over
QUIC was not checked.

### 4. Authentication: a short-lived token bound to an identity

A page holds no chisel key and must never hold a password. **A node that already has a key identity
mints a grant for the page.** The typical minter is the web app's backend.

**Permission.** The identities file gains an optional field; without it the identity can mint
nothing (deny by default, 0006 §8; unknown fields fail the load):

```json
"app-backend": {
  "keys": ["ssh-ed25519 AAAA…"],
  "remotes": ["^127\\.0\\.0\\.1:9000(/udp)?$"],
  "webtransport": { "max-sessions": 32, "max-lifetime": "12h" }
}
```

**Minting.** A session that agreed the `webtransport` capability (version 1) sends the SSH global
request `webtransport-token@<domain>`:

```json
{"Remotes":["127.0.0.1:9000/udp","127.0.0.1:9000"],"Origin":"https://app.example","Lifetime":14400}
```

and gets:

```json
{"Url":"https://node.example:443/.well-known/chisel-rs/webtransport/v1",
 "CertSha256":["<hex>","<hex>"],"Token":"<base64url, 32 random bytes>","Expires":60}
```

- **Scope:** `Remotes` is 1 to 16 exact destinations (no pattern, no `*`, no `socks`, no `R:`),
  each of which the identity's `remotes` must allow now, or the whole request is refused. The ACL
  is checked again at every open (§2), so a reload narrows live pages.
- **Origin:** the token works only from this `Origin`, which must also be in the server's list.
- **Expiry:** `Expires` is how long the token can be redeemed (60 s). `Lifetime` is how long the
  session it opens may last, capped by the identity's `max-lifetime` (default 1 h).
- **Single use.** Redeeming removes it, atomically (0008's token store). Several may be
  outstanding, one per page, bounded by `max-sessions` counted with live sessions. Only a hash is
  kept in memory, and neither token nor grant is logged.
- **`Url`** is `--webtransport-advertise` if set, else the host the minter dialled, which the minter
  may need to replace if it reached the node by an internal name. `CertSha256` is absent with an
  operator certificate.
- **Bound to the minting session.** When that session ends, or its identity is revoked (0006 §5),
  every outstanding token is void and every page session it minted is closed. So the minter stays
  connected while its pages are in use.

**The token is never in the URL, a header or the subprotocol list.** It goes on the attach stream,
inside TLS. Headers are not portable anyway: the `headers` constructor option is Chrome 157,
Firefox 160 and Safari preview only.

**Replay.** A redeemed or expired token is refused. WebTransport cannot start in 0-RTT (draft -17
§3.2), and the listener enables none. A token stolen from the page before it is used gives its
thief one session with the same small scope, from a client that can forge `Origin`; the 60 s window
and single use bound that, and the real page's attach then fails, which is logged.

**Origin check.** The draft requires the server to verify `Origin`. `--webtransport-origin` is
repeatable and **required**: without one the server refuses to start. `*` is accepted explicitly,
with a warning. A wrong or missing origin gets 403. It protects against other websites, not against
native programs, which the token does.

**Audit.** Mint, refusal, attach and close are audit events with identity, key fingerprint, origin,
scope and peer address (B-423).

Alternatives considered:

- **A password on an HTTP endpoint** that returns a token: it puts a chisel password into pages.
  Rejected.
- **A signed, self-contained token** (no minting session): revocation would need a list, and
  replay a store. Rejected for v1.
- **The page holds an ed25519 key** and signs in itself: no browser API ties a signature to the TLS
  session portably, and it moves a long-lived credential into web storage. A later option for the
  WASM client (crs-9m5h) is running SSH itself over one WebTransport stream; this design does not
  block it.

### 5. Defaults

| Default | Override |
|---|---|
| nothing listens, nothing is advertised | `--extended --webtransport --identities F --extension-domain D` (all required) |
| the server's TCP port number on UDP | `--quic-listen` |
| URL host: the one the minter dialled | `--webtransport-advertise HOST:PORT` |
| operator certificate if configured, else ephemeral | `--webtransport-cert ephemeral` |
| no allowed origin (start-up error) | `--webtransport-origin ORIGIN`, repeatable |
| no identity may mint | the identity's `webtransport` field |
| token redeemable 60 s, session at most 1 h | the field's `max-lifetime` (the 60 s is fixed) |

`--webtransport` without `--extended` is an error (0005 §1). No Go peer sees any of it: the
capability is offered only with `--extended`, and a Go client never speaks to the UDP port.

### 6. Crates: a narrow server on quinn, with `web-transport-proto` for the wire codecs

Checked on crates.io and the repositories on 2026-12-12:

| | What it is | Latest | Maintenance | What matters here |
|---|---|---|---|---|
| [`wtransport`](https://github.com/BiagioFesta/wtransport) 0.7.2 | full client and server over quinn | 2026-08-11 | about 1.5 M downloads; one main author; commits to 2026-11 | README: "not considered completely production-ready". Its own endpoint. Accepts only `:protocol=webtransport` and lacks `SETTINGS_WT_ENABLED` (#328, #332). An open report of unauthenticated memory exhaustion (#330) |
| [`web-transport-quinn`](https://github.com/moq-dev/web-transport) 0.14.0 | WebTransport over a quinn connection you give it | 2026-11-23 | very active (MoQ project); 3.3 M downloads; frequent breaking releases | The nicest API. **Depends non-optionally on `rind` and `rind-rustls`,** a second cryptography library (used for Retry, reset and handshake tokens), against 0008's one-provider rule. Takes over the whole HTTP/3 connection. Only `webtransport` (#605) |
| `h3` 0.0.9, `h3-quinn` 0.0.12, `h3-datagram` 0.0.3, [`h3-webtransport`](https://github.com/hyperium/h3) 0.1.3 | hyperium's HTTP/3, 0009's choice | 2026-12-10 | hyperium; README: "still very experimental" | One stack for MASQUE and WebTransport. **Advertises only the draft-02 settings, so Safari cancels its CONNECT** ([#347](https://github.com/hyperium/h3/issues/347); fix open in [#363](https://github.com/hyperium/h3/pull/363)). Needs an "I accept breaking changes" feature |
| `web-transport-quiche` 0.9.0 | the same over quiche | 2026-11-23 | same repository | quiche and BoringSSL: rejected for the reasons in 0009 §2 |
| `web-transport-proto` 0.7.0 | **codecs only**: SETTINGS, CONNECT (with QPACK and Huffman), capsules, stream headers | 2026-11-23 | same repository; 4.3 M downloads | Depends on `bytes`, `http`, `sfv`, `thiserror`, `tokio` (traits), `url`: **no QUIC and no crypto.** Only `webtransport` |

**Recommendation: write the server side ourselves on our own quinn listener, using
`web-transport-proto` for the codecs.** Pinned exactly; if a fix we need (`webtransport-h3`) lags
upstream, vendor it with the patch noted, as with russh (0001).

- What we write is small: the control stream and SETTINGS, one request stream per session, the
  session prefix on streams and datagrams, and the close capsule. A server with one session per
  connection and no QPACK dynamic table needs no general HTTP/3.
- The ALPN dispatch, the certificate, the crypto provider, the token store, the limits and the
  close paths stay ours, shared with 0008.
- The parsers read unauthenticated input; they get fuzz targets and deadlines on every partial
  read, which is what `wtransport`'s open report is about.

**The cost is MASQUE.** 0009 recommends `h3` and `h3-datagram`, and `web-transport-proto`'s
request decoder rejects `connect-udp`, with its QPACK code private. When MASQUE is built, the one
HTTP/3 layer either exposes that QPACK decoder (a small patch) and adds 0009's "narrow HTTP/3"
(0009 §2, mitigation 2), or both move to `h3` if `h3-webtransport` has matured by then. 0009's spike
should decide, with this layer as one of its two candidates. 0009's table of `h3` versions is also
out of date.

### 7. Browsers, and the interop test plan

From [MDN's compatibility data](https://github.com/mdn/browser-compat-data/blob/main/api/WebTransport.json):

| | WebTransport | `serverCertificateHashes` | Notes |
|---|---|---|---|
| Chrome | 97 | 100 | |
| Firefox | 114 | 125 | [wtransport#224](https://github.com/BiagioFesta/wtransport/issues/224) reports past connection trouble |
| Safari, iOS Safari | 26.4 | 26.4 | **Field reports say hashes fail** on 26.5 and 26.6 while a trusted certificate works ([h3#347](https://github.com/hyperium/h3/issues/347) comments). The [WebKit 26.4 notes](https://webkit.org/blog/17862/webkit-features-for-safari-26-4/) do not mention hashes. Not verified by us |

So **Chrome and Firefox are supported; Safari is supported with an operator certificate, and
pinned hashes on Safari are unverified** until someone tests them on a Mac. Which draft each
browser speaks was not verified from a primary source; the interop test records the negotiated
settings.

**Tests:**

- **Unit and integration (Rust):** codec glue; attach, token single use, expiry, origin, scope and
  ACL; session end and revocation closing pages; limits; certificate validity and rotation; the
  `chisel-rs/1` path unchanged beside `h3`. A test client built on the same codecs, plus fuzz
  targets.
- **Browsers in the container harness (crs-ponb):** headless Chrome and headless Firefox load a
  small test page from a secure context, connect with `serverCertificateHashes`, and run: a TCP
  echo stream, a UDP echo with datagrams and its round-trip time, a refused destination, a reused
  token, a wrong origin, and a connection made after a rotation. Once with an operator certificate
  from a test CA. Then over the harness's shaped WAN links.
- **Safari:** a documented manual run of the same page on macOS and iOS. A Linux WebKit build
  does not use Apple's network stack, so it would not test this.
- **Parity:** the suite is unchanged, also in the `EXTENDED=1` lane.

### 8. Threat model

Rows T-WT-1 to T-WT-10 in [threat-model.md](../security/threat-model.md) §4.16. The new boundary:
**a web page, holding only a grant, reaches destinations from the node's network position.** The
page is public code on a device the operator does not control, so the grant, not the page, is the
limit.

## Implementation order

Proposed slices, not filed until this record is accepted. Each goes through red, green, refactor
and its own pull request. Crate choice is proven by W2 (go or no-go: if browsers reject the narrow
server for reasons that cost more than patching `h3`, revisit §6).

1. **W1:** the listener serves two ALPNs: per-ALPN limits, the certificate with 13-day validity,
   rotation and two hashes. No WebTransport yet; `chisel-rs/1` unchanged.
2. **W2:** `--webtransport`: SETTINGS, extended CONNECT, path and origin, refusals. Headless Chrome
   and Firefox reach `ready`.
3. **W3:** grants: the identities field, the mint request, the attach stream, audit, revocation.
4. **W4:** TCP streams with the scope and ACL check.
5. **W5:** UDP datagram flows.
6. **W6:** the browser lane in the container harness (with crs-ponb), docs and behaviour rows.
7. **W7:** the operator certificate on `h3`, and the Safari manual run.

Then crs-9m5h (the WASM client) builds on W3 to W5.

## Consequences

- A page reaches a node with one library-free API, with 0006's identities deciding what it may do,
  and no WebRTC signalling.
- The server gains a second kind of unauthenticated UDP input (HTTP/3), opt-in.
- chisel-rs owns a small HTTP/3 server layer and tracks a moving draft and three browsers.
- An app using it needs a backend that stays connected as a chisel-rs client.
- New costs: one dependency (`web-transport-proto`, with `sfv`), browser containers in CI, and a
  manual Safari check.

## Open questions

1. **Should a grant outlive the minting session?** *Recommendation: no* (v1). It keeps revocation
   immediate and needs no token database. Revisit if a short-lived script wants to mint.
2. **A CLI minter** (`chisel web-token`, holding its session and printing grants)? *Recommendation:
   library API and SSH request first;* add the command when an app that is not in Rust needs it.
3. **Scope as exact destinations only?** *Recommendation: yes.* Patterns can be added without a
   break; removing them could not.
4. **Ephemeral certificate even when an operator certificate exists?** *Recommendation: no:* prefer
   the operator's, which also covers Safari.
5. **Session lifetime default of 1 h.** *Recommendation: 1 h, raised per identity.* A page
   reconnects with a fresh grant.
6. **Reverse remotes for pages?** *Recommendation: not in v1;* file a bead when a use appears.
7. **Should MASQUE and WebTransport be decided together?** *Recommendation: yes:* accept the one
   HTTP/3 layer rule of §1 now, and let 0009's spike choose between extending it and `h3`.
8. **WebTransport unidirectional streams?** *Recommendation: not used in v1;* the server resets any a
   page opens. (HTTP/3's own control streams are not these.)
