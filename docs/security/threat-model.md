# Threat model

Status: v0.3, written for crs-wwxa.7 (security epic crs-wwxa) and extended by each decision since. It covers
the Go-compatible core and every `--extended` feature from [0005](../decisions/0005-extension-mode.md) on,
one section of §4 per feature. Each section's heading says whether the feature is built, built in part or
**as designed**; in a design section the rows say "design" where the control is not in code yet. How the
pieces fit is in [architecture.md](../architecture.md); behaviour rows (B-nnn) are in
[behaviour.md](../behaviour.md).

Method: assets, trust boundaries and attackers first, then STRIDE (**S**poofing, **T**ampering,
**R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege) per feature.
Each threat has an id. A threat is **mitigated** (control, with where it lives and what tests it), an
**accepted risk** (a decision, with the reason), or a **gap**, which is a bead under crs-wwxa, labelled
`security` and `v0.3`. Beads that already existed are linked rather than duplicated.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Tunnelled traffic and the destinations behind a server | confidentiality and integrity of what users send; the server's network position |
| Server host key | its fingerprint is what clients pin; a stolen key lets an impostor pass |
| Credentials: `--auth` and authfile passwords, client ed25519 keys, TLS keys, chain-file credentials | account takeover |
| Identities and policy files (authfile, identities file, policy files of 0013) | decide who may do what; tampering is privilege escalation |
| Networks reachable from a server, and networks a client offers (reverse VPN) | the real prize: an internal LAN behind either end |
| Server and client availability | a tunnel is often the only way in |
| Saved profiles and the app's secrets (0010 §12) | a profile names a server and its pin; its secrets are the user's credentials |
| Logs and the audit trail | evidence; must hold no secrets |
| Admin keys and signing keys (0015) | one key approved on many nodes changes policy fleet-wide; the highest-value credential |
| The binary and its supply chain | covered by crs-wwxa.1 to .5 and .14, not here |

## 2. Trust boundaries

```mermaid
flowchart LR
  subgraph clienthost [client host]
    app[local apps] --> cproxy["client listeners<br/>L remotes, vpn-socks, vpn-http"]
    ctl["control socket (0011, not built)"]
    cfiles["--identity key, chain file"]
  end
  subgraph net [untrusted network]
    hp["HTTP proxy / TLS / WebSocket path"]
  end
  subgraph serverhost [server host]
    srv[chisel server]
    sfiles["authfile, identities file,<br/>policy files, host key"]
    sproxy["server proxies (0013)<br/>@local consumers"]
    log[logs]
  end
  cproxy -- "SSH inside WebSocket" --> hp -- "SSH inside WebSocket" --> srv
  srv --> dest[destinations]
  srv -. "reverse flows (0013)" .-> offered["client's offered networks"]
  sfiles --> srv
  sproxy --> srv
```

| Boundary | What crosses it | Who is trusted on each side |
|---|---|---|
| Client to server (the SSH session) | `config`, channels, extension requests | the server trusts a client only as far as its user or identity; the client trusts the server **only if it pinned the fingerprint** (B-065) |
| WebSocket and HTTP proxy path | bytes: TLS if used, then WebSocket, then SSH | none: everything on it is the network attacker's. Integrity and secrecy come from SSH (and TLS); the HTTP proxy only relays |
| Server to its destinations | dials from the server's network position | destinations trust the server host |
| Server-side proxy consumers (0013 §5) | SOCKS5 or HTTP `CONNECT` on the server host | **all** local processes are one consumer, `@local`, unless `--vpn-offer-consumers` names consumers that log in |
| Client to its offered networks (0013) | reverse flows dialled by the client's forwarder | the client trusts the server only for what it **offered** (0013 §4) |
| The control socket (0011 §8, not built) | add, remove and list mappings | the client's own OS user only |
| The identities and policy files | permissions on a running server | whoever can write them is an administrator |
| Fleet admin (0015, design) | `admin@D` channel: describe, plan, apply of signed bundles | a node trusts an admin only for its grant's scopes, inside the node's own `admin-limits`; the admin trusts a node only for what it pinned |
| Chain hops (0012) | session inside a channel of the previous hop | each hop is trusted independently, authenticated and pinned on its own |
| Admin relay (0020, design) | a nested SSH session in a channel one or more carriers splice between an admin and a target | each carrier is trusted to move bytes and to refuse, never to authenticate; the target trusts the admin only by the key in its own identities file, and the admin trusts the target only by the key pinned in its fleet file |
| The app's profile file, secret store and imports (0010 §12) | saved profiles, secrets, node configs imported from elsewhere | the app trusts only the user's own OS account and keychain; an imported config is untrusted input, and its server is trusted only once its fingerprint is pinned |

## 3. Attackers

| Attacker | Can | Cannot (by assumption) |
|---|---|---|
| **Malicious client** | connect, try credentials, send any SSH message and any extension payload, open channels and flows, offer prefixes or request mappings, flood | read the server's files, bypass its policy by lying (the server re-checks everything) |
| **Compromised server** | see every tunnel it terminates, answer `config` and extension requests as it likes, open channels to its clients, assert any `Via` | break a client's own checks: the client's offer set and its lists are enforced locally (0013 §4) |
| **Local user** on either host | connect to loopback listeners and sockets, read process lists and world-readable files, race file operations | act as root or as the chisel user |
| **Network attacker** | observe, drop, modify, replay and inject between client and server, run a rogue server on a path | break SSH or TLS primitives |

A compromised host (root) is out of scope: it owns everything the process owns.

## 4. STRIDE per feature

Mitigation links point to rows in [behaviour.md](../behaviour.md), decisions and code. "Test" names the test
or suite.

### 4.1 Plain tunnels and SOCKS (Go-compatible)

| Id | Threat | Mitigation |
|---|---|---|
| T-AUTH-2 | **S**: a client without `--fingerprint` does not check the host key, so a network attacker or rogue server is accepted | mitigated when pinned: B-065, B-066 (`TestFingerprintMatching`, `TestFingerprintMismatch`); **gap** for the default: crs-wwxa.18 warns in extended mode. Go parity keeps the default |
| T-AUTH-1 | **S/E**: online password guessing, no throttling | gap: crs-wwxa.17. Today failures are logged only (B-075) and compared in constant time (B-076) |
| T-AUTH-3 | **E**: a server with no `--auth` and no authfile lets everyone in, including `--reverse` and `socks` remotes | accepted risk, Go parity (B-070); warned in extended mode by crs-wwxa.18 |
| T-NET-1 | **I/T**: no TLS means the WebSocket carries SSH in clear; SSH still encrypts and authenticates | mitigated by SSH (host key fingerprint); TLS adds server authentication through a CA (B-084). Two sharp edges are Go parity: giving only one of `--tls-key` and `--tls-cert` silently serves plain HTTP (B-081, `TestServerHalfTLSConfigurationStaysPlainHTTP`), and `--tls-skip-verify` accepts any certificate (B-085). The extended-mode warnings (crs-wwxa.18) should cover both; review: crs-wwxa.10 |
| T-PLAIN-1 | **E**: a user reaches destinations or binds reverse listeners beyond their rights | per-user address ACL checked at `config` and on every channel against the live index (B-077, B-078, B-079); reverse listeners need `--reverse` (B-101); unanchored patterns are warned about (B-073); conformance tests in all four combos |
| T-PLAIN-2 | **E**: SSRF into the server's own network or metadata service through a tunnel | accepted for plain remotes (the ACL is the operator's, Go parity); for the extension features it is closed by the internal-address rule (§4.7) |
| T-PLAIN-3 | **D**: unauthenticated connections, half-open handshakes, huge UDP flows, many channels | partly mitigated: `CHISEL_CONFIG_TIMEOUT` closes a connection with no `config` in 10 s (B-109); UDP limits `CHISEL_UDP_MAX_CONNS`, `_MAX_SIZE`, `_DEADLINE` (B-107); WebSocket read limit `CHISEL_WS_READ_LIMIT`. A full review is crs-wwxa.9 |
| T-PLAIN-4 | **R**: no record of who did what | server logs `Open`, `Login failed`, channel denials with user and address (B-075 and the logging rows); log hygiene is crs-wwxa.12 |
| T-PLAIN-5 | **I**: the secret is on the command line (`--auth user:pass` shows in the process list) | mitigated by `$AUTH` / `--authfile` for those who use them; warning in crs-wwxa.18 |
| T-PLAIN-6 | **T/I**: the `--backend` reverse proxy forwards non-chisel requests; the HTTP `--proxy` path sees the upgrade | accepted: the backend is operator-chosen (B-122, B-127); the proxy sees only what TLS or SSH already protect |
| T-PLAIN-7 | **T**: a malformed SSH or WebSocket message crashes the parser | memory-safe Rust; the vendored russh patches are tested (`vendor/russh/CHISEL_PATCHES.md`); fuzzing: crs-wwxa.6; sanitizers: crs-wwxa.15 |

### 4.2 Extension negotiation (0005)

| Id | Threat | Mitigation |
|---|---|---|
| T-EXT-1 | **T**: a downgrade, stripping the offer so the peer falls back to a weaker mode | the offer and answer travel inside the authenticated SSH session, so the network attacker cannot edit them; an unagreed capability is never used (0005 §2); tests in `conformance/ext/` |
| T-EXT-2 | **E**: a peer uses an extension it was not offered | every extension channel and request is refused unless the capability was agreed for that session (0005 §4, 0007 §2.4); unit tests per extension |
| T-EXT-3 | **S**: the runtime domain lets an attacker pick names that collide with Go's | names are `name@domain` and Go ignores unknown ones; the domain is validated (`chisel_core::extensions::validate_domain`) and never hardcoded |
| T-EXT-4 | **D/T**: oversized or malformed extension payloads | JSON payloads are size-capped (0011 §7: 4 KiB for mappings; frame length checks for VPN, B-190); fuzz targets: crs-wwxa.6 |
| T-EXT-5 | **I**: a Go server reveals that the client is chisel-rs | accepted: the offer is a JSON key Go ignores; it is sent only with `--extended` |
| T-QUIC-1 | **S**: an impersonated QUIC server | the certificate hash arrives over the SSH session; the only verifier is the pinning one, with no CA, name or skip mode (0008 amendment 1, A1; B-412, `a_certificate_that_does_not_match_the_pin_fails_the_handshake`) |
| T-QUIC-2 | **E**: a QUIC connection acts without a session | attach-before-use: a valid single-use, session-bound token within 5 s, or the connection is closed; only an attached connection may open tunnels, and each runs the exit side's ACL as a channel does (B-413, B-415, B-416) |
| T-QUIC-3 | **I**: a classical TLS handshake where post-quantum was required | `--require-pq` restricts the QUIC TLS groups to the two hybrids, on aws-lc-rs (B-412) |
| T-QUIC-4 | **D**: unauthenticated UDP floods | at most 64 unattached connections, quinn's anti-amplification limit; Retry under load and per-source limits are slice 4 |
| T-QUIC-5 | **T**: token theft or replay | single use, 30 s, one outstanding per session, travels only inside SSH and the pinned TLS connection (B-411) |
| T-QUIC-6 | **T/D**: forged or flooded datagrams | datagrams only exist on an attached, pinned TLS 1.3 connection, so an off-path attacker can neither inject nor read them; a datagram for an unknown flow, an oversized one or one for a full queue is dropped and counted, never buffered without bound (B-417, B-418) |
| T-QUIC-7 | **D**: streams held open on a connection | 8 before the attach, 4096 once attached, which only the holder of a session's token reaches (B-421) |
| T-QUIC-8 | **E**: the server opens a stream to make the client dial | the same authority as a server-opened SSH channel, over the pinned connection: refused unless the client has `R:` remotes, SOCKS only with an `R:` SOCKS remote, decided by the one rule both paths use; the server opens streams only to a client that asked for them (B-454). The client trusts its server for the target, as Go does |

### 4.3 Identities and key authentication (0006)

| Id | Threat | Mitigation |
|---|---|---|
| T-ID-1 | **S/E**: an unknown or stolen key signs in | a key authenticates only if the identities file lists it, under an empty username or its identity's name (B-186); revocation by reload closes the sessions at once (0006 §5, `TestExtIdentityRevokedByReloadClosesTheSession`); a stolen **private** key is the user's to rotate |
| T-ID-2 | **I**: a refused key makes the client send its **password** to a server that may be an impostor | gap: crs-wwxa.16 (opt-out of the fallback, and a pinned fingerprint requirement). Pinning (B-065) closes it today |
| T-ID-3 | **E**: a password user gains an extension feature, or one identity uses another's permissions | extension features are for key identities only, deny by default, resolved by identity name from the live index per use (0006 §8); unknown fields fail the load |
| T-ID-4 | **T**: an attacker edits the identities file | file permissions are the operator's; a bad file is rejected and the last good one kept (0006 §5); a permission check and tests: crs-wwxa.11 |
| T-ID-5 | **T**: a symlink swap or partial write during a reload | the reload watches the parent directory with a debounce and reconciles symlinks (B-074, `crates/server/src/users.rs`), as for the authfile |
| T-ID-6 | **R**: a key cannot be tied to actions | the `Open` line carries `key=SHA256:…`; grants and refusals of extension features log identity and fingerprint (0006 §5, §8) |
| T-ID-7 | **I**: key material in logs | private keys are never logged and full public keys only at debug (0006 §5); a test for secrets in logs: crs-wwxa.12 |
| T-ID-8 | **E**: a policy-enforcement bug | a review of the paths is crs-wwxa.8 |

### 4.4 Chains (0012)

| Id | Threat | Mitigation |
|---|---|---|
| T-CHAIN-1 | **E**: a jump hop is used to reach arbitrary hosts | the `stdio:<next>` destination is checked against the user's ACL on the hop like any other, `access to '<next>' denied` (B-188); conformance `conformance/ext/chain_test.go` |
| T-CHAIN-2 | **S/I**: a rogue middle hop | each hop authenticates and is pinned on its own (B-188); a hop sees only the next session's SSH, which it cannot read |
| T-CHAIN-3 | **I**: credentials in a chain file | the file is strict JSON, and one that group or others can read gets a warning (B-187); `auth_env` avoids storing the secret |
| T-CHAIN-4 | **D**: a dropped hop stalls or loops | later hops wait without backoff or counting attempts, then reconnect (B-188); up to 16 hops (B-187) |

### 4.5 Dynamic mappings (0011)

Built in part (server hub and client API); the control socket is design only.

| Id | Threat | Mitigation |
|---|---|---|
| T-MAP-1 | **E**: a client binds listeners or dials destinations outside its grant | per-identity allowlist (`max`, `forward`, `reverse` rules with ports and protocol), checked at each add and re-checked on a reload (0011 §3, §5); password users never (0011 §6) |
| T-MAP-2 | **E/I**: SSRF to loopback or cloud metadata, or DNS rebinding | internal-address rule (crs-t6dx, 0011 §3): refused unless a CIDR rule names the block; a name is resolved once and only the allowed addresses are dialled; tests in `crates/core/tests/mappings.rs` |
| T-MAP-3 | **D**: add and remove floods, many mappings | per-identity `max`, per-server `--mappings-max`, a token bucket per identity, payload and one-in-flight limits (0011 §7); a limits review with tests: crs-wwxa.9 |
| T-MAP-4 | **E**: a race between a remove and a connection leaves a listener open | teardown order in 0011 §5; `connections_racing_a_remove_are_closed_or_refused` |
| T-MAP-5 | **E**: another local user drives the control socket | design: mode `0600` in a directory the user owns, peer credentials checked, no TCP control port (0011 §8); tests with the feature, and crs-wwxa.11 checks file and socket permissions |
| T-MAP-6 | **R**: no audit of mapping changes | the audit writer logs every grant and refusal with identity and fingerprint (0011 §3, `crates/server/src/audit.rs`) |

### 4.6 The forward VPN (0007)

| Id | Threat | Mitigation |
|---|---|---|
| T-VPN-1 | **E**: a client reaches networks outside its policy, or lies about its routes | the server checks **every** flow open and packet against the identity's live `vpn.allow` (prefix, ports, protocol), whatever the client claims; routes are the intersection of request and policy (B-190, B-191, B-197, B-198; tests in `crates/server/src/session.rs` `tests::vpn`) |
| T-VPN-2 | **E/I**: SSRF to loopback, link-local or cloud metadata, mapped IPv4 forms | the internal-address rule shared with mappings: only a prefix wholly inside the block reaches it, never `0.0.0.0/0` (B-191; `chisel_core::prefix`) |
| T-VPN-3 | **S**: a client spoofs another's virtual address | the source address is informational and never used to route; the server keys by the session's identity (0007 §2.3, §3) |
| T-VPN-4 | **D**: flow, UDP and ICMP floods | per-session UDP flow limit (B-193), 64 ICMP sockets per packet channel and bounded queues with tail drop (B-194, 0007 §5); a limits review: crs-wwxa.9 |
| T-VPN-5 | **I/T**: the pool is derived from the host key fingerprint | the fingerprint is public by design; addresses carry no secret and nothing routes by them |
| T-VPN-6 | **D**: TCP-in-TCP collapse as an availability problem | not applicable by design: flows, not packets (0007 §1) |
| T-VPN-7 | **E**: a packet-device adapter leaks traffic around the tunnel | the full-tunnel contract excludes the server's own address (0007 §3); adapters are not built yet (crs-10g.4, .5) and carry their own review |
| T-VPN-8 | **T**: malformed frames or ICMP | length-checked framing closes the channel (B-190); ICMP validated and rewritten (B-194); fuzzing: crs-wwxa.6 |

### 4.7 The reverse VPN (0013, as designed)

Nothing here is built yet: each mitigation is a requirement on the implementation beads crs-10g.21 to .26,
and each should land with the named test.

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-RVPN-1 | **E**: a client offers a network it does not own (captures others' traffic) | both sides must agree: the identity needs a matching `vpn.offer` rule, containment not intersection; refusals `not-authorised`, `invalid` (0013 §3); password users never offer |
| T-RVPN-2 | **E**: a compromised server makes a client dial anywhere in its LAN, or loopback | the client re-checks every incoming flow: inside an accepted offer, the internal-address rule, offer ports and protocol, its own lists (0013 §4); IP literals only, no resolution on the client |
| T-RVPN-3 | **E**: a **local user** on the server host uses the proxies | the proxy reaches an offer only with a server policy rule for `@local`; no rule, no access; loopback bind by default (0013 §5). Without a consumers file all local processes are one consumer. With `--vpn-offer-consumers` (crs-wwxa.19, B-320, B-321) each request logs in as a named consumer (SOCKS5 user/password, HTTP Basic), is refused otherwise, and reaches only its own rules; residual: plaintext passwords in a `0600` file, no throttling of guesses (crs-wwxa.17 covers SSH only), and no Unix-socket peer credentials yet; the file reloads live and a removed or re-passworded consumer's sessions end (B-390) |
| T-RVPN-4 | **S**: an offering client cannot verify who the consumer is | accepted risk: `Via` is the server's assertion (0013 §10); a source list protects against an honest server asking for the wrong people, not a compromised one. The client's destination limits do not depend on it |
| T-RVPN-5 | **E/T**: overlap hijack, a second client claims a range already used | the second offer is refused, claims outlive the session for a hold time, and a prefix any identity may offer is reserved against server egress (0013 §7, §8); tests in the plan (0013 §13) |
| T-RVPN-6 | **I**: an overlap reply discloses who owns a range | the reply carries a code and never names the other identity; the server log names both (0013 §2) |
| T-RVPN-7 | **D**: flow floods through the hub or proxies, claim squatting | `--vpn-offer-max-flows` per identity, UDP limits, hub flows counted to the consumer, hold time bounds squatting (0013 §5, §8, open questions 1 and 6); limits review: crs-wwxa.9 |
| T-RVPN-8 | **E**: a hub consumer reaches an offer it has no right to, or falls through to server egress | `reach` rules per identity; an owned offer always wins over egress, and no `reach` means refused, not retried as egress (0013 §6) |
| T-RVPN-9 | **R**: no trail of who reached which network | both sides log each denial and each accepted offer with identity and fingerprint, rate-limited per (identity, destination, reason) (0013 §10, §12) |
| T-RVPN-10 | **T**: a bad policy file widens access | strict grammar: an unknown field or a non-canonical prefix fails the load, the last good file is kept; deny wins over allow (0013 §10); fuzz targets for the grammar: crs-wwxa.6 |
| T-RVPN-11 | **E/T**: a translated offer (0013 §17) reaches addresses the server never authorised, or the client rewrites traffic it should not | the identity rule authorises the virtual range only, and the client alone maps it, to the real range written in its own flag, which a server cannot change; the internal-address rule is judged on the real address; rewriting touches only `A`/`AAAA` records inside the real range, on port 53 flows of that offer |

### 4.8 The layer-2 VPN (0014, accepted for a separate repository, as designed)

A new trust boundary: **the server's LAN segment**. It lives **out of tree** (`chisel-rs-l2`, on the extension API of crs-3kjg), so the core never carries bridging code and the surface exists only where an operator loads the extension (0014 §12). A client with `vpn.l2` is a bridge port on it, so the
client and every host on the segment are one broadcast domain. Nothing is built: each mitigation is a
requirement on the implementation beads of 0014, with the named test, and the mode is off unless the server
runs `--vpn-l2`, the identity has an `l2` entry and the client asks. Having the TAP pool on the box is never
enough: 0014 §11 (crs-o4mp) makes the pool the service user's alone and L2 a key-identity grant (T-L2-10 to 14).

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-L2-1 | **E**: a client reaches hosts and ports its policy was meant to bound | accepted risk, logged in 0014 §4 and §7: L2 grants the **whole segment** unless the identity carries the optional stateless L3/L4 frame filter (0014 §4.1), a guard rail and not a firewall; stateful policy is the host's `nft` bridge family. Only identities an operator would give a cable to get an `l2` entry; absent means no L2; password users never |
| T-L2-2 | **S**: a client uses another host's MAC (CAM poisoning, impersonation) | source MAC of every frame must be one the session was granted (`macs`, default 1; assigned from the identity name); anything else is dropped and counted (0014 §4) |
| T-L2-3 | **S/T**: rogue DHCP server, router advertisement or ARP poisoning from the client | DHCP server messages, ICMPv6 router advertisements and redirects from the client are dropped; the ARP sender hardware address must be the session's MAC (0014 §4); on by default |
| T-L2-4 | **D**: a loop (client bridges its TAP with a NIC on the same LAN) or a broadcast storm | a looped frame has a foreign source MAC and is dropped; STP and other BPDUs are dropped by the ethertype allowlist, so the bridge's `bpdu_guard` and port isolation are the admin's; broadcast and frame-rate budgets bound a storm; the client refuses a bridged TAP (0014 §5, §7). Residual: a misconfigured bridge |
| T-L2-5 | **D**: the LAN's broadcast chatter, or a flood, saturates the tunnel or the server | per-session `max-broadcast-pps` and `max-pps`, bounded queues with tail drop, counters by reason (0014 §2.2, §4, §7) |
| T-L2-6 | **E**: a compromised chisel process bridges a TAP onto an interface it should not touch | in v1 chisel holds no network privilege: the admin makes the bridge and the TAP pool and chisel only attaches (0014 §3). If the helper commands are ever built: no bridge creation, bridge named by the helper's own admin-written allowlist, never by chisel |
| T-L2-7 | **T**: malformed frames, oversize frames, 802.1Q tags | length-checked framing closes the channel; a tagged frame is dropped (VLANs are the bridge port's PVID); fuzzing: crs-wwxa.6 |
| T-L2-8 | **I**: a client sees the LAN's broadcast, multicast and ARP traffic | inherent to being on the segment; **strict mode is on by default** (only unicast, ARP, DHCP and ND pass; mDNS, SSDP and NetBIOS opt in per identity, 0014 §4.1) and the broadcast budget reduce it, they do not remove it. Accepted when the identity is granted L2 |
| T-L2-9 | **R**: no trail of what a client did on the LAN | per-reason drop counters in `stats`, rate-limited logs naming identity and MAC (0014 §7); LAN-side evidence is the bridge's own |
| T-L2-10 | **E**: another local user attaches to a pool TAP, or a TAP is shared or already open | pool TAPs are persistent, owned by the chisel service user and group only, in the one named bridge; chisel checks owner, group, flags, master and `EBUSY` at start and at each claim, refuses and logs the cause, never repairs (0014 §11.1); test: a second local user cannot open a pool TAP |
| T-L2-11 | **E**: a local process or `@local` consumer reaches the LAN through the server | there is no local proxy, listener or control-socket path into L2; frames reach a TAP only through an authorised session (0014 §11.1) |
| T-L2-12 | **S/E**: a password user, the shared `--auth` user or an unauthorised identity gets L2 | `l2` is a key-identity grant only: an `l2` entry on a password user fails the load, a password session is refused with the reason; optional `require-pq` (crs-nuc5) and `require-client-cert` (crs-d222) per identity or server (0014 §11.2) |
| T-L2-13 | **E**: a revoked or expired identity keeps the LAN | grants may expire (`not-after`); removal, key change or expiry closes the channel and session before the next frame, the pump re-checks the identity generation per frame, and no frame is written to the TAP after revocation (0014 §11.2) |
| T-L2-14 | **R/E**: two identities share a TAP, or an attach leaves no trace | one TAP per session, never shared, MAC pinned for the claim; `l2 attach`, `l2 detach` and `l2 refused` audit lines with identity, key fingerprint, TAP, MAC, peer and cause, rate-limited (0014 §11.3) |

### 4.9 Fleet admin (0015, as designed, accepted)

One identity approved as admin on several nodes pushes signed, versioned config bundles; each node
bounds and audits them. **Built so far: the read-only node API** (crs-rdqf.1, [`fleet.md`](../fleet.md)):
opt-in by flag and grant, no password or certificate-only admins, `describe`, `config.get`, `audit.get`
and `watch`, and the audit file; **the bundle format and its verify** (crs-rdqf.2); and **`plan` with the
node limits** (crs-rdqf.3): the `--admin-limits` file (scopes, ceilings, an approvals floor,
`max_grant_days`), reloaded live, and `plan`, which verifies a bundle as an apply will and answers the
node's own diff; and **apply** (crs-rdqf.4): `apply`, `confirm` and `rollback`, the generation store with
its atomic swap, the confirm window and its auto-rollback (also at start), one apply at a time, the freeze
file, local approval through the store's `accept` file, and the audit of every apply, confirm, rollback,
freeze and revoke; and, on the admin's side, **the fleet file and the map** (crs-rdqf.5): no listener and no dial
of its own, only the pinned nodes asked through the admin's client, and a node's report trusted for nothing
(T-FLEET-16); and **the admin's client** (crs-rdqf.6.2): an outbound surface only, the admin dialling its
pinned nodes, each call one short session that checks every hop's pin before it sends anything and reads a
bounded answer (T-FLEET-17); **drift** (crs-rdqf.6.3): one more local file on the admin's machine,
the drift file, which guards the admin against its own overwrite and is trusted by no node (T-FLEET-18);
**the fleet model and its compiler** (crs-rdqf.11): text files read as untrusted input
(T-FLEET-19), compiled into one minimal view per node under the neighbour rule (T-FLEET-20), on the admin's
machine only; **`chisel admin`** (crs-rdqf.6.4): the CLI over those, and one new local surface, its control socket
(`chisel admin serve`), which holds the admin's key in the serving process and pushes for whoever may
write to it (T-FLEET-21); **the node-side pull** (crs-rdqf.9.4): an outbound fetch from the node, off
unless its local limits name `pull`, whose answer is untrusted until it passes every check a pushed document
does (T-FLEET-22), under the grant of a local identity the setting names (T-FLEET-23); **the release tooling** (crs-rdqf.13): `chisel admin release`, which signs
one header over the whole fleet only after the signer's own recompile (T-FLEET-24), and one more local
store on the admin's machine, the release archive (T-FLEET-25); **the node's own admin listener**
(crs-rdqf.9.5): an inbound surface the node's operator opts into with `--admin-listen`, the main listener's
acceptor serving the admin API and nothing else, loopback unless a host is named (T-FLEET-26); **auto-join by
enrolment token** (crs-rdqf.9.1): a one-time, admin-signed token that lets a node consenting with
`--fleet-join` enrol through an accepting node and grant the admin a bounded identity (T-FLEET-27), which
never widens what the node trusts or allows (T-FLEET-28), over an enrolment surface that is off unless the
accepting node turns it on and is bounded and audited (T-FLEET-29); **the overrides form of a bundle** (crs-rdqf.9.3): one signed document with a
shared config and per-node patches, which a node merges with its own entry only, the merged result checked whole (T-FLEET-30); and **auto-join by fleet CA
certificate** (crs-rdqf.9.2): a node host certificate checked exactly against a pinned CA, with
revocation by expiry or a strictly read KRL (T-FLEET-31), a CA that gives a bounded login and never a
bundle signature (T-FLEET-32), and an accepting node the node verifies by its own host certificate
over the same bounded surface (T-FLEET-33). T-FLEET-3 to 8 are built for what a bundle can push today (identities' policy fields
and the global policy); a pushed listener move is planned but not applied yet, so its confirm-over-the-new-
address rule (0015 §6) waits for the bead that applies it. Two new local surfaces: the store directory
(`--admin-store`) holds signed bundles and the pushed policy, and whoever can write it can put config in
force or apply a held bundle through its `accept` file. The node therefore refuses to start on a store
directory its group or others can write, or that the node's user does not own; it reads only the pushable
fields from a stored generation (never a key or an `admin` grant, whatever wrote it); and a generation
`current` names that is missing stops the start instead of being taken for none. The freeze file works by
existing and fails closed (a dangling link, or any error but "not found", freezes), so whoever can create it
can stop applies (never start one). A `rollback` under `local-approval` applies without the operator's
accept: it only returns to a config that was applied, and so approved, before. One limit
to know: reads are not rate limited, and each is audited, so a `reader` can grow the audit file as fast as
it can send requests.

| Id | Threat | Mitigation |
|---|---|---|
| T-FLEET-1 | **E**: a stolen admin key (login and signing) changes policy on every node it has a grant on | accepted, bounded: grants expire (`not_after`, `max_grant_days`), signing can be a separate hardware key, `approvals` of 2 or more, node ceilings and default scopes without `identities`, per-op rate limits, waves, local `freeze` and `revoke`, audit and `watch`, `--require-pq` on admin sessions (0015 §10). It cannot read a secret, change a key, bind outside the node's `listen_within`, add an admin, lift a ceiling or edit the audit |
| T-FLEET-2 | **S**: an impostor node receives bundles or a rogue admin session is accepted | the admin pins each node's host key (fleet file); a node accepts only key identities with an unexpired `admin` grant; no password admins (0015 §2, §3) |
| T-FLEET-3 | **T**: a bundle is altered or redirected in transit or by a hop | bundles are signed (SSHSIG, namespace `chisel-fleet-bundle@D`) and checked by the target node itself; `target` is the node id, so a bundle for one node is refused by another; hops only relay (0015 §4, §5) |
| T-FLEET-4 | **T**: replay of an old bundle, or a stale queued one | monotonic `seq`, `prev` chain, `not_after` (default 15 minutes): `Stale` or `Conflict` (0015 §5, §11) |
| T-FLEET-5 | **E**: an admin escalates through the push: adds admins, lifts a ceiling, creates an identity with an `admin` field, pushes a key or a secret, or binds a listener outside the ceiling | the admin set, keys and secrets are local-only, and a listen address or redirect must lie within the node's `listen_within` and ceilings, with a confirm window when the admin's own listener changes (0015 §6);  a bundle containing any is `Invalid`; ceilings are checked on the merged result so small pushes cannot add up past them (0015 §6, §7) |
| T-FLEET-6 | **D**: a bad bundle cuts the admin off or breaks a node | `plan` dry run, strict loader on a throwaway index, atomic generation swap, confirm window with automatic rollback, last K generations, rollback on crash at start (0015 §8) |
| T-FLEET-7 | **D**: admin floods or concurrent applies | token bucket per session, one apply at a time, 1 MiB cap, one `watch` per session (0015 §4) |
| T-FLEET-8 | **R**: an admin denies or hides a change | each node's own append-only admin audit (identity, fingerprint, bundle hash, signers, diff paths, verdict), not pushable and not editable through the API; optional syslog forwarding (0015 §9) |
| T-FLEET-9 | **I**: the topology or a config view leaks secrets or other identities' keys | `config.get` and `describe` never contain secrets; clients are shown by identity name, not key; `reader` is a separate, weaker role (0015 §3, §4) |
| T-FLEET-10 | **E**: an admin tool or GUI holds the private key | the GUI signs through an agent or token behind a `Signer` trait and never holds keys (0015 §12) |
| T-FLEET-11 | **S/E**: a stolen or leaked one-time enrolment token enrols a rogue node, or a guessed token is tried | single use (consumed atomically), 15-minute default and 24-hour maximum life, 256 random bits stored only as a hash, bound to a node name, revocable, `--fleet-max-nodes`, `--fleet-join-from` and `--fleet-join-confirm`; admin-side auto-join is **off by default**; a used or expired token is refused and audited (0015 §14.3, §14.6) |
| T-FLEET-12 | **E**: a stolen fleet CA key mints admin login certificates or fake node certificates | a certificate gives a login, never a bundle signature (signers are separate keys, `approvals` floor); the node clamps a join to `join_role` (never `owner`), `join_max_days`, §7 scopes and ceilings; short validity, an offline or hardware CA, a KRL, local `freeze` and `revoke` (0015 §14.6) |
| T-FLEET-13 | **E**: a join grants more than the node's owner meant | a join only creates a clamped grant in a local file the admin cannot write; it never changes limits, adds a second admin or raises a ceiling; it needs the node's own `--fleet-join` and trust anchor (0015 §14.1, §14.4, §14.8) |
| T-FLEET-14 | **S**: an impostor admin answers a node's enrolment or pull | the node verifies the admin against its trust anchor before it creates a grant, and verifies every pulled bundle's signatures and `target` exactly as a pushed one (0015 §11, §14.3) |
| T-FLEET-15 | **E**: a replicated admin service (consensus) is thought to contain a stolen key | it does not: consensus agrees on a valid writer's commands. Mitigated by M-of-N signing checked by each node (`approvals`), not by replication (0015 §10, layer 9) |
| T-FLEET-16 | **S/T/D**: a node poisons the admin's map: it reports links to nodes it invents, answers as another node, or sends a huge or malformed `describe` | the map is the admin's only: a node is asked only if the fleet file pins its host key, a reported neighbour the file does not pin is a hint that is never dialled and adds no trust, a report under another node id is discarded whole, and the id it gave is shown only if it is a well-formed node id; every report is read boundedly (4096 entries of a kind, read no further, 256-byte strings, malformed entries dropped and counted), and so is the map built from them: each node's repeated prefix counts once in the overlap check and conflicts stop at 4096, marked truncated. The admin's client also bounds the raw answer before it is parsed: 1 MiB and 32 levels of nesting (crs-rdqf.6.2, T-FLEET-17). The map decides nothing: pushes still go only to pinned nodes, each checking its own signatures (0015 §3, crs-rdqf.5) |
| T-FLEET-17 | **S/T/D/I**: the admin's client is turned against the admin: an impostor or a man in the middle takes the admin's key sign-in or a bundle; a route sends the admin through a host the admin never pinned; a hostile node answers huge, deeply nested, under another request's id, slowly or never; node-written text drives the admin's terminal or GUI | each call follows only the route `FleetFile::route` builds from the fleet file (the seams take nothing else), every hop pinned on its own; the host key is checked in the SSH handshake, before the admin's key, a password (never sent) or a request leaves, and a wrong one is final, never retried (the key check reports it as a type, not a text); a hop only carries the nested session (its encryption and MAC), and bundles are signed for their target (T-FLEET-3); the answer is refused over 1 MiB (at its length header, before the body is read) or 32 levels deep before it is parsed, must echo the request's id, and is read strictly by the push engine; every call is bounded in time; node-written text (refusals, report strings, errors) is cut to 256 characters with every control, invisible format (Unicode Cf, tag characters included) and line or paragraph separator character shown as `?` (crs-rdqf.6.2). Extended mode only: the client needs the extension domain, and a node serves `admin` only with `--extended --admin` and a live grant for the key |
| T-FLEET-18 | **T/E/D**: the drift record is turned against the admin: a node lies about the hashes it has, so a push goes over a change the admin never saw, or a node looks in sync; a node edited while a push retries is overwritten; a hostile node claims a widened config for the admin to adopt and sign into its next bundle; whoever can write the drift file forges a record so a drifted node looks in sync, or corrupts it to crash the admin's tool or have it taken for in sync; two admin tools write it at once | drift is off by default (`Fleet::track_drift`); a node's hashes are its claim, used only by the admin's view and its own refusal to push over drift, never to authorise anything, and the node still checks every bundle's signatures, `seq` and `prev` itself (T-FLEET-3, T-FLEET-4), so a lie or a forged record can at worst defeat the admin's guard against its own overwrite, never put an unsigned or stale config in force; a retry resends its signed bundle only while the node's own config hash is still the one the push read, re-pushed or not; **adopted config is untrusted input**: adopt refuses a claimed config that fails the planner's schema, grammar or the admin's ceiling for the node, and returns it as a `Claimed` that a tool shows as a diff against the desired config, never signs unseen; nothing yet ties the claim to the reported bundle hash, so a node can claim any well-formed config within the ceiling (crs-wevz, config.get returning the signed bundle); a record holds the node id and applies only to that pinned key; the file is written whole through a private (`0600`) file renamed over it, under a lock in the process, and each write first reads what is on disk (**open**: two processes can interleave and lose a record, which fails safe as drifted or unknown; crs-m3nx adds a lock across processes); it is read boundedly (1 MiB) and strictly (no unknown field, no duplicate name, every hash `sha256:` and exact), and a file that does not load makes every node unknown (never in sync), blocks a push over a bundle in force unless the admin re-pushes by name, and is never replaced by a record (crs-rdqf.6.3). Who can write the admin's home can already change the fleet file and its pins (T-FLEET-2), so the drift file adds no new writer |
| T-FLEET-19 | **T/D/I**: a hostile or careless fleet-model file (a pull request, a generated file, a shared repository) makes the admin's tool read outside the model, exhaust memory, hide text on the terminal, or carry a secret into the model | the model is untrusted input: relative paths only (`..`, `.` and absolute paths refused), symlinks never followed (each file is opened with `O_NOFOLLOW`, closing the gap between the walk and the open), only regular files with one link read (a FIFO, a device or a hard link is refused, and `O_NONBLOCK` keeps a FIFO from hanging the load or the watcher), two names that differ only in case refused (a case-insensitive file system would lose one), hidden entries skipped; the file count, each file's size, the total, group depth, selectors per side and labels per selector are bounded before the work they cost, and a file is read no further than its bound; parsing is strict (unknown fields and files, duplicate keys and non-integer numbers refused); no file has a field for a secret, an override may hold only pushable config (never keys or `admin`), and a string holding a private key is refused without being repeated; every error naming a model value goes through the safe-text path (0021 §3, §12, crs-rdqf.11) |
| T-FLEET-20 | **I**: a compiled view tells a node more of the fleet than it needs | the compiler applies the neighbour rule (a view names another node only through a relation that connects the two, and a network only when the node offers it to a peer that may reach it) to the whole view, an override included: an override naming a node no relation connects is refused; tested on generated models (with overrides, inline nodes, routes and multi-network reach) as no-stranger, against a directed reference, and non-interference; a node never learns the group tree, its own group or labels, or the fleet's size; `share: "members"` is the only widening and reaches exactly that group; every view must pass the pushable schema, and is a pure function of the model, so a co-signer can recompile it (T-DIST-1, T-DIST-9; 0021 §3, crs-rdqf.11) |
| T-FLEET-21 | **S/E/D/T**: the admin's control socket or output is turned against the admin: another local user, or a process of another user, writes to `chisel admin serve`'s socket and pushes with the admin's key; another user plants a socket at the path `--control` names, receives the desired config and answers a fake "applied"; a local client floods it with huge lines, many connections, pushes, watches or long operations, or connects and goes quiet, or stops reading, to hold the push lock or every slot; a client hangs up mid-push so nodes that applied go unrecorded; a rollback or adopt lands mid-wave; a node's text, relayed through a plan, a refusal or the socket, drives the admin's terminal or a GUI; the admin key shows in the process list | the socket is the mapping socket's (T-MAP-5): mode `0600` in a directory the user owns, peer credentials checked against the socket's owner on every connection (one accept loop for both sockets), no TCP port; the CLI's `--control` sends nothing to a socket whose directory another user can write to (everyone, or a group other than the user's own) or whose peer runs as another user; a request line is at most 1 MiB (refused, connection closed), unknown fields and commands are refused, four operations at once and one push, rollback or adopt among them, eight watches apart from them (`busy` past any), a connection closed after five minutes without a request and dropped once a line waits 30 seconds to be read, 16 connections; a push, rollback or adopt runs on a task of its own that holds the push lock until it has recorded what it did, whatever becomes of its client, which only waits a bounded time (two minutes; a push its validity and an hour of confirm windows) for the reply; an adopt records only when confirmed (`--yes`, `"confirm": true`), after the diff was shown; the admin key is read from a private file only, never inline; the socket gives no more than the CLI does as the same user, and each node still checks every bundle's signatures and its own limits; every string of every line, a node's included, is cut to 256 characters with control, invisible format and separator characters as `?` before it is written, and the CLI makes each line safe again as it prints it (crs-rdqf.6.4). `chisel admin` needs `--extended` |
| T-FLEET-22 | **T/S/D/I**: a hostile or stolen pull endpoint, or anyone on the path, serves a node a forged, unsigned, re-signed, redirected, expired, replayed or older document, a part of another fleet or for another node, an oversized or malformed one, or withholds the newest; it answers slowly to hold the node; its error text drives the node's log | the channel proves nothing about the content (0015 §11): a pulled document goes through the same apply as a pushed one, so its signatures are checked against the named identity's grant (`signers`, `approvals` with the node's floor), its `target` must be the node's own id, its fleet the one `pull` names, a bundle's `seq`, `prev` and `not_after` and a release part's D2 checks (signed header, release number only going up, lifetime, salted leaf and proof, `not_before`) hold, and its result must pass the scopes, ceilings, freeze and `local-approval`; nothing it says is acted on before its signatures hold; the fetch writes into a sink the node bounds (the larger of 1 MiB and `max_bundle_bytes`), so a misbehaving fetch cannot make the node hold more, and the document must be UTF-8; a fetch is cut at 60 s; a fetch error is logged through the safe-text path and never audited, every refusal is audited `via: pull` with the endpoint and its pin, JSON-escaped, and one that repeats unchanged is audited once until the outcome changes, so an endpoint that keeps serving the same bad document cannot flood the audit file; the setting's text refuses control, invisible format and separator characters, and the log shows it through the safe-text path; the endpoint's host key is pinned in the local setting for the fetch to authenticate (the mechanism and its authentication are crs-rdqf.14's). **Accepted**: a hostile endpoint can withhold a document or keep serving an old one (`stale`), so a pulling node may lag; decision 0021 §6's `stale_after` and status reports (crs-rdqf.14, crs-rdqf.16) are what make a withheld release visible (crs-rdqf.9.4) |
| T-FLEET-23 | **E/T**: the pull is turned into a way round the node's own consent: it applies with no admin session, so a change that would cut the admin off lands with nobody to confirm or roll it back; it is checked under a grant the operator did not mean; it runs on a node that cannot fetch, or keeps running after the setting is removed; two applies race | `pull` lives only in the local, never pushable admin-limits file (0015 §6, §7), so only the node's operator chooses the endpoint, the fleet and the identity; the pull is checked under that identity's live grant (operator or owner role, unexpired, within `max_grant_days`), verified before anything is fetched and again before the apply, and a revoke or freeze applies to it as to a push; a change that would need a confirm window is refused, not applied to roll back later, and a pulled bundle held for local approval keeps the pull's fleet and that rule at its accept; one apply at a time is shared with pushes; the setting is live (a reload wakes the timer and stops, starts or re-times the pull at once) and refused at start and on reload by a node with no fetch mechanism, so it is never silently taken and ignored; a pulled change is a generation like any other, so `rollback`, the generation history and the audit cover it (crs-rdqf.9.4) |
| T-FLEET-24 | **E/T/S**: the release tool signs what the signer did not mean: a proposer (or a compromised control plane, 0021 §15) hands a co-signer a header whose root, salts, changed flags or rollout entries come from a different model; a release changes nodes outside the signers' segment, or many more nodes than the admin looked at (a typo in a selector); a signer or agent behind the seam gives back an altered header or a signature by another key; a key signs twice to count as two approvals | every signature, the proposer's included, comes after `verify`: the signer's own copy of the model must have the header's tree hash, and the signer's own compile rebuilds every leaf from its own views and the record's salts (salts change no view) and must give the header's root exactly; then the stated leaves, changed flags (against the base release the signer holds), rollout entries and removed nodes must be the recompile's; the key is asked only after all of that. The changed-node guard (`--max-changed`, removed nodes counted) is checked at the build and again at every signature, so each signer confirms the width on their own compile. The tool refuses a release that changes a node its planned signers cannot sign for by the `signers` and `approvals` the node's groups name, and a signature by a key not planned or already present (before the key is touched when the signer knows its fingerprint); the header a signer returns must be byte-identical with one more signature, which must verify in the release namespace. Who signs for a node is recorded in each release; the model under review cannot widen it alone: a release that changes a node's `signers` or `approvals` needs the signers the node had in the base release as well as its new ones (for every node under the group, view changed or not, all counted towards the guard and named in `plan` and `sign`), and a co-signer's recompile checks both against its own model and base. The base is the latest complete release, every node it moved signed for as it needs, so a change one signer signed alone is changed again in the next release and cannot be completed by a co-signer who never saw it. Limits: the first release takes who signs from the model; whoever can write the archive can edit the recorded authority of a release no one else re-verifies; and the model is only an early check: each node still accepts only signers in its own grant (T-DIST-8), and its ceilings. Signing goes only through the `Signer` seam; no key is logged, echoed, written to the archive or readable through a control op (0021 §4, crs-rdqf.13) |
| T-FLEET-25 | **T/I/R/D**: the release archive is turned against the admin: another user reads or edits it, a link is planted at a release's path, a corrupt or truncated file is taken for a release, a kept release is quietly replaced with another header, a proof shown to a third party reveals other nodes' views, or a huge file exhausts the tool | files are written `0600` through a new file renamed over the old (a planted link is replaced, never followed) in a directory made `0700`; a read is bounded (256 MiB, 2^20 nodes, 16 signers) and strict (canonical JSON, no duplicate key, no unknown field, ids and signers as key fingerprints, sorted and distinct, 32-byte salts, the file's name and release number equal), the leaves must hash up to the header's root and every signature must verify and be planned, or the read fails closed; a kept release is only given more signatures, never another header, base, node set, authority or removed list, and a write that would drop a kept signature (two signers who read it before either wrote) is refused, to be read again; the CLI's `build` and `sign` hold a lock on the archive, so concurrent admins take turns; a proof is checked against the node it is claimed for; the archive holds salts, leaves and the header, never a view or a key (T-DIST-12); a proof is a node's own view, salt, rollout and sibling hashes, built from the leaves alone, and the leaves are salted, so it shows nothing of another node's view (T-DIST-2, T-DIST-11); it is read at every operation, so nothing stale is served. Text the model or archive writes reaches output only through the safe-text path (crs-rdqf.13) |
| T-FLEET-26 | **S/E/D/I/R**: the node's own admin listener (`--admin-listen`, 0015 §2, 0017 §3.7 route 3) opens a second door: a weaker way in than the main listener, a cheaper target for a flood of connections, guesses or idle sessions, a tunnel or password login through a port meant for admin only, a port that tells a scanner what it is, a failure on the exposed port that takes the tunnels down, or an audit that cannot tell two sessions apart | off by default, and refused unless `--extended` and `--admin` (which `--admin-listen` implies) are set; it is the main listener's acceptor run a second time, with the same host key (the admin's pin), TLS, identities, admin hub, grant check, role and scope checks, rate limits, handshake and head timeouts, message bounds and audit, so for an admin every refusal reads the same on both (a test compares a reader's plan and the wrong pin); one login throttle serves both listeners, so a source's failures and its unauthenticated connections count once across them and a second listener never doubles what one address may hold; one session numbering serves both, so a session id names one session in the log, the session list and the audit, and each audit entry names its listener; only an identity with a live admin grant signs in there (a key with no grant or an expired one, a certificate-only login, or a classical key exchange under `--require-pq` is refused at sign-in and audited), so nothing can hold an idle session on it, and an unknown key is refused before any signature check as on the main listener; sessions on it refuse password logins, a config with remotes, every channel but `admin@D` and every plain HTTP request (404, no health, version or decoy), and it offers no VPN, offers, mappings, invites, QUIC or extensions; it runs as a task of its own, so its failure (an accept error, out of file descriptors) stops it alone, logged and audited, and the tunnels go on; a port alone binds 127.0.0.1, a host must be an IP literal (a name's address could change under the operator), and `0.0.0.0` or `[::]` is taken as the operator's choice but warned about at start; the address is read strictly at load and a port that cannot be bound fails the start. Residual: with a host named, the admin API is reachable by anyone who can reach that address, behind the same key, grant and pin as the main listener (put it behind a firewall or a VPN address); a key in the identities file that holds no grant can still add refused logins to the audit file as fast as the login throttle lets it (an unknown key adds none). A client-role node has no admin target yet (crs-099z), so `chisel client --admin-listen` is refused, never taken and ignored (crs-rdqf.9.5) |
| T-FLEET-27 | **S/E/R**: a stolen, forged, replayed or guessed enrolment token enrols an attacker's node, or makes a real node join an attacker's admin; two nodes race one token; a token lives long enough to leak; the token or its secret leaks through argv, a log, an audit line, stdout or the store | the secret is 256 bits from the OS's random source, the store keeps only its SHA-256 and finds it in constant time, and consumption is atomic under a file lock (one winner of two concurrent joins), single use, bound to the fleet, the node name and a role (`reader` by default, `operator` at most, never `owner`), and 15 minutes by default, 24 hours at most; a used, expired, revoked or mismatched token is refused and audited with its id (`sha256:` and 12 hex digits), never the secret; the token is signed by the admin's key, so a node verifies it against its `--fleet-trust` anchor, fleet and expiry (and refuses one living past 24 hours from now) before sending anything, and pins the accepting node's host key from it; the token is read from a file or stdin, written by `chisel admin token create` to a private file and never printed; `--fleet-join-confirm` holds a new node for a person, and an attacker's node only receives the config meant for the name it took (0015 §14.6) (crs-rdqf.9.1) |
| T-FLEET-28 | **E**: a join is turned into a way to widen a node's trust or limits: it adds a key the operator never named, grants `owner`, outlives the node's bounds, changes the limits, or survives the operator withdrawing consent; a stolen anchor key enrols nodes or rewrites grants | `--fleet-trust` is the only way a node learns whom to trust (one public key line), and only `--fleet-join` consents; the joined grant is the anchor's key alone, as identity `fleet-<fleet>`, with the role no higher than the token's and the local `join_role` (never `owner`, refused in the limits file and the token), the scopes `join_scopes` and §7 allow, and an end no later than `join_max_days` and `--admin-max-grant`; it is re-bounded by the limits in force at every use, a local identity of the same name wins, a file for another fleet or anchor is ignored, and removing `--fleet-join` drops it; a join writes only `joined.fleet.json` and never the identities, the limits or the store; a stolen anchor key is worth what a stolen admin key is (0015 §10), bounded by the same ceilings, approvals, freeze and revoke (crs-rdqf.9.1) |
| T-FLEET-29 | **D/T/I**: the enrolment surface is abused: attempts flood the accepting node or the store, come from anywhere, carry oversized or malformed messages or text that hides or moves terminal output, fill the store past any bound, or turn auto-join on unnoticed; a node writes its joined grant or token store readable by others | off unless `--fleet-tokens` and `--fleet-accept-auto-join` are both set, and the setting is audited at every start, on or off; each source (an IPv4 address, an IPv4-mapped peer of a server on `[::]` counted as its IPv4 address so one client cannot use up every IPv4 client's attempts, or an IPv6 /64, which one host often holds whole) may try 10 times a minute, counted before the store is read, and a full table of 4096 sources forgets its oldest rather than locking new ones out; `--fleet-join-from`, `--fleet-join-credentials` and `--fleet-max-nodes` bound it further; the request, the token, the anchor, the store and the joined file are each read strictly within a byte bound (8 KiB, 8 KiB, 16 KiB, 4 MiB and 4096 entries, 64 KiB); a refused enrolment never stops a node's start, and a node already joined keeps its grant without reading the token, so a spent token in a unit file is no way to keep a node down and peer text with a Cc, Cf, Zl or Zp character is refused or escaped before it is logged; the token file, the store and `joined.fleet.json` are written owner-only through `fsperm::replace_private`, and the admin store stays refused when others can write it (crs-rdqf.9.1) |
| T-FLEET-30 | **T/E/I**: the overrides form of a bundle (0015 §5, question 10) is turned against a node: an entry swapped, added or dropped after signing so a node gets an override its signers never saw; an entry keyed by a near-copy of a node's id (another case, a full-width or invisible character) so one node is given another's patch, or an entry the merge would skip so a node silently applies the shared config instead; an override that sets what the shared config may not, or widens past the node's ceilings or scopes; a huge overrides object to exhaust the node; a key echoed into a log or answer to draw on the admin's terminal | the signatures cover the whole document, every override included, so any change to any entry fails them (crs-rdqf.9.3); keys must be node ids as OpenSSH prints them (`SHA256:` and 43 base64 characters) and entries patch objects, or the bundle is refused whole, never skipped; a node takes only the entry whose key is byte for byte its own id; the merged result, not the shared config, goes through the pushable keys, the strict loader, the node's scopes and ceilings, at plan, apply, pull and a local operator's accept alike, from one merge both plan and apply use; at most 1024 entries within the bundle's 1 MiB; a refusal names no key. Residual: each node sees the other nodes' ids and overrides (no secrets: §6 keeps those out of bundles), so the per-node form stays the choice where nodes must not learn of each other |
| T-FLEET-31 | **S/E/R**: a forged, stolen, expired, revoked or misissued node certificate enrols an attacker's node, or names another node, another fleet or a user key; a certificate from another CA, or one the operator meant to revoke, is taken; a KRL that cannot be read lets everything in; the refusal reason tells a prober what to change | the accepting node compares the CA exactly with `--fleet-join-ca` (no fallback to another CA, nor to an unauthenticated join), checks the type (host), the principal (`<fleet>/<node>` exactly, in the safe name charset, one per fleet), no critical option, and the window (at most 31 days, 60 s of skew for one not yet valid only); a KRL entry (serial, range, bitmap, key id, explicit key or fingerprint of the subject or the CA) refuses it, and an unreadable, oversized (1 MiB), signed or malformed KRL refuses every certificate (fail closed, audited `krl`); the request must name the certificate's fleet, node and key; the reason goes to the audit only, the peer is told `the enrolment was refused`; the certificate's id (serial, key id, CA fingerprint) is audited, with hidden text escaped (crs-rdqf.9.2) |
| T-FLEET-32 | **E**: a stolen fleet CA key mints node certificates, admin login certificates or bundle signatures (T-FLEET-12); the CA is reused as the bundle-signing key; the CA private key leaks through the node | a CA-joined grant (`ca: true`) has no bundle signer, so a bundle signed by the CA key is refused (a certificate gives a login, never a bundle signature); the login needs a user certificate from the CA for `<fleet>` certifying an Ed25519 key, and the raw CA key cannot sign in; the grant is bounded by `join_role` (never `owner`), `join_scopes`, `join_max_days`, `--admin-max-grant` and the §7 approvals floor, re-bounded at every use; a CA grant loads only under a `cert-authority` anchor and a token grant only under a key anchor; the node and the accepting node hold only the CA's public key, never its private key, so no config get, op, log, audit or Debug can show it (crs-rdqf.9.2) |
| T-FLEET-33 | **S/D**: an impostor answers a certificate enrolment (the node pins no fingerprint), or the certificate surface is used to flood the accepting node or fill its store | the node trusts the answer only when it carries a host certificate from the same CA for `<fleet>` certifying the host key its own handshake reached, and checks its own certificate before it dials; certificate sign-ins share the token sign-ins' per-source rate limit (counted before anything is read), `--fleet-join-from`, `--fleet-join-credentials`, `--fleet-max-nodes` (a rejoin takes no second slot) and `--fleet-join-confirm`; the certificate is read within 16 KiB and the node record is written owner-only through `fsperm::replace_private`; a refused enrolment never stops the node's start (crs-rdqf.9.2) |

### 4.10 mTLS beside identities (0006 §10, §11, accepted, built in v0.5)

What each layer decides (the comparison is in 0006 §10): mTLS (`--tls-ca`, Go's) is an **outer gate** at
the TLS layer, before chisel's HTTP, WebSocket or SSH code runs, with no per-client policy and no
revocation; key identities (0006) are **authorisation** inside SSH, with per-identity policy and immediate
revocation. They answer different questions and the recommended use is both: mTLS as the gate, identities
for policy. A TLS-terminating proxy defeats the gate (it holds the client's session), and `ws://` has none.
The rows below are the binding of an identity to a verified client certificate (0006 §11, accepted
2026-12-08 under the principle "reasonable defaults, easy to override for more function or more security");
they are design until v0.5 lands. **Built so far (crs-d222):** the matchers and the file format
(T-MTLS-1), the trust sources and the refuse-to-start rules (T-MTLS-1, -2), the SSH `none` sign-in with
both factors and `identity` v2 (T-MTLS-3, -6), the unbind-by-reload close and the close at the
certificate's `notAfter` (T-MTLS-4, B-544) and the proxy refusal with its log line (T-MTLS-5). **Not yet
built:** `--tls-crl` (T-MTLS-4); the `Open` line carries the certificate fingerprint only, not the matched
URI or DNS name (T-MTLS-7).

| Id | Threat | Mitigation |
|---|---|---|
| T-MTLS-1 | **S**: a certificate from a broad or public CA is matched to an identity | by default the server trusts only `--tls-ca`; `--tls-client-roots system` is an opt-in override with a startup warning, exact URI or DNS SAN matches only, and the `clientAuth` EKU required; matchers are exact (URI SAN, DNS SAN, certificate or SPKI fingerprint), no subject DN, no patterns; a certificate matching two identities fails the load (0006 §11.1, §11.6a) |
| T-MTLS-2 | **S**: an unverified certificate is bound | binding reads only the leaf of a chain the TLS layer verified; SAN bindings without `--tls-ca` (or system roots) refuse to start; a self-signed certificate binds only by a listed fingerprint or SPKI pin, after a proof-of-possession check, and an unlisted one fails the handshake; no certificate (a `ws://` or proxied connection) never binds (0006 §11.2, §11.6b) |
| T-MTLS-3 | **E**: the SSH `none` method becomes a way in | accepted only for a connection with a bound certificate and that identity's name; the method set elsewhere stays `password` (plain) or `password` and `publickey` (extended); identity and authfile names may not collide (0006 §11.2) |
| T-MTLS-4 | **S/E**: a revoked or expired certificate keeps a live session | unbind-by-reload closes sessions at once; a session whose sign-in a bound certificate took part in (including a `"require": "any"` key login over it) closes at the leaf's `notAfter` and from then admits no channel, QUIC stream or global request but `ping`, and the server opens it nothing (reverse listeners and mappings drop what they accept, no VPN offer flow, no extension channel), even before the timer fires (at most 10 s late after a forward clock step), whatever a reload does to trust (B-544; a session whose certificate binds no identity, mTLS as the gate only, keeps none, as in Go); the `--tls-crl` override closes sessions whose serial is listed; no OCSP, by design (0006 §11.3) |
| T-MTLS-5 | **S**: a forwarded-certificate header from a TLS-terminating proxy is forged | not trusted: cert-bound identities refuse such connections and the server says why; trusting a header is a later decision needing an authenticated proxy (0006 §11.4) |
| T-MTLS-6 | **E**: a stolen certificate alone is enough | an identity listing `keys` and `certs` requires both unless it says `"require": "any"` (0006 §11.2); a stolen **private** key is the holder's to rotate, as for T-ID-1 |
| T-MTLS-7 | **I**: certificate details in logs | the `Open` line carries the matched fingerprint and URI or DNS name only, never the certificate (0006 §11.5) |
| T-MTLS-8 | **E**: a quantum break of RSA or ECC forges a client certificate | live impersonation only, not decryption of recorded sessions when `--require-pq` or the hybrid was negotiated; fingerprint binding narrows the CA's part; ML-DSA certificates when CAs issue them (crypto.md §5) |

### 4.11 The extension API (0016, as designed, proposed)

A new trust boundary: **third-party code inside the chisel process.** An extension is linked in by whoever
builds the binary, enabled by the operator and granted per identity. It is trusted code with the process's full
privileges; the API narrows what a well-behaved one can touch but does not sandbox a hostile one (0016 §9).

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-API-1 | **E**: a hostile or compromised extension crate | accepted risk, stated in 0016 §9: in-process, no sandbox. Nothing loads at run time (no `dlopen`, plugin directory or auto-registration); the stock binary registers none; the binary's author, the operator (`--extension`), the identity grant and the peer's offer are four separate decisions |
| T-API-2 | **I**: an extension reads keys, passwords or other identities | the API exposes the principal's name and key fingerprint and its own sections only; no host key, no passwords, no other extension's section, no raw SSH handle (0016 §4); `Debug` impls redact |
| T-API-3 | **E**: an extension changes an authentication result or a built-in grant | no API for it; sections are opaque to the core's grants, and password users cannot hold one (0016 §6.4) |
| T-API-4 | **S/R**: an extension forges another identity's audit line | identity and fingerprint are filled in by the core, never the extension; its `op`, `detail` and `remote` lose control characters and are cut, so none starts another line (0016 §7) |
| T-API-5 | **E**: a peer reaches an extension it did not negotiate | the core's dispatch gate refuses an un-negotiated request or channel as unknown (0016 §3, T-EXT-2) |
| T-API-6 | **E**: a grant is silently ignored, so an older server grants less or more than intended | a section nobody registered, or whose extension is not enabled, fails the load; the last good snapshot stays (0016 §6) |
| T-API-7 | **D**: a slow, hung, panicking or flooding extension harms other sessions | per-request deadline, per-session and global channel and payload caps, a grace-period abort (`extension_grace_period`, 5 s), panic containment (the panicking session closes; three panics in 10 minutes disable the extension), no unbounded queue in the core (0016 §5, built: crs-vbmh); residual: a blocking call on the runtime, tasks the extension spawns itself and does not tie to `cancelled()`, `panic = "abort"` builds, and a panic in `parse_section`, `validate_all` or `policy_changed`, which is not contained |
| T-API-8 | **E**: a runtime path turns a privileged extension on | there is no `enable_extension` after start; disabling is allowed, enabling is a restart (0016 §8) |
| T-API-9 | **T**: a name collision with a built-in or Go's names | registration checks refuse duplicates and the reserved names; local names are composed with the session domain by the core (0016 §3) |
| T-API-10 | **T**: an extension section pushed by the fleet admin | not pushable in v1; a section opts in with `pushable`, default false (0016 §12) |
| T-API-11 | **D**: a peer makes an extension fill the audit file or the log | an identical event within 60 s is counted, not written, with at most 1024 events remembered (0016 §7). Residual: events that differ (a peer-chosen destination in `remote`, say) are all written; an extension bounds what it puts there, and rotation is the operator's |
| T-API-12 | **E**: a server drives the handlers of a client that enabled an extension (0017: either end may send requests and channels; built: crs-wqz5) | the client opts in twice (registered and enabled) and only an extension the session agreed is routed, under the session's domain; the same caps, deadline and panic breaker as on a server. Residual: until the peers file (crs-0cfq) the server is no principal, so the client has no per-server grant: an enabled extension serves whichever server the client dials, pinned by `fingerprint` or not. An extension that does something privileged on request must check `ctx.role()` and its own settings, or wait for grants |

### 4.12 Role symmetry (0017, as designed, accepted)

A new trust boundary: **a node accepts requests from a peer it dialed, and a client can accept connections.**
Until now only a server performed what a peer asked (binding, dialing, forwarding); with 0017 a client, or a
dialing server, may too, under the **peers file** (the client-side mirror of the identities file). Go peers
never see any of it: every symmetric feature is extended-mode and negotiated (0005 §2, 0017 §1).

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-SYM-1 | **S/E**: a man-in-the-middle, or an unpinned server, makes a client bind or dial things | in extended mode a peers entry grants only to a pinned host key; **an ungranted session** never reaches a peer feature (0017 §3.5, §6); nothing in the file is granted to a password or an anonymous server. A name-only entry is **trust on first use**: an attacker present at the first connection gets its grants (accepted, 0017 §4); `--peers-strict` refuses such entries |
| T-SYM-2 | **E**: a compromised or rogue server abuses what the client granted | deny by default (an absent peers file grants nothing); grants are the performer's, narrowed by the same rule objects, internal-address rule and deny-wins evaluator as the server side (0011 §3, 0013 §4, §10); live reload and revocation close the session (0017 §4) |
| T-SYM-3 | **E**: confused deputy, a node relays one peer's grant to another | grants never compose: a grant is the performer's, for this session's principal only; relaying exists only through the hub of 0013 §6 and chains (0012), each with its own check (0017 §2) |
| T-SYM-4 | **D/I**: an accepting client is a listener on the internet | opt-in (`--accept`, off by default, a Cargo feature, 0017 open question 6); the same throttle, unauthenticated cap, TLS and strict loader as the server (0017 §3.1); no password peers, so nothing weak is reachable |
| T-SYM-5 | **E**: a downgrade or role confusion pulls a Go peer into a symmetric feature | the capability exchange decides and silence means plain chisel; SSH roles follow the dial direction, the handshake strings stay Go's (0017 §1, §2) |
| T-SYM-6 | **T/E**: a local process reconfigures a server through its new control socket | a Unix socket, mode 0600, peer-credential checked, off by default, never TCP, no key material in any reply (0011 §8, 0017 §3.7); the same boundary as the client's today |
| T-SYM-7 | **R**: a performing client's actions are unattributed | the performer logs what its peer asked, in the audit format of the server (0011 §7), with the peer's name and fingerprint from the file, never from the wire (0017 §3.4) |

### 4.13 Direct paths between nodes (0018, as designed, proposed)

A new trust boundary: **two nodes talk over a QUIC connection the server does not see**, set up by an
introducer that is trusted to deliver messages and to restrict, never to authenticate. A node that opts in
also accepts inbound UDP from the internet while an introduction is live. Everything is off unless both
nodes and the introducer run `--direct` and each of the three grants it from its own file. A pair may further
opt in to mesh resilience, which lets its path outlive the introducer (0018 Amendment 1).

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-DIR-1 | **S**: a compromised introducer or on-path attacker sits between two nodes | mutual TLS 1.3 by each node's own key, matched against the key in the node's **own** peers or identities file; the introducer's fingerprint only selects the entry; no trust on first use across an introducer; no skip option (0018 §4); test: a substituted key gets no connection |
| T-DIR-2 | **E**: a connection acts without an introduction | attach-before-use with the agreed introduction id; nothing is processed before mutual authentication (0018 §4); the 64 unattached-connection cap of T-QUIC-4 |
| T-DIR-3 | **E**: an introducer or peer widens what a node performs | the performer's own entry and lists decide; the introducer's flow rules only narrow; grants never compose (0018 §5) |
| T-DIR-4 | **E/R**: direct flows escape the server's `reach`, deny lists and audit | the performer enforces the rules sent with the offer and logs each flow; the server logs each introduction. Accepted: the server cannot check or record a direct flow, so an operator who needs that does not grant `direct` (0018 §5) |
| T-DIR-5 | **I**: addresses, local ones above all, are disclosed | off by default; `--direct-share` bounds the types, `local` only when asked, and a per-peer entry can share less (0018 §6). Accepted: a direct peer learns the public address it connects to |
| T-DIR-6 | **D**: candidates aim a node's packets at a third party, or probe its own network | candidates only between granted, authenticated parties and the introducer; loopback, link-local, multicast and unspecified refused; at most 8 per node; bounded attempts with backoff; introductions rate-limited per identity (0018 §2, §3). Residual: a few QUIC Initials per round to an address a granted peer or the introducer chose |
| T-DIR-7 | **I**: a classical handshake where post-quantum was required | `--require-pq` restricts the direct path's TLS groups to the hybrids; the fallback is the relayed path, held to the same flag (0018 §4) |
| T-DIR-8 | **E**: a revoked node keeps its direct path | a node's reload closes it at once; the introducer revokes it; with the introducer gone it lives at most 60 s, unless both ends opted in to mesh resilience, T-DIR-11 (0018 §6, §8). Residual: a node that only the introducer's files dropped keeps it until the revoke arrives or the 60 s ends |
| T-DIR-9 | **E**: admin reached over a direct path without the node's consent | the node's own identities file: unexpired `admin` grant, `direct` field and the authenticated key; `--admin`, signatures, limits and audit as on a session (0018 §9) |
| T-DIR-10 | **T**: a moved stream or a second lane lets data be injected or reordered | every lane is an authenticated, encrypted connection of the same flow's two ends; moves are ordered on the control channel by byte offset; datagram flows promise no order (0018 §7) |
| T-DIR-11 | **E**: a node the introducer revoked keeps, or gets back, a direct path while its peer cannot reach the introducer | off by default, each node's own flag with a per-peer override; removing the key or grant from the node's own file closes it at once; a revocation is sent to each end still connected; re-admission only under the introduction already held, with key authentication against current files, and ends on restart (0018 Amendment 1). Accepted for opted-in pairs: a peer cut off from the introducer, which an attacker who blocks its session can bring about, keeps and re-admits the node until it reconnects, restarts or its own file changes |

### 4.14 Invite and join (0015 §16, built in v0.4.1)

New trust boundary: with `--invites`, a client with no key can sign in to do one thing, have an
identity made. Off by default.

| ID | Threat | Mitigation |
|---|---|---|
| T-JOIN-1 | **S**: someone else uses a leaked token | single use, 15 minutes by default and 24 h at most, `--revoke`; the grants are the invite's alone, and the join is logged with the key's fingerprint and address. Whoever uses it first gets the box's place: send it over a trusted channel |
| T-JOIN-2 | **S**: the new box talks to an impostor server | the token pins the host key fingerprint, checked before the secret is sent |
| T-JOIN-3 | **E**: the enrolment session does more than enrol | it may send only `fleet-join@D`; `config` is refused, so it opens no channel or listener |
| T-JOIN-4 | **T/I**: the invites file | stores hashes only, mode `0600`, changed under a file lock; the identities file is written whole, checked to load, and put back if it does not |
| T-JOIN-5 | **D/S**: guessing secrets | 256 random bits, and the failed-login throttle (B-204) applies |
| T-JOIN-6 | **I**: the token in shell history or the process list | accepted (the one-line join is the point), bounded by T-JOIN-1; `chisel join -` and `$CHISEL_JOIN_TOKEN` avoid argv |

A server that adds to its identities file at run time needs write access to it: with `--invites`,
whoever can write the invites file can add identities, so it needs the identities file's care.

### 4.15 The L3 packet mode (0019, accepted; slices L3, L4 and L5 built)

A new trust boundary: **a peer hands the other side's kernel whole IP packets**, where stream mode only let
it ask for a socket. Off unless the server, the identity and the client all opt in; QUIC only, so never on
the websocket path.

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-L3-1 | **S**: a client forges another client's, or any, source address | the allowed sources of the session (its assigned addresses and accepted offers) are checked on every packet; anything else is dropped and counted (0019 §6) |
| T-L3-2 | **E**: a client reaches the server's own services, loopback or metadata | every address of the server, the TUN's included, is internal and reachable only when `allow` names it exactly; the internal-address rule per packet; recommended `input` drop on the TUN as defence in depth (0019 §6.4) |
| T-L3-3 | **E/T**: crafted packets attack the server's kernel (fragments, IP options, source routing, unusual protocols) | bounded header validation; options, routing headers and fragments dropped; only TCP, UDP, ICMP and ICMPv6 unless the identity lists more; fuzzed parser (0019 §6) |
| T-L3-4 | **E**: the server's network starts connections to clients, or a routed pool exposes them | inbound to a client only as a reply to its own flow or by a `reach` rule; masquerade where used (0019 §6.5) |
| T-L3-5 | **E**: a compromised server process abuses the helper to NAT or forward arbitrary traffic | the helper accepts `nat` only for prefixes inside those named at its own start (`--allow-nat`) and out of interfaces named there (`--nat-out`), only on TUNs it opened, at most 8 a connection; `forward` only on its own TUNs, never the global switch, and a forwarded TUN is held by the helper's table to its masquerades: only their prefixes, out of their interfaces, everything else from it dropped (TUN to TUN included), in place before its forwarding is on; each masquerade matches its TUN (`iifname`); a TUN whose forwarding will not switch off keeps its drop; IPv4 only (the table is family `ip`; IPv6 forwarding stays the operator's); rules removed on close (0019 §4) |
| T-L3-11 | **E/T**: the unprivileged side steers the helper's root-capable tools into other rules or interfaces | every argument is parsed and checked (names of at most 15 `[A-Za-z0-9._-]`, prefixes parsed); the rules are rendered from those words into one table the helper owns, rebuilt whole; `ip` and `nft` run by absolute path, with an argument array and an empty environment, never a shell (vpn-helper.md) |
| T-L3-12 | **E/D**: a crash leaves masquerades, or an outgoing interface or a TUN forwarding, behind | interfaces and TUNs are written to a state file before they are switched, through the descriptor of a directory owned by the helper and writable by no one else (`openat`, `renameat`; a link, FIFO, non-regular or over-64-KiB file is refused); cleanup runs only with `--allow-nat` or a state file left; startup switches back what the file names (any interface name on an `out` line, whatever `--nat-out` says now, and TUNs of its prefix; one that is gone is passed over; the file is synced before its rename), then removes the table, before serving; the server stops when its helper connection closes, so the device it holds goes with its forwarding (vpn-helper.md) |
| T-L3-13 | **E**: switching forwarding on for the outgoing interface opens other paths through the host, or a host that already forwards (a LAN, a bridge) reaches the clients | only if it was off, and then with a guard: forwarded traffic arriving on it may only reach the TUNs that masquerade through it; one that will not switch back stays guarded, dropping everything once no masquerade is left; from any interface, only replies reach a TUN the helper masquerades or forwards (0007) (vpn-helper.md) |
| T-L3-14 | **S**: a reload or a reconnect hands a session's address to another, which then receives its packets | an address has one session; a reload that moves a session's address closes its lane, and the address is claimed afresh, all of a session's addresses or none (0019 §5) |
| T-L3-6 | **D**: packet floods, flow-table exhaustion | bounded queues with tail drop, flow table cap with LRU, optional per-identity rate (0019 §6.6) |
| T-L3-7 | **I**: a classical handshake where post-quantum was required, or a plaintext lane | no plaintext lane; `--require-pq` allows only hybrid groups and otherwise gives no L3 session (0019 §2) |
| T-L3-8 | **D/I**: a full tunnel leaks when QUIC drops | routes are held and packets dropped until it returns (0019 §3, as T-VPN-7) |
| T-L3-9 | **S/E**: a compromised introducer names another node's address for a peer (0018) | the performer's own entry for the peer wins over the introducer's address (0019 §9) |
| T-L3-10 | **T**: a translated offer rewrites wrongly (checksums, ICMP inner headers) | stateless 1:1 rewrite tested against kernel NETMAP; addresses inside payloads not rewritten, stated (0019 §5) |

**Built so far (slices L3, L4 and L5, B-501, B-510 to B-513).** Source check for each family the
session has an address of (T-L3-1); header validation
and the protocol filter, with an identity's `vpn.protocols` reloaded live (T-L3-3); **the server's own
addresses are internal (T-L3-2)**: the kernel's local and anycast routes, read at start and every 5 s,
and every multicast and broadcast address, are reached only through an `allow` entry that names the
address exactly, and then only as that entry says; it fails closed, so an address family whose routes
cannot be read gets no L3 session; the stateful inbound rule (T-L3-4): the server's network
reaches a client only as a reply to a flow the client started, or through an `inbound` entry in the
client's own entry, empty by default (`reach` is a grant to the client and never opens it, however
wide), and a reply passes only while the client's `allow` still covers its other end, so a reload
applies to the next packet; the client's ICMP errors about a flow the network started go to that
flow's remote end alone, while its `inbound` entry holds, and errors toward the client about its
replies in such a flow (path-MTU discovery) pass on the same condition; bounded flow
tables with LRU, one for the flows each side starts, bounded queues with tail drop, one lane a session
and one session an address, rate-limited ICMP errors, an optional
per-identity `vpn.rate` in packets and bytes (each direction on its own), and a drop log of one line every 10 s (T-L3-6; no
per-session share of the TUN's ingress queue yet); no plaintext lane, with `--require-pq` held by the
QUIC connection (T-L3-7). The recommended `input` drop on the TUN stays defence in depth. The helper's
`forward` and `nat` (T-L3-5, 11 to 13; the masquerade is the helper's, with `--vpn-l3-nat`) and the
address claims (T-L3-14) are built; there is no offer, introducer or translation yet (T-L3-9, 10).
The server's device is handed in by the operator (`--vpn-tun-fd`) or opened through the helper
(`--vpn-helper`), so the server itself stays unprivileged; anything the kernel forwards from that
device is the operator's routing and firewall, or the helper's masquerade when the operator's helper
start allows it. Tests, in
`crates/client/tests/vpn.rs`: `l3_never_reaches_the_servers_own_addresses_unless_allow_names_one`
(T-L3-2), `l3_carries_a_listed_protocol_until_a_reload_withdraws_it` (T-L3-3),
`l3_lets_the_network_start_a_flow_only_by_an_inbound_entry` and
`a_wide_reach_rule_does_not_make_an_l3_client_reachable` (T-L3-4) and
`l3_drops_what_is_over_the_identitys_rate` (T-L3-6), with the engine's unit tests in `crates/tunnel/src/l3`.

### 4.16 Admin through the held session (0020, as designed, proposed)

A new trust boundary: **a node that holds two sessions splices them, and a node accepts an SSH session on a stream
a peer chose.** The admin reaches a NAT'd target through a **carrier** (usually the server), or through several,
by one nested SSH session; the target authenticates the admin by its own key and grant, and the admin
authenticates the target by the key pinned in its fleet file. A carrier moves bytes and can refuse; it
authenticates neither end of that session. Off in every place (the target's `--admin` and `carry`, each carrier's
`--admin-relay` and `relay`, the admin grant's `routes`). Wildcard carriers are a further option, off unless
`--allow-any-carrier` and the `*` entry are both set.

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-RELAY-1 | **S/E**: a compromised carrier tells the target "this is admin X", or lets a node it controls pass as the admin | the target never uses the carrier's word: the admin signs in inside the nested session with its own key, from the target's own identities file, and the signature is bound to the nested session id; the channel's `from` is logged, marked unverified, never an input (0020 §3); test: a hostile carrier gets no admin session |
| T-RELAY-2 | **S/T**: a carrier or on-path attacker stands in for the target, or maps a name to the wrong node | the admin checks the target's node key against its fleet file **before** it sends anything that authenticates it; a mismatch aborts the handshake (0020 §3, §4); test: a substituted or swapped target ends in a failed handshake |
| T-RELAY-3 | **T/I**: the carrier reads, edits, injects, replays or reorders admin traffic | the traffic is the nested session's encryption and MAC with sequence numbers: a change closes the session, a truncation is an end of file and not a result; bundles are separately signed (0015 §5, T-FLEET-3). Metadata (that a relay exists, between whom, when, how long, how much, and the plaintext setup of the nested handshake) is visible to the carrier and accepted (0020 §4) |
| T-RELAY-4 | **E**: a grant of the carrier or of the transport widens what the admin may do at the target | grants never compose (T-SYM-3): the target's identity entry, `admin` grant, `routes`, scopes, ceilings and limits are its own and decide alone; the carrier's `relay` rule can only deny (0020 §3, §4, §5) |
| T-RELAY-5 | **E**: a pinned peer other than the intended carrier opens an admin SSH server on the node, or a node that never opted in becomes a target | the target accepts the relayed channel only from a peer whose entry has `carry: ["admin"]` (or, as an opt-in, from a dialed peer only the `*` entry matches, T-RELAY-14), and only with `--admin`; otherwise it answers as for an unknown channel type, so a non-target is not recognisable; the carrier never opens the channel to a session that did not offer `admin-relay` (0020 §3, §9) |
| T-RELAY-6 | **E**: an old admin grant, or one meant for another route, is used over a relay | a grant's `routes` defaults to `["listen"]`, so existing grants never gain the relay; the loader refuses `relay` without `--admin`; the peers file, `carry` and `routes` are never pushable (0020 §3, §8) |
| T-RELAY-7 | **D**: a carrier or an admin floods a target with relays or half-open handshakes | the target's caps: two unauthenticated nested handshakes, a 10 s sign-in timeout, three attempts, four admin sessions, a throttle keyed by the offered key (the source address is the carrier's), the acceptor's own unauthenticated cap on top (0020 §6); each carrier's per-identity and per-target relay caps and hop limit (0020 §5, §12). Residual: a carrier can always refuse or cut relays |
| T-RELAY-8 | **E/D**: a revoked key, an expired grant or a removed carrier keeps a long relayed session | a relayed session is a session in the node's table: reload closes it on key, grant or `routes` removal, `not_after` is a per-session timer, removing `carry` or `*` or `relay-any` closes the sessions that depended on it, `freeze` and `revoke` need no carrier; any carrier of the route closes its splice when the admin's key or `relay` entry, or its `carry` for its predecessor, goes (0020 §8) |
| T-RELAY-9 | **R**: the relay leaves no trail, or a lying carrier rewrites it | the target's admin audit (0015 §9, T-FLEET-8) records each relay channel and refusal with the carrier's pinned peer, each nested sign-in with the key the target verified, every op with `via: relay` and whether the nested key exchange was post-quantum; the carrier logs its own side; the relay id correlates both and is trusted by nobody; no key, bundle or frame appears in a carrier line (0020 §7) |
| T-RELAY-10 | **I**: the refusals tell a carrier or admin which nodes have admin, or why | one code `refused` for "no `--admin`", "no `carry`" and "caps", and an ordinary authentication failure for a bad sign-in; the exact reason is in the target's audit only (0020 §8). Residual: the carrier learns whether a name has a live session |
| T-RELAY-14 | **E/I**: a wildcard carrier entry lets any server the node dials, or a man in the middle of an unpinned dial, open nested SSH servers on it and reach admin identities | off unless `--allow-any-carrier` and the `*` entry, which may hold only `carry`; a named entry wins and is never merged; dialed peers only; an identity is reachable over it only if its grant lists `relay-any`; warned at every load, audited with `match: wildcard` (0020 §3.1). Residual: such a peer can try the sign-in within the caps of T-RELAY-7 and sees that the node is a target and a relay's metadata |
| T-RELAY-15 | **S/E**: a carrier in a longer route invents, edits or redirects the route, or claims to act for an admin | each carrier verifies the admin's signed route ticket against its own identities file and its own `relay.admin`, takes only the entry that names its own node key, and needs `carry` for its predecessor; no carrier's word or grant counts at another (grants never compose); the target relies only on the nested sign-in (0020 §12) |
| T-RELAY-16 | **D**: a routing loop or a very long route ties up carriers | routes are named by the admin, never searched; carriers in a ticket must be distinct, a nonce is taken once per carrier, at most 4 carriers by default and 8 ever, short `not_after` (0020 §12) |
| T-RELAY-17 | **S/E**: a stolen or replayed route ticket | it opens a path, not a session (the nested sign-in needs the admin's key); bound to the route, single use per carrier, at most 5 minutes (0020 §12). Residual: a carrier that holds it can use it early at a later carrier, which costs the real relay a refusal |
| T-RELAY-18 | **I**: a longer route tells every carrier the whole path and the admin's key | accepted and stated (0020 §12): the operator chooses the carriers; content stays end to end; layered encryption is not proposed |
| T-RELAY-19 | **S**: a name at a carrier points to another machine or another key | names are the carrier's labels only; a `relay.admin` pair pins name and key and refuses a mismatch; the admin always checks the node key from its fleet file before sending anything (0020 §5.1, T-RELAY-2) |
| T-RELAY-11 | **I**: a classical key exchange where post-quantum was required, because the outer sessions were weaker | `--require-pq` is checked on the nested key exchange, whatever the outer sessions negotiated (0020 §9, 0015 §10 layer 5) |
| T-RELAY-12 | **S/E**: the node key signs in two protocols (the outer sign-in and the nested key exchange) and one signature is replayed as the other | each signature covers data of its own session (the outer session id, the nested exchange hash with both ephemeral keys); neither can be made to look like the other, and the same use of one key as host and user key is allowed by 0017 question 2 (0020 §3, question 2). Residual: key reuse is the operator's choice, and a separate `--admin-key` is a later option |
| T-RELAY-13 | **E**: a Go or non-extended peer is pulled into the route | the capability exchange decides, silence means plain chisel; no `admin-relay` offer, request or channel reaches a Go peer or a session without `--extended` (0020 §9, T-SYM-5) |

### 4.17 Fleet config distribution at scale (0021, as designed, proposed)

One fleet model on the admin's machine is compiled into a minimal view per node and signed once as a release
(a Merkle root); nodes take their part by push or by pull through stores and mirrors. New parties: the store,
the mirror, the compiler. Section 4.16 is reserved for the record proposed beside this one (remote admin through
a held session).

**Built so far: the release on the node** (slice D2, crs-rdqf.12, [`fleet.md`](../fleet.md#releases)). `apply`
takes a release part beside a single bundle, and the node makes every check of 0021 §4 itself, signatures first:
the header's signers against its own grant (namespace `chisel-fleet-release@D`, so a bundle signature cannot be
replayed as a release header or the other way round), the release number against the one it accepted last,
`issued` against its clock plus five minutes of skew (`not-yet`), the expiry and the node's `max_release_days`
from `issued` and from its own clock (so a header issued years ahead is not a replayable one), the proof up to the signed root (compared in constant time), the view's
`target` and fleet, and `not_before` (`not-yet`). Every size is bounded before the work it would cost (the part by
`max_bundle_bytes`, at most 64 MiB; a proof by 32 steps; signatures by 16), and the parser refuses duplicate keys,
unknown fields and non-canonical times and digests, so two readers never see two documents under one signature
(fuzzed as `fleet_release`). The record of the release accepted last (`release.json` in the private store) is
written before the swap and put back if the commit fails, so a node never runs a release below its record, and
it names the generation the release's view went in force as, so after a closed confirm window, a rollback or a
crash before the swap it no longer passes for the config in force; a damaged record fails closed, and whoever can write the store could lower it, which is the store's existing trust
boundary (4.9). `accept: ["release"]` lets a node refuse single bundles. T-DIST-2, T-DIST-4, T-DIST-5 (but for
`stale_after`), T-DIST-8's `accept` and T-DIST-11's node audit are built; sealing (T-DIST-3), stores and mirrors
(T-DIST-6) and signed-wave halts (T-DIST-7) follow in D4 to D6. Two choices to know: an
equal release number with the same root is a no-op only while its view is in force (its whole part applies again
otherwise), and under `local-approval` even a release that applies nothing waits for the operator, since it
moves the node's floor; and an equal number over another root is `conflict`, never a quiet no-op, so a signer
who reuses a number is caught. A node that is only a client checks
releases with the same core code once it serves admin (0017 §3.8).

**Built so far: the release tooling** (slice D3, crs-rdqf.13, [`fleet.md`](../fleet.md#building-and-signing-releases)).
`chisel admin release` builds a release from the model, signs its header once whatever the fleet's size, and lets
every signer, the proposer included, sign only after their own recompile gives the header's root (T-DIST-9,
T-FLEET-24); the changed-node guard and the signers a group names bound what one release may change (T-DIST-8's
guard and segments); the archive answers what a node was told and proves it with that node's view alone
(T-DIST-11, T-FLEET-25). The tooling is the admin's only: it runs offline on the admin's machine, is not a role of
a node, and so needs no client or server counterpart (0017); what it makes is checked by a server node and a client
node alike.

| Id | Threat | Mitigation |
|---|---|---|
| T-DIST-1 | **I**: a compromised node reveals the fleet's structure | a view names only the node's neighbours (the compiler's neighbour rule, tested as non-interference and no-stranger); a node holds no group tree, labels or count; sharing a member list is an explicit choice per group (0021 §3) |
| T-DIST-2 | **I**: a node learns another node's view from the release signature | leaves are salted with 256 bits known only to that node and the admin's archive; a node receives its own leaf and sibling hashes only. Accepted: the proof's length gives the fleet's size within a factor of two (0021 §4) |
| T-DIST-3 | **I**: a store, mirror or carrier reads the configs it holds or passes on | each part is sealed to its node's own sealing key (HPKE), whose private half never leaves the node; a store's disk holds no plaintext view. Accepted: it sees who fetches, when, sizes and status reports (release, hashes, state) (0021 §5) |
| T-DIST-4 | **T/S**: a store or mirror forges, alters or misdirects a part | the node verifies the release header against its own grant's signers, the inclusion proof, and the view's `target`; a view under another node's proof or salt fails (0021 §4) |
| T-DIST-5 | **T**: an old release, or an old view under a new header, is replayed | release numbers are monotonic per node (`Stale`), `not_after` bounded by the node's `max_release_days`, and a proof binds a leaf to one root (0021 §4) |
| T-DIST-6 | **D**: a store withholds releases or a halt, freezing a node on an old config | the node records when it last saw a valid header and reports itself stale after `stale_after` (log, `describe`, `watch`), and tries its other endpoints; the admin sees missing status reports. Accepted: it keeps running its last config (0021 §6, question 5) |
| T-DIST-7 | **E**: a store or mirror rushes a release past its canary wave | the wave and its `not_before` are inside the signed leaf, and the node checks them itself (0021 §6) |
| T-DIST-8 | **E**: one release signature now changes the whole fleet (a stolen signing key, or a mistake) | accepted, bounded: `approvals` on the header, a hardware key with one touch per release, signers per segment (a node accepts only signers in its own grant), signed waves and halts, the changed-node guard, node ceilings unchanged, `accept: ["release"]` to keep changes inside the release history; and T-FLEET-1's layers (0021 §4, §6) |
| T-DIST-9 | **E/T**: a signer approves a root they cannot inspect, or the compiler or model is tampered with | the compiler is deterministic; a co-signer recompiles from the model revision and signs only an equal root; the header names the model hash; nodes still run the strict loader and their ceilings (0021 §3, §4) |
| T-DIST-10 | **I/S**: a query is used to enumerate the fleet, or its answer to redirect trust | queries exist only for ephemeral facts about a peer the asker's signed view already names; answers are hints checked against that view (keys never come from an answer); the answerer applies its own grant, rate limit and audit (0021 §7, 0018 §2) |
| T-DIST-11 | **R**: the admin denies what a node was told | each node's audit records release, root, leaf and signers; the admin's archive plus the node's view, salt and proof show it against the signed root, without revealing other nodes (0021 §8) |
| T-DIST-12 | **I**: the model or the release archive leaks from the admin's machine | it holds the whole structure and the salts, no secret and no private key; it is the admin's to protect like the fleet file of 0015 §3. Accepted: its theft reveals the structure, and grants no access |
| T-DIST-13 | **I**: a static store is readable by anyone who reaches its address | every file is sealed to one node and signed; file names are a hash of the node id and a per-fleet value. Accepted: existence, size and timing of files are visible; it takes no status reports (0021 §14) |
| T-DIST-14 | **E/S**: a membership certificate is forged, stolen or outlives its node | chisel only verifies OpenSSH certificates against the fleet CA key and never holds that key; certificates live for days; revoked key ids are carried in the signed release to the hubs that accept the group; a certificate gives membership clamped by the hub's policy, never a release signature (0021 §13, T-FLEET-12) |
| T-DIST-15 | **I/E**: a control plane that hosts the model is compromised, or confuses two tenants | it holds no signing key and makes no signature: approvers' installed clients recompile and sign; parts are sealed, so it reads no view; a node accepts only signers in its own grant, so one tenant's operators cannot sign for another's nodes. Accepted: the models it hosts are read (0021 §15, 0010 §15) |

### 4.18 The WebTransport endpoint (0022, as designed, proposed)

A new trust boundary: **a web page, holding only a short-lived grant, reaches destinations from the node's
network position.** The page is public code on a device the operator does not control, and HTTP/3 is a second
kind of unauthenticated input on the UDP port. Off unless the server runs `--extended --webtransport`, an
allowed origin is set and an identity has a `webtransport` entry.

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-WT-1 | **S**: an impersonated node | the operator's WebPKI certificate, or a certificate pinned by hash, with the hash delivered inside the pinned SSH session and then by the app's own HTTPS; never served on an unauthenticated path (0022 §3). Residual: a compromised app origin can name any node |
| T-WT-2 | **S**: a stolen or replayed grant token | single use, redeemable for 60 s, never in a URL, header or log, only a hash kept, bound to an origin and an exact destination list; no 0-RTT (0022 §4). Residual: a thief who wins the race gets one session with that scope, and the real page's refusal is logged |
| T-WT-3 | **E**: a page reaches more than it was granted | scope (exact destinations) intersected with the identity's live `remotes`, checked at each open by the exit side; no `socks`, patterns or reverse remotes (0022 §2) |
| T-WT-4 | **E**: an identity mints grants it should not | deny by default: the identities file needs a `webtransport` entry, unknown fields fail the load, password users never; mint is refused if any destination is outside `remotes` (0022 §4) |
| T-WT-5 | **S/E**: another website drives a user's page session, or a cross-site CONNECT | `Origin` checked against the server's list (required) and the grant; the token is not a cookie, so a browser sends nothing by itself. Residual: a native client can forge `Origin`; the token is what authenticates |
| T-WT-6 | **D**: unauthenticated HTTP/3 floods, half-open sessions, partial frames | a separate unattached cap for `h3`, attach within 5 s, a deadline on every partial read, frame and header size limits, one session per connection, quinn's anti-amplification; fuzzed parsers (0022 §1, §6) |
| T-WT-7 | **E**: a revoked identity keeps its pages | pages are bound to the minting session: its end or the identity's revocation voids tokens and closes sessions; lifetime capped (0022 §4) |
| T-WT-8 | **D**: one app exhausts the node | `max-sessions` per identity, stream and UDP flow limits per session, datagrams over size or for unknown flows dropped and counted (0022 §2, §4) |
| T-WT-9 | **I**: a classical handshake where post-quantum was required | `--require-pq` restricts `h3` to the hybrid groups, as for `chisel-rs/1` (0022 §3) |
| T-WT-10 | **R**: no record of what a page did | audit of mint, refusal, attach and close with identity, fingerprint, origin, scope and address; tunnel log lines as for any session (0022 §4) |

### 4.19 The control plane (0023, as designed, proposed)

A new trust boundary: **people sign in to a shared service** that hosts fleets' model revisions and the
release workflow for several tenants, and that nodes dial as a store (0021 §5) and later as a carrier
(0020). It holds no signing key and no secret, a browser never signs, and every key a node trusts comes from
its owner or an operator-signed enrolment token. Nothing is built: each row is a requirement on the slices of
0023 §12. (Numbered after §4.16 to §4.18, which open pull requests for 0020, 0021 and 0022 add.)

| Id | Threat | Mitigation (design) |
|---|---|---|
| T-CP-1 | **E**: a compromised service, or a hostile provider, signs a release or adds its own key to nodes' signers | it has no signing key (operators sign in their CLI, 0023 §6); a node's signers come from its owner or a fleet admin's signed enrolment token, never from the service (0023 §7.2); nodes count signatures from their own grants (0021 §4) |
| T-CP-2 | **T**: the service alters a part, serves another node's, serves an old release or rushes a wave | refused by the node: leaf against the signed root, `target`, monotonic release numbers, `not_before` in the leaf (0021 §4, §6). Without D6 the MVP may stage by publication, which a stolen service can rush; the browser marks it (0023 §6.4) |
| T-CP-3 | **S/T**: the service shows approvers a misleading diff, or ships malicious script to browsers | approvers' CLIs recompile, compare the root and show their own diff, and refuse a root they cannot reproduce; no browser signs; membership and signer changes need a fresh CLI approval (0023 §4, §6) |
| T-CP-4 | **I**: a breach reads every tenant's fleet structure, status history and operators' public keys | accepted, stated to tenants: the model holds no secret and no key; parts are sealed after D5; a tenant that will not share its structure runs its own instance (0023 §5, §10) |
| T-CP-5 | **D**: the service withholds or delays releases or halts | nodes keep their last release and report stale after `stale_after`; operators keep signed releases and halts locally and can publish to another store or push (0023 §8.1) |
| T-CP-6 | **I/T/E**: a hostile tenant reads or changes another tenant's objects, or its node fetches another tenant's release | one scoped data layer, the only code that may query, tested with a hostile second tenant; random ids; "not found" for every cross-tenant id; a node key belongs to one fleet of one tenant, and a cross-tenant fetch is refused and audited in both (0023 §3) |
| T-CP-7 | **E**: an approver of one tenant signs for another tenant's nodes | those nodes do not list the key (0021 §15); the service refuses the upload too |
| T-CP-8 | **S**: sign-in is stolen or replayed | no passwords; an SSHSIG challenge in the namespace `chisel-control-login@D` with a single-use nonce and a 60-second window; tokens stored as hashes, 12-hour sessions, server-side revocation; cookies `HttpOnly`, `Secure`, `SameSite=Strict`; `Origin` and `Host` checks; strict CSP (0023 §4) |
| T-CP-9 | **E**: a stolen enrolment token enrols a rogue node | single use, 15 minutes by default and 24 hours at most, bound to a node name, revocable, minted and signed by a fleet admin's CLI (0023 §7.2, as 0015 §14.3) |
| T-CP-10 | **D/T**: a tenant exhausts the service or injects markup into another operator's browser | per-tenant size, rate and node limits (rates and request size built, crs-jnep.26, crs-zjw4, B-522: every signed-in REST request, `POST /api/v1/control` and message on an open event socket counts against its tenant's one `tenant-api` bucket, so moving requests from one transport to another gains nothing; event upgrades count against `tenant-events`, and a body is at most 64 KiB. A socket message counts before it is read, a refused one is answered `rate-limited` with its id and `retry_after` and buffers nothing, and a socket refused more than 32 times in a row is closed with 4029; node limits come with C2); the compiler runs with a time and memory budget; model and node text is escaped, length-capped and never rendered as markup (0023 §11.2, 0010 §5) |
| T-CP-11 | **S**: the rollout view shows false status | accepted for the MVP: the view is the service's word; each node's own audit and `watch` stay the truth, and a CLI cross-check through a direct route or the carrier comes with C6 (0023 §11.1) |
| T-CP-12 | **R**: an operator denies an action in the workflow | a per-tenant, append-only audit with a hash chain, exportable by auditors; each node's own audit remains the evidence of what happened on it (0023 §9) |
| T-CP-13 | **S**: a hostile service (a look-alike address, or one in the path) relays another service's challenge to get an operator's signature, or asks for a signature in another namespace (a bundle's, a release's) | built (crs-jnep.25, B-508): the CLI pins the origin the operator typed (https only, the certificate always verified, no flag to skip it) and signs only the exact C1 challenge naming that origin and the tenant and operator asked for, in `chisel-control-login@<domain>`, with a service time within 300 s of its own; it shows the origin, account and key before signing. The namespace's `<domain>` is the extension domain, not the origin's host (0023), so it is not what binds a signature to a service: the `service:` line is. The service verifies a signature against the challenge text it stored, which names its own origin, so a signature made for another service's challenge never verifies; any other implementation of the service must do the same (`apps/control-plane/README.md`) |
| T-CP-14 | **S**: a phished browser code gets an attacker's browser signed in by an operator's CLI | built (crs-jnep.25, B-509): `--approve` shows the browser's purpose, address and user agent (control, bidi and zero-width characters replaced, each cut to 200 characters, as is every other text the service sends before it reaches the terminal) and approves only on an explicit yes |
| T-CP-15 | **I**: the CLI's session token is read from disk, or written somewhere else through a planted link | built (crs-jnep.25, B-508): mode 0600 in a 0700 directory, created new beside its name and renamed over it, so a link is replaced and never followed; never printed; 12 hours, revocable server-side. Accepted for now: a file, not the OS keychain that 0023 §4 item 1 prefers |
| T-CP-16 | **S/T (CSRF, cross-site WebSocket hijacking)**: a page on another origin drives the control API with the browser's cookie, over `POST /api/v1/control` or by opening the events WebSocket and reading a tenant's fleet events | built (crs-jnep.31, B-519): the POST passes the REST routes' `Host` and `Origin` checks and must be `application/json`, which no cross-site form can send; the upgrade is a GET, so it checks `Origin` itself (`guards::check_origin`: the service's origin, or none only without the service's cookies), after `Host` and before the session, and refuses a wrong one with an HTTP error before the upgrade, so a page on another origin never gets a socket, not even one closed at once (crs-x8qr); `SameSite=Strict` cookies on top |
| T-CP-17 | **D**: one session exhausts the service through the control API, by large messages or many sockets | built (crs-jnep.31, crs-x8qr, B-519): a request or WebSocket message is at most 64 KiB (a larger message closes the socket with 1009); a session holds at most 4 sockets (a fifth upgrade is accepted and closed at once with 4029, takes no place and is sent nothing, so it costs one handshake and a close wait of at most 1 s; an upgrade with no live session is closed the same way, with 1008, and none of these runs a query beyond the session lookup the refusal needed anyway); a socket that falls 1024 events behind is closed rather than buffered, and each tenant's events go on a channel of its own (made by its first watching socket, dropped with its last), so one tenant's burst cannot put another tenant's sockets behind; only a change that can end a session (sign-out, a member, CA or key id removed) wakes the sockets to query, so no other request, signed in or not, costs a query per socket. Accepted for now: nothing limits how many sessions an operator opens, so the bound per operator is that of their sign-ins, now rate-limited per address and per tenant, and a tenant's upgrades and requests are rate-limited (T-CP-10, T-CP-20) |
| T-CP-18 | **E/I**: a socket outlives its session (sign-out, revoked key id or CA, removed member, expiry) and keeps receiving a tenant's events, or watches another tenant's fleet | built (crs-jnep.31, B-519): an upgrade with no live session is accepted only to be closed at once with 1008, with no place, no subscription and nothing sent before the close (crs-x8qr); every request on a socket finds its session again; every sign-out, sign-out of all, member removal, CA removal and key id revocation wakes every socket to check its session, and each checks every 5 s, so a revoked session's sockets close at once and an expired or idle one's within 5 s; this check does not count as a use, so an open socket alone does not keep a browser session from going idle. `watch` takes only fleets of the caller's tenant (`not-found` otherwise) and a socket receives only those fleets' events |
| T-CP-19 | **T/I**: the control plane's answers drift from the API the frontend speaks, or invent data the service does not hold | the control plane takes the types from `crates/app` by path (no mirror) and its tests run the golden fixtures over the real transport; the close codes (1008, 1009, 1013, 4029) are not in those types, so B-519 is their contract and both sides' tests pin each one (crs-x8qr); commands whose data comes with slices C2 to C4 answer `not-available`, never placeholders |
| T-CP-20 | **D/I**: an unauthenticated flood churns challenges or browser codes and pushes out others' waiting sign-ins; made-up tokens or cookies make the service query for each; a signed-in operator guesses live browser codes (40 bits, 10 minutes) to read who asked or to approve a stranger's browser; a client spoofs `X-Forwarded-For` to escape its address's limits or to put a false address in the audit and the `--approve` prompt; a spray of addresses grows the limiter's table | built (crs-jnep.26, B-522): token buckets per address (IPv4, IPv6 /64) on set-up, the sign-in routes and event upgrades, checked before the request is read; per address on credentials and pending cookies that find nothing, checked before the lookup, so a spray of made-up tokens costs no query once refused; per tenant on the sign-ins naming it (before a challenge is used or a signature checked), first by the client's network (crs-k6j3: an IPv4 /24 or an IPv6 /48, 30 then 20 a minute) and then tenant-wide (3000 then 1800 a minute, a backstop), both or neither, so a flood from a few networks spends only their own shares and the operators on every other network keep signing in, on event upgrades (before the upgrade) and on every signed-in request; 429 with `Retry-After`. Code lookups count only misses, per address (10, then 5 a minute) and per tenant (30, then 15 a minute), so guessing one of at most 10 000 live codes stays near one in a million per code lifetime. The waiting room counts a source as an IPv4 address or an IPv6 /48, caps each at 32 entries of each kind and, when full, pushes out the oldest entry of whoever holds the most, or the newest entry when sources hold as many, so a real sign-in that came before a spray outlasts it. The client address is the socket's peer; `X-Forwarded-For` is believed only from a configured `--trusted-proxy` (none by default, at most a /8 or a /32, so a hop that clients control cannot be trusted by a catch-all network), right-most untrusted entry first, with ports, brackets and zone ids read and an entry that is no address kept as a client of its own, never as the proxy. The limiter's table has a fixed capacity, drops refilled buckets first and then the fullest, so a spray neither grows it nor clears a held-back address. **Accepted, residual:** a flood naming one tenant from about 90 or more networks at once (the backstop's rate over one network's share), each at its full share, keeps the tenant-wide backstop empty and so every operator of that tenant refused while it lasts; IPv6 /48s are cheap to whoever holds a large allocation, so such a flood is within reach of one well-provisioned attacker, not only a botnet. A flood from inside an operator's own /24 or /48 (a shared NAT, a cloud or carrier range) holds back that network's sign-ins to that tenant. The backstop bounds the work a tenant's name can cost; letting a verified signature skip it is the further step if this residual matters (crs-k6j3 chose the network share for its simplicity). Limits are set at start, since the service has no config file to reload (crs-rsv2) |

### 4.20 The app's profiles, secrets and engine (0010 §4, §12, built in part)

A new local boundary: the GUI's app core (`crates/app`) keeps saved profiles in a file, secrets in the OS
keychain, imports node configs that come from elsewhere, and runs links in process. What it guards is the
user's credentials and their trust in the servers they pinned. Built by crs-jnep.30 (B-545 to B-550); the OS
keychain backends are not built yet (crs-j7ut), so the app runs as if no keychain were present.

| Id | Threat | Mitigation |
|---|---|---|
| T-APP-1 | **I**: a secret is written to the profile file, a log line, a debug dump or an answer, where another local user, a backup or a support paste reads it | built (B-546, B-547, B-550): the profile file holds secret ids, never values, and a secret header holds no value; secrets live in `Zeroizing` memory, wiped when dropped, and every `Debug` that could hold one prints `[redacted]`; answers carry a secret's state, never its value; a refusal shows a URL's credentials as `[redacted]`. Tests scan the written file and every answer for the secrets set (`the_profile_file_never_holds_a_secret`, `no_answer_ever_carries_a_secret_back`) |
| T-APP-2 | **I**: with no keychain, secrets fall back to a plaintext or weakly encrypted file | built (B-547): no fallback. Saving is refused `not-available`; a typed secret is kept in memory only until a connect takes it and then for the life of that connection, wiped when it ends (disconnect, or the link stopping by itself); a failing keychain is an error too (`without_a_keychain_a_secret_is_refused_not_saved_elsewhere`, `a_failing_keychain_is_an_error_and_nothing_falls_back`, `without_a_keychain_every_write_is_refused`, `a_session_secret_lasts_only_as_long_as_its_connection`, `a_link_lets_go_of_its_secrets_when_it_ends`). Residual: the client library's copy in `client::Config` is a plain `String`, not wiped (crs-px33). As built no OS backend exists, so every secret is session-only until the backends land (crs-j7ut) |
| T-APP-3 | **T/I**: another local user reads or replaces the profile file, or plants a link so the app writes through it | built (B-546): mode `0600`, created beside its name and renamed over it (`fsperm`), so a link is replaced and never followed |
| T-APP-4 | **T/D**: a hostile or corrupt profile file, or one from a newer version, crashes the app, exhausts memory or silently loses settings | built (B-546): the size is capped before parsing, counts and lengths are bounded, unknown fields and a newer schema are refused (never downgraded), and a migration keeps every field or refuses (`a_migration_keeps_every_security_relevant_field`) |
| T-APP-5 | **T/S/E/I**: an imported node config (from a chat, a mail, a web page) smuggles credentials in, turns TLS verification off, makes the app read a local file (a CA, certificate or key path), sets options the user did not see, or puts markup or bidi tricks in the name shown | built (B-548): bounded, a closed set of keys, anything else refused; credentials in it are not taken but named (`skipped_secrets`), so the user types them; `tls-skip-verify` and the TLS file paths are not taken but named (`skipped_settings`), for the user to set deliberately; a proxy URL with credentials is refused; the result passes every profile check and its name goes through the safe-text path (`an_import_never_lowers_tls_or_names_a_local_file`). Accepted: an import may still name a hostile server, or carry a fingerprint, which is its author's pin; the user sees both before connecting |
| T-APP-6 | **S/I**: a server that is not the pinned one is accepted, or an unpinned first connect (a new profile, an import without a fingerprint) sends the password to whoever answers, by the engine, a click-through or a save that swaps the pin | built (B-545, B-549, B-550): unpinned, the link is a probe: no secret and no mapping, a pin no key has, so it stops at the host key before authenticating and sends the key as `fingerprint.unpinned`. A pinned mismatch closes the link and is sent as `fingerprint.mismatch` with both keys, never auto-accepted. Only `profile.pin` changes the pin, with a well-formed key that the server presented or one marked `verified`; `profile.save` cannot change it, and a new server clears it, disconnects and drops the held secrets (`an_unpinned_profile_only_learns_the_key_and_sends_nothing`, `an_unpinned_profile_is_shown_its_key_and_connects_once_pinned`, `saving_a_profile_never_changes_its_pin`, `a_new_server_drops_the_pin_and_the_held_secrets_and_does_not_reconnect`). Residual, as in Go: with a pin, secret headers go in the HTTP upgrade before the host key is checked, so only TLS protects them from a server in the path |
| T-APP-7 | **D**: a slow or stuck GUI makes the engine buffer events without bound | built (B-549): one bounded channel; a lagging reader skips to the newest and is told how many it missed; counters are sampled once a second and sent as deltas, so a burst of traffic costs no more events (`a_slow_reader_never_holds_more_than_the_bound`) |
| T-APP-8 | **S/E**: another local process, or a web page, drives the app's control API and sets secrets, connects links or pins keys | **gap** (crs-9ukk): the endpoint (`chisel_app::app`) is built and the transport is not; before `chisel ui` serves it over Tauri IPC or a loopback WebSocket, the caller must be authenticated as the app's own frontend |

## 5. Gaps filed as beads

| Bead | Priority | Covers |
|---|---|---|
| crs-wwxa.16 | P2 | T-ID-2: key refused, password sent to an impostor |
| crs-wwxa.17 | P2 | T-AUTH-1: no throttling of failed logins |
| crs-wwxa.18 | P3 | T-AUTH-2, T-AUTH-3, T-NET-1, T-PLAIN-5: extended-mode warnings (open server, unpinned client, half-configured TLS, argv secrets) |
| crs-wwxa.19 | P2 | T-RVPN-3: authenticate local consumers of the server proxies (done: named consumers, B-320; follow-ons: Unix socket with peer credentials, login throttling; reload done, B-390) |
| crs-9ukk | P1 | T-APP-8: authenticate the app's control API transport before `chisel ui` serves it |

Already tracked, linked above: crs-wwxa.6 (fuzzing), .8 (identity and policy review), .9 (limits), .10
(crypto and TLS), .11 (file and socket permissions), .12 (log hygiene), .15 (sanitizers). SECURITY.md and the
reporting process are crs-wwxa.13.

## 6. Accepted risks

- **Go parity defaults** (T-AUTH-2, T-AUTH-3, T-PLAIN-2): chisel-rs stays wire- and behaviour-compatible with
  Go chisel, so an open server and an unpinned client remain the default. The extended-mode warnings are the
  mitigation.
- **`Via` is unverifiable by the client** (T-RVPN-4): the server is trusted for what it reports about
  consumers, and for nothing else.
- **A stolen private key** is a credential theft, handled by revocation (T-ID-1), not by chisel.
- **Whoever reads the control plane's set-up file first names the tenant** (0023 §3, bootstrap): the
  one-time set-up URL (256 random bits, kept only as a hash) is written to `<database>.setup-url`, created
  afresh with mode 0600 and never through a link, and is never printed or logged; only that file's path is.
  Anyone who can read the service account's files can take the set-up, so that account's files are the
  boundary. The token is used once, and only by a set-up that succeeds.
- **The control plane's audit tail can be cut** (0023 §9): each tenant's audit is a hash chain, so an edited
  or missing row shows, but someone with write access to the database can delete the newest rows and leave a
  shorter chain that still verifies. The audit API returns the chain's head (`seq`, `hash`); an auditor who
  pins it sees the cut on the next read.

## 7. Keeping this document true

When a decision changes a trust boundary, a feature or its policy, update the row. When a gap bead closes,
move its row to mitigated with the test. The reverse-VPN rows turn from "design" to code references as
crs-10g.21 to .26 land; the mTLS-binding rows (4.10) when 0006 §11 is accepted and built; the layer-2 rows (4.8) when the beads of 0014 are cut and land; the fleet-admin rows (4.9) when the child beads of crs-rdqf land; the extension-API rows (4.11) when 0016 is accepted and built; the direct-path rows (4.13) when 0018 is accepted and built; the L3 packet-mode rows (4.15) as the beads of 0019 land; the admin-relay rows (4.16) when 0020 is accepted and the beads of its "Implementation order" land; the distribution rows (4.17) when 0021 is accepted and the slices D1 to D7 land; the WebTransport rows (4.18) when 0022 is accepted and built; the control-plane rows (4.19) as the slices of 0023 land; the app rows (4.20) when the OS keychain backends land.
