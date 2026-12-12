# 0017: Role symmetry, client and server work interchangeably (v0.5)

Status: accepted (bead crs-k24d, label design, v0.5; the maintainer answered the open questions on
2026-12-10, bead crs-663w). Design only: the code comes from the beads of "Implementation order". The
maintainer's principle (2026-12-09): both client and server should be able to work basically
interchangeably. Anything one role can do, the other can do too, unless there is a stated reason. v0.4.0
ships as it is; symmetry guides v0.5. The answers are in the last section ("Open questions and the
maintainer's decisions"); they added the node model of §2, trust on first use in §4 and the remote admin
routes of §3.7 and §3.8.

Go source references are relative to `upstream/chisel/`; protocol sections (§) refer to
[protocol.md](../protocol.md). Related: [0005](0005-extension-mode.md) (`--extended`, capabilities),
[0006](0006-client-key-identity.md) (identities, the per-identity ACL model, §11 mTLS),
[0007](0007-vpn-mode.md) (the forward VPN), [0011](0011-dynamic-mappings.md) (dynamic mappings and the
client control surface), [0013](0013-reverse-vpn.md) (offers, policy lists, proxies),
[0014](0014-layer-2-vpn.md) (layer 2, out of tree), [0015](0015-fleet-admin.md) (fleet admin),
[0016](0016-extension-api.md) (the extension API). The threat-model entry is
[§4.12](../security/threat-model.md).

## Context

Every capability added since v0.3 started on the server and was mirrored on the client later, or not at
all. Go chisel set the shape: the server listens, authenticates and polices; the client dials, carries one
secret and asks. chisel-rs inherited it and then built extensions on top of it, so the asymmetries are
accidents of history as much as of Go:

- the **server** has the identities file, the policy files, the audit log, the throttle, the proxies into
  offered networks and a reload story; the **client** has a key, a pin and, since 0011, a control socket;
- the **client** can ask for mappings, a VPN and an offer; the **server** can ask for nothing;
- a node behind NAT can only ever be a client, and a node with a public address can only ever be a server,
  even when the operator wants the opposite (the admin's node-side pull of 0015 §11 and the auto-join of
  0015 §14 each re-invent a "dial out" for this reason).

Each new design then has to answer "and the other direction?" on its own, and the answers drift. The
maintainer's rule fixes that: symmetry is the default, and an asymmetry is something we write down, with
a reason.

## Decision

### 1. The principle, and its boundary

**Role symmetry.** Anything one role can do, the other can do too, unless this record (or a later one)
states the reason. A design that adds a capability to one role answers "and the other role?" in its own
text: either how the other role gets it, or the reason it does not.

The maintainer's other principles apply to every closing of a gap: **defaults off with easy overrides**
(a new direction grants nothing until the operator opts in), **live reload everywhere** (the file that
governs a new direction reloads like the files that exist), and **encrypted fast paths** (nothing new
sends a byte in the clear that the existing direction encrypts).

**The boundary: the base protocol does not change.** Go's wire is what protocol.md says: the dialer sends
`config`, the acceptor answers, `R:` reverse listeners are bound by the server, and the handshake version
strings are `SSH-chisel-v3-client` and `SSH-chisel-v3-server`. With no `--extended` on both ends,
chisel-rs behaves as Go does and is no more symmetric than Go is. **Symmetry is an extended-mode
property.** Specifically:

1. A peer that is not `--extended` never sees a symmetric feature: the capability exchange of 0005 §2
   decides, and silence means plain chisel.
2. A Go peer stays a valid peer of a chisel-rs node in the Go roles: a Go client may dial a chisel-rs
   server, and a chisel-rs client may dial a Go server, exactly as today. A Go peer can never be the
   *dialed* side of a chisel-rs server that dials out (a Go client does not listen), and never the dialer
   of a chisel-rs client that accepts (a Go server does not dial), so no new combination puts a Go
   process in a role it cannot play.
   Plain peers keep working beside symmetric ones, because the capability exchange decides per session. A
   node loses them only when its operator explicitly requires a symmetric feature of its peers.
3. The four-combo conformance ratchet does not change. The new combinations are extension-lane tests
   (0005 §6).

### 2. The model: transport roles, session roles, and whose policy decides

**Every process is a node.** `chisel server` and `chisel client` are two presets of one engine, not two
kinds of program. A **server** is a node reachable on the public internet, and its extra jobs follow from
that: **accepting** sessions, **introducing** two nodes to each other for a direct path (decision 0018,
crs-2iw4), and **relaying** between them when no direct path works. A `chisel node` subcommand would be a
thin addition later; it is not part of this record.

Three words, used the same way in every later record.

- **Dialer and acceptor** (the transport role). The dialer opens the connection; the acceptor listens.
  The SSH roles follow it: the acceptor is the SSH server, the dialer the SSH client, and the version
  strings follow the SSH roles. This part of Go is fixed, and it is why a role swap never means swapping
  SSH roles.
- **Peer** (the session role). After the session is up, in extended mode, the two ends are peers. Both
  may open channels and send global requests (SSH is symmetric there; the base protocol already has the
  server open `chisel` channels to the client for reverse remotes), and an extension's request is the same
  frame in either direction.
- **The performer's policy decides.** The node whose resources an action uses (it binds the port, dials
  the destination, forwards the egress, creates the TUN) decides, by its own policy files, what its peer
  may ask of it. Today that is always the server, because the client never performs anything the server
  asked for beyond the `R:` flows its own `config` named. Symmetry means the same checks run on the other
  side, from the same code: the rule objects of 0011 §3, the lists of 0013 §10, the internal-address
  rule, the deny-wins evaluator.

Two consequences. **Authorisation is mutual.** The acceptor authenticates the dialer by credential (a
password in the base protocol; a key identity or a verified client certificate in extended mode, 0006).
The dialer authenticates the acceptor by a pin (`--fingerprint`, the TLS roots of 0006 §11.6a). Grants are
then given to an authenticated principal on either side. And **grants never compose**: if node A performs
something for peer X, and X is also reached through B, nothing A grants X lets X use B's grants. A grant
is the performer's, for this session's principal only (threat T-SYM-3).

**Relaying and direct paths.** A node relays between two peers only through grants that already name it
(the hub of 0013 §6, the chain of 0012). A direct peer-to-peer path (0018) is preferred where one can be
made, and the relay is the fallback. Neither adds a grant.

### 3. The audit: every asymmetry, and how it closes or why it stays

"Closes" lists the bead of "Implementation order"; "Stays" gives the reason. A row marked **already
symmetric** is there so a reviewer does not hunt for it.

#### 3.1 Who listens and accepts connections

| Today | Gap | Decision |
|---|---|---|
| `chisel server` listens (plain, TLS, ACME, WebSocket upgrade, the reverse proxy for non-chisel visitors). A `chisel client` only dials. | A node with a public address cannot be a client of a NAT'd node; a NAT'd node cannot be dialed even by an operator who has a path to it (a VPN, a LAN). | **Closes** (B5): a client may accept (`--accept ADDR`, extended mode), a server may dial (`--dial URL`). Both reuse the existing code: the accept loop and TLS of the server, the connect and retry loop of the client. The dialing server is the SSH client of the session; the accepting client is its SSH server. |
| The throttle and the unauthenticated cap (`--login-throttle`, `--max-unauthenticated`) are server-only. | An accepting client is exposed to the same attacker, so it needs them. | **Closes** with B5: both are acceptor settings, not server settings. |
| `--backend` (a decoy site for non-chisel visitors), `--tls-domain` (ACME), `--socks5` (Go's server flag). | These answer visitors, issue certificates or are Go's. | **Stays acceptor-only, and available to an accepting client** where it makes sense (the decoy and ACME), because an acceptor is a listener; `--socks5` stays a Go-compat server flag and is not extended. |
| Dial-only: `--proxy`, `--header`, `--hostname`, `--chain` (0012). | They shape an outbound connection. | **Stays dialer-only, and a dialing server has them** (B5): they belong to the transport role, not the chisel role. |

#### 3.2 Offering networks, and consuming them

| Today | Gap | Decision |
|---|---|---|
| The forward VPN (0007): a client reaches the **server's** network. The reverse VPN (0013): a client offers **its own** network, the server's proxies and other clients reach it. | The two directions exist, but only the server consumes offers (the proxies of `--vpn-offer-socks`, `--vpn-offer-http`, the hub of 0013 §6), and only the client offers. The server cannot offer its network *to* a peer as an offer (it has the forward VPN, which is the same thing, but it is policy-wise an `allow` rule, not an offer), and a client cannot consume an offer (no proxy, no TUN). | **Closes in two steps** (B6, B7): the offer, the reach rules and the proxies become properties of a node. A dialing server offers like a client does (the shared code of 0013 §4 already has the forwarder in a shared crate), and an accepting client runs the proxies and the hub. A server-side TUN for offered networks (option C of 0013 §11, crs-ai52) is the same code on the node that has the privilege. |
| `--vpn-offer-*` flags are all prefixed for the server's role (`--vpn-offer-socks`, `--vpn-offer-local`, `--vpn-offer-consumers`). | The names read as server flags. | **Closes** (B6): the flags keep their names; an accepting client takes them. No rename, so no breaking change. |
| Offers are accepted only from key identities with an `offer` entry (0013 §3); password users never offer. | None. | **Stays**: extension features are granted to key identities only (0006 §8): the password has no per-feature identity, and Go has no such concept. The same rule holds on the client side. |
| The default route is refused as an offer (0013, open question 2). | None. | **Stays** (a safety rule, not an asymmetry). |

#### 3.3 Mappings and VPN, in each direction

| Today | Gap | Decision |
|---|---|---|
| Mappings (0011): a client asks, the **server** binds (R) or dials (L), under the identity's `mappings` allowlist. The server cannot ask the client to bind, or dial, anything. | A server cannot open a listener on a client, or a connection from it. | **Closes** (B4): the `mappings` capability is requested by either peer and **allowed by the performer's file** (§4). Defaults: a client with no peers file grants its server nothing, so today's behaviour is unchanged. The base `R:` behaviour (the server binds what the client's own `config` asked for) is not touched. |
| The VPN (0007) is requested by a client and carried by the server's forwarder. The reverse VPN is requested by a client and carried by the client's forwarder. | A server cannot request "give me VPN access to your network" from a client that has offered nothing. | **Stays, with a reason**: a request without an offer is a server reaching into a client's network, which is the thing the maintainer wants the *client's* offer to control, and an offer is exactly the grant (0013 §3). The effect is symmetric through offers: a dialing server that wants a client's network asks the client to offer it (`--vpn-offer` is on the client), and the client decides. |
| The layer-2 VPN (0014) lives out of tree, server-bridged. | None to close in the core. | **Stays out of scope** here: the extension API makes it role-neutral (§3.6); whether L2 is meaningful in the reverse direction is `chisel-rs-l2`'s record to say. |
| The client's `--vpn-socks`, `--vpn-http`, `--vpn-tun-fd` (consuming the *server's* network). | A server consuming a client's network through a local proxy or TUN. | **Closes** with the consumption of offers (B7); the proxies are the same code. |

#### 3.4 Policy files, and live reload, on each side

| File | Server | Client | Decision |
|---|---|---|---|
| Credentials | `--authfile` (Go), `--identities` (0006), reloaded live; a removed key closes its sessions | `--auth`, `--identity` (read once at start) | Client key reload is in crs-3j2z. **Stays** for the password: Go's. |
| Policy lists | `--vpn-policy`, reloaded live | none for general grants; the offering client has the lists of 0013 §10 (`--vpn-offer-policy`) | **Closes** (B2, B3): one grammar, one loader, on both sides. The client's file is the peers file's policy section (§4). |
| Consumers of the proxies | `--vpn-offer-consumers`, read at start | n/a | crs-3j2z makes it live; B6 gives it to an accepting client. |
| TLS material, host key | `--tls-cert/--tls-key/--tls-ca`, `--keyfile`, read at start | `--tls-cert/--tls-key/--tls-ca`, `--fingerprint`, read at start | crs-3j2z (new handshakes use new material). **The host key stays an explicit, loud reload** (clients pin it): same on a dialing server, where the pin on the other side is the equivalent. |
| Audit | `--mappings-audit` and friends | none | **Closes** (B4): the audit sink is a node setting; a performing client logs what its peer asked, in the same JSON-lines format. |

The reload rule (the pattern of 0006 §5 and crs-3j2z: parent-directory watch, 100 ms debounce, symlink
swap detection, the previous good config kept on a bad reload, fatal only at start) is the same on both
sides because it is the same code (B1).

#### 3.5 Identities and authorisation on the client side

The client has one secret (`--identity` or `--auth`) and one pin (`--fingerprint`, a single value). The
server has a table of principals. That table is the whole asymmetry in authorisation, and it is what the
**peers file** closes (§4): the mirror of the identities file, naming the servers a client trusts, by host
key, and what each may ask.

| Today | Decision |
|---|---|
| `--fingerprint` pins exactly one host key (Go). | **Closes** (B2): the peers file pins the acceptable host keys of each peer (a rotation window needs two), or records one on first use (§4). `--fingerprint` stays and means a one-entry peers file with no grants. |
| An unpinned server (no `--fingerprint`, no CA) is accepted. | **Stays** for the base protocol (Go behaviour). In extended mode **a server that matches no peers entry has no grants**: a peers entry grants only to a key it has pinned, from the file or recorded on first use (§4). This is the client's counterpart of "password users hold no extension features" (0006 §8), and it is what stops a man-in-the-middle from performing anything on the client (T-SYM-1). |
| mTLS (0006 §11): the acceptor verifies the dialer's certificate. The client verifies the server's through `--tls-ca`. | **Already symmetric** at the TLS layer. With B5 an accepting client verifies a dialing server's certificate through the same §11 binding. |

#### 3.6 Extension sections on each side

0016 §6 puts an extension's permissions in opaque sections of the **identities file**, and says that the
client "has no identities file" and may declare one policy-file section of its own. That is the asymmetry
the peers file removes: an extension's section may sit in an identity entry (the acceptor side) or in a
peer entry (the dialer side), through the same `SectionSpec` and the same all-or-nothing reload.

0016's `ServerExtension` and `ClientExtension` are separate halves, with the client half arriving last
(crs-wqz5, Extension API 7/9). Under this record that ordering is wrong: an extension's *channel handler*
and *request handler* are role-neutral (whoever receives the request runs it, whichever transport role it
holds), and only the settings that make sense on one side only (an acceptor's listener limits) are
role-specific. **Decision:** amend 0016 §3 and §6 (B8) before crs-wqz5 is cut: one `Extension` trait with
`on_request` and `on_channel` for both roles, a `Principal` that is either an identity or a peer, and
sections that may live in either file. The extension API is still experimental until two extensions use
it (0016), so the change is cheap now and a breaking change later.

#### 3.7 The control socket on the server, and remote node admin

The client has `--control PATH` (0011 §8): newline-delimited JSON on a Unix socket, mode 0600, peer-credential
checked. The server has none; its operator uses signals (SIGHUP reload) and files.

**Closes** (B3): `chisel server --control PATH`, the same socket, the same frames, and the commands that
make sense for a node: `session.list`, `session.close`, `reload`, `mapping.list`, `offer.list`, `policy.show`
(no keys, no passwords), and the client's existing `mapping.*`. The client's socket gains `reload`, `peer.list`
and `session.list`. One protocol, one implementation, a `Node` with a control handle. The socket stays off
unless asked (defaults off), never TCP (0011 §8), and carries no key material. The GUI (0010) drives a
server the way it drives a client.

**The control socket is local only, and remote node admin is essential.** The socket stays a local Unix
socket; nothing remote ever goes through it. An admin reaches a node remotely by the admin extension of
0015, over any of these three routes:

1. **Through the session the node already holds**, by way of its server, so a node behind NAT needs no
   listener. [0020](0020-admin-through-the-held-session.md) (B10) designs it: a nested SSH session over a stream the
   server relays, so the node authenticates the admin end to end, by the admin's own key and the node's own
   grant, without trusting the server's word.
2. **Over a direct path** between the admin and the node (0018, crs-2iw4).
3. **Opt-in, on the node's own listener** (`--admin-listen`, 0015 step 9, crs-rdqf.9).

All three carry the same grant, limits and audit (§3.8), and all are off unless the node's operator turns
admin on.

#### 3.8 Fleet admin targets

0015 already decided that servers **and** clients are admin targets, with the same grant, limits and audit.
**Already symmetric** by decision. Two follow-ups:

- The flags are named `--admin` (server) and `--admin-listen` (client). With an acceptor on a client
  (B5), the client takes `--accept` and `--admin` like the server. `--admin-listen` **stays**: it is the
  third remote route of §3.7, an opt-in admin listener of the node's own, for when no server or direct path
  is available. **Closes** (B8): amend 0015 §2 and its names table to say so; its acceptor is the shared
  module of B5.
- Remote admin does not depend on the node being dialable: the three routes of §3.7 apply to a node of
  either preset.
- A node that cannot be dialed pulls (0015 §11) and auto-joins by dialing the admin (0015 §14). With
  `--dial` on a server and `--accept` on a client these are ordinary sessions in the opposite
  transport direction, not special mechanisms. The node-side pull stays a per-node setting; its transport
  is the generic one. Noted in 0015 so the implementation does not build a second dial path.

#### 3.9 Asymmetries that stay, with the reason

| Asymmetry | Reason |
|---|---|
| Passwords authenticate a dialer only; extension features need a key identity | Go's protocol, and a password has no per-feature identity (0006 §8) |
| SSH roles follow the dial direction | the SSH library and Go's version strings; a swap would break the base protocol |
| Go peers get no symmetric feature | the boundary of §1 |
| A request for the other's network without an offer (§3.3) | the offer is the owner's grant |
| The control socket is never remote (§3.7), on either role | remote admin goes through the admin extension's three routes |
| `--proxy`, `--header`, `--hostname`, `--chain` are dial-only; the decoy `--backend` and the ACME flags are acceptor-only | they belong to the transport role, not the chisel role |
| The layer-2 bridge on a LAN | out of tree, one extension's record (0014) |

### 4. The peers file: the client-side counterpart of the identities file

A client (or a dialing server) in extended mode reads an optional **peers file**, `--peers PATH`. It has the
identities file's grammar and loader, with one difference: the credential is the **peer's host key** (the
fingerprint it presents) instead of a client public key, and an entry may leave the key to be learned.

```json
{
  "hub": {
    "keys": ["SHA256:Zm9v…", "SHA256:YmFy…"],
    "mappings": {"allow": [{"bind": "127.0.0.1", "ports": "8000-8999"}]},
    "vpn": {"offer": [{"to": "192.168.1.0/24", "ports": "22,443", "proto": "tcp"}],
            "deny":  [{"to": "192.168.1.1/32"}]}
  }
}
```

- **The name is the operator's label**, as an identity name is. It must be non-empty and contain no `:`.
- **Every entry needs a name or a fingerprint.** The object's key is either a name, or a `SHA256:…`
  fingerprint standing alone (a name cannot contain `:`, so the two never collide).
- **`keys`** are host-key fingerprints (`SHA256:…`) or full OpenSSH public keys. A key appears under one
  peer only. An entry with a fingerprint is a **strict pin**: only those keys are that peer.
- **A name with no key is trust on first use**: the node records the key the peer presents the first time
  and requires it afterwards. A session for that peer that presents another key is refused and logged. The
  first connection is trusted, so a man in the middle at that moment gets the entry's grants (T-SYM-1).
- **`--peers-strict`** refuses name-only entries: the file fails to load, so every peer is pinned by the
  operator.
- In extended mode a session to a server that matches no entry is **an ungranted session**: ordinary
  tunnels, no peer features.
- B2 settles where a first-use key is recorded (recommended: a state file the node writes, never the
  operator's file) and how a name-only entry is bound to a dialed peer (recommended: the operator names the
  entry for the dial).
- **The fields are the identity entry's** (`remotes`, `mappings`, `vpn`, extension sections), read from the
  performer's point of view: `mappings` is what this peer may make *this node* bind or dial; `vpn.offer` is
  the network this node offers to it. The grammar, the rule objects and the all-or-nothing errors are the
  loader's, so a tool that validates one validates both.
- **Strict, deny by default, unknown fields fail the load** (0006 §2, §8). An absent entry grants nothing.
- **Live**: the same watch as the identities file. After a reload, a session whose peer key is no longer
  listed is **closed** (0006 §5), as a revoked client key is.
- **No password peers.** A server's identity on the client side is its key, never a username and password.

An acceptor and a dialer can both be both: a node with `--accept` reads an identities file for its
dialers and a peers file for the nodes it dials. They are two files because they answer two different
questions (who may reach me, whom do I trust and what may they do), and a single file with both would make
"revoke this key" ambiguous.

The embedding API (0004): `client::Config.peers`, `server::Config.peers` (paths), `Client::peers()` /
`Server::peers()` (read-only, names and fingerprints only, never grants), all additive on the
`#[non_exhaustive]` configs.

### 5. Defaults and overrides

- **Off by default, every direction.** No `--accept`, no `--dial`, no `--peers` = today's behaviour. A
  node that accepts with an empty identities file admits nobody. A client with `--extended` and no peers
  file honours exactly what it honours now.
- **Easy to raise**: one flag per direction, one file per set of grants, and a template of each (the way the
  identities template ships) so the common case is a three-line file.
- **Easy to tighten**: `--no-mappings`, `--no-offer` and similar apply to the node as a whole, whichever
  role it takes; they are the existing switches, no new ones.
- **A flag that only one role had is not "renamed for symmetry"**: names that already ship keep working
  (`--vpn-offer-socks` stays), a new name is added only where the old one is misleading.

### 6. Encrypted fast paths

A new direction uses the existing encrypted paths and no new ones: the same SSH session, the same
extension channels, the same TLS or QUIC data path where negotiated (0005, 0008). A role-swapped session
is an ordinary session; nothing is negotiated in the clear. The key is checked against the pin of §4,
configured or recorded on first use, **before** any peer feature is used, and an ungranted session never
reaches one.

## Implementation order

Each step below is a bead (`B1` to `B10`, cut on acceptance), each through red, green, refactor and its own
pull request (B8 and B10 are design only). Dependencies run downwards; steps at the same level can run side
by side except where marked.

1. **B1: Live reload everywhere** (crs-3j2z, done): the shared reload helper is the
   one every file uses. Prerequisite for everything that adds a file.
2. **B2: Peers file and the peer principal.** [crs-0cfq] Generalise the identities loader to a `PrincipalKind`
   (identity or peer), add `--peers`, the multiple pins, revocation on reload, and the "ungranted
   session" rule. Depends on B1 and crs-37p1 (policy sections).
3. **B3: The control socket on a server, and a node-neutral control protocol** [crs-4x6k] (§3.7). Independent of B2,
   so it can run first; reuses 0011 §8's code.
4. **B4: Mappings and audit in both directions** [crs-oaz1] (§3.3, §3.4). Depends on B2.
5. **B5: The acceptor on a client, the dialer on a server** [crs-2zg0] (§3.1): `--accept`, `--dial`, the throttle and
   the unauthenticated cap moved to a shared acceptor module, mTLS binding on an accepting client.
   Depends on B2 (an acceptor authenticates by a file). The biggest step; split it in two beads if the
   first (the shared acceptor module) lands as a pure refactor.
6. **B6: Offers on a dialing server; the proxies and the consumers file on an accepting client** [crs-e2jv] (§3.2).
   Depends on B5.
7. **B7: Consuming a peer's offer on any node** [crs-x4en] (the TUN of crs-ai52, the client's proxies, §3.3).
   Depends on B6.
8. **B8: Amend 0015 and 0016** [crs-olrs] (the admin flags, role-neutral extension traits, sections in a peer entry) and
   adjust the Extension API beads that are not yet cut or built (crs-wqz5, 7/9). **This one is
   documentation and bead edits, not code; do it before crs-wqz5 starts.** It can run beside B1.
9. **B9: A role-swapped conformance lane.** [crs-mp4v] The extension suite's combos gain the swapped transport
   roles (rust-rust with a dialing server and with an accepting client), the peers-file grants and
   revocations, and a test that a Go peer is never offered a symmetric feature. The first red test of B2
   is a lane test; this bead collects the matrix.
10. **B10: Remote node admin through the held session** [crs-nnhn] (§3.7, route 1). A design record or an
    amendment to 0015, with its threat model entry; it cuts the implementation beads. It can run beside the
    others; it matters most.

Not on the list, deliberately: a `chisel node` subcommand (question 1), a unified key (question 2). The
direct path is 0018's (crs-2iw4).

## Consequences

- **More one-binary flexibility, more surface.** An accepting client is a listener on the internet. It
  carries the same throttle, the same TLS and the same strict file loader; it is opt-in, and absent in a
  build that does not enable it (question 6).
- **A new file to understand.** The peers file doubles the number of files an operator can write. The
  mitigation is that it is the same grammar, and that the commonest case, a client that trusts its one
  server and grants it nothing, needs no file at all (`--fingerprint`).
- **Trust on first use is weaker than a pin.** It is the convenient default of a name-only entry;
  `--peers-strict` turns it off.
- **One more trust boundary:** a node now accepts requests from a peer it dialed. Threat model §4.12.
- **0015 and 0016 change** (B8). Neither is built in the affected parts, so the change is wording and
  bead edits.
- **Nothing in Go compatibility changes.** The conformance ratchet's four combos are untouched.

## Open questions and the maintainer's decisions

All nine are decided (crs-663w, 2026-12-10).

1. **A `chisel node` subcommand, or the two existing ones?** **Decided: keep `server` and `client`** as
   presets of one engine (§2). Every process is a node; a server is a node reachable on the public
   internet, whose extra jobs are accepting, introducing nodes for a direct path (0018) and relaying when no
   direct path works. A `chisel node` subcommand is a later thin addition.
2. **One node key, or a host key and an identity key?** **Decided: two flags, one file allowed.**
   `--keyfile` (the host key a node presents when it accepts) and `--identity` (the key it presents when it
   dials) may name the same file.
3. **Is the peers file keyed by fingerprint or by name?** **Decided: an entry needs a name or a
   fingerprint** (§4). A name only means trust on first use (record the key, require it after); a
   fingerprint is a strict pin; `--peers-strict` refuses name-only entries.
4. **What may a server ask of a client by default?** **Decided: nothing** (§5).
5. **Does an accepting client share a listener with its control socket or admin?** **Decided: the control
   socket stays a local Unix socket, and remote node admin is essential** (§3.7, §3.8). It must work
   through the session a node already holds (via its server), over a direct path (0018), and, opt-in, on a
   node's own listener (`--admin-listen`, 0015 step 9); never on the control socket.
6. **A build feature for the acceptor on a client?** **Decided: a Cargo feature `accept`**, in the default
   build of the `chisel` binary, off in the minimal client build.
7. **Do symmetric features need a new capability, or the existing ones with direction?** **Decided: the
   existing capabilities plus a direction rule.** Plain peers keep working (capability exchange), and are
   lost only by an explicit operator requirement (§1).
8. **Role-swapped conformance in the ratchet or the extension lane?** **Decided: the extension lane** (§1,
   point 3).
9. **Does a node ever relay between two peers (hub behaviour)?** **Decided: only through existing
   grants.** A direct peer-to-peer path (0018) is preferred, relay is the fallback, and grants never
   compose (§2).
