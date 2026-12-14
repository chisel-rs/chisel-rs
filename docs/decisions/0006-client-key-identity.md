# 0006: Client key identity (ed25519) as an extension (v0.3)

Status: accepted and implemented (design bead crs-10g.6.1, parent crs-10g.6; built in
crs-10g.6.2 server, crs-10g.6.3 client and crs-10g.6.4 tests and docs; see
[client-keys.md](../client-keys.md)). §10 and §11 (crs-d222) are an addition: §10 compares mutual TLS
with key identities (reference, no change of behaviour); **§11 is accepted (the maintainer's
decisions are recorded in it) and is built in v0.5**.

Builds on [0005](0005-extension-mode.md) (extension mode), §2 "Authentication-time
extensions". Go source references are relative to `upstream/chisel/`. The extension flag is
written `--extended` below; its final name is open on crs-10g.1.

## Context

Go chisel authenticates clients by password only (§3.2 of [protocol.md](../protocol.md)). The
maintainer decided (crs-10g.6) to add client public-key authentication as an extension: ed25519
keys, authorised per user. It is also the identity that VPN mode (crs-10g.2) and dynamic
mappings (crs-10g.7) will authorise against.

What Go does, which this design must not break:

| Area | Go behaviour | Cite |
|---|---|---|
| Authfile format | JSON object `map[string][]string`: key `"user:pass"`, value a list of address regexes. Any other value shape (an object, a number) fails the whole file with `Invalid JSON`. | `share/settings/users.go:210-213` |
| Authfile keys | `ParseAuth` splits on the first `:`. A key without `:` fails the file (`Invalid user:pass string`). `"alice:"` is user `alice` with an **empty password**. | `share/settings/user.go:10-16`, `users.go:217-220` |
| Authfile values | `""` or `"*"` allow everything; anything else is compiled as a regex (unanchored ones get a warning). An empty list allows nothing. | `users.go:221-235`, `user.go:24-33` |
| No users | If the index is empty, **any** password is accepted. | `server/server.go:199-203` |
| Failed login | `Login failed for user %q (%s)` at info. | `server/server.go:207-210` |
| ACL at run time | Checked on `config`, then re-resolved from the live index **on every channel**, so a reload applies to new tunnels of connected clients. A user who disappears before `config` is disconnected. Live sessions are not closed on reload. | `server/server_handler.go:68-81`, `:166-175` |
| Reload | Watches the authfile's parent directory, debounces 100 ms, reconciles symlink swaps every second, keeps the old index if the new file is invalid. | `users.go:111-175`, `:155-158` |
| SSH auth methods | The server has only a `PasswordCallback`, so a failed attempt advertises `password` only. | `server/server.go:118` |
| Flags | Server: `--key` (deprecated host-key **seed**), `--keyfile`, `--keygen` (ECDSA P-256 PEM, or an inline `ck-` seed), `--authfile`, `--auth`. Client: `--auth`, `--fingerprint`, `--tls-key` (TLS client-certificate key). No client flag is called `--key`. | `server/server.go:25-35`, `client/client.go:33-56`, `share/ccrypto/keys_helpers.go:13` |

So a Go server cannot read an authfile that carries keys in any form that would help:
- A per-user object fails the whole file.
- A key written as a "remote" becomes an address regex that Go grants.
- A `key:alice` entry becomes a *password* user `key` whose password is `alice`.
- `alice:` gives alice an empty password.

Every way of putting keys in the authfile is either rejected by Go or silently grants access on
a Go server. Keys therefore cannot live in the authfile.

**A divergence found while checking.** The chisel-rs server keeps russh's default method set
(`MethodSet::server_supported()`: `none`, `password`, `publickey`, `hostbased`,
`keyboard-interactive`; `crates/server/src/session.rs` `ssh_config`), so a failed attempt
advertises five methods where Go advertises one. All but `password` are rejected, so this is not
a security hole, but it is visible on the wire: a raw SSH peer can tell chisel-rs from Go
without `--extended`. That contradicts 0005's premise that the two are indistinguishable. It is
filed as **crs-lzf** (fix: `methods = password` in plain mode). This design relies on that fix.

## Decision

### 1. Key format

- **Client private key:** an OpenSSH private key file (`-----BEGIN OPENSSH PRIVATE KEY-----`),
  type **ed25519**, as written by `ssh-keygen -t ed25519`. v1 reads **unencrypted** keys only: the
  client runs unattended, and an encrypted key fails at start-up with
  `client key is encrypted: not supported`. A passphrase source can be added later.
- **Public keys** (server side): OpenSSH single-line form, `ssh-ed25519 AAAA… comment`, so the
  output of `ssh-keygen -y` or a `.pub` file pastes in unchanged. The comment is kept for logs only.
- **Fingerprints** in logs and in the capability answer are OpenSSH's
  `SHA256:<base64, no padding>`, the format `ssh-keygen -lf` prints, so operators can match them.
- **Other key types later.** The key type is negotiated by SSH itself (the algorithm in the auth
  request), so adding `ecdsa-sha2-nistp256`, `rsa-sha2-512` or `sk-ssh-ed25519@openssh.com` is
  not a capability change (§6). Until a type is supported, the identities file rejects it at load
  with an error naming the type.
- **Not chisel's `ck-` seeds or `--keygen` output.** Those derive an ECDSA key from a string (a
  password in disguise) and serve the server's host key. Client identity should come from the
  standard tool and format. A `chisel client --keygen` convenience can be a later bead.
- **SSH certificates** (a CA signing user keys) would suit fleets. They are a possible `identity`
  v2 (§6), not part of v1.

### 2. Where keys live: a separate identities file

A new server file, JSON like the authfile, read only by chisel-rs with `--extended`:

```json
{
  "alice": {
    "keys": [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGg... alice@laptop",
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK3... alice@phone"
    ],
    "remotes": ["^0.0.0.0:3000$", "^R:0.0.0.0:8080$"]
  },
  "ci": {
    "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM9... ci-runner"],
    "remotes": ["*"]
  }
}
```

Rules:

- **The top-level key is the identity name.** It must be non-empty and contain no `:`, so it can
  never be mistaken for a `user:pass`.
- **`keys`** is required and non-empty. Each public key may appear under **one** identity only;
  a duplicate fails the load. The key is the credential, so it must map to exactly one name.
- **`remotes`** uses the authfile's value semantics exactly (`""`/`"*"` allow all, otherwise
  regexes, a warning for unanchored ones), matched against the same `UserAddr()` strings
  (protocol.md §4.2). Absent or empty means **nothing is allowed**, as for an authfile user with
  an empty list.
- **Unknown fields fail the load.** This file grants permissions. A misspelt field, or a field
  that only a newer chisel-rs understands (§8), must not be silently ignored. This is stricter
  than Go's config decoding on purpose; the Go-compatible authfile is not affected.
- **One file per server.** It can be the only credential source (key-only servers), or sit next
  to `--authfile` / `--auth`.

**Password users and key identities are separate principals.** The same name may appear in
both. The server then logs a warning at load (`name "alice" is both a password user and a key
identity; they are separate`), and logs always show the auth method (§5), so the two are never
confused. Password users keep exactly Go's rules. Key identities follow this file.

Alternatives considered:

- **Keys inside the authfile.** Impossible without breaking Go or silently granting access on a
  Go server (Context table). Rejected.
- **An OpenSSH `authorized_keys`-style file** (`chisel-user="alice" ssh-ed25519 …`). Pasting would
  be easy, but the ACL needs lists of regexes per identity, and feature permissions for later
  extensions (§8). Encoding those as per-line options would be awkward and error-prone. JSON keeps
  the authfile's model and its reload code. Rejected.
- **Identity name = SSH username, authorised by key** (OpenSSH's model, one `authorized_keys` per
  user). Equivalent in power, but it makes the username the lookup key. That allows one key under
  several names, which complicates revocation and auditing. Here the key selects the identity, and
  the username must agree (§4).

### 3. Flags and configuration

**Server:** `--identities <path>`, valid only with `--extended` (0005 §1: an extension flag without
`--extended` is a parse error that names it). No environment variable, matching Go's
`--authfile`. Embedding: `server::Config.identities: String` (path, `""` = none).

**Client:** a path to the private key, valid only with `--extended`. The flag is
`--identity` / `CHISEL_IDENTITY` (like `ssh -i`; the bead's working name was `--key` /
`CHISEL_CLIENT_KEY`), because chisel already has two other "keys":
- the server's `--key` is the deprecated host-key *seed*;
- the client's `--tls-key` is the TLS client-certificate key.

A third, unrelated `--key` on the client invites mistakes in scripts and docs (open question 1,
answered).

The environment variable holds a path, or the key itself if it starts with
`-----BEGIN OPENSSH PRIVATE KEY-----`, mirroring how Go's `--keyfile` accepts an inline `ck-` key.
That's convenient for containers and CI secrets. Embedding: `client::Config.identity: String`,
with the same two forms.

### 4. The authentication flow (russh on both sides)

Client, with `--extended` and `--identity`:

1. `authenticate_publickey(username, key)`.
   - The username is the user part of `--auth` when one is given, so password fallback and logs
     use the same name.
   - Otherwise it is empty. The server identifies the client by its key, not by the username.
   - russh runs the standard two-step exchange (offer, then signature).
2. **Accepted:** go on to `config`, offering `identity` (§6).
3. **Rejected** (the key is unknown, or the server is Go chisel or chisel-rs without `--extended`
   or `--identities`):
   - With `--auth`, log at info `Server did not accept the client key (Go chisel, chisel-rs
     without --extended/--identities, or key not authorised): using password`, then
     authenticate by password exactly as today.
   - Without `--auth`, fail like any authentication failure today, with the reason in the error:
     `server does not accept client keys, and no --auth password is set`.

Server, with `--extended`:

- **Advertised methods:** `password`, plus `publickey` **only while the identities index is
  non-empty**. Without `--extended`, or with no identities, it advertises `password` alone
  (after the divergence fix in Context), byte-identical to Go.
- **`auth_publickey_offered`:** accept the offer only if the key is in the index, so unknown keys
  cost no signature check.
- **`auth_publickey`:** russh verifies the signature. Then look up the identity by key and
  enforce two things:
  - the key must be ed25519 (v1);
  - the username must be empty or equal to the identity's name. A client presenting alice's key
    as `bob` is rejected and logged.

  Store the principal `{name, key fingerprint}` on the session.
- **Password auth is unchanged, with one deliberate exception.** Go accepts *any* password when
  there are no users (`server.go:201-203`). With `--extended` and a **non-empty identities index**,
  an empty password index means password auth is **closed**, not open. An operator who configures
  only keys must not be left with an open password door. This is the only behaviour change, it
  needs both flags, and it gets its own test and a behaviour.md extension row.
- **Consistency with `config`.** A session authenticated by key must offer `identity` in its
  `config` (0005 §2). If it doesn't (a confused or hostile client), the server replies with the
  failure `identity extension not negotiated` and closes the session. A password session may still
  offer `identity` (a client that fell back), and the answer simply leaves it out.

Go peers are never affected:
- A Go client never tries `publickey`.
- A Go server is sent at most one rejected `publickey` attempt, only by a chisel-rs client that
  has `--extended --identity`. That is within the x/crypto default of 6 attempts. The Go server
  logs nothing for it, because no callback runs.

### 5. Reload, revocation and logging

- **Reload:** the identities file is watched with the same mechanism as the authfile (parent
  directory, 100 ms debounce, symlink reconcile; shared code in `crates/server/src/users.rs`). An
  invalid file is logged (`Failed to reload the identities file: …`) and the previous index is
  kept, as Go does for the authfile.
- **Revocation is immediate.** After a successful reload, every live session whose key is no
  longer in the index, or now belongs to a different identity name, is **closed**, logged at info
  as `session#N: key SHA256:… for identity alice was revoked; closing`.
  - This is stronger than Go's password model, which keeps a live session and only re-checks new
    channels.
  - It is needed because extension traffic such as VPN packets is not per-channel, so "new
    channels only" would leave a revoked key connected.
- **ACL changes** without revocation apply the Go way: `remotes` is re-resolved by identity name
  on every new channel. Feature permissions (§8) are re-resolved at each use, as their designs
  define.
- **Logs** (info unless stated):
  - load: `Loading identities file <path>` and `<n> identities, <m> keys`;
  - unanchored-pattern and duplicate-name warnings, as for the authfile;
  - success: the session `Open` line gains `key=SHA256:…`, for key sessions only:
    `Open (user=alice key=SHA256:… addr=… remotes=…)`. Password sessions keep Go's exact line;
  - failure: `Login failed for key SHA256:… (<addr>)` for an unknown key, and
    `Login failed for key SHA256:… as "bob": key belongs to "alice" (<addr>)` for a username
    mismatch;
  - client: `Authenticated as identity alice (key SHA256:…)` after `config`, or the fallback line
    in §4.
  - Private key material is never logged, and full public keys only at debug.

### 6. The `identity` capability

- **Name and version:** `identity`, version 1, in the 0005 offer
  (`"Offer":{"identity":[1], …}`), sent by a client that has `--identity`.
- **Server answer:**
  - For a session authenticated by key, `Accept` includes `"identity":1`, and the answer carries
    what the server bound:
    `"Data":{"identity":{"Name":"alice","Key":"SHA256:…"}}`. The client logs it, so the operator
    sees which identity the server resolved.
  - For a password session, `identity` is left out of `Accept`.
- **`Data`** (per-extension answer data, keyed by capability name) is a small addition to 0005's
  answer envelope, which defined only `V` and `Accept`. It's additive: a 0005 client ignores
  unknown keys. Flagged for review below.
- **What would bump the version:** a change of meaning (for example the username rule in §4, or
  certificate-based identity). New key *types* do not (§1).

### 7. Embedding API

- `server::Config.identities` and `client::Config.identity` (§3) are new fields on the
  `#[non_exhaustive]` configs (decision 0004). Setting one without `extended` is a config error.
- `Client::extensions()` (0005 §7) reports `identity` and the bound name and fingerprint.
- A programmatic `Server::set_identities(...)`, mirroring Go's `AddUser`/`ResetUsers`, is a later
  bead. v1 is file-based.

### 8. The per-identity ACL model, for later extensions

The identity object (§2) is the unit of authorisation for every extension:

- **One field per feature**, defined by that feature's design. `remotes` is Go's. The
  others are defined where their features are: `vpn` (assigned addresses, allowed routes) in
  [0007](0007-vpn-mode.md) §7, with `offer`, `reach` and `deny` added by
  [0013](0013-reverse-vpn.md) §3; `mappings` (which bind addresses, port ranges and destinations
  the identity may add at run time) in [0011](0011-dynamic-mappings.md) §3.
- **Deny by default.** An absent or empty field grants nothing. A field's grammar is strict, and
  an unknown field fails the load (§2), so an older server never ignores a newer permission.
- **Live.** Permissions are looked up by identity name in the current index each time they are
  used, as Go does for `remotes` per channel. Revoking a key closes its sessions (§5).
- **Extension features are granted to key identities only.** Password users keep Go's model,
  `remotes` only. A feature that wants password users too must argue for it in its own design.
- **Audit.** Every grant and refusal of an extension feature is logged with the identity name and
  key fingerprint.

### 9. Test plan

- **Parity suite:** unchanged, and passes in the 0005 `EXTENDED=1` lane. Plain mode advertising
  `password` only gets a fixture-level check, because Go clients can't observe it.
- **Unit tests** (server and client crates):
  - identities file parsing: valid; duplicate key; `:` in a name; unknown field; unsupported
    key type; empty `keys`; `remotes` semantics;
  - OpenSSH fingerprints, against `ssh-keygen -lf` output pinned in `fixtures/`;
  - client key loading: OpenSSH ed25519; encrypted key refused; inline env form;
  - the "closed, not open" password rule;
  - the `config` consistency rule.
- **Extension suite** (`conformance/ext/`, 0005 §6), **rust-rust:**
  - key accepted, with `remotes` enforced;
  - unknown key, with fallback to `--auth` and without it;
  - username mismatch rejected;
  - mixed password users and key identities on one server;
  - key-only server refuses every password;
  - revocation by live reload closes the session;
  - an ACL change applies to new channels;
  - an invalid reload keeps the old index;
  - the client and server log lines.
- **Extension suite, Go fallback:**
  - *rust-go* (Rust client `--extended --identity`, Go server): with `--auth` it connects by
    password and logs the fallback line; without it, it fails with the stated reason. The Go
    server's log shows no chisel-level difference.
  - *go-rust* (Go client, Rust server `--extended --identities`): password auth exactly as
    before, and a Go client never sees `publickey` used against it.
- Fixtures: test ed25519 key pairs generated once into `fixtures/` (test-only keys, public in the
  repo, clearly named as such).
- Implemented (crs-10g.6.4): every case above is in `conformance/ext/identity_test.go`. The keys
  there are made fresh for each run (`harness.NewClientKey`), not kept in `fixtures/`, so the
  repo holds no key material. The operator guide is [client-keys.md](../client-keys.md).

### 10. Mutual TLS and key identities compared (crs-d222)

chisel has had client certificates since Go: `--tls-ca` on the server makes TLS demand and verify
one (B-083), and the client sends its `--tls-cert`/`--tls-key`. Both mechanisms prove who the
client is. They sit in different layers and decide different things, which this section sets out
so that an operator picks the right one, and so that §11 has a base to build on.

| | mTLS (`--tls-ca`, Go's) | Key identities (this decision) |
|---|---|---|
| Layer | TLS, under the WebSocket | SSH user authentication, inside the WebSocket |
| Who verifies | the TLS stack, before any HTTP or WebSocket byte is read | the SSH server, after the WebSocket upgrade |
| What it decides | **whether the connection is allowed at all**: an unauthorised peer gets a TLS alert, and chisel's HTTP and WebSocket code never sees it | **who the client is and what it may do**: the identity name keys `remotes` and every extension permission (§8) |
| Granularity | any certificate that chains to the CA is equal. Go ignores the certificate's contents, so there is no per-client policy | one key (or more) per identity, a policy per identity, audit by name and fingerprint (§5) |
| `ws://` | not available: no TLS | works: SSH authenticates the client over any transport |
| `wss://` | needs the server's own `--tls-key`/`--tls-cert` or ACME, and a CA for clients | works, and is independent of the server's TLS certificate |
| PKI cost | a CA, an issuing process, certificate lifetimes, a way to revoke. The chisel server has no CRL or OCSP check, so a revoked certificate is accepted until it expires or the CA bundle changes | `ssh-keygen` and one line in a file; revocation is deleting the line, and takes effect at once, closing live sessions (§5) |
| Revocation | by expiry, or by editing `--tls-ca`: the bundle is reloaded live (B-391, [reload.md](../reload.md)) and applies to new handshakes; sessions stay up | immediate, by reload |
| TLS-terminating proxy (a CDN, a load balancer, an ingress) | **breaks**: the proxy holds the client's TLS session and chisel sees the proxy. Either the proxy checks client certificates (and chisel has nothing to check), or the check is lost | works: SSH runs end to end through the proxy, which relays the WebSocket |
| Go interop | Go and chisel-rs clients and servers interoperate in every pairing; B-083 and B-084 are the same on both | key identities need `--extended` on both ends; a Go client cannot use them, and a Go server cannot read the identities file (§2) |
| Post-quantum (`--require-pq`) | the key exchange is hybrid; the certificate signatures are classical | the SSH key exchange is hybrid; the key signature is classical (crypto.md §5) |
| What a stolen credential gives | the holder passes the gate, and is then only as strong as the authfile or identity behind it | the holder is that identity with all its permissions |

**They are not alternatives.** mTLS answers "may this peer talk to the server at all" and keeps
scanners, bots and other tenants of the port away from the SSH code; identities answer "who is
this, and what may it do". Each leaves what the other decides open: a certificate says nothing
about which `remotes` or VPN routes its holder may use, and a key identity does nothing about an
unauthenticated peer reaching the SSH handshake.

**Recommended combination: mTLS as an outer gate, identities for authorisation.** Behind `wss://`
with `--tls-ca`, every client holds a certificate from the operator's CA (the gate), and signs in
with a key identity (the policy). The gate costs little where an organisation already has a CA,
and the identities keep revocation and permissions in one file that reloads at once. Without a
CA, use identities alone, over `wss://` with `--fingerprint` pinned. Do not put a TLS-terminating
proxy in front of a server that relies on mTLS; either use a TCP-level (layer 4) passthrough, or
drop the gate and rely on identities. §11 explores letting the certificate carry the identity too.

### 11. Binding an identity to a verified client certificate (accepted, crs-d222; built in v0.5)

**Status of this section: accepted.** The maintainer decided every question below on 2026-12-08;
the implementation is v0.5, so v0.4 can ship first. Built so far (crs-d222, B-400 to B-403): §11.1
(matchers), §11.2 (trust, `none`, `identity` v2, both factors), §11.4 (proxy refusal), the unbind
and expiry closes of §11.3 (crs-grbh, B-544) and the pins and system roots of §11.6a and §11.6b.
Not yet: `--tls-crl` (§11.3).

**Governing principle: reasonable defaults, easy to override for more function or more
security.** Every default below is the conservative, simple choice that works with no extra flag.
Each has a named override for an operator who wants more function (system roots, pinned
self-signed certificates, a forwarded-certificate header) or more security (CRLs, requiring both
factors). §11.6 lists each default beside its override.

The idea: an organisation that already issues client certificates (a private CA, SPIFFE/SPIRE,
cert-manager, an internal ACME) should be able to drive authorisation from them, instead of
keeping a second credential (an ed25519 key) per client. A verified certificate names an
identity in the identities file, and the rest of §8 (permissions, audit, live revocation) applies
unchanged.

#### 11.1 What identifies the client (decided: exact URI SAN, DNS SAN, or a fingerprint)

| Attribute | For | Against |
|---|---|---|
| **Certificate fingerprint** (SHA-256 of the DER) | unambiguous; needs no PKI trust for the match; same idea as a key fingerprint | changes at every renewal, so it suits long-lived certificates and small fleets, not rotation |
| **SPKI fingerprint** (SHA-256 of the public key) | survives renewals that keep the key | tied to key reuse, which short-lived-certificate setups avoid |
| **SPIFFE ID** (a URI SAN `spiffe://trust-domain/path`) | purpose-built for workload identity; includes the trust domain, so two CAs cannot collide; survives rotation | needs an issuer that sets it |
| **DNS or e-mail SAN** | common in existing PKI | with a broad CA, any holder of a name under it may be issued it; wildcard and case rules are easy to get wrong |
| **Subject DN or CN** | familiar | free text, ordering and encoding vary, and CN is deprecated for names; the usual source of mismatches |

**Decision (accepted):** v1 binds by **exact match** on one of: a URI SAN (the SPIFFE ID), a DNS SAN,
the certificate fingerprint, or the SPKI fingerprint. No subject DN or CN, no wildcards, no
patterns, no prefixes. Matching is on the parsed certificate (rustls and `x509-parser`), never on
a string made from it. A SAN match is only as good as the CA's issuing rules, so by default the
server trusts only the operator's `--tls-ca` (the system roots are an opt-in override, §11.6a). A match must be unique: two
identities that match the same certificate fail the file load.

The identities file gains one optional field (unknown fields still fail the load, §8):

```json
{
  "alice": {
    "remotes": ["*"],
    "certs": [
      {"uri": "spiffe://example.org/ns/prod/sa/alice"},
      {"fingerprint": "SHA256:…"}
    ]
  }
}
```

A cert entry has exactly one of `uri`, `dns`, `fingerprint` or `spki`. No `uri` or `dns` value may
carry whitespace or a control, format or separator character, and a `dns` value is an LDH name
(letters, digits, hyphens; labels of 1 to 63 characters; at most 253 in all), so the name the `Open`
line shows never reads as another field (crs-p7dt, B-556). `certs` is a list, so a
renewal can list the old and new fingerprint together.

#### 11.2 What a certificate alone proves (decided: authenticate by it, with the SSH `none` method)

Today SSH authenticates the user after TLS, and the certificate is not read. For a cert-bound
identity:

- The server reads the verified peer certificate from the TLS session (it passed `--tls-ca`'s
  chain check, as B-083 requires), and finds the identity whose `certs` match.
- The client signs in as that identity's name, or the empty name, with the SSH `none` method
  (explained next).
  The server accepts `none` **only** for a connection that has a bound certificate, and only for
  the matching name. Everywhere else the method set is what 0006 §4 and crs-lzf set: `password`
  in plain mode, plus `publickey` in extended mode. Go's `x/crypto` client sends `none` first
  to learn the methods, so a Go client with a certificate whose user name is a cert-bound
  identity's name would be signed in by the certificate alone. That is the meaning of a
  cert-bound identity, and it is why identity names must not collide with authfile users when
  both files are loaded (the load fails). A Go client on any other name, or without a bound
  certificate, falls to `password` exactly as today.
- The `identity` capability moves to **version 2** (§6 says a certificate identity is a change of
  meaning). Version 1 is kept: a client that offers 1 behaves exactly as above. The answer's
  `Data` gains `"Cert":"SHA256:…"` for a cert-bound session.

**What "SSH `none`" means, plainly.** An SSH sign-in is a sequence of attempts. The first one a
client makes is almost always `none`: it carries no secret at all, and means "I claim to be user
*X*; tell me which methods I may use". Normally the server says no and lists `password` or
`publickey`, and the client tries those. Go's `x/crypto` client does exactly this. So `none` is
not "no authentication": it is the SSH way of saying "authenticate me by whatever the transport
already proved". Today chisel always answers no to it. The change is narrow: for a connection
whose TLS handshake produced a **verified, bound** client certificate, and only when the user name
is that certificate's identity (or empty), the server answers yes. The proof is the certificate
(a valid chain and a signature over the handshake with its private key), not anything in SSH.
Every other connection (no certificate, an unbound certificate, a different name) still gets a
no and the usual method list. The decision (2026-12-08) accepts this over a custom extension
request, because it needs no new wire name and a Go client already sends `none` first.

**Both required, or either?** An identity may list `keys` and `certs`. Decision: **both
are required** by default (the client proves a certificate and signs with the key), with the
per-identity field `"require": "any"` to accept either. Listing both is then two factors without
a new feature, and "any" is the migration path from keys to certificates. An identity with only
`certs` needs only the certificate, and one with only `keys` is §4 unchanged.

**No `--tls-ca`, no SAN binding.** When the identities file has any `uri` or `dns` entry in `certs`
and the server has neither `--tls-ca` nor `--tls-client-roots system`, the server refuses to start (`identities file binds certificates by SAN but no CA is configured (--tls-ca)`). It never silently
treats those identities as having no credentials, and never accepts a certificate the TLS layer
did not verify. The one exception, which needs no CA, is a **fingerprint pin** (§11.6b). mTLS stays
what Go made it: all or nothing per server, every client needs a certificate. An optional mode
(certificate-bound clients beside key-only ones on one port) is **not in v1** (decided): it needs
a TLS verifier that accepts an absent certificate, which turns the outer gate into a soft one.

#### 11.3 Revocation (decided: unbind and expiry by default, `--tls-crl` as an override; no OCSP)

mTLS in Go has no revocation. Binding adds the first real lever, because the identity file is
chisel's:

1. **Unbind (always available, immediate).** Deleting a `certs` entry (or the identity) and
   reloading closes live sessions that matched it, with the line §5 defines for keys
   (`certificate SHA256:… for identity alice was revoked; closing`). This works whatever the
   CA does, and is the recommended emergency lever.
2. **Short-lived certificates (recommended for rotation).** Issue for hours or days (SPIRE and
   cert-manager do), bind by URI SAN, and let expiry do the revoking. TLS checks validity only
   at the handshake, so the server **closes a session at its certificate's `notAfter`**, and from
   that second admits nothing new on it and opens nothing towards it, even before it is closed; the
   client reconnects with its renewed certificate. Without this a connection outlives its certificate.
3. **CRL (override, for an existing PKI; decided: wanted, off by default).** `--tls-crl <file or dir>` (an extension flag, beside `--tls-ca`) gives
   rustls' `WebPkiClientVerifier` the CRLs, so a revoked certificate fails the handshake. CRLs
   are reloaded with the identities watcher; on a reload, sessions whose certificate serial is
   now listed are closed. An out-of-date CRL is an error, not a pass (`--tls-crl-max-age`).
   A missing or unparsable CRL at start is fatal.
4. **OCSP: not recommended.** It makes every handshake depend on a live lookup (latency, an
   outage that locks everyone out, the CA learning who connects), and client certificates are
   not stapled in practice. Short-lived certificates give what OCSP is for.

#### 11.4 Behind a TLS-terminating proxy (decided: refuse, fail closed; a trusted header is an override for later)

A proxy that terminates TLS holds the client's session, so chisel sees only the proxy. Then there
is no verified client certificate to bind, and:

- **v1: a cert-bound identity cannot sign in through it.** The server logs once per connection
  `identity "alice" needs a client certificate but this connection has none (a TLS-terminating
  proxy?)`, and refuses. Key and password identities still work through the proxy, and a
  layer-4 (TCP or SNI passthrough) proxy leaves mTLS intact. The docs say so.
- **Override, later (not in v0.5): trusting a forwarded certificate** (`X-Forwarded-Client-Cert`,
  `X-SSL-Client-*`). The maintainer left it as a later decision, with the default closed. A header is only as trustworthy as the leg that carried it, so it would need
  an authenticated proxy (`--tls-trusted-proxy`, with the proxy's own client certificate under
  `--tls-ca`), a fixed header name, and the proxy stripping any client-supplied copy. That is a
  separate decision with its own threats; it is out of scope here, and the default stays closed.
- Without TLS (`ws://`), there is no certificate at all: the same refusal applies.

#### 11.5 Composing with key identities, passwords and `--require-pq`

- **Password users** (authfile, Go's model) are untouched. They never match a `certs` entry, and
  a Go client with `--tls-cert` and `--auth` gets today's behaviour: the gate, then the password.
  Extension permissions stay with identities (§8): a certificate does not give a password user any.
- **Names stay unique across keys and certs.** One identity name, one policy, whichever way the
  client proved itself. The `Open` line gains `cert=SHA256:…` (and the matched `uri=` or `dns=`)
  for a cert session, beside `key=` when both were used. No whole certificate is ever logged.
- **A key identity needs no certificate.** On a server without `--tls-ca`, nothing changes; on one
  with it, every client needs a certificate (Go's rule), and an identity decides the rest.
- **`--require-pq`** restricts the TLS groups to the hybrids (TLS 1.3 only), which has two
  effects here. The client certificate is sent encrypted, as in every TLS 1.3 handshake, and a
  recorded session is not decryptable by a later quantum computer. The certificate's signature is
  still ECDSA or RSA: an attacker who can break those could forge a certificate and impersonate a
  client **live**, which is the exposure of crypto.md §5. Binding by fingerprint or SPKI shrinks
  the CA's part in it but not the handshake signature's. ML-DSA certificates are not issued by any
  CA a chisel client can use yet. Nothing in this design needs a change when they are.
- **Chains (0012)** bind per hop: each hop is a separate TLS session, so each hop's server
  verifies and binds its own client certificate (`--chain @file` already carries a `tls.cert` and
  `key` per hop).

#### 11.6 Defaults and overrides

| Question | Default | Override |
|---|---|---|
| What names an identity | exact URI SAN (SPIFFE ID), DNS SAN, certificate or SPKI fingerprint; no subject DN, no patterns | none: exactness is not weakened |
| Where the trust comes from | only the operator's `--tls-ca`; a unique match or the load fails | `--tls-client-roots system` (§11.6a), opt-in and warned |
| Authentication method | SSH `none`, only for a bound, verified certificate and its identity's name; `identity` capability v2 | none |
| Keys and certs together | both required when both are listed | `"require": "any"` per identity (migration) |
| Without a CA | SAN bindings refuse to start | fingerprint or SPKI pins need no CA (§11.6b) |
| Optional mTLS | not in v1 | none yet |
| Revocation | unbind (immediate), close at `notAfter` | `--tls-crl` (and `--tls-crl-max-age`); no OCSP |
| TLS-terminating proxy | refuse cert-bound identities, log why | a trusted forwarded-certificate header, a later decision (§11.4) |
| `--require-pq` | composes as is; the certificate signature stays classical (crypto.md §5) | none |

##### 11.6a `--tls-client-roots system` (more function, opt-in)

By default the server never consults the operating system's trust store for client certificates.
`--tls-client-roots system` (a server flag in the `--tls-*` family, extension mode) makes it trust
the system roots **instead of** requiring `--tls-ca`, for operators whose clients hold certificates
from a public CA. Because that trust is wide, the override is narrowed and loud:

- **A startup warning**, every start: `--tls-client-roots system: any certificate chaining to a
  public CA is verified; only identities with an exact URI or DNS SAN can match`.
- **Exact URI or DNS SAN matches only.** A `fingerprint` or `spki` entry still works (it names one
  certificate), but no wildcard, no subject, nothing looser, as in §11.1.
- **The certificate must carry the `clientAuth` extended key usage.** A certificate without it (a
  plain server certificate) is refused at the handshake.
- It cannot be combined with an empty identities file: no identity binds, so the server says so.

Why it is not the default: a public CA issues a certificate to anyone who proves control of a
name, not to a client you chose, so a DNS SAN under a public CA authenticates "someone who controls
that name", which is rarely what an operator means by a client identity. Public CAs are also
dropping `clientAuth` certificates (the major root programmes are removing the usage from public
TLS certificates), so the override works for fewer issuers each year. A private `--tls-ca` stays
the recommended trust.

##### 11.6b Fingerprint-pinned certificates need no CA (more function, no flag beyond the file)

A pin is an SSH-style trust: the operator lists the certificate (or its public key), and that
listing is the trust, with no CA to run. When the identities file has **only fingerprint or SPKI
`certs` entries** (no `uri` or `dns`) and the server has no `--tls-ca`:

- The server requests a client certificate in the TLS handshake and accepts **any** certificate
  the client presents, including a **self-signed** one, because it does not chain to a CA.
- It still checks **proof of possession**: the TLS 1.3 `CertificateVerify` signature, so a client
  must hold the private key of the certificate it sends (a copied certificate alone fails).
- It then accepts the connection **only if** the certificate's fingerprint (or SPKI fingerprint)
  is listed in the identities file. An unlisted certificate fails the handshake, so the outer gate
  holds and its trust is the list, as `known_hosts` is for hosts. The list is reloaded with the
  identities watcher, so unbinding a pin refuses new connections and closes live ones (§11.3).
- **What the server sends in its TLS `CertificateRequest`:** the request has an empty
  `certificate_authorities` list (no distinguished names), so a client is not steered to a CA it
  lacks, plus the signature schemes the server's crypto provider supports. Under `--tls-ca` it
  would carry that CA's subject instead.

**How this composes with Go's all-or-nothing mTLS (B-083).** Go's `--tls-ca` makes every client
present a certificate chaining to the CA, per server. Pin mode keeps that shape: the server asks
every client for a certificate and refuses a handshake without a pinned one, so it is also all or
nothing, with "pinned" in place of "chains to the CA". A Go client with `--tls-cert` and `--tls-key`
(a self-signed pair, say) connects to a chisel-rs server in pin mode, and the unchanged Go `--auth`
password path still applies afterwards for an authfile user. With **both** `--tls-ca` and pins
listed, the CA rule wins: every certificate must chain to `--tls-ca`, and the entries are matchers
on those verified certificates (a chain-less certificate is not accepted beside a CA in v1).
**SAN bindings without `--tls-ca` (or `system` roots) still refuse to start**, because a SAN on a
self-signed certificate is self-asserted, and trusting it would let any client claim any name.

#### 11.7 Test plan and beads (implementation: v0.5)

Tests, per piece: the matcher unit tests (each attribute, case, a near miss, two identities for
one certificate); the verified-peer plumbing (a server session sees the leaf of the chain
`--tls-ca` checked, and none for `ws://`); the `none` method only for a bound certificate;
`conformance/ext/` tests for a chisel-rs client with `--tls-cert`, `--tls-key` and no key, and for
a Go client with a certificate and a password (rust-go and go-rust, unchanged behaviour); a
revocation test per lever (unbind, expiry close, CRL); the proxy refusal; pin mode (a
self-signed pinned certificate accepted, an unpinned one refused at the handshake, a certificate
without the key refused, the CertificateRequest has no CA names); `--tls-client-roots system` (the
warning, `clientAuth` required, SAN-exact only); `--require-pq` together
with a certificate identity; and a fuzz target for the matcher input (an attacker-supplied
certificate).

Beads to cut now it is accepted (all labelled v0.5, so v0.4 can ship): the `certs` field and
matcher (core); the peer-certificate plumbing and the `none` method (server, russh method set);
`identity` v2 and the client side; the close-at-expiry and unbind-on-reload paths; pin mode
(§11.6b, a rustls client-certificate verifier that checks proof of possession and the pin list);
`--tls-client-roots system` (§11.6a); `--tls-crl` and `--tls-crl-max-age`; docs and behaviour
rows; the threat model rows T-MTLS-* (4.10) move from design to code.

**Questions, as decided (2026-12-08):**

1. The file format of §11.1 (exact matchers, `certs`, `require`): accepted.
2. `none` as the SSH method for a bound certificate (§11.2): accepted, with the plain explanation
   added.
3. Refuse behind a TLS-terminating proxy (§11.4): accepted for v1; a trusted header is later.
4. A CRL option: wanted, as the override `--tls-crl` (§11.3). No OCSP.
5. Trust source: `--tls-ca` by default; `--tls-client-roots system` as an opt-in override (§11.6a).
6. SAN bindings without a CA refuse to start; fingerprint pins need no CA (§11.6b).
7. Optional mTLS: not in v1. `--require-pq`: composes as is.

## Consequences

- Key auth works without touching the Go-compatible authfile, and the same files keep working on
  a Go server.
- Operators get standard keys (`ssh-keygen`), standard fingerprints and immediate revocation.
- VPN and dynamic mappings have a ready authorisation unit (§8) and an audit trail.
- Costs:
  - a second credential file and watcher;
  - one deliberate behaviour change behind two flags (the empty-password-index rule);
  - an added `Data` field in 0005's answer envelope.

## Open questions for review

1. The client flag name: `--identity` / `CHISEL_IDENTITY` (recommended) or the bead's `--key` /
   `CHISEL_CLIENT_KEY`.
   *Answered:* `--identity` / `CHISEL_IDENTITY`. The client already has two other "keys" (the
   server's deprecated `--key` host-key seed and the client's `--tls-key`), and a third, unrelated
   `--key` would invite mistakes in scripts and docs. `--identity` reads like `ssh -i`. The merged
   client takes it (`crates/cli/src/cmd/client.rs`, `crates/client/src/identity.rs`); see B-189 in
   `docs/behaviour.md` and [client-keys.md](../client-keys.md).
2. Accept the `Data` addition to the 0005 answer envelope (§6)?
3. Should extension permissions ever be grantable to password users (§8)? This design says no.
4. Wire names: identity uses only standard SSH methods and the `config` capability, so it needs
   no `<name>@<domain>` names of its own. The domain stays a placeholder until crs-10g.1's open
   question is answered (0005 §4).
5. A passphrase source for encrypted client keys (§1), now or later?
