# fixtures

Language-neutral golden data. The Go implementation in `upstream/chisel/` is the
reference (Go paths below are relative to it, and `go test` runs there); each file here is asserted against Go by a Go test, and the Rust
crates are driven from the same files. All files are UTF-8 JSON with a
top-level `schema` string. Consumers should reject an unknown `schema`.

Adding a case means editing the JSON and running `go test ./share/settings`
(it must pass against Go first), then adding the Rust-side test. `keys.json`
is the exception: it is generated (see below). `control_api.json` is the other: it has no Go
counterpart, and its reference is the Rust crate that defines the API (see below). So is
`fleet_krl.json`, whose reference is OpenSSH itself (see below).

## remotes.json (`chisel-rs/remotes/v1`)

Source of truth: `DecodeRemote`, `Remote.{Encode,String,Local,Remote,UserAddr}`
and `L4Proto` in `share/settings/remote.go`. Test: `TestFixtureRemotes`.

```json
{
  "schema": "chisel-rs/remotes/v1",
  "remotes": [ <case>, ... ],
  "l4proto": [ {"input": "53/UDP", "head": "53", "proto": "udp"}, ... ]
}
```

A `remotes` case has `name` (unique), `input` (the remote string passed to the
parser) and either:

- success: `parsed` and `derived`, or
- failure: `error`, the exact error message (compare for equality).

An optional `note` is human commentary (used to flag Go quirks that Rust must
reproduce; it is not asserted).

`parsed` holds the fully defaulted struct (defaults are already applied):
`local_host`, `local_port`, `local_proto`, `remote_host`, `remote_port`,
`remote_proto` (strings; ports are decimal strings; protos are `tcp`/`udp`,
lowercase; hosts keep their `[...]` brackets for IPv6; for socks remotes
`remote_host`/`remote_port` are `""`), and booleans `socks`, `udpsocks`,
`reverse`, `stdio`. For stdio remotes `local_host`/`local_port` are the
defaulted values but are not used by `local`/`encode`.

`derived` holds the outputs of the Go methods on the parsed remote:
`encode` (`Encode()`), `string` (`String()`, the log form `local=>remote`),
`local` (`Local()`), `remote` (`Remote()`), `user_addr` (`UserAddr()`, the
string matched against authfile regexes).

`l4proto`: `L4Proto(input)` returns `(head, proto)`; the suffix match is
case-insensitive and the result is lowercased; `proto` is `""` when there is
no `/tcp` or `/udp` suffix.

Note: error cases are deterministic because the parser walks the tokens
from back to front; the first failing step wins. Several inputs that look
malformed are accepted by Go because the tokenizer regexp silently skips
stray `[`, `]` and empty segments; these are included on purpose.

## users.json (`chisel-rs/users/v1`)

Source of truth: `ParseAuth` (`share/settings/user.go`),
`UserIndex.loadUserIndex` and `User.HasAccess` (`share/settings/users.go`,
`user.go`). Test: `TestFixtureUsers`.

```json
{
  "schema": "chisel-rs/users/v1",
  "parse_auth": [ {"input": "user:p:w", "user": "user", "pass": "p:w"}, ... ],
  "authfiles":  [ <case>, ... ]
}
```

`parse_auth`: `ParseAuth(input)`. Splits at the first `:`; with no `:` both
outputs are `""` (the caller treats an empty user as "no auth").

An `authfiles` case has `name` (unique) and `file`, the exact bytes of the
`--authfile` content (a JSON object mapping `"user:pass"` to a list of address
regexes), and either:

- success: `users`, sorted by `name`, each `{name, pass, addrs}`; plus an
  optional `access` list of `{user, addr, allowed}` checks. `addrs` are the
  compiled regex sources in file order; the wildcard entries `""` and `"*"`
  both become `""` (match anything). `allowed` is `HasAccess(addr)`: true if
  any regex *matches anywhere* in `addr` (unanchored unless the pattern uses
  `^`/`$`). A user with an empty or `null` list matches nothing. Addresses are
  the `UserAddr()` forms from remotes.json (`host:port`, `socks`,
  `R:host:port`).
- failure: `error` (exact message) or `error_prefix` (message must start with
  it; used for `Invalid JSON: `, whose tail is Go's encoding/json text).

Order across users is not significant (Go iterates a map); error cases
contain a single offending entry so the message does not depend on order.
Most regexes in fixtures stay within the syntax shared by Go RE2 and the Rust
`regex` crate. The exceptions are the `bracket-*` and `invalid-regex-bracket-*`
cases: bracket expressions where the two disagree, with Go's verdicts. Inside
`[...]` Go reads `&&`, `--` and `~~` as literal characters (Rust: set
operators), accepts octal escapes, `\p{^Name}` and a `-` after a class such as
`\pN`, and rejects unknown POSIX names, `\Q` and reversed ranges. The
`top-level-escapes`, `brace-that-is-not-a-repeat-is-literal` and
`invalid-regex-unknown-letter-escape` cases do the same outside brackets: Go
reads `\<` and `\>` as literal characters (Rust: word boundaries), accepts
octal and `\p{^Name}`, rejects letter escapes it does not know (`\u`), and
reads a `{` that does not start a repeat exactly as Go parses one (`{n}`,
`{n,}`, `{n,m}`, digits only, no leading zero) as a literal.

Go's parser is also stricter than Rust's in places, and looser in others.
The `invalid-regex-stacked-*` cases are repeat operators straight after
another (`a**`, `a{1}*`), which Go refuses. `unicode-property-names-match-loosely`
and `invalid-regex-*unicode-property*` cover `\p` names, which Go resolves by a
canonical form (case and `_ - ` ignored) against its categories, scripts and
their long names only. `flag-groups-as-go-reads-them`,
`named-groups-as-go-reads-them` and their `invalid-regex-*` companions cover
Go's flags (`i m s U` only; `(?)`, `(?ii)`, `(?i-i)` allowed; a repeat right
after `(?i)` applies to the atom before it) and group names (ASCII letters,
digits, `_`; leading digits and repeated names allowed).
`surrogate-code-points-never-match` covers `\x{D800}`-`\x{DFFF}` and `\p{Cs}`,
which Go accepts but never matches.

These verdicts are Go 1.27's (the toolchain `upstream/chisel` pins and CI's
`stable`). They can change with Go: Go 1.26, for one, rejects multi-word
script names such as `\p{Old_Italic}`, which Go 1.27 accepts.

Other Go RE2 vs Rust `regex` differences found while porting (the Rust side
handles them in `crates/core/src/go_regex.rs`, covered by unit tests rather
than fixtures): `\d \w \s \b` (and negations) are ASCII-only in Go but Unicode in
Rust (`\s` also excludes `\v` in Go); `\Q..\E` is unsupported in Rust; Go
rejects repeat counts above 1000. Known gap: Go's `[[:alpha:]]`-style POSIX
classes are already ASCII in both. Authfile JSON quirks mirrored from Go's
`encoding/json`: a `null` array element is `""` (allow all), a top-level `null`
is an empty user set, duplicate keys keep the last value.

## keys.json (`chisel-rs/keys/v1`)

Source of truth: `share/ccrypto` (`determ_rand.go`, `generate_key_go119.go`,
`keys.go`, `keys_helpers.go`), `server/server.go` (key loading, fingerprint
log line) and `main.go` (`--keygen`, env fallbacks). Tests:
`TestFixtureKeysRegenerates` (regenerates the file from the seed list in the
test and diffs it) and `TestFixtureKeysCLI` (runs the `cli` cases against the
chisel binary, `CHISEL_SERVER_BIN` or built from source). **Do not edit by
hand**: change the spec in `share/ccrypto/fixtures_test.go` and run
`UPDATE_FIXTURES=1 go test ./share/ccrypto -run Regenerates`.

```json
{ "schema": "chisel-rs/keys/v1", "note": "...",
  "vectors": [ <vector>, ... ], "cli": [ <case>, ... ] }
```

A `vectors` entry is the full derivation for one `--key` seed (P-256):
`name`, optional `note`, `seed_hex` (the exact seed bytes; authoritative),
`seed` (the seed as text, only present when it is short and printable),
`determ_rand_hex` (first 64 bytes of the `NewDetermRand` stream: 2048 rounds
of SHA-512 splitting into next/out halves, then one more round per 32 bytes),
`private_scalar_hex` (`k = (first 40 bytes mod (N-1)) + 1`),
`public_point_hex` (uncompressed SEC1), `pem` (`EC PRIVATE KEY`, SEC1 DER,
with trailing newline), `chisel_key` (`ck-` + unpadded base64 of the same DER),
`public_key` (ssh `authorized_keys` line, no newline) and `fingerprint`
(standard base64 of SHA-256 of the ssh public key blob; this is the string in
the server's `Fingerprint <fp>` log line and the client's `--fingerprint`).

The `cli` cases `keyfile_*` also cover every PEM type `ssh.ParsePrivateKey`
accepts (`server/server.go:109`; x/crypto `ParseRawPrivateKey`): SEC1, PKCS8,
PKCS1 RSA and OPENSSH keys of several algorithms, and the passphrase and
unsupported-type errors. OpenSSH PEMs embed random bytes, so they are committed
inputs in `share/ccrypto/testdata`; the expected fingerprints are computed by Go.

An empty seed is not deterministic (Go uses `crypto/rand`), so it has no
vector; `cli` cases cover the random paths with patterns.

A `cli` case runs `chisel <args>` with all `CHISEL_*` variables removed from the
environment and then `env` added. `{dir}` in `args`, `env` values is replaced by a
fresh temp dir containing `files` (name to content). `mode` is:

- `keygen`: runs to completion. `expect`: `stdout` (exact; `--keygen -` prints
  the key with no trailing newline) and/or `stdout_pattern` (regexp), and
  `file` + `file_content` + `file_mode` (octal, e.g. `0600`) relative to `{dir}`.
- `server`: runs until the log line `Fingerprint <fp>` or exit, then stops.
  `expect`: `fingerprint` (exact) or `fingerprint_pattern`, or `error_contains`
  (a substring of what the process logs before exiting non-zero).

Behaviours pinned by these cases (several are Go quirks Rust must keep):
`--keygen` ignores `CHISEL_KEY` (env is read after the keygen branch);
`--keyfile` beats `--key`/`CHISEL_KEY`; flags beat `CHISEL_KEY(_FILE)`; a
`--keyfile` value starting with `ck-` is the key itself, not a path; key files
are not trimmed but Go's base64 decoder skips `\r`/`\n`.

## config.json (`chisel-rs/config/v1`)

Source of truth: `EncodeConfig` / `DecodeConfig` in `share/settings/config.go`, the client's
`config` request (docs/protocol.md §4.1). Test: `TestFixtureConfig`.

```json
{
  "schema": "chisel-rs/config/v1",
  "cases": [ {"name": "...", "version": "1.2.3", "remotes": ["3000"], "json": "<exact bytes>"}, ... ]
}
```

Each case decodes `remotes` with `DecodeRemote`, encodes `Config{Version, Remotes}` and must give
`json` byte for byte: Go struct field order, `"Remotes":null` for none, and `json.Marshal`'s
escaping (`<`, `>`, `&`, U+2028 and U+2029 as `\u` escapes; DEL is left raw). `DecodeConfig`
of `json` must encode back to the same bytes. On a mismatch the Go test prints the `"json"`
line to paste in.

## udp.json (`chisel-rs/udp-frames/v1`)

Source of truth: `udpChannel.encode`/`decode` and `udpPacket` in
`share/tunnel/udp.go:9-33`, the stream carried over the `chisel` UDP SSH
channel by `share/tunnel/tunnel_in_proxy_udp.go` and `tunnel_out_ssh_udp.go`
(max datagram `UDP_MAX_SIZE`, default 9012). Tests: `TestFixtureUDPFramesRegenerates`
(regenerates and diffs) and `TestFixtureUDPFramesDecode` (Go decodes the
committed bytes). **Do not edit by hand**: change the stream list in
`share/tunnel/udp_fixtures_test.go` and run
`UPDATE_FIXTURES=1 go test ./share/tunnel -run UDPFrames`.

```json
{ "schema": "chisel-rs/udp-frames/v1", "note": "...", "streams": [ <stream>, ... ] }
```

A `stream` is one `gob.Encoder` writing `udpPacket{Src string, Payload []byte}`
values to one channel: `name`, optional `note`, `packets` and `stream_hex`
(the whole byte stream). Each packet has `src`, `payload_hex` (the decoded
fields) and `frame_hex` (the bytes that `encode` appended for it; the frames
concatenate to `stream_hex`).

Wire facts the cases pin: the first frame of a stream carries the gob type
definition for `udpPacket` (type id 64) before the value; later frames are bare
values. Zero fields are omitted (empty `Src`/`Payload`, so a zero packet is an
empty struct). Sources are `host:port`, IPv6 bracketed. Payload lengths
127/128 and 255/256 cross gob's uint encoding boundaries; 9012 is the default
max. Rust checks the frames in `crates/tunnel/tests/udp_fixtures.rs` and the
`chisel_tunnel::udp` codec (encode and decode) in `crates/tunnel/tests/udp_gob.rs`.

## fleet_release.json (`chisel-rs/fleet-release/v1`)

Source of truth: decision 0021 §4. Go chisel has no counterpart, so the independent reference is a
second implementation: `scripts/fleet-release-fixtures` computes every value with Python's `hashlib`
alone. It is deterministic (each salt is SHA-256 of a fixed label and the node id; every time is
fixed), so it writes the same bytes each run, and `scripts/test_fleet_release_fixtures.py` fails when
the file is stale. **Do not edit by hand**: change the cases in the script and run
`scripts/fleet-release-fixtures`. Test: `crates/core/tests/fleet_release.rs`.

```json
{ "schema": "chisel-rs/fleet-release/v1", "note": "...", "domain": "chisel.test",
  "trees": [ { "name", "root", "header", "signed_bytes",
               "nodes": [ {"node", "view", "salt", "rollout", "view_hash", "leaf", "proof"} ] } ] }
```

Nodes are sorted by id. `view` is `{"config", "fleet", "format": 2, "target"}` and `rollout`
`{"not_before", "wave"}`; `view_hash` is `sha256:<hex>` of the view's canonical JSON; `leaf` is
SHA-256(0x00 ‖ salt ‖ SHA-256(view) ‖ rollout); `proof` lists `{"side", "hash"}` from the leaf up, with
inner nodes SHA-256(0x01 ‖ left ‖ right) in RFC 6962's shape (split at the largest power of two below
the count). `header` is unsigned; `signed_bytes` is its canonical JSON, what a signature covers. Signatures
are not in the file: the tests make them at run time and check them with `ssh-keygen -Y verify`.

## fleet_bundle.json (`chisel-rs/fleet-bundle/v1`)

Source of truth: decision 0015 §5, §10 and question 7. Go chisel has no counterpart, so the
independent reference is OpenSSH: every signature here was made by `ssh-keygen -Y sign`
(ed25519) or, for `sk-ssh-ed25519`, assembled around an `openssl` ed25519 signature and
accepted by `ssh-keygen -Y verify`. The private keys were thrown away. Test:
`crates/core/tests/fleet_bundle.rs`.

```json
{ "schema": "chisel-rs/fleet-bundle/v1", "domain": "chisel.test", "node": "SHA256:...",
  "keys": {"<name>": "<public key line>"},
  "canonical": [ {"name": "...", "input": "...", "canonical": "..."} | {"name", "input", "error": true} ],
  "bundles": [ <bundle>, ... ],
  "untouched": {"public_key": "...", "document": {...}} }
```

Canonical JSON: object keys sorted by their UTF-8 bytes (code point order, not UTF-16 as RFC
8785), no whitespace, UTF-8, integers from -2^63 to 2^64-1 only. Strings escape `"`, `\\` and
controls below U+0020 (`\b \t \n \f \r`, else lowercase `\u00xx`); all else is raw. Duplicate
keys, fractions, exponents, `-0` and trailing data are refused.

A `<bundle>` has `name`, `signers` (names in `keys`), `document` (the signed bundle),
`signed_bytes` (the canonical JSON of `document` without `signatures`: what is signed, with
no trailing newline) and `hash` (`sha256:<hex>` of it, the next bundle's `prev`).
`issued` and `not_after` are RFC 3339 in UTC with `Z`; `prev` is `null` in a node's first
bundle. `untouched` holds an `sk` signature made without the user-presence flag, which a node
refuses.

## control_api.json (`chisel-rs/control-api/v1`)

The GUI's control API (decision 0010 §4, crs-jnep.4), with no Go counterpart: its reference is
`crates/app` (`chisel_app::api`). Rust (`crates/app/tests/fixtures.rs`) and the frontend
(`apps/gui/tests/unit/control-api.test.ts`) both test against it.

```json
{ "schema": "chisel-rs/control-api/v1", "note": "...", "version": 1,
  "requests": [ <case>, ... ], "responses": [ <case>, ... ], "events": [ <case>, ... ],
  "decoding": [ <decoding>, ... ] }
```

A `<case>` has `name` and `json`, the message in its exact form: it parses into the Rust type
and serializes back to the same JSON. Every command has a request and a reply (`ok.cmd`), and
every event kind a case. `version` is the API version the messages are written in.

A `<decoding>` has `name`, `input` (the raw request text) and either `request` (what it decodes
to: fields the version does not know are dropped) or `error` (`id` and `code` of the refusal;
the text is not compared).

The frontend's copy is generated: after editing this file, or the Rust types, run
`CHISEL_WRITE_GENERATED=1 cargo test -p chisel-rs-app --test typescript`, which rewrites
`apps/gui/src/lib/api/control.generated.ts` (the types) and `fixtures.generated.ts` (these
cases, typed, so `npm run check` refuses one that does not fit).

The app's commands (crs-jnep.30, B-550) are in it too: the profile, secret and link commands and their
replies, the `fingerprint.mismatch` and `fingerprint.unpinned` events, and a `secret-required` refusal with
`missing`. A `secret.set` request carries its secret's value as a string; no reply ever does.
A secret's state is `saved`, `session` and `held`; `profile.pin` may carry `verified`; an import's reply
names `skipped_secrets` and `skipped_settings`.

## profiles.json (`chisel-rs/profiles/v1`)

The app's saved profiles (decision 0010 §12, crs-jnep.30, B-546 to B-548), with no Go counterpart: its
reference is `crates/app` (`chisel_app::profile`), tested by `crates/app/tests/profiles.rs`.

```json
{ "schema": "chisel-rs/profiles/v1",
  "current": <profiles.json at schema 2>, "v1": <the same at schema 1>,
  "v1_migrated": <what "v1" migrates to>, "node_config": <"current"'s profile exported to a node config> }
```

`current` must round-trip exactly; `v1` must migrate to `v1_migrated` with every field kept;
`node_config` is the node config of 0015 §17 that `current`'s profile exports to, and imports back from,
with no secret in it. None of them holds a secret: a profile names its secrets by id.

## fleet_krl.json (`chisel-rs/fleet-krl/v1`)

Source of truth: OpenSSH's `ssh-keygen` (no Go counterpart: Go chisel has no fleet). Decision
0015 §14.3, credential 2. Test: `krls_from_ssh_keygen_revoke_what_openssh_revokes` and
`certificates_from_ssh_keygen_are_checked` in `chisel-rs-core` (`fleet::krl`, `fleet::cert`).
**Do not edit by hand**: run `scripts/fleet-krl-fixtures`, which makes a fleet CA and a second
CA, signs node host certificates (`ssh-keygen -s -h`) and an admin user certificate, writes KRLs
with `ssh-keygen -k` (by serial, serial range, key id, explicit key and SHA-256 fingerprint) and
records `ssh-keygen -Q`'s verdict for each pair. Only public material is written.

```json
{ "schema": "chisel-rs/fleet-krl/v1", "note": "...",
  "ca": "<CA public key line>", "other_ca": "...",
  "krls": {"by_ca": "<base64>", "by_key": "<base64>"},
  "certificates": {"gw-a": "<certificate line>", ...},
  "cases": [ {"krl": "by_ca", "certificate": "gw-b", "revoked": true}, ... ] }
```
