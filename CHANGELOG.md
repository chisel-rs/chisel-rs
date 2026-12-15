# Changelog

This is the changelog of chisel-rs, the Rust port. The history of the upstream Go project it ports is in the README's upstream section.

## [Unreleased]

### Web UI on a node (`chisel ui`, new, off unless run)

- `chisel ui` serves the GUI to a browser on the same machine, on `127.0.0.1` only, and prints a launch URL whose fragment holds this run's key (`--port`, `--read-only` for a wall display, `--profiles`). The UI is a separate binary, `chisel-ui`, in every release archive beside `chisel`; `chisel ui` runs only the one beside the real `chisel`, never one on your `PATH`. The page states a strict Content Security Policy of its own, and serves only the build embedded in the binary. See `chisel help ui`. (B-565, B-566)

### Fixes

- Dropping a TUN's tasks (`TunTasks`) releases the device only once no read or write is still in the kernel on it, so the device can be opened again at once; before, a call in flight could keep it attached and a reopen answered busy, about once in 45.
- `chisel server --quic --port 0` lets the UDP side pick the port and binds TCP to the same number, so the server starts on Windows, whose per-protocol port reservations refused the UDP twin of a TCP-chosen port (os error 10013). A named port is bound as before. (B-410)

### Extension API (`ext` feature, experimental, off by default)

- **Breaking:** the `ServerExtension` trait is now the role-neutral `Extension`, with `on_request` and `on_channel` in place of `global_request` and `channel`, and `API_LEVEL` is 2. A client can register extensions too. The workspace is `0.5.0-dev`, because the rename is a breaking change for `chisel-rs-core`.

### L3 VPN mode (off by default)

- `--vpn-l3` on the server and `--vpn-l3 off|auto|strict` on the client, with `"l3": true` in an identity's `vpn` entry, negotiate decision 0019's L3 packet mode through a new `vpn-l3` capability and an optional `Mode` in the `vpn-setup` request and reply. `auto` falls back to the stream mode when QUIC is not attached; `strict` fails the VPN setup instead. A Go peer, or a chisel-rs peer without the flags, sees nothing new.
- With a TUN at each end (`--vpn-tun-fd` on `server` too, `vpn` feature, Linux), the L3 mode carries **IPv6 packets** between them in QUIC datagrams, with the source, protocol, flow and `allow` checks per packet and ICMPv6 packet-too-big for oversize ones. Routing and firewalling behind the server's TUN are yours. [Numbers](docs/bench/vpn-l3.md) on `lan`, `wan` and `lossy`: not yet faster than stream mode (below it on `wan`, level with it on `lan` upload), with a slower connect; no collapse under loss.
- The L3 mode's policy per packet in full: every address of the server (its local routes, multicast and broadcast) is reached only through an `allow` entry that names it exactly; the server's network starts a flow toward a client only through the new `"inbound"` list in that client's entry (empty by default; `reach` never opens a client); an address family whose own addresses cannot be read gets no L3 session; a reload of `allow` applies to the next packet of a live flow, both ways. New per identity: `"inbound"`, `"protocols"` (numbers, or `gre`, `esp`, `ah`, `sctp`) and `"rate"` (`packets` and `bytes` a second, in each direction), all reloaded live.
- The L3 mode carries **IPv4** too, from the session's own IPv4 address, with ICMP fragmentation-needed for oversize packets; a reload that moves a session's address closes its lane.
- `chisel server --vpn-helper SOCKET` opens the server's L3 TUN through `chisel-tun-helper` and routes the pool into it, and `--vpn-l3-nat IFACE` has the helper masquerade the pool's IPv4 out of that interface. The helper gains `forward` and `nat`, off unless it starts with `--allow-nat PREFIX` and `--nat-out IFACE`; its rules live in one nftables table, which lets a forwarded TUN send only its masqueraded prefixes out of their interfaces, and a helper that starts after a crash removes what the last run left. The server stops if the helper's connection closes, so the device it holds never forwards unguarded ([vpn-helper.md](docs/vpn-helper.md)).
- `chisel client --vpn-helper SOCKET` opens the client's TUN, `chisel-vpn`, through `chisel-tun-helper` too, so one command brings up each end of an L3 session and neither runs as root. The TUN takes the addresses and routes the server grants, updated on each reconnect, with the client's own path to the server (every hop, the proxy and the QUIC peer) cut out of them. A moved address or a lost helper stops the client. The `--vpn-l3` help no longer says the mode carries no packets. (B-576)
- The Linux release archives' `chisel` is built with the `vpn` feature, so `--vpn-tun-fd`, `--vpn-helper` and the L3 mode work from a release binary, still off unless asked for. It adds about 0.5 MB and smoltcp with five small crates, all listed in the release SBOM. The macOS and Windows binaries are unchanged.

### Reverse VPN: the global policy file holds through the hub (security)

- **Upgrade note:** a hub flow (one VPN client reaching another's offer, 0013 §6) is now judged by the global policy file (`--vpn-policy`) as egress is, with each rule's `from` naming the client that opens the flow. A global `deny` now refuses such flows and closes live ones on reload; before, any identity with a `reach` rule went round it. **A global `allow` list now gates hub flows too:** one written only for egress prefixes, or holding only `@local` rules for the proxies (B-330), refuses every hub flow, logged `(policy: global allow list)`. Add the offered prefixes to it, scoped by `from` if you like, or drop the list. Split-DNS grants in `vpn-setup` follow the same decision. (B-560)
- The discovery relay follows the same decision: a global `deny` that matches a consumer hides the hosts it covers from that consumer's discovery, and a global `allow` list hides the hosts it leaves out; a query goes to no offer the consumer is wholly denied. Before, a consumer that opted in still learned that a denied host existed and what it served. (B-567)

## [0.4.1] - unreleased

chisel-rs 0.4.1 makes the new features easier to find and to set up: `chisel help <topic>`, `chisel setup` with invite and join, and reverse VPN offers for two sites with the same LAN. It also fixes a hang in the experimental QUIC data path. The wire protocol is unchanged, and without `--extended` it still interoperates with Go chisel in both directions. One change applies without `--extended`: `chisel server` and `chisel client` now read a config file when one exists (see Setting boxes up).

### Help

- `chisel -h`, `--help` and `help` list chisel-rs's features after Go's help text, which is unchanged. **`chisel help <topic>`** explains each with examples to copy, including `chisel help mesh`. `chisel client --help` now lists `--vpn-offer` and `--vpn-discover`. [#384](https://github.com/chisel-rs/chisel-rs/pull/384)

### Setting boxes up

A new box joins with no hand-written JSON and no key copying ([guide](docs/setup.md)). [#388](https://github.com/chisel-rs/chisel-rs/pull/388)

- **`chisel setup`** asks what a box is and writes its config file; every question is also a flag.
- **`chisel invite <name>`** prints one `chisel join <token>` line. The new box makes its own key and sends only the public half; `chisel key send` does the same for a key it already has. The server takes invites only with `--invites <file>` (off by default; with `--extended`), and an invite grants nothing unless asked to.
- **A config file** (`--config`, `$CHISEL_CONFIG` or `~/.config/chisel/config.json`) holds the long flags of `server` and `client`; a flag on the command line wins. A running process restarts its server or client when the file changes, dropping live sessions.

### Two sites with the same LAN

- **Translated offers:** `--vpn-offer REAL=VIRTUAL` (off unless asked for) offers a LAN under another range, mapped 1:1 by the offering client alone, so two sites that both use `192.168.1.0/24` can both be reached. DNS answers through the offer are rewritten to match. [#391](https://github.com/chisel-rs/chisel-rs/pull/391)

### QUIC

The data path is still experimental and off by default (`--quic`).

- **Fixed:** over QUIC, the eighth concurrent forward TCP or `socks` tunnel waited for ever. The bug is in v0.4.0. [#382](https://github.com/chisel-rs/chisel-rs/pull/382)
- Forward `udpsocks` remotes, both SOCKS `CONNECT` and `UDP ASSOCIATE`, now use QUIC. A UDP packet too big for the path is dropped, where the SSH path would carry it. [#382](https://github.com/chisel-rs/chisel-rs/pull/382)

### Experimental

Each piece is **off by default**, unfinished, and may change.

- **Certificates as identities** now sign in: a client certificate bound by `certs` in the identities file is accepted without a key, or with one where both are required, and a TLS-terminating proxy in between is refused with a log line. Off unless the identities file has `certs`. A session is not yet closed when its certificate expires. [#372](https://github.com/chisel-rs/chisel-rs/pull/372) [#373](https://github.com/chisel-rs/chisel-rs/pull/373)
- **Extension API step 5** (the `ext` cargo feature): a policy evaluator, `ctx.audit` and counters. `--audit FILE` is outside the feature and records mapping events too; `--mappings-audit` still works. [#386](https://github.com/chisel-rs/chisel-rs/pull/386)
- **Extension API step 6** (the `ext` cargo feature): `Server::disable_extension`, panics contained to their session, and a breaker that disables an extension after 3 panics in 10 minutes; `Server::extensions()` lists their state. [#394](https://github.com/chisel-rs/chisel-rs/pull/394)
- **Fleet bundle** format and signing (canonical JSON, SSHSIG, security keys) as a library only: no node reads a bundle yet. [#383](https://github.com/chisel-rs/chisel-rs/pull/383)
- The **QUIC data path** stays experimental (see QUIC above).

### Design records

- Role symmetry ([0017](docs/decisions/0017-role-symmetry.md)) is **accepted**; direct paths between nodes ([0018](docs/decisions/0018-direct-paths.md)) is **proposed**. Neither adds behaviour in this release. [#381](https://github.com/chisel-rs/chisel-rs/pull/381) [#390](https://github.com/chisel-rs/chisel-rs/pull/390)

### Releases, CI and testing

- Linux CI and release runners are pinned to `ubuntu-24.04`, whose successor broke the musl build, and toolchains are installed with `rustup`. [#379](https://github.com/chisel-rs/chisel-rs/pull/379) [#380](https://github.com/chisel-rs/chisel-rs/pull/380)
- CI shards the macOS and Windows tests, builds the fuzz targets once and ends each workflow in one gate; `scripts/risk-tier` says which checks a change needs before a push. [#389](https://github.com/chisel-rs/chisel-rs/pull/389) [#392](https://github.com/chisel-rs/chisel-rs/pull/392)
- A Windows flake in the offer proxy's UDP tests is fixed. [#385](https://github.com/chisel-rs/chisel-rs/pull/385)

### Known limits

- Offered networks cannot be pinged, translated or not.
- A translated offer cannot be used with the discovery relay, and `PTR`, `SVCB`, `HTTPS` and `TXT` records are not rewritten; DNSSEC validation of a rewritten answer fails.
- `chisel setup` sets up no TLS certificate, and `setup` and `join` have not been tried on Windows or macOS.
- Against Go chisel only plain chisel is available, and `go-rust` and `rust-rust` still differ from Go where `docs/behaviour.md` says so.

## [0.4.0] - 2026-12-10

chisel-rs adds opt-in post-quantum enforcement, names in offered networks and a discovery relay for offered LANs, and carries the first, experimental, pieces of v0.5: an extension API, a QUIC data path and certificates as identities. The wire protocol and the `chisel` command line are unchanged without `--extended`: a v0.4 binary without it still interoperates with Go chisel in both directions. One change applies without `--extended`: a server's TLS files are now reloaded while it runs (see Live reload).

### Security

- **`--require-pq`** (with `--extended`; off by default) offers only hybrid post-quantum key exchange, in SSH (`mlkem768x25519-sha256`) and TLS (`X25519MLKEM768`, `secp256r1MLKEM768`), so a peer that cannot do it fails the handshake. Both sides log the key exchange they agreed, and `docs/security/crypto.md` records where classical cryptography remains. [#342](https://github.com/chisel-rs/chisel-rs/pull/342)
- **mTLS documented** beside key identities: what each one decides, and when to use which ([decision 0006](docs/decisions/0006-client-key-identity.md) §10). [#347](https://github.com/chisel-rs/chisel-rs/pull/347) [#355](https://github.com/chisel-rs/chisel-rs/pull/355)
- Yanked `serde` and `ecdsa` releases are replaced in both lockfiles. [#357](https://github.com/chisel-rs/chisel-rs/pull/357) [#375](https://github.com/chisel-rs/chisel-rs/pull/375)

### DNS for offered networks

- An offer can name **resolvers and domain suffixes**: `--vpn-offer NET[:PORTS][/PROTO]@RESOLVER+DOMAIN`. The identity's `offer` rule must authorise them. [#344](https://github.com/chisel-rs/chisel-rs/pull/344) [#345](https://github.com/chisel-rs/chisel-rs/pull/345) [#351](https://github.com/chisel-rs/chisel-rs/pull/351)
- The server's SOCKS5 and HTTP CONNECT proxies pass a host name to the offer's owner, which resolves it and discards answers outside its offers. The server resolves nothing itself. [#348](https://github.com/chisel-rs/chisel-rs/pull/348) [#349](https://github.com/chisel-rs/chisel-rs/pull/349)
- VPN clients get split DNS in `vpn-setup`, longest suffix first, for the offerers their `reach` rules name. [#351](https://github.com/chisel-rs/chisel-rs/pull/351)

### Discovery relay

- An **mDNS and SSDP relay** between an offered LAN and VPN clients, without layer 2 (decision 0013 §16), off unless the offer asks for it (`~mdns,ssdp`), the identity's rule allows it and a consumer opts in with `--vpn-discover ADDR`. Only allowlisted service types and addresses inside the offer cross, queries only travel towards the LAN, and loops are broken. [#358](https://github.com/chisel-rs/chisel-rs/pull/358) [#360](https://github.com/chisel-rs/chisel-rs/pull/360)

### Live reload

- **Every management file reloads without a restart**, except the server's host key: authfile, identities, policy, consumers, and the server's `--tls-cert`, `--tls-key` and `--tls-ca`; a client re-reads its key and TLS files at every connection attempt. A bad file keeps the previous one ([reload.md](docs/reload.md)). The TLS reload is on whenever the files are given, with or without `--extended`. [#364](https://github.com/chisel-rs/chisel-rs/pull/364)

### Fixes

- A client whose only job is the VPN exits with an error when the VPN cannot be set up. [#366](https://github.com/chisel-rs/chisel-rs/pull/366)
- Dropping a TUN packet pump releases the device at once. [#334](https://github.com/chisel-rs/chisel-rs/pull/334)
- The Linux release archives carry `chisel-tun-helper` and its systemd unit. [#333](https://github.com/chisel-rs/chisel-rs/pull/333)

### Experimental

Early v0.5 work. Each piece is **off by default**, unfinished, and may change.

- **Extension API** (the `ext` cargo feature, off by default; [decision 0016](docs/decisions/0016-extension-api.md)): shared types, registration, negotiation, and policy sections with reload. Steps 5 to 9 are not built. [#354](https://github.com/chisel-rs/chisel-rs/pull/354) [#356](https://github.com/chisel-rs/chisel-rs/pull/356) [#359](https://github.com/chisel-rs/chisel-rs/pull/359) [#361](https://github.com/chisel-rs/chisel-rs/pull/361) [#362](https://github.com/chisel-rs/chisel-rs/pull/362)
- **QUIC data path** (`--quic` on both sides, with `--extended`; off by default; [decision 0008](docs/decisions/0008-quic-data-path.md)): set up over SSH with a pinned certificate and a single-use token; forward TCP, SOCKS and `/udp` tunnels use it and fall back to the websocket path. The VPN, `udpsocks`, SOCKS UDP, stdio and reverse remotes do not use it yet. [#367](https://github.com/chisel-rs/chisel-rs/pull/367) [#369](https://github.com/chisel-rs/chisel-rs/pull/369) [#371](https://github.com/chisel-rs/chisel-rs/pull/371) [#374](https://github.com/chisel-rs/chisel-rs/pull/374)
- **Certificates as identities** (`certs` in the identities file, `--tls-client-roots system`): the file format, the matcher and where client-certificate trust comes from. **Nothing signs in by certificate yet.** Adding `certs` entries or the flag does change which client certificates the TLS listener requires. [#368](https://github.com/chisel-rs/chisel-rs/pull/368) [#370](https://github.com/chisel-rs/chisel-rs/pull/370)

### Design records

- Layer-2 VPN ([0014](docs/decisions/0014-layer-2-vpn.md), for a separate repository), fleet admin and auto-join ([0015](docs/decisions/0015-fleet-admin.md)), and role symmetry ([0017](docs/decisions/0017-role-symmetry.md), proposed). [#336](https://github.com/chisel-rs/chisel-rs/pull/336) [#341](https://github.com/chisel-rs/chisel-rs/pull/341) [#343](https://github.com/chisel-rs/chisel-rs/pull/343) [#340](https://github.com/chisel-rs/chisel-rs/pull/340) [#350](https://github.com/chisel-rs/chisel-rs/pull/350) [#363](https://github.com/chisel-rs/chisel-rs/pull/363)

### Library and packaging

- `chisel-rs-russh` is **0.65.6**: it adds patch 17, the server's hook for the agreed key exchange.

### Releases, CI and testing

- The workflows are consolidated from 23 files to 6, actions are repinned to exact tags, and a repinned `rust-toolchain` follows upstream. [#337](https://github.com/chisel-rs/chisel-rs/pull/337) [#338](https://github.com/chisel-rs/chisel-rs/pull/338) [#339](https://github.com/chisel-rs/chisel-rs/pull/339) [#353](https://github.com/chisel-rs/chisel-rs/pull/353) [#365](https://github.com/chisel-rs/chisel-rs/pull/365) [#376](https://github.com/chisel-rs/chisel-rs/pull/376)
- An end-to-end ping through the VPN packet channel runs in the containers; the first VPN benchmark results are recorded. [#346](https://github.com/chisel-rs/chisel-rs/pull/346) [#335](https://github.com/chisel-rs/chisel-rs/pull/335)
- `behaviour-check` refuses a repeated row number, a flaky mapping test is fixed, and the release and session documents are updated. [#330](https://github.com/chisel-rs/chisel-rs/pull/330) [#332](https://github.com/chisel-rs/chisel-rs/pull/332) [#331](https://github.com/chisel-rs/chisel-rs/pull/331) [#352](https://github.com/chisel-rs/chisel-rs/pull/352)

### Known limits

- The discovery relay is IPv4 only.
- The TUN helper and TUN device remain Linux only.
- Against Go chisel only plain chisel is available, and `go-rust` and `rust-rust` still differ from Go where `docs/behaviour.md` says so.

## [0.3.0] - 2026-12-07

chisel-rs gains an opt-in extension mode: client keys, dynamic port mappings with a control socket, a forward and a reverse VPN, a user-owned TUN, and one-command chains, plus a security review of all of it. The wire protocol and the `chisel` command line are unchanged unless `--extended` is given on both sides: a v0.3 binary without it is still a drop-in replacement for v0.2, and still interoperates with Go chisel in both directions.

### Extension mode and client keys

- **`--extended`** turns on chisel-rs's extensions on both sides. They are negotiated inside the `config` handshake under run-time `name@domain` wire names (`--extension-domain`), so a Go peer, or a chisel-rs peer without `--extended`, still gets plain chisel. `Config.extended`, `Client::extensions()` and the extensions help block come with it ([decision 0005](docs/decisions/0005-extension-mode.md)). [#212](https://github.com/chisel-rs/chisel-rs/pull/212) [#219](https://github.com/chisel-rs/chisel-rs/pull/219)
- **Client keys:** the server accepts ed25519 client keys listed in an `--identities` file, with live revocation; `chisel client --identity` signs in with a key and falls back to the password only with a pinned fingerprint. The client logs the identity it is bound to ([decision 0006](docs/decisions/0006-client-key-identity.md), [guide](docs/client-keys.md)). [#218](https://github.com/chisel-rs/chisel-rs/pull/218) [#220](https://github.com/chisel-rs/chisel-rs/pull/220) [#223](https://github.com/chisel-rs/chisel-rs/pull/223) [#226](https://github.com/chisel-rs/chisel-rs/pull/226) [#231](https://github.com/chisel-rs/chisel-rs/pull/231) [#274](https://github.com/chisel-rs/chisel-rs/pull/274)
- An identities file that is emptied does not open the password door, and a key moved to another identity, or its VPN addresses, change as one. [#271](https://github.com/chisel-rs/chisel-rs/pull/271) [#287](https://github.com/chisel-rs/chisel-rs/pull/287)
- A refused password lists `password` again, as Go does. [#306](https://github.com/chisel-rs/chisel-rs/pull/306)
- `--vpn` without `--extension-domain` is an error, and so are the other extension settings that would never take effect. [#248](https://github.com/chisel-rs/chisel-rs/pull/248) [#266](https://github.com/chisel-rs/chisel-rs/pull/266)
- The extensions are covered by their own conformance suite (`EXTENDED=1`, `conformance/ext`). [#221](https://github.com/chisel-rs/chisel-rs/pull/221) [#307](https://github.com/chisel-rs/chisel-rs/pull/307)

### Dynamic mappings and the control socket

- **A client adds and removes port mappings in a live session**, within a per-identity `mappings` allowlist on the server, with an optional audit file: forward and reverse, TCP, and UDP ([decision 0011](docs/decisions/0011-dynamic-mappings.md)). `Client::add_mapping`, `replace_mapping` and `remove_mapping` are the library side; `remove` takes a drain time. [#227](https://github.com/chisel-rs/chisel-rs/pull/227) [#230](https://github.com/chisel-rs/chisel-rs/pull/230) [#233](https://github.com/chisel-rs/chisel-rs/pull/233) [#252](https://github.com/chisel-rs/chisel-rs/pull/252) [#265](https://github.com/chisel-rs/chisel-rs/pull/265)
- **`chisel client --extended --control <path>`** serves the same operations as newline-delimited JSON on a Unix socket (mode 0600, peers checked), and **`chisel mapping --control <path> add|remove|list`** drives it. On Windows the control endpoint is a **named pipe** with an owner-only ACL and a peer check. [#288](https://github.com/chisel-rs/chisel-rs/pull/288) [#319](https://github.com/chisel-rs/chisel-rs/pull/319)
- A broad CIDR mapping rule no longer reaches loopback or link-local addresses; mapping rules can deny by host name, with filtered resolvers, and `@local` rules come from a global policy file. [#239](https://github.com/chisel-rs/chisel-rs/pull/239) [#310](https://github.com/chisel-rs/chisel-rs/pull/310) [#324](https://github.com/chisel-rs/chisel-rs/pull/324)

### VPN

- **Forward VPN** over the SSH session ([decision 0007](docs/decisions/0007-vpn-mode.md), [guide](docs/vpn.md)): the server forwards TCP, UDP and ICMP-echo flows within each identity's `vpn` policy, with a per-identity address pool, resolvers and optional ports and protocols in `vpn.allow` entries. A policy reload closes live flows it no longer allows. [#229](https://github.com/chisel-rs/chisel-rs/pull/229) [#235](https://github.com/chisel-rs/chisel-rs/pull/235) [#236](https://github.com/chisel-rs/chisel-rs/pull/236) [#237](https://github.com/chisel-rs/chisel-rs/pull/237) [#240](https://github.com/chisel-rs/chisel-rs/pull/240) [#241](https://github.com/chisel-rs/chisel-rs/pull/241) [#247](https://github.com/chisel-rs/chisel-rs/pull/247) [#251](https://github.com/chisel-rs/chisel-rs/pull/251) [#257](https://github.com/chisel-rs/chisel-rs/pull/257) [#285](https://github.com/chisel-rs/chisel-rs/pull/285)
- **Userspace mode:** `--vpn-socks` and `--vpn-http` serve a local SOCKS5 (with UDP ASSOCIATE) or HTTP CONNECT proxy whose traffic goes into the VPN, with no privileges. The `vpn` cargo feature adds a smoltcp engine for packet devices, and a documented client API, `chisel_rs::client::vpn`. [#238](https://github.com/chisel-rs/chisel-rs/pull/238) [#242](https://github.com/chisel-rs/chisel-rs/pull/242) [#243](https://github.com/chisel-rs/chisel-rs/pull/243) [#244](https://github.com/chisel-rs/chisel-rs/pull/244) [#246](https://github.com/chisel-rs/chisel-rs/pull/246) [#253](https://github.com/chisel-rs/chisel-rs/pull/253) [#258](https://github.com/chisel-rs/chisel-rs/pull/258)
- **TUN device and helper (Linux):** the client attaches to a user-owned TUN an administrator created, and `chisel-tun-helper` owns a TUN and passes its descriptor over a socket ([vpn-tun](docs/vpn-tun.md), [vpn-helper](docs/vpn-helper.md)). **`--vpn-tun-fd N`** hands the client a TUN descriptor, from the helper or a launcher, as its packet device. [#269](https://github.com/chisel-rs/chisel-rs/pull/269) [#275](https://github.com/chisel-rs/chisel-rs/pull/275) [#321](https://github.com/chisel-rs/chisel-rs/pull/321)
- **Reverse VPN** ([decision 0013](docs/decisions/0013-reverse-vpn.md)): a client offers its own network; the server's proxies reach it, and so can other VPN clients through reach rules; allow and deny lists on one policy evaluator shared with the forward VPN and mappings, and a global policy file. ICMP from VPN clients into offered prefixes is refused. `chisel client --extended --vpn-offer NET[:PORTS][/PROTO]` offers a network, logs each acceptance or refusal, and exits non-zero when no offer stands. The server's SOCKS5 proxy serves UDP ASSOCIATE into offers, and **`--vpn-offer-consumers FILE`** names the local consumers of the offer proxies (SOCKS5 user/password or HTTP basic authentication), each with its own allow and deny rules, instead of everyone who can reach a proxy being one `@local` consumer. [#249](https://github.com/chisel-rs/chisel-rs/pull/249) [#264](https://github.com/chisel-rs/chisel-rs/pull/264) [#292](https://github.com/chisel-rs/chisel-rs/pull/292) [#294](https://github.com/chisel-rs/chisel-rs/pull/294) [#311](https://github.com/chisel-rs/chisel-rs/pull/311) [#315](https://github.com/chisel-rs/chisel-rs/pull/315) [#318](https://github.com/chisel-rs/chisel-rs/pull/318) [#320](https://github.com/chisel-rs/chisel-rs/pull/320) [#322](https://github.com/chisel-rs/chisel-rs/pull/322) [#323](https://github.com/chisel-rs/chisel-rs/pull/323)
- A benchmark compares the VPN with WireGuard, OpenVPN and ssh on an emulated link, and the VPN has a user guide. [#268](https://github.com/chisel-rs/chisel-rs/pull/268) [#273](https://github.com/chisel-rs/chisel-rs/pull/273)

### Chains

- **`chisel client --chain hop1,hop2 …`** reaches a server through jump hops, like `ssh -J`, from one command; `--chain @file` and per-hop supervision ([decision 0012](docs/decisions/0012-one-command-chains.md), [guide](docs/chaining.md#one-command-for-a-whole-chain)). [#210](https://github.com/chisel-rs/chisel-rs/pull/210) [#213](https://github.com/chisel-rs/chisel-rs/pull/213) [#217](https://github.com/chisel-rs/chisel-rs/pull/217) [#225](https://github.com/chisel-rs/chisel-rs/pull/225) [#228](https://github.com/chisel-rs/chisel-rs/pull/228)

### Security

- **Threat model and reviews:** the v0.3 threat model, and reviews of identities and policy enforcement, crypto and TLS configuration, resource-exhaustion limits, and secrets in logs and `Debug` output ([threat model](docs/security/threat-model.md)). [#261](https://github.com/chisel-rs/chisel-rs/pull/261) [#263](https://github.com/chisel-rs/chisel-rs/pull/263) [#272](https://github.com/chisel-rs/chisel-rs/pull/272) [#279](https://github.com/chisel-rs/chisel-rs/pull/279) [#281](https://github.com/chisel-rs/chisel-rs/pull/281)
- **Failed logins are throttled** (an address or a username waits longer after each failure) and unauthenticated connections are capped per address, in extended mode. [#286](https://github.com/chisel-rs/chisel-rs/pull/286)
- **Warnings** for an open server, an unpinned client and secrets in argv; key, identities and authfile **permissions** are checked; the Rust client refuses credentials in the server URL, as Go does. [#280](https://github.com/chisel-rs/chisel-rs/pull/280) [#282](https://github.com/chisel-rs/chisel-rs/pull/282) [#304](https://github.com/chisel-rs/chisel-rs/pull/304)
- An audit of every `unsafe` (forbidden or listed, with a drift check), fuzz targets for the new wire formats and the policy grammar, a nightly ASan replay and Miri over the parsers, `cargo deny`, `govulncheck` and gitleaks in CI, and a `SECURITY.md` with the advisory and patch flow. [#260](https://github.com/chisel-rs/chisel-rs/pull/260) [#262](https://github.com/chisel-rs/chisel-rs/pull/262) [#267](https://github.com/chisel-rs/chisel-rs/pull/267) [#276](https://github.com/chisel-rs/chisel-rs/pull/276) [#278](https://github.com/chisel-rs/chisel-rs/pull/278) [#283](https://github.com/chisel-rs/chisel-rs/pull/283) [#284](https://github.com/chisel-rs/chisel-rs/pull/284)
- `serde_json` is 1.0.157, which fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (`RawValue` and the recursion limit); `cargo deny` fails on the older versions. [#327](https://github.com/chisel-rs/chisel-rs/pull/327)

### Go parity and fixes

- `--backend` answers a hang-up in the middle of a response head with a 502, as Go does. [#216](https://github.com/chisel-rs/chisel-rs/pull/216)
- `Server::close` and `shutdown` keep live sessions, as Go's do, and a session that outlives them logs its Close line; closing or dropping a client ends its SSH session on the server. [#234](https://github.com/chisel-rs/chisel-rs/pull/234) [#309](https://github.com/chisel-rs/chisel-rs/pull/309) [#314](https://github.com/chisel-rs/chisel-rs/pull/314)
- Log timestamps use `jiff` instead of `chrono`; the VPN grant log line names the client's addresses, and a closing packet channel logs its counts. [#253](https://github.com/chisel-rs/chisel-rs/pull/253) [#257](https://github.com/chisel-rs/chisel-rs/pull/257) [#270](https://github.com/chisel-rs/chisel-rs/pull/270)

### Library and packaging

- The `chisel_rs` re-export lists and the rule that only that API is visible are pinned by tests; test keys moved to an unpublished dev-only crate; `chisel-rs-server` is published before `chisel-rs-client`; `cargo semver-checks` runs on the library API. [#206](https://github.com/chisel-rs/chisel-rs/pull/206) [#209](https://github.com/chisel-rs/chisel-rs/pull/209) [#214](https://github.com/chisel-rs/chisel-rs/pull/214) [#224](https://github.com/chisel-rs/chisel-rs/pull/224) [#232](https://github.com/chisel-rs/chisel-rs/pull/232) [#250](https://github.com/chisel-rs/chisel-rs/pull/250)
- **Release archives carry an SBOM, build provenance attestations and signed checksums** ([README](README.md#install), [publishing](docs/publishing.md)). [#312](https://github.com/chisel-rs/chisel-rs/pull/312)

### Releases, CI and testing

- `main` takes only release merges; work lands on `dev`, through GitHub's merge queue. Every path-filtered workflow ends in an always-running gate job, and Actions are pinned by SHA and checked by zizmor. [#208](https://github.com/chisel-rs/chisel-rs/pull/208) [#211](https://github.com/chisel-rs/chisel-rs/pull/211) [#277](https://github.com/chisel-rs/chisel-rs/pull/277) [#291](https://github.com/chisel-rs/chisel-rs/pull/291)
- A container end-to-end suite covers proxies, chains, dynamic mappings through the control socket, the VPN and the reverse VPN across isolated networks; the Windows lane runs the conformance tests. [#259](https://github.com/chisel-rs/chisel-rs/pull/259) [#289](https://github.com/chisel-rs/chisel-rs/pull/289) [#293](https://github.com/chisel-rs/chisel-rs/pull/293) [#301](https://github.com/chisel-rs/chisel-rs/pull/301) [#325](https://github.com/chisel-rs/chisel-rs/pull/325)
- Every extension test has a `docs/behaviour.md` row, and `behaviour-check` fails one without; it also fails rows with the same text. A raw SSH peer in the conformance harness checks the server's authentication-failure method lists. The README and behaviour checks are listed in AGENTS.md as part of the checks before every push. [#308](https://github.com/chisel-rs/chisel-rs/pull/308) [#313](https://github.com/chisel-rs/chisel-rs/pull/313) [#316](https://github.com/chisel-rs/chisel-rs/pull/316) [#317](https://github.com/chisel-rs/chisel-rs/pull/317)
- Every local build path, the Makefile, the conformance matrix and the benchmark smoke test, honours `CARGO_TARGET_DIR`, so build output can live outside the repository. [#328](https://github.com/chisel-rs/chisel-rs/pull/328)
- Flaky tests fixed or hardened (free ports, Windows timing, TLS certificates made at run time, scratch directories removed), and design, architecture and decision records written and indexed. [#207](https://github.com/chisel-rs/chisel-rs/pull/207) [#222](https://github.com/chisel-rs/chisel-rs/pull/222) [#245](https://github.com/chisel-rs/chisel-rs/pull/245) [#255](https://github.com/chisel-rs/chisel-rs/pull/255) [#256](https://github.com/chisel-rs/chisel-rs/pull/256) [#290](https://github.com/chisel-rs/chisel-rs/pull/290) [#295](https://github.com/chisel-rs/chisel-rs/pull/295) [#296](https://github.com/chisel-rs/chisel-rs/pull/296) [#297](https://github.com/chisel-rs/chisel-rs/pull/297) [#298](https://github.com/chisel-rs/chisel-rs/pull/298) [#299](https://github.com/chisel-rs/chisel-rs/pull/299) [#300](https://github.com/chisel-rs/chisel-rs/pull/300) [#302](https://github.com/chisel-rs/chisel-rs/pull/302) [#303](https://github.com/chisel-rs/chisel-rs/pull/303) [#305](https://github.com/chisel-rs/chisel-rs/pull/305)

### Known limits

- The TUN helper and the TUN device are Linux only; macOS (`utun`) and Windows (`wintun`) adapters are not built yet, and the CLI attaches only to a descriptor it is given (`--vpn-tun-fd`), not to a device by name (embedders can use `chisel_rs::client::vpn::tun`).
- The Windows control pipe is proven by the Windows CI lane only; it has had no manual test.
- Extensions need `--extended` on both sides; against Go chisel only plain chisel is available.
- The conformance expectations list per combination what passes; `go-rust` and `rust-rust` still differ from Go where `docs/behaviour.md` says so.

## [0.2.0] - 2026-12-05

chisel-rs becomes embeddable, keeps its performance lead, and closes more gaps with Go chisel. The wire protocol and the `chisel` command line are unchanged: a v0.2 binary is a drop-in replacement for v0.1, and still interoperates with Go chisel in both directions.

### Embedding API

- **`chisel-rs` is now a library as well as the `chisel` binary** ([decision 0004](docs/decisions/0004-embedding-api.md)). `chisel_rs::server` and `chisel_rs::client` mirror Go's `server` and `client` packages: `Server::new`, `start`, `run`, `wait`, `shutdown`, `close`, `fingerprint`, `add_user`, `delete_user`, `reset_users`; `Client::new`, `start`, `ready`, `wait`, `close`. They run on your tokio runtime and return typed errors.
- **Per-handle logging** (decision 0004, addendum A): each handle has its own `verbose`, and `Config.log` takes a `LogSink` that receives that handle's lines only (`chisel_rs::log`). Without one, a handle writes Go's lines to stderr as before.
- **Features** `server`, `client` and `cli`, all on by default; an embedder can take one side without clap. Crate docs with a Go-to-Rust table and a doctest, and `examples/embed.rs`, which CI runs.
- **Stability:** the `chisel_rs` library API follows semver from 0.2: within 0.2.x, changes are additive. The internal crates (`chisel-rs-core`, `-tunnel`, `-client`, `-server`) still have no stable API; `chisel-rs` pins them to exact versions.
- The `chisel` binary is now built on this API, so the conformance suite tests the library too.

### Go parity

- With `-v`, the server logs every HTTP request like Go's request log.
- An unreachable `--backend`, or one that hangs up before it answers, is answered `502 Bad Gateway` and logged as `http: proxy error: …`, as Go does.
- The server advertises only password authentication, as Go's does.
- The config timeout starts after authentication, as in Go.
- The client answers the server's keepalive ping.
- The client gives up dialling a reverse remote's target after `CHISEL_DIAL_TIMEOUT`, as Go's client does.
- Local listening proxies report `Stream error` and close counts like Go.
- A flag value that starts with a dash is never rewritten.
- The `config` handshake JSON is byte-for-byte Go's.
- Wildcard listeners (`0.0.0.0`, an empty host, or `::`) are dual-stack for TCP and UDP, as Go's are: they accept IPv6 and IPv4 clients, and a UDP reply goes back in the client's own family. A port already held by an IPv4-only listener counts as taken on macOS and Windows too.
- On Windows, UDP remotes and SOCKS UDP survive the ICMP-unreachable errors Windows reports on a later receive, and SOCKS UDP drops an oversize datagram that Windows refuses to send, as Go does on each.
- A bracketed host in a remote must be an IPv6 address, as in Go 1.27: `[1.2.3.4]` and `[abc]` are refused with Go's `Invalid host`. Found by fuzzing.
- Users-file patterns follow Go 1.27's regexp: `\p` classes and `(?i)` case folding use Go's own Unicode 17 tables (generated from Go's toolchain by `scripts/go-unicode-tables`), syntax Go rejects (stacked repeats, unknown `\p` names, unknown flags) is rejected, and surrogate code points are accepted as classes that never match.
- The client's connection errors read like Go's: `read tcp <local>-><server>: read: …` or `write tcp …: write: …`.
- A client without `R:socks` refuses a server-opened SOCKS channel with Go's `SOCKS5 is not enabled`.
- A stdio remote no longer logs a `Listening` line, which Go does not print.
- An authfile change made right after the server starts is reloaded: the watcher takes its baseline before `Listening`.
- On Windows, OS errors are worded as Go words them: `connectex:`, `wsarecv:` and `wsasend:`, with the system's text asked for in US English whatever the display language, so error lines match Go's on any Windows.

### Performance

- The server reads the HTTP request head without a system call per byte, which closed most of the connect-time gap for Go clients against a Rust server; the server refuses a client's opening `none` authentication attempt at once, as Go's does, where it had waited about 11 ms, so a Go client's tunnel comes up as fast against a Rust server as against a Go one (`tunnel_ready_ms` 0.99 to 1.03 times Go-Go); the SSH key exchange is signed with a key pair prepared once; stdio remotes copy in larger chunks.
- Repeated Bench runs on GitHub-hosted runners, on this release's code ([docs/perf.md](docs/perf.md)): with a chisel-rs client (rust-go and rust-rust), every metric is ahead of Go-Go: 1.6 to 2.2 times the TCP throughput, up to 1.5 times over stdio, about 0.4 times the connect time, and less CPU on both sides. A Go client against the Rust server is at throughput parity (0.94 to 1.09) and uses less server CPU (0.79 to 0.86 times).

### Releases and testing

- Releases publish all six crates to crates.io from the release tag, and every push to `main` dry-runs the packaging against this tree's code only. `chisel-rs-russh` is 0.65.5, adding four russh patches (`vendor/russh/CHISEL_PATCHES.md`), one of which removes the last millisecond of the Go client's connect wait.
- The conformance suite grew from 258 to 296 tests, all passing in all four client-server combinations, with a slow lane for the 30 s and 35 s defaults. CI runs every test twice to catch flaky ones, and conformance runs no longer collide over ports.
- The conformance suite also runs on macOS and Windows ([docs/conformance-platforms.md](docs/conformance-platforms.md)), nightly and on every push to `main`, each platform with its own ratchet: it expects the Linux list minus a short list of exclusions, each with its reason. The Linux run still gates every pull request.
- cargo-fuzz targets cover the parsers that take untrusted input (remotes, the config JSON, UDP frames, the HTTP request head, the users file and Go-regex translation) ([docs/fuzzing.md](docs/fuzzing.md)). Pull requests replay the seeds and saved findings; random fuzzing runs weekly and on demand.
- Multi-hop chaining is tested in all four combinations and documented in [docs/chaining.md](docs/chaining.md).
- Design records for v0.3's opt-in extensions are proposed (decisions 0005 to 0011: extension mode, client keys, VPN mode, a QUIC data path, MASQUE, a GUI, dynamic port mappings). None is implemented in 0.2.

### Known limits

- **go-rust**: a Go client against a Rust server is at parity with Go-Go, not ahead of it: throughput 0.94 to 1.09 times, tunnel ready 0.99 to 1.03 times; it uses less server CPU. A failed password login still waits 10 ms before it is refused, which Go's server does not; a successful login never waits.
- **Windows and macOS conformance**: a few tests are excluded on those platforms ([docs/conformance-platforms.md](docs/conformance-platforms.md)), because the platform itself differs, for Go and Rust alike: on Windows, POSIX signals cannot be sent to another process, there are no POSIX file modes, an authfile cannot be renamed over while open, and a SOCKS control connection closes with a reset; macOS has no `127.0.0.2`. A Go client on either ignores `SSL_CERT_FILE`, which the Rust client honours. On Windows a Go client also words its bind errors differently; the Rust client matches the tests there.
- The other limits of 0.1.0 still apply (TLS policy and other behaviours that are not observable, the version string of an unstamped build, the SIGUSR2 stats).

## [0.1.0] - 2026-12-02

First release of the Rust port: a `chisel` binary that is wire-compatible with [jpillora/chisel](https://github.com/jpillora/chisel) (protocol `chisel-v3`). A Rust client talks to a Go server and a Go client talks to a Rust server.

### What it delivers

- **Client and server** with the Go original's subcommands and flags: forward and reverse remotes (`R:`), TCP and UDP, SOCKS5 (forward and reverse), stdio remotes, TLS (certificate files, mutual TLS with `--tls-ca`, and `--tls-domain` via ACME), `--authfile` with live reload and per-remote ACLs, `--backend` reverse proxy, keepalive and reconnect backoff, `--proxy` (HTTP CONNECT and SOCKS), `--header`, `--hostname`, `--sni`, `--pid`, fingerprints and key files, graceful shutdown on signals.
- **Conformance parity**: one black-box suite run against the Go and Rust binaries passes 258/258 in all four client-server combinations (Go-Go, Rust-Go, Go-Rust, Rust-Rust), and `docs/behaviour.md` lists 113 observable behaviours with none uncovered. The README's Status section is generated from the expectations files and checked in CI.
- **crates.io**: `cargo install chisel-rs` installs the `chisel` binary. It pulls in the internal library crates `chisel-rs-core`, `-tunnel`, `-client` and `-server`, which have no stable API, and `chisel-rs-russh`, the patched russh fork (`vendor/russh/CHISEL_PATCHES.md`). See [docs/publishing.md](docs/publishing.md).
- **Platforms**: release archives for Linux x86_64 and aarch64 (glibc and static musl), macOS x86_64 and aarch64, and Windows x86_64, each with a `SHA256SUMS` file (`.github/workflows/release.yml`). The workspace is built and tested on Linux, macOS and Windows in CI.
- **Performance** (one Bench run on a GitHub-hosted runner, indicative only; [docs/perf.md](docs/perf.md)). Rust-Rust against Go-Go, median: 1.8 to 2.1 times the throughput (1 to 100 MB), 0.54 times the connect time, 0.73 times the server CPU, 0.33 times the client CPU, and less memory; latency is level. A Go client against the Rust server matches Go-Go's throughput (0.96 to 0.99) and client CPU.

### Known limits

- **go-rust connect time**: a Go client connects to the Rust server about 0.5 ms (10%) slower than to a Go server; throughput and CPU are at parity. Tracked in bead crs-li4.
- **Windows and macOS conformance**: the conformance suite itself only runs on Linux; those platforms are covered by the Rust unit and integration tests (crs-82p). On Windows there are no SIGUSR2 or SIGHUP equivalents, and a few error messages carry the platform's own wording.
- **Not observable, so not compared** (`docs/behaviour.md`, rows marked `n/a`): the TLS version and cipher policy (rustls defaults, not Go's; [decision 0003](docs/decisions/0003-tls-policy-and-wire-form-not-observable.md)); constant-time password comparison; `CHISEL_SSH_TIMEOUT`, which Go sets but never applies; the `pprof` build tag.
- **Version string**: an unstamped build from a git checkout reports `0.0.0-src`, as an unstamped Go build does. `cargo install chisel-rs` reports the crate version, as `go install pkg@version` reports the module version; release archives are stamped with the tag.
- **SIGUSR2 stats** keep Go's wording, but report the Rust process's live tasks and resident memory in place of goroutines and heap.
