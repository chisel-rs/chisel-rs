# Container e2e: chisel across isolated networks

Every conformance and e2e test runs on one host's loopback. `e2e/` proves what loopback cannot:
that traffic really crosses network boundaries the client cannot cross by itself. Docker Compose
brings up four isolated bridge networks with a chisel hop between each, and the tests drive the
binaries in the containers from outside. Like `conformance/`, it is a black box: its Go module
imports no chisel package.

## Topology

```text
 edge            transit-a            transit-b            internal
┌────────┐      ┌───────────┐        ┌───────────┐        ┌──────────┐
│ client │─ ─ ─ │  target-a │        │  target-b │        │ target-c │
└───┬────┘      └─────┬─────┘        └─────┬─────┘        └────┬─────┘
    │                 │                    │                   │
    └──── hop1 ───────┘                    │                   │
                      └───── hop2 ─────────┘                   │
                      └───── hop2-go ──────┘                   │
                                           └────── hop3 ───────┘
```

- `client` is on `edge` only. Each hop is on two neighbouring networks (`hop1`: edge and
  transit-a; `hop2` and its Go twin `hop2-go`: transit-a and transit-b; `hop3`: transit-b and
  internal). A target is on one network each: `target-a` (transit-a), `target-b` (transit-b),
  `target-c` (internal).
- `gw` is the VPN gateway, on `edge` and `internal`: a client on the edge reaches `target-c`
  only through a server the VPN tests start on it with their own policy (port 8081). The
  chain test starts the same server on `hop3`.
- The hops are chisel-rs servers with `--extended`, `--reverse` and `--socks5`. `hop2-go` is the
  Go reference server on the plain protocol, for the mixed chains.
- The extension domain is random for each run and passed in
  as `E2E_DOMAIN`; nothing writes one down.
- Every container runs the same image: the Rust and Go binaries and `probe`, a static binary
  that is the targets (a TCP and UDP echo server that names itself in its replies, and an HTTP
  server) and the checks. A check names the target it expects, so a reply from the wrong one fails.

## What it tests

| Test | What it proves |
|---|---|
| `TestNegativeControlTheClientCannotReachATarget` | The client reaches no target directly, by name or by address, while each hop reaches its own neighbour (so the probe works). |
| `TestNegativeControlTheClientSeesOnlyTheFirstHop` | The client reaches `hop1`, and no other hop. |
| `TestForwardThroughOneHop` | A forward remote, TCP and UDP, reaches `target-a` through `hop1`. |
| `TestReverseRemoteThroughOneHop` | An `R:` remote on `hop1` reaches a service in the client, from `hop1` and from `target-a` on another network. |
| `TestSocksThroughOneHop` | SOCKS5 TCP and UDP (`udpsocks`) exit at `hop1`, which resolves the target's name. |
| `TestChainAcrossTwoHops`, `TestChainAcrossThreeHops` | `--chain` (decision 0012) carries TCP and UDP remotes across two and three hops to `target-b` and `target-c`. |
| `TestChainThroughAGoHop` | A Go server in the middle of a `--chain`, on the plain protocol. |
| `TestPlainChainThroughAGoHop` | Go clients chained by SOCKS through `hop1` to the Go hop ([chaining.md](chaining.md), pattern 2). |

The VPN scenarios (`e2e/vpn_test.go`, [decision 0007](decisions/0007-vpn-mode.md)) run a
userspace VPN client (`--vpn-socks` and `--vpn-http`) with a key identity against a server with
`--vpn`. Every test asserts the refusals as well as the successes, and names which refusal: a
SOCKS5 reply of 2 or an HTTP 403 is the server's policy, 5 or 502 is an allowed destination that
does not answer, and 3 is a host outside the granted routes.

| Test | What it proves |
|---|---|
| `TestVpnReachesTheInternalNetworkOverTCPUDPAndHTTP` | TCP, UDP and HTTP (through SOCKS5, and CONNECT) reach `target-c`; a closed port is refused by the target, a host outside the routes is unreachable, and the client has no direct way to `target-c`. |
| `TestVpnAllowLimitsPortsAndProtocol` | `allow` entries with ports and protocol (crs-0q7l): the listed port and protocol work, the same port on the other protocol and the other ports are refused by the policy. |
| `TestVpnAllowRefusesUDPWhenOnlyTCPIsAllowed` | A datagram to a port allowed only over TCP gets no answer. |
| `TestVpnInternalAddressRuleHoldsAcrossContainers` | `0.0.0.0/0` reaches `target-c` but not the gateway's loopback or `169.254.169.254`, over SOCKS5 and HTTP. |
| `TestVpnAnExplicitLoopbackAllowOpensTheServersLoopback` | Naming `127.0.0.1/32:7000/tcp` opens that one port of the loopback, and nothing else of it. |
| `TestVpnThroughAChainOfHops` | The VPN of a `--chain`'s last hop, `hop3`, two hops from the client, under that hop's policy. |

The dynamic-mapping scenarios (`e2e/mappings_test.go`, [decision 0011](decisions/0011-dynamic-mappings.md))
run a client with `--control` and no static remote against a server on `gw` whose identities file
gives its key a `mappings` policy, and add and remove mappings with `chisel mapping` while it
runs. Refusals are asserted by code, as the CLI prints them.

| Test | What it proves |
|---|---|
| `TestMappingsForwardTCPAndUDPToAnInternalTarget` | Forward mappings (TCP, and UDP with `/udp`) added at run time reach `target-c`; `list` shows them active; `remove` closes one and leaves the other. |
| `TestMappingsReverseReachesTheClientFromTheInternalNetwork` | Reverse mappings, TCP and UDP, bind on the gateway's internal address and reach the edge client's service from `target-c`; `remove` closes the bind. |
| `TestMappingsPolicyRefusals` | A destination, port or bind outside the policy is `denied`; an id in use is `duplicate`, an unknown one `not found`, one past `max` is `limit`; none opens anything, and `--replace` changes a mapping in place. |
| `TestMappingsThroughAChainOfHops` | The same, to the last hop of a `--chain` two hops away, under that server's policy. |

The reverse-VPN scenarios (`e2e/reverse_vpn_test.go`, [decision 0013](decisions/0013-reverse-vpn.md))
turn the VPN round: `lab`, a client on `hop1` (which is on `transit-a`), offers `target-a`'s
address to a server on `gw`, which has no way to `transit-a`. The server serves the offer proxies
on its loopback and lets them (`@local`) reach that address. No new container is needed: the
offering clients run in `hop1` and `client`, beside what is already there.

| Test | What it proves |
|---|---|
| `TestReverseVpnServerSideAppReachesTheClientsNetwork` | An app on `gw` reaches `target-a` through the SOCKS5 and HTTP offer proxies, which neither it nor the server can reach directly. `target-c`, on `gw`'s own network, is not in the offer: SOCKS5 reply 3 and HTTP 502, at once, never egressed. A port the client does not offer is refused (reply 2). Once the offering client is gone its offer is host unreachable (reply 4). |
| `TestReverseVpnHubRoutesBetweenClientsUnderAReachRule` | A VPN client (`bob`, on the edge) reaches `target-a` through the server under a `reach` rule that names `lab`, port 7000 over TCP; the server logs the flow `via lab`. The same address's other port and UDP are refused by the policy (reply 2 and no reply) though `bob`'s `allow` covers the address: the offer wins, and nothing is sent through the server's network. A destination outside the routes is unreachable (reply 3). |
| `TestReverseVpnOverlapIsReportedToTheCLI` | A second client offering an address `lab` owns is refused `overlap`, its CLI says `server refused offer ...`, and `lab`'s offer keeps working. |

The packet-channel scenarios (`e2e/vpn_tun_test.go`, decision 0007 §4, crs-33o6) give the
`client` container a TUN device (`probe with-tun tun0 -- chisel-rs client ... --vpn-tun-fd 3`;
the container has `NET_ADMIN` and `/dev/net/tun`, the image has `iproute2`, and `gw` has
`net.ipv4.ping_group_range` open for the server's ICMP sockets). The test applies the address the
server granted and a `/32` route, and `probe ping` sends echo requests. A refusal is told from
silence by the server's closing line, `packet channel closed (sent N, received N, dropped N)`:
a policy drop is counted as dropped and never sent. `make e2e` builds the client with the `vpn`
cargo feature for this.

| Test | What it proves |
|---|---|
| `TestVpnTunPingReachesAnAllowedAddressInAnotherNetwork` | No ping reaches `target-c` before the TUN is routed; through it, an allowed address answers, and the server counts the echoes sent and answered. |
| `TestVpnTunPingOutsideTheAllowIsDropped` | An address that does answer (the gateway's own, on `target-c`'s network, checked from `hop3`) gets no answer outside the identity's `allow`: nothing is sent, the echoes are dropped. |
| `TestVpnTunPingIntoAnOfferedPrefixIsRefused` | A ping into `target-a`'s address, offered by `lab` and covered by the client's `allow`, is refused (crs-ibks): none sent through the server's own network. |

## The emulated WAN

Every link above is a fast local bridge. The WAN part of the topology (crs-sh8q) is a second
set of networks that behaves like the Internet: two LANs behind NAT routers, on a shared WAN
with a public host.

```text
 lan-a                        wan                         lan-b
┌────────┐   ┌───────┐   ┌─────────────┐   ┌───────┐   ┌────────┐
│ peer-a │───│ nat-a │───│     pub     │───│ nat-b │───│ peer-b │
└────────┘   └───────┘   └─────────────┘   └───────┘   └────────┘
10.77.1.0/24             10.77.0.0/24                  10.77.2.0/24
```

- The three networks are `internal` (no Docker NAT, no way out) and have fixed addresses
  (`nat-a` 10.77.1.2 and 10.77.0.2, `nat-b` 10.77.2.2 and 10.77.0.3, `pub` 10.77.0.10, the peers
  .10 of their LAN), so a peer reaches `pub` only through its router.
- A router has `NET_ADMIN` and forwards. Its NAT type and the shape of its access link are set
  by the test, and undone when it ends: nothing is on by default.
- Package `e2e/wan` is the shared part. It holds the named **link profiles** and builds the
  `tc` and `iptables` commands; it runs nothing and imports no chisel package, so benches reuse
  it as the tests do.

| Profile | One-way delay (jitter) | Loss | Rate down / up |
|---|---|---|---|
| `lan` | 1 ms | 0 | 1 Gbit / 1 Gbit |
| `home-broadband` | 10 ms (2) | 0.1% | 100 / 20 Mbit |
| `4g` | 30 ms (10) | 0.5%, reorder 0.5% | 30 / 10 Mbit |
| `congested-4g` | 60 ms (40) | 3%, reorder 2%, duplicate 0.1% | 3 / 1 Mbit |
| `cross-continent` | 75 ms (5) | 0.2% | 100 / 100 Mbit |
| `satellite` | 300 ms (20) | 1% | 25 / 3 Mbit |

A profile is applied to the router's two ends of the access link: `netem` as the root qdisc
(delay, jitter, loss, reordering, duplication), and a `tbf` rate limit under it. What goes
towards the WAN is shaped at the profile's up rate, what goes towards the LAN at its down rate,
so the round trip crosses the delay twice and a datagram with its echo loses about twice the
profile's loss. `netem` shapes UDP and QUIC as it shapes TCP.

Reordering is `netem`'s own: that share of packets is sent at once, ahead of those still waiting
out the delay. It takes no correlation, because `netem`'s correlated random number is bunched
around the middle of its range: with a 50% correlation, 2% or 5% of reordering never happens
(crs-ckaw). Jitter reorders packets by itself as well, on top of the profile's share.

NAT is `iptables` on the router, for the one host behind it:

| Type | Mapping | Who can send in | How |
|---|---|---|---|
| `full-cone` | one external port per source port | anyone | `SNAT` plus a `DNAT` of everything arriving on the WAN to the peer; the peer keeps one source port (as a hole-punching client does) because netfilter has no real full-cone |
| `port-restricted` | one external port per source port | only the address and port the host sent to | plain `SNAT`: conntrack keeps the source port when it can |
| `symmetric` | a new random external port per destination | only that destination | `MASQUERADE --random` |

Switching type flushes the nat table and conntrack, because a flow keeps its mapping after the
rule is gone.

| Test | What it proves |
|---|---|
| `TestWanTheAccessLinkSuffersTheProfileRoundTrip` | An unshaped link answers in a few ms; with `lan`, `home-broadband`, `cross-continent` and `satellite` (without their loss) the median round trip of a datagram train is the profile's RTT within its jitter and a margin. |
| `TestWanLossShowsUpAsInTheProfile` | An unshaped link loses nothing; with 5% loss each way, about 9.75% of 1000 echoed datagrams are lost. |
| `TestWanTheRateLimitCapsThroughput` | TCP goodput through an 8 Mbit/s `tbf` is between 5 and 8.8 Mbit/s. |
| `TestWanNatTypesDecideWhoCanReachAHostBehindThem` | Behind a full-cone NAT a datagram from another port of the server and from another address (`peer-b`, behind `nat-b`) reaches the host; behind a port-restricted or symmetric NAT it does not, while a packet from the exact address the host sent to always does. A symmetric NAT gives the same source port two different mappings for two destinations; the others give one. |
| `TestWanMobileProfilesHaveTheirRoundTripAndLoss` | With the whole of `4g` or `congested-4g` on the link, the median round trip of 4000 datagrams is the profile's RTT within its jitter and a margin, and the share lost is 0.5 to 1.6 times what two crossings give (1.0% and 5.9%). |
| `TestWanMobileProfilesCapBothDirections` | TCP goodput up (peer to `pub`) and down (`pub` to peer, through a full-cone NAT) is between 60% and 105% of the profile's rate. Delay only: TCP under loss or reordering would be limited by them, not by the rate. |
| `TestWanReorderingAndDuplicationOnTheirOwn` | With delay plus reordering and duplication only (each alone at 5%, and each mobile profile's figures), no datagram of 10000 is lost, the share whose answer overtakes an earlier one's is 0.5 to 1.6 times what two crossings give, and the share of extra copies 0.3 to 2 times. A profile with no duplication gets none. |

The tolerances are several standard deviations of the binomial counts, so a run does not fail by
chance, and still far from zero or double: an effect that is off or applied twice fails.

Not covered yet, and filed as follow-ons of crs-sh8q: replay of recorded cellular traces, a
browser container, and the latency bench lane.

The negative control is also checked itself: `make e2e-flat` runs it with `compose.flat.yaml`,
which puts every container on one network, and requires it to fail.

## Running it

Docker with Compose is the only requirement.

```sh
make e2e         # builds the binaries and the probe, then runs the scenarios
make e2e-flat    # the negative control must fail on a flattened topology
```

- The containers are built on `ubuntu:24.04`, the release of CI's runner. The Rust binary links
  the host's glibc, so a host with a newer one needs a newer base: `E2E_BASE_IMAGE=ubuntu:26.04
  make e2e`.
- `E2E_KEEP=1` leaves the containers up afterwards, and `E2E_LOGS=<dir>` says where the containers'
  logs go when a test fails (default `e2e/logs/`).
- The tests skip without `E2E=1`, which the make targets set, so `go test ./...` in `e2e/` is safe
  anywhere.

## CI

the `e2e-changes`, `topology` and `e2e-gate` jobs of `.github/workflows/conformance.yml` run on pull requests that touch the binaries or the suite, on pushes
to `main` and `dev`, nightly and by hand. Like the other path-filtered parts it always starts,
and its `E2E gate` job always reports, so the gate can become a required check. The containers'
logs are uploaded as `e2e-container-logs` when the run fails.

## Adding scenarios

A test calls `process(t, "client", name, command)` to start a program in a container (killed and
logged when the test ends), and `must(t, container, argv...)` to run a check. New targets and
networks go in `e2e/compose.yaml`. The VPN and dynamic-mapping scenarios (crs-9hr6.2) build on
this harness.
