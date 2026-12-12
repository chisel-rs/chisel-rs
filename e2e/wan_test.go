package e2e

// The emulated WAN (crs-sh8q, docs/e2e-containers.md "The emulated WAN"): two LANs behind NAT
// routers on a shared WAN, with tc netem and a rate limit on the access links and iptables NAT
// on the routers. The profiles and the commands come from package wan, which the benches share.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chisel-rs/chisel-rs/e2e/wan"
)

// The addresses of the WAN topology (compose.yaml). nat-a and nat-b are the routers of lan-a and
// lan-b; peer-a and peer-b sit behind them, pub is on the WAN itself.
const (
	pubIP    = "10.77.0.10"
	natAWan  = "10.77.0.2"
	natALan  = "10.77.1.2"
	peerAIP  = "10.77.1.10"
	natBWan  = "10.77.0.3"
	natBLan  = "10.77.2.2"
	peerBIP  = "10.77.2.10"
	holePort = 40000 // the fixed source port a hole-punching client keeps
)

// ifaceOf is the name of the interface of svc that has address ip.
func ifaceOf(t *testing.T, svc, ip string) string {
	t.Helper()
	for _, line := range strings.Split(must(t, svc, "ip", "-o", "-4", "addr"), "\n") {
		f := strings.Fields(line)
		if len(f) > 3 && strings.HasPrefix(f[3], ip+"/") {
			return f[1]
		}
	}
	t.Fatalf("%s has no interface with address %s", svc, ip)
	return ""
}

// mustAll runs each command in svc.
func mustAll(t *testing.T, svc string, cmds [][]string) {
	t.Helper()
	for _, c := range cmds {
		must(t, svc, c...)
	}
}

// shapeAccess puts profile p on the access link of a router: what crosses it towards the WAN
// suffers the profile at the profile's up rate, what crosses it towards the LAN at the down rate.
// It is undone when the test ends. A zero rate (or a profile with none) leaves the rate alone.
func shapeAccess(t *testing.T, router, lanIP, wanIP string, p wan.Profile) {
	t.Helper()
	lanIf, wanIf := ifaceOf(t, router, lanIP), ifaceOf(t, router, wanIP)
	mustAll(t, router, wan.Shape(wanIf, p, p.UpKbit))
	mustAll(t, router, wan.Shape(lanIf, p, p.DownKbit))
	t.Cleanup(func() {
		run(router, wan.Unshape(wanIf)...)
		run(router, wan.Unshape(lanIf)...)
	})
}

// natOn gives router the NAT behaviour kind for the host behind it, undone when the test ends.
func natOn(t *testing.T, router, wanIP, peer string, kind wan.Nat) {
	t.Helper()
	spec := wan.NatSpec{WANIf: ifaceOf(t, router, wanIP), WANIP: wanIP, Peer: peer}
	reset := func() {
		run(router, wan.FlushNat()...)
		run(router, wan.FlushConntrack()...)
	}
	reset()
	mustAll(t, router, wan.NatRules(kind, spec))
	t.Cleanup(reset)
}

// trainResult is what `probe train` reports: the datagrams sent and answered, the answers that
// came twice, the ones that overtook an earlier datagram's, and the median round trip.
type trainResult struct {
	sent, received, duplicates, overtaking int
	median                                 time.Duration
}

// parseTrain reads the key=value line `probe train` prints.
func parseTrain(out string) trainResult {
	var r trainResult
	for _, kv := range strings.Fields(out) {
		k, v, _ := strings.Cut(kv, "=")
		n, _ := strconv.Atoi(v)
		switch k {
		case "sent":
			r.sent = n
		case "received":
			r.received = n
		case "duplicates":
			r.duplicates = n
		case "overtaking":
			r.overtaking = n
		case "median_us":
			r.median = time.Duration(n) * time.Microsecond
		}
	}
	return r
}

// train sends n UDP echoes from svc to the probe target at dst, interval apart, and returns what
// came back.
func train(t *testing.T, svc, dst string, n int, interval time.Duration) trainResult {
	t.Helper()
	out := must(t, svc, "probe", "train", "-n", strconv.Itoa(n), "-interval", interval.String(), "-wait", "3s", dst)
	r := parseTrain(out)
	if r.sent != n {
		t.Fatalf("train sent %d of %d: %s", r.sent, n, out)
	}
	return r
}

// withoutLoss is the profile with the random effects that would disturb a round-trip measure
// taken out.
func withoutLoss(p wan.Profile) wan.Profile {
	p.LossPct, p.ReorderPct, p.DuplicatePct = 0, 0, 0
	return p
}

func TestWanTheAccessLinkSuffersTheProfileRoundTrip(t *testing.T) {
	natOn(t, "nat-a", natAWan, peerAIP, wan.PortRestricted)
	dst := pubIP + ":7001"
	base := train(t, "peer-a", dst, 10, 20*time.Millisecond)
	if base.received != 10 || base.median > 5*time.Millisecond {
		t.Fatalf("an unshaped link answers every probe at once: %+v", base)
	}
	for _, name := range []string{"lan", "home-broadband", "cross-continent", "satellite"} {
		t.Run(name, func(t *testing.T) {
			p, _ := wan.ByName(name)
			p = withoutLoss(p)
			shapeAccess(t, "nat-a", natALan, natAWan, p)
			r := train(t, "peer-a", dst, 15, 100*time.Millisecond)
			slack := time.Duration(2*p.JitterMs)*time.Millisecond + 15*time.Millisecond
			if r.received < 14 || r.median < p.RTT()-slack || r.median > p.RTT()+slack {
				t.Fatalf("profile %s: median RTT %v from %d of 15, want %v ±%v", name, r.median, r.received, p.RTT(), slack)
			}
		})
	}
}

func TestWanLossShowsUpAsInTheProfile(t *testing.T) {
	natOn(t, "nat-a", natAWan, peerAIP, wan.PortRestricted)
	dst := pubIP + ":7001"
	clean := train(t, "peer-a", dst, 300, 2*time.Millisecond)
	if clean.received != 300 {
		t.Fatalf("an unshaped link loses nothing, got %d of 300", clean.received)
	}
	p := wan.Profile{Name: "lossy", DelayMs: 5, LossPct: 5}
	shapeAccess(t, "nat-a", natALan, natAWan, p)
	const n = 1000
	r := train(t, "peer-a", dst, n, 2*time.Millisecond)
	// A datagram and its echo each cross the link: expect about 1-0.95² = 9.75% lost.
	lost := 100 * float64(n-r.received) / n
	if lost < 5 || lost > 15 {
		t.Fatalf("lost %.1f%% of %d, want about 9.75%% (5%% each way)", lost, n)
	}
}

func TestWanTheRateLimitCapsThroughput(t *testing.T) {
	natOn(t, "nat-a", natAWan, peerAIP, wan.PortRestricted)
	p := wan.Profile{Name: "slow", DelayMs: 5, UpKbit: 8000, DownKbit: 8000}
	shapeAccess(t, "nat-a", natALan, natAWan, p)
	if kbit := goodput(t, "peer-a", "pub", pubIP+":7200"); kbit < 5000 || kbit > 8800 {
		t.Fatalf("goodput %d kbit/s through an 8000 kbit/s link", kbit)
	}
}

// goodput runs a TCP transfer from sender to a sink in receiver, reached at dst, and returns the
// kbit/s the sink measured.
func goodput(t *testing.T, sender, receiver, dst string) int {
	t.Helper()
	process(t, receiver, "sink", "probe sink 7200")
	must(t, sender, "probe", "blast", "-d", "4s", dst)
	// The sender is done once its socket buffers are, so the data takes a while to drain.
	log := waitLog(t, receiver, "sink", "kbit=")
	var kbit int
	fmt.Sscanf(log[strings.Index(log, "kbit="):], "kbit=%d", &kbit)
	return kbit
}

// hole runs `probe hole` in peer-a: one socket on holePort that says hello to the observers on
// pub and listens afterwards. It returns the mapped address each observer saw, once the hellos
// are answered.
func hole(t *testing.T) map[string]string {
	t.Helper()
	process(t, "pub", "observe", "probe observe -push 1s 7101 7102")
	process(t, "peer-a", "hole", fmt.Sprintf("probe hole -src %d -listen 4s %s:7101 %s:7102", holePort, pubIP, pubIP))
	log := waitLog(t, "peer-a", "hole", "READY")
	mapped := map[string]string{}
	for _, line := range strings.Split(log, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "mapped" {
			mapped[f[1]] = f[2]
		}
	}
	return mapped
}

// inbound is what the hole process received after READY, as "from payload" lines.
func inbound(t *testing.T) []string {
	t.Helper()
	time.Sleep(4 * time.Second) // -listen 4s
	var got []string
	for _, line := range strings.Split(must(t, "peer-a", "cat", "/tmp/hole.log"), "\n") {
		if rest, ok := strings.CutPrefix(line, "inbound "); ok {
			got = append(got, rest)
		}
	}
	sort.Strings(got)
	return got
}

func TestWanNatTypesDecideWhoCanReachAHostBehindThem(t *testing.T) {
	// The strangers: pub from another port, and peer-b (behind nat-b, so another address).
	cases := []struct {
		kind       wan.Nat
		sameMapped bool // one external port whatever the destination
		open       bool // strangers get in
	}{
		{wan.FullCone, true, true},
		{wan.PortRestricted, true, false},
		{wan.Symmetric, false, false},
	}
	for _, c := range cases {
		t.Run(c.kind.String(), func(t *testing.T) {
			natOn(t, "nat-a", natAWan, peerAIP, c.kind)
			natOn(t, "nat-b", natBWan, peerBIP, wan.PortRestricted)
			mapped := hole(t)
			m1, m2 := mapped[pubIP+":7101"], mapped[pubIP+":7102"]
			if m1 == "" || m2 == "" {
				t.Fatalf("both observers must report a mapping, got %v", mapped)
			}
			if (m1 == m2) != c.sameMapped {
				t.Fatalf("mappings %s and %s: same = %v, want %v", m1, m2, m1 == m2, c.sameMapped)
			}
			if !strings.HasPrefix(m1, natAWan+":") {
				t.Fatalf("the observer should see the router's WAN address %s, saw %s", natAWan, m1)
			}
			must(t, "pub", "probe", "send", "-src", "7103", m1, "stranger-port")
			must(t, "peer-b", "probe", "send", "-src", "7104", m1, "stranger-address")
			got := inbound(t)
			has := func(payload string) bool {
				for _, g := range got {
					if strings.HasSuffix(g, " "+payload) {
						return true
					}
				}
				return false
			}
			if !has("late") {
				t.Errorf("a reply from an address the host sent to must always get in: %v", got)
			}
			if has("stranger-port") != c.open || has("stranger-address") != c.open {
				t.Errorf("%s: strangers got in = (port %v, address %v), want %v: %v",
					c.kind, has("stranger-port"), has("stranger-address"), c.open, got)
			}
		})
	}
}
