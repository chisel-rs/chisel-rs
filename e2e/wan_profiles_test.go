package e2e

// The mobile link profiles on the emulated WAN, and netem's reordering and duplication on their
// own (crs-ckaw). Every percentage of a profile is for one crossing of the access link, and a
// datagram and its echo cross it twice.

import (
	"testing"
	"time"

	"github.com/chisel-rs/chisel-rs/e2e/wan"
)

var mobileProfiles = []string{"4g", "congested-4g"}

// bothWays is the percentage of round trips an effect of pct per crossing hits at least once.
func bothWays(pct float64) float64 { return 100 * (1 - (1-pct/100)*(1-pct/100)) }

// copiesBothWays is how many answers in a hundred are extra when each crossing duplicates pct.
func copiesBothWays(pct float64) float64 { return 100 * ((1+pct/100)*(1+pct/100) - 1) }

// within fails the test unless got is between low and high times want. Zero wants zero.
func within(t *testing.T, what string, got, want, low, high float64) {
	t.Helper()
	t.Logf("measured %s %.2f%%, expected %.2f%%", what, got, want)
	if got < want*low || got > want*high {
		t.Errorf("%s %.2f%%, want %.2f%% (%.2f%% to %.2f%%)", what, got, want, want*low, want*high)
	}
}

func share(part, whole int) float64 { return 100 * float64(part) / float64(whole) }

func TestWanMobileProfilesHaveTheirRoundTripAndLoss(t *testing.T) {
	natOn(t, "nat-a", natAWan, peerAIP, wan.PortRestricted)
	const n = 4000
	for _, name := range mobileProfiles {
		t.Run(name, func(t *testing.T) {
			p, _ := wan.ByName(name)
			shapeAccess(t, "nat-a", natALan, natAWan, p)
			r := train(t, "peer-a", pubIP+":7001", n, 3*time.Millisecond)
			slack := time.Duration(2*p.JitterMs)*time.Millisecond + 15*time.Millisecond
			t.Logf("measured median RTT %v, expected %v", r.median, p.RTT())
			if r.median < p.RTT()-slack || r.median > p.RTT()+slack {
				t.Errorf("median RTT %v, want %v ±%v", r.median, p.RTT(), slack)
			}
			within(t, "lost", share(n-r.received, n), bothWays(p.LossPct), 0.5, 1.6)
		})
	}
}

func TestWanMobileProfilesCapBothDirections(t *testing.T) {
	// Full cone, so that pub can open a connection to the sink behind nat-a.
	natOn(t, "nat-a", natAWan, peerAIP, wan.FullCone)
	for _, name := range mobileProfiles {
		t.Run(name, func(t *testing.T) {
			p, _ := wan.ByName(name)
			// TCP under loss or reordering is limited by them rather than by the rate limit.
			p = withoutLoss(p)
			p.JitterMs = 0
			shapeAccess(t, "nat-a", natALan, natAWan, p)
			for _, d := range []struct {
				name, sender, receiver, dst string
				kbit                        int
			}{
				{"up", "peer-a", "pub", pubIP + ":7200", p.UpKbit},
				{"down", "pub", "peer-a", natAWan + ":7200", p.DownKbit},
			} {
				got := goodput(t, d.sender, d.receiver, d.dst)
				t.Logf("measured %s goodput %d kbit/s of %d", d.name, got, d.kbit)
				if got < d.kbit*6/10 || got > d.kbit*105/100 {
					t.Errorf("%s: goodput %d kbit/s through a %d kbit/s link", d.name, got, d.kbit)
				}
			}
		})
	}
}

// Jitter reorders packets by itself, and loss takes some before they can be counted, so these
// links keep only the delay (which netem's reordering needs, to have something to jump) and the
// effect under test.
func TestWanReorderingAndDuplicationOnTheirOwn(t *testing.T) {
	natOn(t, "nat-a", natAWan, peerAIP, wan.PortRestricted)
	links := []wan.Profile{
		{Name: "reorder-only", DelayMs: 20, ReorderPct: 5},
		{Name: "duplicate-only", DelayMs: 5, DuplicatePct: 5},
	}
	for _, name := range mobileProfiles {
		p, _ := wan.ByName(name)
		links = append(links, wan.Profile{Name: name, DelayMs: p.DelayMs, ReorderPct: p.ReorderPct, DuplicatePct: p.DuplicatePct})
	}
	const n = 10000
	for _, p := range links {
		t.Run(p.Name, func(t *testing.T) {
			shapeAccess(t, "nat-a", natALan, natAWan, p)
			r := train(t, "peer-a", pubIP+":7001", n, 2*time.Millisecond)
			if r.received != n {
				t.Errorf("a link without loss answered %d of %d", r.received, n)
			}
			within(t, "overtaking", share(r.overtaking, n), bothWays(p.ReorderPct), 0.5, 1.6)
			within(t, "duplicated", share(r.duplicates, n), copiesBothWays(p.DuplicatePct), 0.3, 2)
		})
	}
}
