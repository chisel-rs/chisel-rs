package wan

import (
	"reflect"
	"strings"
	"testing"
)

func TestTheNamedProfilesAreTheSixTheBeadPromises(t *testing.T) {
	want := []string{"lan", "home-broadband", "4g", "congested-4g", "cross-continent", "satellite"}
	var got []string
	for _, p := range Profiles() {
		got = append(got, p.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profiles = %v, want %v", got, want)
	}
}

func TestProfilesGetWorseFromLanToSatellite(t *testing.T) {
	lan, _ := ByName("lan")
	sat, _ := ByName("satellite")
	if lan.RTT() >= sat.RTT() {
		t.Fatalf("lan RTT %v should be below satellite RTT %v", lan.RTT(), sat.RTT())
	}
	if sat.RTT().Milliseconds() < 500 {
		t.Fatalf("a geostationary link has an RTT over 500ms, got %v", sat.RTT())
	}
	if _, ok := ByName("nope"); ok {
		t.Fatal("an unknown profile must not be found")
	}
}

func TestRTTIsTwiceTheOneWayDelay(t *testing.T) {
	p := Profile{Name: "x", DelayMs: 40}
	if p.RTT().Milliseconds() != 80 {
		t.Fatalf("RTT = %v, want 80ms", p.RTT())
	}
}

func TestNetemArgsCarryDelayJitterLossReorderAndDuplication(t *testing.T) {
	p := Profile{Name: "x", DelayMs: 60, JitterMs: 40, LossPct: 3, ReorderPct: 2, DuplicatePct: 0.1}
	got := strings.Join(p.NetemArgs(), " ")
	want := "delay 60ms 40ms loss 3% reorder 2% 50% duplicate 0.1%"
	if got != want {
		t.Fatalf("netem args = %q, want %q", got, want)
	}
}

func TestNetemArgsOmitWhatTheProfileDoesNotSet(t *testing.T) {
	p := Profile{Name: "x", DelayMs: 10}
	if got := strings.Join(p.NetemArgs(), " "); got != "delay 10ms" {
		t.Fatalf("netem args = %q, want %q", got, "delay 10ms")
	}
}

func TestShapeBuildsNetemThenARateLimitUnderIt(t *testing.T) {
	p := Profile{Name: "x", DelayMs: 20, LossPct: 1}
	cmds := Shape("eth1", p, 8000)
	want := [][]string{
		{"tc", "qdisc", "replace", "dev", "eth1", "root", "handle", "1:", "netem", "delay", "20ms", "loss", "1%"},
		{"tc", "qdisc", "replace", "dev", "eth1", "parent", "1:1", "handle", "10:", "tbf",
			"rate", "8000kbit", "burst", "100000b", "latency", "200ms"},
	}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatalf("shape commands =\n%v\nwant\n%v", cmds, want)
	}
}

func TestShapeWithoutARateIsNetemAlone(t *testing.T) {
	cmds := Shape("eth0", Profile{Name: "x", DelayMs: 5}, 0)
	if len(cmds) != 1 || cmds[0][len(cmds[0])-1] != "5ms" {
		t.Fatalf("shape commands = %v, want only netem", cmds)
	}
}

func TestUnshapeRemovesTheRootQdisc(t *testing.T) {
	want := []string{"tc", "qdisc", "del", "dev", "eth1", "root"}
	if got := Unshape("eth1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("unshape = %v, want %v", got, want)
	}
}

func TestTheRateOfTheAccessLinkIsTheProfilesDownAndUp(t *testing.T) {
	p, _ := ByName("home-broadband")
	if p.DownKbit <= p.UpKbit || p.UpKbit == 0 {
		t.Fatalf("a home link is asymmetric: down %d up %d", p.DownKbit, p.UpKbit)
	}
}

func TestNatKindsAreParsedByName(t *testing.T) {
	for _, name := range []string{"full-cone", "port-restricted", "symmetric"} {
		if _, err := ParseNat(name); err != nil {
			t.Errorf("ParseNat(%q): %v", name, err)
		}
	}
	if _, err := ParseNat("open"); err == nil {
		t.Error("an unknown NAT type must be an error")
	}
}

func TestSymmetricNatRandomisesThePortOfEveryFlow(t *testing.T) {
	rules := NatRules(Symmetric, NatSpec{WANIf: "eth1", WANIP: "10.77.0.2", Peer: "10.77.1.10"})
	joined := flat(rules)
	if !strings.Contains(joined, "MASQUERADE --random") {
		t.Fatalf("symmetric NAT must randomise ports, got:\n%s", joined)
	}
	if strings.Contains(joined, "DNAT") {
		t.Fatalf("symmetric NAT must not forward unsolicited packets, got:\n%s", joined)
	}
}

func TestPortRestrictedNatKeepsThePortAndOpensNothing(t *testing.T) {
	joined := flat(NatRules(PortRestricted, NatSpec{WANIf: "eth1", WANIP: "10.77.0.2", Peer: "10.77.1.10"}))
	if !strings.Contains(joined, "SNAT --to-source 10.77.0.2") {
		t.Fatalf("port-restricted NAT must map to the WAN address, got:\n%s", joined)
	}
	if strings.Contains(joined, "--random") || strings.Contains(joined, "DNAT") {
		t.Fatalf("port-restricted NAT keeps ports and opens nothing, got:\n%s", joined)
	}
}

func TestFullConeNatForwardsAnyUnsolicitedPacketToThePeer(t *testing.T) {
	joined := flat(NatRules(FullCone, NatSpec{WANIf: "eth1", WANIP: "10.77.0.2", Peer: "10.77.1.10"}))
	if !strings.Contains(joined, "DNAT --to-destination 10.77.1.10") {
		t.Fatalf("full-cone NAT must forward inbound to the peer, got:\n%s", joined)
	}
}

func TestFlushNatClearsTheNatTable(t *testing.T) {
	want := []string{"iptables", "-t", "nat", "-F"}
	if got := FlushNat(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flush = %v, want %v", got, want)
	}
}

func TestFlushConntrackForgetsTheTrackedFlows(t *testing.T) {
	want := []string{"conntrack", "-F"}
	if got := FlushConntrack(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flush = %v, want %v", got, want)
	}
}

func flat(cmds [][]string) string {
	var lines []string
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	return strings.Join(lines, "\n")
}
