// Package wan is the emulated WAN of the container e2e topology (docs/e2e-containers.md): named
// link profiles, and the tc and iptables commands that turn a profile and a NAT type into
// configuration of a router container. It builds argument lists and runs nothing, so the tests
// and the benches that share the profiles also share how they are applied, and it needs no
// Docker to be tested.
package wan

import (
	"fmt"
	"strconv"
	"time"
)

// A Profile is the one-way character of an access link: what a packet suffers crossing it in
// one direction. The round trip crosses it twice, so RTT is twice DelayMs; loss, reordering and
// duplication apply to each crossing, so a round trip loses about twice LossPct.
type Profile struct {
	Name         string
	DelayMs      int     // fixed one-way delay
	JitterMs     int     // uniform jitter around the delay
	LossPct      float64 // random loss
	ReorderPct   float64 // packets sent at once, ahead of the delayed ones
	DuplicatePct float64
	DownKbit     int // rate towards the host behind the link
	UpKbit       int // rate away from it
}

// Profiles are the named links tests and benches share, from the best to the worst. The numbers
// are typical ones for each kind of link, not measurements of one.
func Profiles() []Profile {
	return []Profile{
		{Name: "lan", DelayMs: 1, DownKbit: 1_000_000, UpKbit: 1_000_000},
		{Name: "home-broadband", DelayMs: 10, JitterMs: 2, LossPct: 0.1, DownKbit: 100_000, UpKbit: 20_000},
		{Name: "4g", DelayMs: 30, JitterMs: 10, LossPct: 0.5, ReorderPct: 0.5, DownKbit: 30_000, UpKbit: 10_000},
		{Name: "congested-4g", DelayMs: 60, JitterMs: 40, LossPct: 3, ReorderPct: 2, DuplicatePct: 0.1, DownKbit: 3_000, UpKbit: 1_000},
		{Name: "cross-continent", DelayMs: 75, JitterMs: 5, LossPct: 0.2, DownKbit: 100_000, UpKbit: 100_000},
		{Name: "satellite", DelayMs: 300, JitterMs: 20, LossPct: 1, DownKbit: 25_000, UpKbit: 3_000},
	}
}

// ByName finds a profile.
func ByName(name string) (Profile, bool) {
	for _, p := range Profiles() {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// RTT is the round trip a packet and its reply suffer in an idle link, without jitter.
func (p Profile) RTT() time.Duration { return 2 * time.Duration(p.DelayMs) * time.Millisecond }

// NetemArgs are the arguments that follow `netem` for this profile. Reordering needs the delay,
// as netem does, and takes no correlation: netem's correlated random number is bunched around
// the middle of its range, so with one a few percent of reordering never happens.
func (p Profile) NetemArgs() []string {
	args := []string{"delay", fmt.Sprintf("%dms", p.DelayMs)}
	if p.JitterMs > 0 {
		args = append(args, fmt.Sprintf("%dms", p.JitterMs))
	}
	if p.LossPct > 0 {
		args = append(args, "loss", pct(p.LossPct))
	}
	if p.ReorderPct > 0 {
		args = append(args, "reorder", pct(p.ReorderPct))
	}
	if p.DuplicatePct > 0 {
		args = append(args, "duplicate", pct(p.DuplicatePct))
	}
	return args
}

func pct(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) + "%" }

// Shape returns the tc commands that make egress on dev suffer the profile and, if rateKbit is
// set, a rate limit: netem is the root qdisc and a token bucket sits under it, so a packet is
// delayed or dropped first and then waits for the rate. The bucket holds 10ms of the rate (at
// least one jumbo frame's worth) and queues up to 200ms.
func Shape(dev string, p Profile, rateKbit int) [][]string {
	netem := append([]string{"tc", "qdisc", "replace", "dev", dev, "root", "handle", "1:", "netem"}, p.NetemArgs()...)
	cmds := [][]string{netem}
	if rateKbit > 0 {
		burst := max(rateKbit*1000/8/10, 9000)
		cmds = append(cmds, []string{"tc", "qdisc", "replace", "dev", dev, "parent", "1:1", "handle", "10:", "tbf",
			"rate", fmt.Sprintf("%dkbit", rateKbit), "burst", fmt.Sprintf("%db", burst), "latency", "200ms"})
	}
	return cmds
}

// Unshape removes what Shape set up.
func Unshape(dev string) []string { return []string{"tc", "qdisc", "del", "dev", dev, "root"} }

// A Nat is one of the three NAT behaviours of RFC 4787 that decide whether hole punching works.
type Nat int

const (
	// FullCone maps a host's source port to one external port whatever it talks to, and lets
	// any outside host send to that port.
	FullCone Nat = iota
	// PortRestricted maps the same way, but lets only the address and port the host sent to
	// send back.
	PortRestricted
	// Symmetric maps each destination to its own external port, and lets only that
	// destination send back. A peer cannot learn the port another host would be sent to.
	Symmetric
)

var natNames = map[string]Nat{"full-cone": FullCone, "port-restricted": PortRestricted, "symmetric": Symmetric}

// ParseNat reads a NAT type by name.
func ParseNat(name string) (Nat, error) {
	if n, ok := natNames[name]; ok {
		return n, nil
	}
	return 0, fmt.Errorf("unknown NAT type %q (want full-cone, port-restricted or symmetric)", name)
}

func (n Nat) String() string {
	for name, v := range natNames {
		if v == n {
			return name
		}
	}
	return "unknown"
}

// NatSpec says what a router's NAT sits between: its WAN-side interface and address, and the one
// host behind it (the full-cone emulation forwards unsolicited packets to it).
type NatSpec struct {
	WANIf string
	WANIP string
	Peer  string
}

// NatRules returns the iptables commands that give a router the behaviour of kind. They only
// touch the nat table, so FlushNat undoes them. Linux keeps a flow's source port when it can,
// which is what makes a conntrack-only NAT port-restricted; --random takes that away, which
// makes it symmetric; and full-cone, which conntrack has no notion of, is emulated by sending
// everything that arrives from outside to the peer, which keeps its ports (so the peer must use
// a fixed source port, as a hole-punching client does).
func NatRules(kind Nat, s NatSpec) [][]string {
	switch kind {
	case Symmetric:
		return [][]string{{"iptables", "-t", "nat", "-A", "POSTROUTING", "-o", s.WANIf, "-j", "MASQUERADE", "--random"}}
	case FullCone:
		return [][]string{
			{"iptables", "-t", "nat", "-A", "POSTROUTING", "-o", s.WANIf, "-j", "SNAT", "--to-source", s.WANIP},
			{"iptables", "-t", "nat", "-A", "PREROUTING", "-i", s.WANIf, "-j", "DNAT", "--to-destination", s.Peer},
		}
	default:
		return [][]string{{"iptables", "-t", "nat", "-A", "POSTROUTING", "-o", s.WANIf, "-j", "SNAT", "--to-source", s.WANIP}}
	}
}

// FlushNat empties the nat table.
func FlushNat() []string { return []string{"iptables", "-t", "nat", "-F"} }

// FlushConntrack forgets every tracked flow. A NAT rule only decides the fate of a flow's first
// packet; the flow keeps its mapping after the rule is gone, so switching NAT types needs this.
func FlushConntrack() []string { return []string{"conntrack", "-F"} }
