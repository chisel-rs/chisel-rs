package ext_test

// VPN mode end to end (decision 0007): UDP, ping and the MTU, through real binaries over the
// real websocket transport. UDP goes through the client's userspace SOCKS5 proxy
// (--vpn-socks); the packet channel (ping, the packet MTU) is driven by a raw SSH peer that
// speaks the extension's wire (0007 §2), since the client binary has no packet device.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jpillora/chisel/conformance/ext"
	"github.com/jpillora/chisel/conformance/harness"
	"golang.org/x/crypto/ssh"
)

const vpnWait = 10 * time.Second

// icmpUnsupported is the server's once-only line when the platform has no unprivileged ICMP
// sockets (0007 §4, B-194).
const icmpUnsupported = "vpn: ICMP echo is unsupported on this server"

// vpnServer starts a chisel-rs server with --vpn whose identity alice (key) may reach allow.
func vpnServer(t *testing.T, key harness.ClientKey, allow ...string) *harness.Server {
	t.Helper()
	srv, _ := identityServer(t, map[string]harness.Identity{
		"alice": {Keys: []string{key.Public}, Remotes: []string{"*"}, VPN: &harness.VPNPolicy{Allow: allow}},
	}, "--extension-domain", ext.Domain, "--vpn")
	return srv
}

// vpnSocks starts a chisel-rs client of srv, as key, with a userspace VPN whose SOCKS5 proxy
// is on the returned address, once the server has granted the VPN.
func vpnSocks(t *testing.T, srv *harness.Server, key harness.ClientKey) string {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", harness.FreePort(t))
	c := harness.StartClient(t, withKey(srv, key, "--vpn-socks", addr))
	c.WaitLog(t, "VPN: routes", vpnWait)
	harness.WaitPort(t, addr, vpnWait)
	return addr
}

// udpEcho is a UDP echo server on loopback; its address.
func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	return startUDPServer(t, func(d []byte) []byte { return d })
}

// Datagrams cross the VPN whole and in order of use, whatever their size: 0007 §6 says UDP
// flows are unaffected by the packet size, so one far over the packet channel's MTU (1400)
// still round-trips, and each reply says it comes from the destination.
func TestExtVpnUDPRoundTripsDatagramsOfAnySize(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "127.0.0.0/8")
	socks := harness.SocksUDPAssociate(t, vpnSocks(t, srv, key))
	a, b := udpEcho(t), udpEcho(t)
	for _, size := range []int{1, 512, 1400, 1401, 8000} {
		for _, dst := range []*net.UDPAddr{a, b} {
			payload := bytes.Repeat([]byte{byte(size)}, size)
			from, got := socks.RoundTrip(t, dst, payload)
			if from.String() != dst.String() {
				t.Fatalf("%d bytes to %s: the reply says it is from %s", size, dst, from)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("%d bytes to %s came back as %d bytes", size, dst, len(got))
			}
		}
	}
}

// A TCP stream through the VPN is not bound by the packet MTU either: a megabyte, many times
// the 1400-byte packet channel, comes back whole.
func TestExtVpnTCPStreamIsNotBoundByThePacketMTU(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "127.0.0.0/8")
	proxy := vpnSocks(t, srv, key)
	conn, err := harness.SocksConnect(proxy, harness.StartEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	go func() { conn.Write(payload) }()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the echoed stream differs from what was sent")
	}
}

// vpnPeer is a hand-rolled VPN client: a key session with the extension agreed, its
// vpn-setup@D granted, and the packet channel open.
type vpnPeer struct {
	conn  *harness.SSHConn
	ch    ssh.Channel
	me    net.IP // the granted IPv4 address
	mtu   int    // the granted packet MTU
	frame chan []byte
	err   chan error
}

// newVPNPeer connects as alice with key to srv and sets the VPN up.
func newVPNPeer(t *testing.T, srv *harness.Server, key harness.ClientKey) *vpnPeer {
	t.Helper()
	sc := harness.DialSSHKey(t, srv.Port, "alice", key.Path)
	t.Cleanup(func() { sc.Close() })
	offer := `{"Version":"0","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{"identity":[1],"vpn":[1]}}}`
	if ok, reply := sc.TrySendConfigRaw(t, []byte(offer)); !ok || !strings.Contains(reply, `"vpn":1`) {
		t.Fatalf("the server did not agree vpn: accepted=%v reply %q", ok, reply)
	}
	r := sc.Request(t, "vpn-setup@"+ext.Domain, []byte(`{"Routes":[],"Mtu":0}`))
	if r.Err != nil || !r.OK {
		t.Fatalf("vpn-setup: ok=%v err=%v reply %q", r.OK, r.Err, r.Payload)
	}
	payload := r.Payload
	var setup struct {
		Address4 string
		Mtu      int
	}
	if err := json.Unmarshal(payload, &setup); err != nil {
		t.Fatalf("vpn-setup reply %q: %v", payload, err)
	}
	me, _, err := net.ParseCIDR(setup.Address4)
	if err != nil {
		t.Fatalf("vpn-setup granted no IPv4 address: %q", payload)
	}
	ch, err := sc.Open(t, "vpn-packets@"+ext.Domain, nil)
	if err != nil {
		t.Fatalf("opening the packet channel: %v", err)
	}
	p := &vpnPeer{conn: sc, ch: ch, me: me.To4(), mtu: setup.Mtu, frame: make(chan []byte, 16), err: make(chan error, 1)}
	go func() {
		for {
			var n [4]byte
			if _, err := io.ReadFull(ch, n[:]); err != nil {
				p.err <- err
				return
			}
			pkt := make([]byte, binary.BigEndian.Uint32(n[:]))
			if _, err := io.ReadFull(ch, pkt); err != nil {
				p.err <- err
				return
			}
			p.frame <- pkt
		}
	}()
	return p
}

// send writes pkt as one frame, whatever its length.
func (p *vpnPeer) send(t *testing.T, pkt []byte) {
	t.Helper()
	out := binary.BigEndian.AppendUint32(nil, uint32(len(pkt)))
	if _, err := p.ch.Write(append(out, pkt...)); err != nil {
		t.Fatalf("writing a frame: %v", err)
	}
}

// icmpEcho is an IPv4 ICMP echo request from src to dst, `size` bytes in all.
func icmpEcho(src, dst net.IP, id, seq uint16, size int) []byte {
	pkt := make([]byte, size)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(pkt[2:], uint16(size))
	copy(pkt[12:], src.To4())
	copy(pkt[16:], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:20]))
	msg := pkt[20:]
	msg[0] = 8
	binary.BigEndian.PutUint16(msg[4:], id)
	binary.BigEndian.PutUint16(msg[6:], seq)
	for i := 8; i < len(msg); i++ {
		msg[i] = byte(i)
	}
	binary.BigEndian.PutUint16(msg[2:], checksum(msg))
	return pkt
}

// checksum is the Internet checksum of b: 0 over data that includes a correct checksum.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// reply waits for the next packet from the server. When ICMP sockets are unavailable on the
// server, which says so once, the test is skipped with that reason.
func (p *vpnPeer) reply(t *testing.T, srv *harness.Server) []byte {
	t.Helper()
	select {
	case pkt := <-p.frame:
		return pkt
	case err := <-p.err:
		t.Fatalf("the packet channel ended: %v", err)
	case <-time.After(5 * time.Second):
		if logs := srv.Logs(); strings.Contains(logs, icmpUnsupported) {
			line := logs[strings.Index(logs, icmpUnsupported):]
			t.Skipf("no unprivileged ICMP sockets here (0007 §4): %s", strings.SplitN(line, "\n", 2)[0])
		}
		t.Fatalf("no reply to the ping:\n%s", srv.Logs())
	}
	return nil
}

// Ping through the packet channel (0007 §4, B-194): an echo request to an allowed address is
// answered from that address to the client's virtual one, with the client's identifier and
// sequence number and valid checksums.
func TestExtVpnPingIsAnsweredThroughThePacketChannel(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "127.0.0.0/8")
	p := newVPNPeer(t, srv, key)
	host := net.IPv4(127, 0, 0, 1)
	p.send(t, icmpEcho(p.me, host, 0x0bee, 7, 64))
	got := p.reply(t, srv)
	if len(got) != 64 || got[0]>>4 != 4 || got[9] != 1 {
		t.Fatalf("not a 64-byte IPv4 ICMP packet: % x", got)
	}
	if checksum(got[:20]) != 0 || checksum(got[20:]) != 0 {
		t.Fatalf("bad checksums: % x", got)
	}
	if !net.IP(got[12:16]).Equal(host) || !net.IP(got[16:20]).Equal(p.me) {
		t.Fatalf("reply from %v to %v, want from %v to %v", net.IP(got[12:16]), net.IP(got[16:20]), host, p.me)
	}
	msg := got[20:]
	if msg[0] != 0 || msg[1] != 0 || binary.BigEndian.Uint16(msg[4:]) != 0x0bee || binary.BigEndian.Uint16(msg[6:]) != 7 {
		t.Fatalf("not the echo reply to id 0x0bee seq 7: % x", msg[:8])
	}
	if !bytes.Equal(msg[8:], icmpEcho(p.me, host, 0, 0, 64)[28:]) {
		t.Fatal("the echoed data differs")
	}
}

// A ping to an address outside the identity's allow is dropped, never sent (0007 §7).
func TestExtVpnPingOutsideTheAllowGetsNoAnswer(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "10.0.0.0/8")
	p := newVPNPeer(t, srv, key)
	p.send(t, icmpEcho(p.me, net.IPv4(127, 0, 0, 1), 1, 1, 64))
	select {
	case pkt := <-p.frame:
		t.Fatalf("a ping outside the allow was answered: % x", pkt)
	case <-time.After(2 * time.Second):
	}
}

// 0007 §2.1, §6: the packet channel's MTU is granted in setup, at least IPv6's minimum 1280
// and 1400 by default, and a packet of exactly that size crosses it.
func TestExtVpnPacketChannelCarriesAPacketOfExactlyTheMTU(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "127.0.0.0/8")
	p := newVPNPeer(t, srv, key)
	if p.mtu != 1400 {
		t.Fatalf("the granted MTU is %d, want 1400", p.mtu)
	}
	p.send(t, icmpEcho(p.me, net.IPv4(127, 0, 0, 1), 2, 2, p.mtu))
	if got := p.reply(t, srv); len(got) != p.mtu {
		t.Fatalf("the reply to a %d-byte ping is %d bytes", p.mtu, len(got))
	}
}

// 0007 §2.2: a frame outside 20..=MTU is a framing error and closes the channel; the server
// never fragments or truncates.
func TestExtVpnFrameOutsideTheMTUClosesThePacketChannel(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	for name, size := range map[string]int{"over": 1401, "under": 19} {
		t.Run(name, func(t *testing.T) {
			key := harness.NewClientKey(t)
			srv := vpnServer(t, key, "127.0.0.0/8")
			p := newVPNPeer(t, srv, key)
			p.send(t, make([]byte, size))
			select {
			case err := <-p.err:
				if err != io.EOF {
					t.Logf("the channel ended with %v", err)
				}
			case pkt := <-p.frame:
				t.Fatalf("a %d-byte frame was answered: % x", size, pkt)
			case <-time.After(5 * time.Second):
				t.Fatalf("a %d-byte frame did not close the channel", size)
			}
		})
	}
}

// A UDP flow to an address outside the identity's allow is refused as prohibited and logged as
// a denied flow (0007 §7, B-193); one inside it opens.
func TestExtVpnUDPFlowOutsideTheAllowIsDenied(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	key := harness.NewClientKey(t)
	srv := vpnServer(t, key, "10.0.0.0/8")
	p := newVPNPeer(t, srv, key)
	echo := udpEcho(t)
	_, err := p.conn.Open(t, "vpn-udp@"+ext.Domain, []byte(fmt.Sprintf(`{"Dst":%q}`, echo)))
	oe, ok := err.(*ssh.OpenChannelError)
	if !ok || oe.Reason != ssh.Prohibited {
		t.Fatalf("opening a flow to %s: %v, want a prohibited open failure", echo, err)
	}
	srv.WaitLog(t, "Denied udp flow to "+echo.String()+" for alice", vpnWait)
}
