package e2e

// The VPN scenarios (decision 0007, crs-9hr6.2): a userspace VPN client reaching the internal
// network through a chisel-rs server that has `--vpn`, with the server's policy (`vpn.allow`)
// allowing some destinations and refusing others. Each test asserts the refusals as well as
// the successes, and tells a policy refusal (SOCKS reply 2, HTTP 403) from a destination that
// is allowed but not answering (reply 5, 502), so a denial cannot pass as a failure of the
// topology.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	vpnSocksAddr = "127.0.0.1:1080"
	vpnHTTPAddr  = "127.0.0.1:8118"

	// SOCKS5 reply codes (RFC 1928) the client gives for a flow that did not open.
	socksDenied      = 2 // the server's policy refused it
	socksUnreachable = 3 // outside the routes the server granted
	socksRefused     = 5 // allowed, but nothing listens
)

// sshString is an SSH wire "string": a length and the bytes.
func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// newKey makes an ed25519 client key: the private key file's content (OpenSSH's format, as
// ssh-keygen writes it, unencrypted) and the public key's authorized_keys line.
func newKey(t *testing.T) (private, public string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := append(sshString([]byte("ssh-ed25519")), sshString(pub)...)
	var check [4]byte
	rand.Read(check[:])
	body := append([]byte{}, check[:]...)
	body = append(body, check[:]...)
	body = append(body, blob...)
	body = append(body, sshString(priv)...)
	body = append(body, sshString([]byte("e2e"))...)
	for i := byte(1); len(body)%8 != 0; i++ {
		body = append(body, i)
	}
	key := []byte("openssh-key-v1\x00")
	key = append(key, sshString([]byte("none"))...)
	key = append(key, sshString([]byte("none"))...)
	key = append(key, sshString(nil)...)
	key = binary.BigEndian.AppendUint32(key, 1)
	key = append(key, sshString(blob)...)
	key = append(key, sshString(body)...)
	b64 := base64.StdEncoding.EncodeToString(key)
	var pem strings.Builder
	pem.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(b64) > 70 {
		pem.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	pem.WriteString(b64 + "\n-----END OPENSSH PRIVATE KEY-----\n")
	return pem.String(), "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " e2e"
}

// put writes content to path in container svc, readable by its owner only.
func put(t *testing.T, svc, path, content string) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString([]byte(content))
	must(t, svc, "sh", "-c", fmt.Sprintf("echo %s | base64 -d > %[2]s && chmod 600 %[2]s", b64, path))
}

// ip is the first address of container svc.
func ip(t *testing.T, svc string) string {
	t.Helper()
	return ipsOf(t, svc)[0]
}

// user is an identity of a test server: the container its client runs in, and the identities
// file's fields for it other than its key.
type user struct {
	home        string
	permissions map[string]any
}

// identitiesServer starts a chisel-rs server on svc (port 8081, as `name`, with the extra
// flags) with one identity for each of users, each with a fresh key, and puts every key in its
// user's home container at /tmp/id_ed25519. It returns once the server listens.
func identitiesServer(t *testing.T, svc, name, flags string, users map[string]user) {
	t.Helper()
	ids := map[string]any{}
	for who, u := range users {
		private, public := newKey(t)
		u.permissions["keys"] = []string{public}
		ids[who] = u.permissions
		put(t, u.home, "/tmp/id_ed25519", private)
	}
	file, _ := json.Marshal(ids)
	put(t, svc, "/tmp/identities.json", string(file))
	process(t, svc, name, "chisel-rs server --port 8081 --extended --extension-domain "+domain+
		" --identities /tmp/identities.json "+flags)
	waitLog(t, svc, name, "Listening")
}

// identityServer is identitiesServer for one identity, alice, whose client runs in the
// client's container, with the given permissions.
func identityServer(t *testing.T, svc, name, flags string, permissions map[string]any) {
	t.Helper()
	identitiesServer(t, svc, name, flags, map[string]user{"alice": {"client", permissions}})
}

// vpn starts a chisel-rs server with --vpn on container svc (port 8080 is the hop servers'
// own, so it listens on 8081) whose identity alice may reach allow, and a client on the edge
// that reaches it with `via` (the server's address, or a --chain of hops, then the server),
// with a SOCKS5 and an HTTP proxy on vpnSocksAddr and vpnHTTPAddr. It returns once the server
// has granted the VPN.
func vpn(t *testing.T, svc, via string, allow ...string) {
	t.Helper()
	identityServer(t, svc, "vpnserver", "--vpn", map[string]any{"remotes": []string{"*"}, "vpn": map[string]any{"allow": allow}})
	process(t, "client", "vpnclient", rust("--identity /tmp/id_ed25519 --vpn-socks "+vpnSocksAddr+
		" --vpn-http "+vpnHTTPAddr+" "+via))
	waitLog(t, "client", "vpnclient", "VPN: routes")
}

// socksAnswers checks that the VPN's SOCKS5 proxy relays `proto` to addr, which answers as
// target `expect`.
func socksAnswers(t *testing.T, proto, expect, addr string) {
	t.Helper()
	must(t, "client", "probe", "socks-"+proto, "-expect", expect, vpnSocksAddr, addr)
}

// socksRefuses checks that the VPN's proxy's answer to a TCP connect to addr is SOCKS5 reply
// code.
func socksRefuses(t *testing.T, code int, addr string) {
	t.Helper()
	socksRefusesFrom(t, "client", vpnSocksAddr, code, addr)
}

// socksRefusesFrom checks that the SOCKS5 proxy at `proxy`, asked from container `from` to
// connect to addr over TCP, answers with reply code.
func socksRefusesFrom(t *testing.T, from, proxy string, code int, addr string) {
	t.Helper()
	out, err := run(from, "probe", "socks-tcp", "-wait", "1s", proxy, addr)
	if err == nil {
		t.Errorf("%s reached %s through %s, which it must not:\n%s", from, addr, proxy, out)
	} else if want := fmt.Sprintf("socks reply code %d", code); !strings.Contains(out, want) {
		t.Errorf("the answer of %s for %s is not %q:\n%s", proxy, addr, want, out)
	}
}

// httpRefuses checks that the HTTP proxy answers a CONNECT to addr with status.
func httpRefuses(t *testing.T, status int, addr string) {
	t.Helper()
	out, err := run("client", "probe", "http-connect", "-wait", "1s", vpnHTTPAddr, addr)
	if err == nil {
		t.Errorf("the VPN's HTTP proxy reached %s, which it must not:\n%s", addr, out)
	} else if want := fmt.Sprintf("proxy answered %d", status); !strings.Contains(out, want) {
		t.Errorf("the HTTP proxy's answer for %s is not %q:\n%s", addr, want, out)
	}
}

// Everything allowed: a client on the edge, which reaches no target of its own, reaches the
// internal network's target-c through the VPN, over TCP, UDP and HTTP. A closed port is
// refused by the target (reply 5), not by the policy (reply 2), and a host outside the
// granted routes is unreachable (reply 3).
func TestVpnReachesTheInternalNetworkOverTCPUDPAndHTTP(t *testing.T) {
	c := ip(t, "target-c")
	vpn(t, "gw", "gw:8081", c+"/32")
	socksAnswers(t, "tcp", "target-c", c+":7000")
	socksAnswers(t, "udp", "target-c", c+":7001")
	must(t, "client", "probe", "socks-http", "-expect", "target-c", vpnSocksAddr, c+":8000")
	must(t, "client", "probe", "http-connect", "-expect", "target-c", vpnHTTPAddr, c+":7000")
	must(t, "client", "probe", "http-connect-get", "-expect", "target-c", vpnHTTPAddr, c+":8000")
	socksRefuses(t, socksRefused, c+":7002")
	socksRefuses(t, socksUnreachable, ip(t, "target-a")+":7000")
	// The negative control, in the same run: the client has no way to target-c but the VPN.
	if out, err := run("client", "probe", "tcp", "-wait", "1s", "-expect", "target-c", c+":7000"); err == nil {
		t.Errorf("the client reached target-c directly:\n%s", out)
	}
}

// The server's allow entries limit ports and protocol (crs-0q7l): TCP 7000 and UDP 7001 of
// target-c are allowed, and the same ports on the other protocol, and its other ports, are
// refused by the policy (reply 2), not by the target (reply 5).
func TestVpnAllowLimitsPortsAndProtocol(t *testing.T) {
	c := ip(t, "target-c")
	vpn(t, "gw", "gw:8081", c+"/32:7000/tcp", c+"/32:7001/udp")
	socksAnswers(t, "tcp", "target-c", c+":7000")
	socksAnswers(t, "udp", "target-c", c+":7001")
	socksRefuses(t, socksDenied, c+":7001") // UDP's port, over TCP
	socksRefuses(t, socksDenied, c+":8000") // another port
	httpRefuses(t, 403, c+":8000")
}

// A datagram to a port the policy allows only over TCP never reaches its target: no reply
// comes back, where the allowed protocol's datagram is answered.
func TestVpnAllowRefusesUDPWhenOnlyTCPIsAllowed(t *testing.T) {
	c := ip(t, "target-c")
	vpn(t, "gw", "gw:8081", c+"/32:7000/tcp")
	socksAnswers(t, "tcp", "target-c", c+":7000")
	if out, err := run("client", "probe", "socks-udp", "-wait", "2s", "-expect", "target-c", vpnSocksAddr, c+":7001"); err == nil {
		t.Errorf("a UDP datagram reached target-c though only TCP is allowed:\n%s", out)
	}
}

// The internal-address rule across containers (decision 0007 §7): an allow of everything,
// 0.0.0.0/0, does not name the server's own loopback or the cloud metadata address, so both
// are refused by the policy, and the same allow still reaches target-c. Naming the loopback
// is what opens it.
func TestVpnInternalAddressRuleHoldsAcrossContainers(t *testing.T) {
	process(t, "gw", "local", "probe serve gw-local")
	c := ip(t, "target-c")
	vpn(t, "gw", "gw:8081", "0.0.0.0/0")
	socksAnswers(t, "tcp", "target-c", c+":7000")
	socksRefuses(t, socksDenied, "127.0.0.1:7000")
	socksRefuses(t, socksDenied, "169.254.169.254:80")
	httpRefuses(t, 403, "127.0.0.1:7000")
	httpRefuses(t, 403, "169.254.169.254:80")
}

func TestVpnAnExplicitLoopbackAllowOpensTheServersLoopback(t *testing.T) {
	process(t, "gw", "local", "probe serve gw-local")
	vpn(t, "gw", "gw:8081", "0.0.0.0/0", "127.0.0.1/32:7000/tcp")
	socksAnswers(t, "tcp", "gw-local", "127.0.0.1:7000")
	socksRefuses(t, socksDenied, "127.0.0.1:8000") // the entry names one port
	socksRefuses(t, socksDenied, "169.254.169.254:80")
}

// The VPN of the last hop of a chain (decision 0012): hop3 is two hops from the client, and
// the client reaches the internal network through them, under hop3's policy.
func TestVpnThroughAChainOfHops(t *testing.T) {
	c := ip(t, "target-c")
	vpn(t, "hop3", "--chain http://hop1:8080,http://hop2:8080 http://hop3:8081", c+"/32:7000/tcp", c+"/32:7001/udp")
	socksAnswers(t, "tcp", "target-c", c+":7000")
	socksAnswers(t, "udp", "target-c", c+":7001")
	socksRefuses(t, socksDenied, c+":8000")
	httpRefuses(t, 403, c+":8000")
}
