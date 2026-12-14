package harness

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

// DialChiselWS opens a websocket to the chisel server on 127.0.0.1:port with
// the chisel-v3 subprotocol (protocol.md §2.2): the transport every raw SSH
// peer in the harness and tests starts from.
func DialChiselWS(port int) (*websocket.Conn, error) {
	ws, _, err := (&websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		Subprotocols:     []string{Subprotocol},
	}).Dial(fmt.Sprintf("ws://127.0.0.1:%d", port), http.Header{})
	return ws, err
}

// SSHConn is a hand-rolled chisel peer: a websocket carrying an SSH session,
// used to misbehave in ways the real client never does.
type SSHConn struct {
	ssh.Conn
	pings atomic.Int32
}

// Pings is the number of SSH "ping" requests received from the server (only
// counted by peers made with DialSSHPeer).
func (c *SSHConn) Pings() int { return int(c.pings.Load()) }

// DialSSH opens a chisel websocket to 127.0.0.1:port and completes the SSH
// handshake with the given credentials. It does not send the config request.
func DialSSH(t testing.TB, port int, user, pass string) *SSHConn {
	t.Helper()
	return dialSSH(t, port, user, pass, nil)
}

// DialSSHPeer is DialSSH for a peer that counts the server's "ping" requests
// (see Pings). With answerPings it replies "pong" as the chisel client does;
// otherwise it never replies, like a dead peer.
func DialSSHPeer(t testing.TB, port int, user, pass string, answerPings bool) *SSHConn {
	t.Helper()
	answer := answerPings
	return dialSSH(t, port, user, pass, &answer)
}

func dialSSH(t testing.TB, port int, user, pass string, answerPings *bool) *SSHConn {
	t.Helper()
	return dialSSHAuth(t, port, user, ssh.Password(pass), answerPings)
}

// DialSSHKey is DialSSH for a chisel-rs key identity (decision 0006): it authenticates as user
// with the private key file at keyPath (a ClientKey's Path).
func DialSSHKey(t testing.TB, port int, user, keyPath string) *SSHConn {
	t.Helper()
	pem, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	return dialSSHAuth(t, port, user, ssh.PublicKeys(signer), nil)
}

func dialSSHAuth(t testing.TB, port int, user string, auth ssh.AuthMethod, answerPings *bool) *SSHConn {
	t.Helper()
	ws, err := DialChiselWS(port)
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(&wsConn{ws: ws}, "", &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	c := &SSHConn{Conn: sc}
	if answerPings == nil {
		go ssh.DiscardRequests(reqs)
	} else {
		go func() {
			for r := range reqs {
				if r.Type != "ping" {
					r.Reply(false, nil)
					continue
				}
				c.pings.Add(1)
				if *answerPings {
					r.Reply(true, []byte("pong"))
				}
			}
		}()
	}
	go func() {
		for ch := range chans {
			ch.Reject(ssh.Prohibited, "")
		}
	}()
	return c
}

// SendConfig sends the chisel "config" request for the given remote strings
// (e.g. "0.0.0.0:8000:127.0.0.1:80", "R:..." for reverse) and fails unless
// the server accepts it.
func (c *SSHConn) SendConfig(t testing.TB, remotes ...string) {
	t.Helper()
	if ok, reply := c.TrySendConfig(t, remotes...); !ok {
		t.Fatalf("config rejected: %s", reply)
	}
}

// TrySendConfig is SendConfig without the acceptance check: it reports
// whether the server accepted the config, and its reply.
func (c *SSHConn) TrySendConfig(t testing.TB, remotes ...string) (bool, string) {
	t.Helper()
	return c.TrySendConfigVersion(t, "0", remotes...)
}

// TrySendConfigVersion is TrySendConfig reporting the given client version in
// the config request (the chisel client sends its build version there).
func (c *SSHConn) TrySendConfigVersion(t testing.TB, version string, remotes ...string) (bool, string) {
	t.Helper()
	var rs []map[string]any
	for _, r := range remotes {
		rs = append(rs, parseRemote(t, r))
	}
	cfg, err := json.Marshal(map[string]any{"Version": version, "Remotes": rs})
	if err != nil {
		t.Fatal(err)
	}
	return c.TrySendConfigRaw(t, cfg)
}

// TrySendConfigRaw sends payload, as it is, as the "config" request: whether the server
// accepted it, and its reply payload.
func (c *SSHConn) TrySendConfigRaw(t testing.TB, payload []byte) (bool, string) {
	t.Helper()
	r := c.Request(t, "config", payload)
	if r.Err != nil {
		t.Fatalf("config request: %v", r.Err)
	}
	return r.OK, string(r.Payload)
}

// parseRemote handles the simple forms used by tests:
// [R:]lhost:lport:rhost:rport, all TCP, and lport:socks.
func parseRemote(t testing.TB, s string) map[string]any {
	t.Helper()
	rev := strings.HasPrefix(s, "R:")
	parts := strings.Split(strings.TrimPrefix(s, "R:"), ":")
	if len(parts) == 2 && parts[1] == "socks" {
		return map[string]any{
			"LocalHost": "127.0.0.1", "LocalPort": parts[0], "LocalProto": "tcp",
			"RemoteHost": "", "RemotePort": "", "RemoteProto": "tcp",
			"Socks": true, "UDPSocks": false, "Reverse": rev, "Stdio": false,
		}
	}
	if len(parts) != 4 {
		t.Fatalf("parseRemote supports lhost:lport:rhost:rport only, got %q", s)
	}
	return map[string]any{
		"LocalHost": parts[0], "LocalPort": parts[1], "LocalProto": "tcp",
		"RemoteHost": parts[2], "RemotePort": parts[3], "RemoteProto": "tcp",
		"Socks": false, "UDPSocks": false, "Reverse": rev, "Stdio": false,
	}
}

// SSHAuthMethodsOffered reports which of password, publickey and
// keyboard-interactive the server on 127.0.0.1:port advertises to a client
// whose first attempts fail, in that order. x/crypto only attempts a method
// the server lists as allowed, so an attempt is the evidence:
//   - one connection offers a wrong password and a throwaway key, and records
//     which of the two x/crypto asked for;
//   - a second offers only keyboard-interactive: if it is not advertised,
//     x/crypto gives up with "attempted methods [none]".
//
// The server must require auth (--auth or --authfile); the test fails if a
// connection is accepted.
func SSHAuthMethodsOffered(t testing.TB, port int) []string {
	t.Helper()
	var offered []string
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sshAuthAttempt(t, port,
		ssh.PasswordCallback(func() (string, error) {
			offered = append(offered, "password")
			return "wrong password", nil
		}),
		ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			offered = append(offered, "publickey")
			return []ssh.Signer{signer}, nil
		}))
	err = sshAuthAttempt(t, port, ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }))
	if !strings.Contains(err.Error(), "attempted methods [none]") {
		offered = append(offered, "keyboard-interactive")
	}
	return offered
}

// sshAuthAttempt runs one SSH handshake over a chisel websocket with the given
// auth methods, expects it to fail, and returns the error.
func sshAuthAttempt(t testing.TB, port int, auth ...ssh.AuthMethod) error {
	t.Helper()
	ws, err := DialChiselWS(port)
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	defer ws.Close()
	_, _, _, err = ssh.NewClientConn(&wsConn{ws: ws}, "", &ssh.ClientConfig{
		User:            "nobody",
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err == nil {
		t.Fatal("ssh handshake succeeded with bad credentials")
	}
	return err
}
