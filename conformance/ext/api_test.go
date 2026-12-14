package ext_test

// The extension API (decision 0016) end to end, through chisel-ext-example: the stock chisel
// command line with the example extension registered (§10). `--extension example` turns it
// on; it answers the global request example-echo with its payload and echoes every byte of the
// channel example-stream, and its settings switch on misbehaviour (panics, declines).

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jpillora/chisel/conformance/ext"
	"github.com/jpillora/chisel/conformance/harness"
)

// answerWait bounds every wait on the example's server: a request, a channel, a read.
const answerWait = 10 * time.Second

// exampleOffer is a config request offering the example's versions 1 and 2, and extra
// capabilities (`"identity":[1]`), for a raw peer.
func exampleOffer(extra string) []byte {
	return []byte(`{"Version":"0","Remotes":null,"ChiselRsExtensions":{"V":1,"Offer":{` + extra + `"example":[1,2]}}}`)
}

// exampleServer starts chisel-ext-example as an extended server with the tests' domain and
// flags, after UseExample.
func exampleServer(t *testing.T, flags ...string) *harness.Server {
	t.Helper()
	return harness.StartServer(t, harness.Extended("rust", append([]string{"-v", "--extension-domain", ext.Domain}, flags...)...)...)
}

// settingsFile writes the extensions' settings object to a file, for --extension-settings.
func settingsFile(t *testing.T, settings string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// within runs f and returns what it gives, failing the test if that takes longer than
// answerWait: an SSH request or channel waits for its answer without a deadline of its own.
func within[T any](t *testing.T, what string, f func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- f() }()
	select {
	case v := <-done:
		return v
	case <-time.After(answerWait):
		t.Fatalf("%s: no answer within %s", what, answerWait)
		panic("unreachable")
	}
}

// reply is a global request's outcome.
type reply struct {
	ok      bool
	payload []byte
	err     error
}

// echo sends the example's global request with payload, bounded by answerWait.
func echo(t *testing.T, sc *harness.SSHConn, payload string) reply {
	t.Helper()
	return within(t, "example-echo", func() reply {
		ok, p, err := sc.SendRequest("example-echo@"+ext.Domain, true, []byte(payload))
		return reply{ok, p, err}
	})
}

// agreeExample dials s, offers the example (and extra) and fails unless the server agreed it;
// the connection and the answer.
func agreeExample(t *testing.T, sc *harness.SSHConn, extra string) string {
	t.Helper()
	ok, answer := sc.TrySendConfigRaw(t, exampleOffer(extra))
	if !ok || !strings.Contains(answer, `"example":2`) {
		t.Fatalf("the server did not agree example/2: accepted=%v answer %q", ok, answer)
	}
	return answer
}

// Both sides run the example (§3): they agree its highest common version, each logs it, and
// tunnels work as in plain chisel.
func TestExtApiNegotiatesTheHighestVersion(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	srv := exampleServer(t, "--extension", "example")
	c := tunnelVia(t, srv.Via(harness.Extended("rust", "-v", "--extension", "example")...))
	c.WaitLog(t, "Extensions: example/2", 5*time.Second)
	srv.WaitLog(t, "extensions example/2", 5*time.Second)
}

// The acceptor answers with its data (§3): the example greets the session's identity, or
// anonymous without one.
func TestExtApiAnswerCarriesTheAcceptorsData(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	srv := exampleServer(t, "--extension", "example")
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	answer := agreeExample(t, sc, "")
	var got struct {
		ChiselRsExtensions struct {
			Data map[string]struct{ Greeting string }
		}
	}
	if err := json.Unmarshal([]byte(answer), &got); err != nil {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if g := got.ChiselRsExtensions.Data["example"].Greeting; g != "hello anonymous" {
		t.Fatalf("the example's data greets %q, want %q (answer %q)", g, "hello anonymous", answer)
	}
}

// A registered extension that is not enabled with --extension (§8) is neither offered nor
// agreed: the binary behaves as the stock chisel.
func TestExtApiOnlyAnEnabledExtensionIsAgreed(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	srv := exampleServer(t)
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	if ok, answer := sc.TrySendConfigRaw(t, exampleOffer("")); !ok || strings.Contains(answer, "example") {
		t.Fatalf("a server without --extension example: accepted=%v answer %q", ok, answer)
	}
	c := tunnelVia(t, srv.Via(harness.Extended("rust", "-v", "--extension", "example")...))
	c.WaitLog(t, acceptedNone, 5*time.Second)
}

// Once agreed, the extension's global request and channel reach its handlers under their wire
// names (§4): the example echoes both.
func TestExtApiRequestAndChannelReachTheExtension(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	srv := exampleServer(t, "--extension", "example")
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	agreeExample(t, sc, "")
	if r := echo(t, sc, "hello"); r.err != nil || !r.ok || string(r.payload) != "hello" {
		t.Fatalf("example-echo: ok=%v err=%v reply %q, want hello", r.ok, r.err, r.payload)
	}
	type opened struct {
		ch  ssh.Channel
		err error
	}
	o := within(t, "opening example-stream", func() opened {
		ch, reqs, err := sc.OpenChannel("example-stream@"+ext.Domain, nil)
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		return opened{ch, err}
	})
	if o.err != nil {
		t.Fatalf("opening example-stream: %v", o.err)
	}
	defer o.ch.Close()
	if _, err := o.ch.Write([]byte("stream")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("stream"))
	if err := within(t, "reading the echo", func() error { _, err := io.ReadFull(o.ch, buf); return err }); err != nil || string(buf) != "stream" {
		t.Fatalf("example-stream echoed %q, %v", buf, err)
	}
}

// A session that did not agree the extension cannot reach it (§4): its request and channel
// are refused like any unknown one.
func TestExtApiUnagreedRequestAndChannelAreRefused(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	srv := exampleServer(t, "--extension", "example")
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	if ok, answer := sc.TrySendConfigRaw(t, []byte(`{"Version":"0","Remotes":null}`)); !ok || answer != "" {
		t.Fatalf("plain config: accepted=%v answer %q", ok, answer)
	}
	if r := echo(t, sc, "hello"); r.err != nil || r.ok {
		t.Fatalf("example-echo without agreeing the example: ok=%v err=%v reply %q, want a refusal", r.ok, r.err, r.payload)
	}
	err := within(t, "opening example-stream", func() error {
		ch, _, err := sc.OpenChannel("example-stream@"+ext.Domain, nil)
		if err == nil {
			ch.Close()
		}
		return err
	})
	var refused *ssh.OpenChannelError
	if !errors.As(err, &refused) {
		t.Fatalf("opening example-stream without agreeing the example: %v, want a refusal", err)
	}
}

// The settings file reaches the extension (§8): told to decline, the example is not agreed,
// and the server logs its reason, which the peer never sees.
func TestExtApiSettingsReachTheExtension(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	settings := settingsFile(t, `{"example":{"decline":"closed for maintenance"}}`)
	srv := exampleServer(t, "--extension", "example", "--extension-settings", settings)
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	ok, answer := sc.TrySendConfigRaw(t, exampleOffer(""))
	if !ok || strings.Contains(answer, "example") || strings.Contains(answer, "maintenance") {
		t.Fatalf("a declining example: accepted=%v answer %q", ok, answer)
	}
	srv.WaitLog(t, "extension example not agreed for a session without a key: closed for maintenance", 5*time.Second)
}

// Three panics within ten minutes disable the extension for good (§5): each one closes its
// session, the third is logged as the reason, and later sessions do not agree it.
func TestExtApiPanicsDisableTheExtension(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	settings := settingsFile(t, `{"example":{"panic":true}}`)
	srv := exampleServer(t, "--extension", "example", "--extension-settings", settings)
	for i := range 3 {
		sc := harness.DialSSH(t, srv.Port, "", "")
		agreeExample(t, sc, "")
		if r := echo(t, sc, "panic"); r.err == nil && r.ok {
			t.Fatalf("panic %d: the request succeeded: %q", i+1, r.payload)
		}
		sc.Close()
	}
	srv.WaitLog(t, "extension example: disabled: too many panics", 5*time.Second)
	sc := harness.DialSSH(t, srv.Port, "", "")
	defer sc.Close()
	if ok, answer := sc.TrySendConfigRaw(t, exampleOffer("")); !ok || strings.Contains(answer, "example") {
		t.Fatalf("after the breaker: accepted=%v answer %q, want the example not agreed", ok, answer)
	}
}

// An extension's audit events go to --audit with the identity and key the server knows (§7):
// the extension cannot name them itself.
func TestExtApiAuditNamesTheIdentityAndKey(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	harness.UseExample(t)
	key := harness.NewClientKey(t)
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	srv, _ := identityServer(t, map[string]harness.Identity{"alice": {Keys: []string{key.Public}}},
		"-v", "--extension-domain", ext.Domain, "--extension", "example", "--audit", audit)
	sc := harness.DialSSHKey(t, srv.Port, "alice", key.Path)
	defer sc.Close()
	agreeExample(t, sc, `"identity":[1],`)
	if r := echo(t, sc, "hello"); r.err != nil || !r.ok {
		t.Fatalf("example-echo: ok=%v err=%v", r.ok, r.err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, e := range readAudit(t, audit) {
			if e["ext"] == "example" && e["op"] == "echo" {
				if e["identity"] != "alice" || e["fingerprint"] != key.Fingerprint || e["result"] != "ok" {
					t.Fatalf("audit line %v, want alice with %s and ok", e, key.Fingerprint)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no echo line in the audit file: %v", readAudit(t, audit))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A Go client against a server running the example (decision 0016 §3): it offers nothing, so
// the session is plain chisel and nothing of the example reaches it.
func TestExtFallbackApiGoClientExampleServer(t *testing.T) {
	harness.RequireCombo(t, "go", "rust")
	harness.UseExample(t)
	srv := exampleServer(t, "--extension", "example")
	tunnelVia(t, srv.Via())
	srv.WaitLog(t, "compatible mode (client did not offer extensions)", 5*time.Second)
	if strings.Contains(srv.Logs(), "example/") {
		t.Fatalf("the server agreed the example with a Go client:\n%s", srv.Logs())
	}
}

// A client running the example against Go chisel: Go ignores the offer, the client says so,
// and tunnels work.
func TestExtFallbackApiExampleClientGoServer(t *testing.T) {
	harness.RequireCombo(t, "rust", "go")
	harness.UseExample(t)
	srv := harness.StartServer(t, "-v")
	c := tunnelVia(t, srv.Via(harness.Extended("rust", "-v", "--extension", "example")...))
	c.WaitLog(t, notNegotiated, 5*time.Second)
}
