package harness_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jpillora/chisel/conformance/harness"
	"golang.org/x/crypto/ssh"
)

// conformance:tags mvp
func TestFreePortIsUsable(t *testing.T) {
	p := harness.FreePort(t)
	if p <= 0 {
		t.Fatalf("bad port %d", p)
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(p)))
	if err != nil {
		t.Fatalf("port %d not usable: %v", p, err)
	}
	l.Close()
}

// conformance:tags mvp
func TestSpawnReadinessLogsAndStop(t *testing.T) {
	p := harness.Spawn(t, harness.Cmd{
		Bin:  "sh",
		Args: []string{"-c", `echo "hello $FOO"; sleep 60`},
		Env:  []string{"FOO=bar"},
	})
	p.WaitLog(t, "hello bar", 5*time.Second)
	if !strings.Contains(p.Logs(), "hello bar") {
		t.Fatalf("logs missing output: %q", p.Logs())
	}
	if p.Exited() {
		t.Fatal("process should still be running")
	}
	p.Stop()
	if !p.Exited() {
		t.Fatal("process should be dead after Stop")
	}
}

// conformance:tags mvp
func TestWaitPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	harness.WaitPort(t, l.Addr().String(), 2*time.Second)
}

// conformance:tags mvp
func TestWaitPortTimeoutReported(t *testing.T) {
	err := harness.TryWaitPort("127.0.0.1:"+itoa(harness.FreePort(t)), 200*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error for closed port")
	}
}

// conformance:tags mvp
func TestEchoAndRoundTrip(t *testing.T) {
	addr := harness.StartEcho(t)
	harness.AssertRoundTrip(t, addr)
}

// conformance:tags mvp
func TestHTTPServer(t *testing.T) {
	addr := harness.StartHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "pong")
	}))
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "pong" {
		t.Fatalf("got %q", b)
	}
}

// conformance:tags mvp
func TestBinEnvOverride(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "fake-chisel")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHISEL_SERVER_BIN", fake)
	t.Setenv("CHISEL_CLIENT_BIN", fake)
	if got := harness.ServerBin(t); got != fake {
		t.Fatalf("ServerBin=%q", got)
	}
	if got := harness.ClientBin(t); got != fake {
		t.Fatalf("ClientBin=%q", got)
	}
}

// conformance:tags mvp
func TestParseTags(t *testing.T) {
	src := `package x

// conformance:tags mvp viable
func TestA(t *testing.T) {}

func TestUntagged(t *testing.T) {}

// some doc
// conformance:tags parity
func TestB(t *testing.T) {}
`
	got, err := harness.ParseTags([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || strings.Join(got["TestA"], ",") != "mvp,viable" || strings.Join(got["TestB"], ",") != "parity" {
		t.Fatalf("unexpected tags: %v", got)
	}
	if _, err := harness.ParseTags([]byte("package x\n// conformance:tags bogus\nfunc TestC(t *testing.T){}\n")); err == nil {
		t.Fatal("expected error for unknown tag")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// conformance:tags mvp
func TestFreePortHonoursPortRangeAndNeverRepeats(t *testing.T) {
	t.Setenv("CHISEL_PORT_RANGE", "41000-41999")
	seen := map[int]bool{}
	for i := 0; i < 50; i++ {
		p := harness.FreePort(t)
		if p < 41000 || p > 41999 {
			t.Fatalf("port %d outside CHISEL_PORT_RANGE", p)
		}
		if seen[p] {
			t.Fatalf("port %d handed out twice", p)
		}
		seen[p] = true
	}
}

// conformance:tags mvp
func TestRunSeparatesStdoutStderrAndExitCode(t *testing.T) {
	r := harness.Run(t, harness.Cmd{
		Bin:  "sh",
		Args: []string{"-c", `echo out-$FOO; echo err >&2; exit 3`},
		Env:  []string{"FOO=x"},
	}, 5*time.Second)
	if r.Stdout != "out-x\n" || r.Stderr != "err\n" || r.Code != 3 {
		t.Fatalf("got %+v", r)
	}
}

// conformance:tags mvp
func TestGetReadsStatusHeaderAndBody(t *testing.T) {
	addr := harness.StartHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen", r.Header.Get("X-Send"))
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("short and stout"))
	}))
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	req.Header.Set("X-Send", "yes")
	r := harness.Do(t, req)
	if r.Status != http.StatusTeapot || r.Body != "short and stout" || r.Header.Get("X-Seen") != "yes" {
		t.Fatalf("got %+v", r)
	}
	if got := harness.Get(t, "http://"+addr+"/").Status; got != http.StatusTeapot {
		t.Fatalf("Get status %d", got)
	}
}

// A relay that drops the first datagram must not fail a round trip that has
// time left in its window: the packet is re-sent.
// conformance:tags mvp
func TestUDPRoundTripRetryRecoversFromLoss(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		buf := make([]byte, 64)
		for drops := 1; ; drops-- {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if drops > 0 {
				continue // lose it
			}
			relay.WriteToUDP(buf[:n], from)
		}
	}()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := harness.UDPRoundTripRetry(c, relay.LocalAddr().(*net.UDPAddr), []byte("ping"), 3*time.Second, 100*time.Millisecond)
	if err != nil || string(got) != "ping" {
		t.Fatalf("got %q err %v", got, err)
	}
}

// With nobody answering, the helper gives up once the window is spent.
// conformance:tags mvp
func TestUDPRoundTripRetryTimesOut(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if _, err := harness.UDPRoundTripRetry(c, sink.LocalAddr().(*net.UDPAddr), []byte("ping"), 400*time.Millisecond, 100*time.Millisecond); err == nil {
		t.Fatal("expected a timeout")
	}
	if d := time.Since(start); d < 300*time.Millisecond || d > 3*time.Second {
		t.Fatalf("gave up after %v", d)
	}
}

// A relay that only answers once the flood has ended is a blocked
// association: replies that arrive after the flood must not count.
// conformance:tags mvp
func TestQuietRoundTripsRejectsReplyAfterFlood(t *testing.T) {
	var flooding atomic.Bool
	flooding.Store(true)
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for flooding.Load() { // blocked until the flood ends
				time.Sleep(5 * time.Millisecond)
			}
			relay.WriteToUDP(buf[:n], from)
		}
	}()
	time.AfterFunc(500*time.Millisecond, func() { flooding.Store(false) })
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = harness.QuietRoundTrips(c, relay.LocalAddr().(*net.UDPAddr), []byte("ping"), 3, 3*time.Second, 100*time.Millisecond, flooding.Load)
	if err == nil {
		t.Fatal("replies that only arrived after the flood ended were accepted")
	}
}

// Replies that arrive while the flood runs pass.
// conformance:tags mvp
func TestQuietRoundTripsAcceptsReplyDuringFlood(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			relay.WriteToUDP(buf[:n], from)
		}
	}()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := harness.QuietRoundTrips(c, relay.LocalAddr().(*net.UDPAddr), []byte("ping"), 3, 3*time.Second, 100*time.Millisecond, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
}

// LogTimes reports when each line containing a substring reached the harness,
// so tests can measure the gap between two log lines.
//
// conformance:tags mvp
func TestLogTimesRecordsWhenEachLineArrived(t *testing.T) {
	p := harness.Spawn(t, harness.Cmd{
		Bin:  "sh",
		Args: []string{"-c", `echo tick 1; sleep 0.4; echo other; echo tick 2; sleep 60`},
	})
	p.WaitLogCount(t, "tick", 2, 5*time.Second)
	ts := p.LogTimes("tick")
	if len(ts) != 2 {
		t.Fatalf("LogTimes(tick) returned %d times, want 2", len(ts))
	}
	if gap := ts[1].Sub(ts[0]); gap < 300*time.Millisecond || gap > 3*time.Second {
		t.Fatalf("gap between the two tick lines was %s, want about 400ms", gap)
	}
}

// Decision 0005 §6: extension flags go only to a chisel-rs side; Go chisel rejects them.
func TestExtendedAddsTheFlagOnlyForRust(t *testing.T) {
	if got := harness.Extended("rust", "-v"); !slices.Equal(got, []string{"--extended", "-v"}) {
		t.Errorf("rust: %q", got)
	}
	if got := harness.Extended("go", "-v"); !slices.Equal(got, []string{"-v"}) {
		t.Errorf("go: %q", got)
	}
}

// Outside the extension lane the implementations are unknown, so a combo-bound test skips.
func TestRequireComboSkipsOutsideItsCombo(t *testing.T) {
	t.Setenv("CHISEL_CLIENT_IMPL", "go")
	t.Setenv("CHISEL_SERVER_IMPL", "rust")
	ran := map[string]bool{}
	for _, c := range [][2]string{{"go", "rust"}, {"rust", "rust"}} {
		t.Run(c[0]+"-"+c[1], func(t *testing.T) {
			harness.RequireCombo(t, c[0], c[1])
			ran[c[0]+"-"+c[1]] = true
		})
	}
	if !ran["go-rust"] || ran["rust-rust"] {
		t.Fatalf("ran = %v, want go-rust only", ran)
	}
}

// A test of a chisel-rs client feature that any server takes (decision 0012: a chain's
// servers are plain chisel) runs in every combo with that client, and skips elsewhere.
func TestRequireClientSkipsOtherClients(t *testing.T) {
	ran := map[string]bool{}
	for _, c := range [][2]string{{"rust", "go"}, {"rust", "rust"}, {"go", "rust"}, {"", ""}} {
		t.Run(c[0]+"-"+c[1], func(t *testing.T) {
			t.Setenv("CHISEL_CLIENT_IMPL", c[0])
			t.Setenv("CHISEL_SERVER_IMPL", c[1])
			harness.RequireClient(t, "rust")
			ran[c[0]+"-"+c[1]] = true
		})
	}
	if !ran["rust-go"] || !ran["rust-rust"] || ran["go-rust"] || ran["-"] {
		t.Fatalf("ran = %v, want rust-go and rust-rust only", ran)
	}
}

// Decision 0006 §1: a client key is an unencrypted OpenSSH ed25519 key, made per run (no key
// material in the repo); its public half is an authorized_keys line, fingerprinted as
// ssh-keygen -lf prints it.
func TestNewClientKeyIsAnOpenSSHEd25519Pair(t *testing.T) {
	k := harness.NewClientKey(t)
	pem, err := os.ReadFile(k.Path)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
	if err != nil {
		t.Fatalf("public key %q: %v", k.Public, err)
	}
	if pub.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatalf("public key %q does not match the private key", k.Public)
	}
	if k.Fingerprint != ssh.FingerprintSHA256(pub) || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint %q", k.Fingerprint)
	}
	if other := harness.NewClientKey(t); other.Public == k.Public {
		t.Fatal("two keys are the same")
	}
}

// Decision 0006 §2: the identities file is JSON, name -> keys and remotes; Write replaces it
// in one step, as a live reload expects.
func TestIdentitiesFileWritesAndReplaces(t *testing.T) {
	k := harness.NewClientKey(t)
	f := harness.NewIdentitiesFile(t, map[string]harness.Identity{
		"alice": {Keys: []string{k.Public}, Remotes: []string{"^127.0.0.1:1$"}},
	})
	read := func() map[string]map[string][]string {
		b, err := os.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]map[string][]string
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		return got
	}
	if got := read(); got["alice"]["keys"][0] != k.Public || got["alice"]["remotes"][0] != "^127.0.0.1:1$" {
		t.Fatalf("got %v", got)
	}
	f.Write(t, map[string]harness.Identity{"bob": {Keys: []string{k.Public}}})
	if got := read(); len(got) != 1 || got["bob"] == nil {
		t.Fatalf("after Write: %v", got)
	}
}

// Decision 0016 §10: the extension API's tests run chisel-ext-example on each Rust side only.
func TestUseExamplePointsOnlyTheRustSidesAtTheExample(t *testing.T) {
	t.Setenv("CHISEL_CLIENT_IMPL", "go")
	t.Setenv("CHISEL_SERVER_IMPL", "rust")
	t.Setenv("CHISEL_CLIENT_BIN", "/bins/go")
	t.Setenv("CHISEL_SERVER_BIN", "/bins/rust")
	t.Setenv(harness.ExampleBinEnv, "/bins/example")
	t.Run("use", func(t *testing.T) {
		harness.UseExample(t)
		if got := harness.ClientBin(t); got != "/bins/go" {
			t.Errorf("the Go client became %q", got)
		}
		if got := harness.ServerBin(t); got != "/bins/example" {
			t.Errorf("the Rust server is %q, want the example", got)
		}
	})
	if got := harness.ServerBin(t); got != "/bins/rust" {
		t.Errorf("the example outlived its test: %q", got)
	}
}
