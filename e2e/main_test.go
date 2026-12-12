// Package e2e is the container topology suite (docs/e2e-containers.md): docker compose brings up
// isolated bridge networks with hop servers between them, and the tests drive the chisel
// binaries and a small probe in the containers from outside. Like conformance/, it is a black
// box and imports no chisel package.
//
// It runs only with E2E=1 (make e2e builds the images' inputs first). E2E_BASE_IMAGE picks the
// image the containers are built on, E2E_LOGS a directory for the containers' logs, and
// E2E_KEEP=1 leaves the containers up.
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// compose files: the topology, and any override E2E_COMPOSE_OVERRIDE names.
var composeArgs = []string{"compose", "-f", "compose.yaml"}

// domain is this run's extension domain, passed to the containers as E2E_DOMAIN. It is
// random, so nothing depends on a name written down anywhere.
var domain string

func TestMain(m *testing.M) {
	if os.Getenv("E2E") != "1" {
		fmt.Println("e2e: skipped (set E2E=1; make e2e does)")
		return
	}
	b := make([]byte, 4)
	rand.Read(b)
	domain = "e2e-" + hex.EncodeToString(b) + ".example.org"
	os.Setenv("E2E_DOMAIN", domain)
	if o := os.Getenv("E2E_COMPOSE_OVERRIDE"); o != "" {
		composeArgs = append(composeArgs, "-f", o)
	}
	code := 1
	if err := up(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e: bringing the topology up:", err)
	} else {
		code = m.Run()
	}
	if code != 0 {
		saveLogs()
	}
	if os.Getenv("E2E_KEEP") != "1" {
		docker("down", "--volumes", "--remove-orphans", "--timeout", "2")
	}
	os.Exit(code)
}

func up() error {
	if out, err := docker("up", "--detach", "--build", "--wait"); err != nil {
		return fmt.Errorf("%v\n%s", err, out)
	}
	return nil
}

// docker runs `docker compose ...` on the topology.
func docker(args ...string) (string, error) {
	cmd := exec.Command("docker", append(append([]string{}, composeArgs...), args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// saveLogs writes every container's log to E2E_LOGS (default logs/), for CI to upload.
func saveLogs() {
	dir := os.Getenv("E2E_LOGS")
	if dir == "" {
		dir = "logs"
	}
	os.MkdirAll(dir, 0o755)
	out, _ := docker("logs", "--no-color", "--timestamps")
	os.WriteFile(filepath.Join(dir, "compose.log"), []byte(out), 0o644)
	files, _ := docker("ps", "--all", "--format", "{{.Service}}")
	for _, svc := range strings.Fields(files) {
		out, _ := docker("exec", "-T", svc, "sh", "-c", "cat /tmp/*.log 2>/dev/null")
		if out != "" {
			os.WriteFile(filepath.Join(dir, svc+"-processes.log"), []byte(out), 0o644)
		}
	}
}

// run runs argv in container svc and returns its output.
func run(svc string, argv ...string) (string, error) {
	return docker(append([]string{"exec", "-T", svc}, argv...)...)
}

// must is run, failing the test on an error.
func must(t *testing.T, svc string, argv ...string) string {
	t.Helper()
	out, err := run(svc, argv...)
	if err != nil {
		t.Fatalf("%s: %s: %v\n%s", svc, strings.Join(argv, " "), err, out)
	}
	return out
}

// process starts `cmd` in container svc in the background, as name: its output goes to
// /tmp/<name>.log, and it is killed when the test ends. The test's log shows it if the
// test failed.
func process(t *testing.T, svc, name, cmd string) {
	t.Helper()
	script := fmt.Sprintf("echo $$ > /tmp/%[1]s.pid; exec %[2]s > /tmp/%[1]s.log 2>&1", name, cmd)
	if out, err := docker("exec", "-T", "--detach", svc, "sh", "-c", script); err != nil {
		t.Fatalf("start %s in %s: %v\n%s", name, svc, err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := run(svc, "cat", "/tmp/"+name+".log")
			t.Logf("%s in %s:\n%s", name, svc, log)
		}
		// Wait for it to be gone: the next test binds the same ports.
		run(svc, "sh", "-c", fmt.Sprintf("p=$(cat /tmp/%[1]s.pid); kill $p 2>/dev/null; "+
			"for i in $(seq 100); do kill -0 $p 2>/dev/null || break; sleep 0.05; done; "+
			"rm -f /tmp/%[1]s.pid /tmp/%[1]s.log", name))
	})
	time.Sleep(100 * time.Millisecond)
}

// A client command line: chisel-rs, extended with this run's domain.
func rust(args string) string {
	return "chisel-rs client --extended --extension-domain " + domain + " " + args
}

// waitLog waits for text in the log of process name in container svc, and returns the log. The
// wait is long enough for the slowest thing a test waits on: a transfer draining through a slow
// emulated link.
func waitLog(t *testing.T, svc, name, text string) string {
	t.Helper()
	var log string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		log, _ = run(svc, "cat", "/tmp/"+name+".log")
		if strings.Contains(log, text) {
			return log
		}
	}
	t.Fatalf("%s in %s never logged %q:\n%s", name, svc, text, log)
	return ""
}

// stopProcess ends the process `name` that process started in container svc, and waits until it
// is gone (so a server sees its client leave, and a TUN or a port is free again).
func stopProcess(t *testing.T, svc, name string) {
	t.Helper()
	must(t, svc, "sh", "-c", fmt.Sprintf("p=$(cat /tmp/%s.pid); kill $p; "+
		"for i in $(seq 100); do kill -0 $p 2>/dev/null || exit 0; sleep 0.05; done; exit 1", name))
}
