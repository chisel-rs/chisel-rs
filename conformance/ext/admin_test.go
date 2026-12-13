package ext_test

// Fleet admin's CLI (decision 0015 §12): `chisel admin` plans, pushes and rolls back a node's
// pushed config, behind --extended, with exit codes a script can read.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jpillora/chisel/conformance/ext"
	"github.com/jpillora/chisel/conformance/harness"
)

// adminFleet is a node an operator key may push to, and the admin's files.
type adminFleet struct {
	key            harness.ClientKey
	fleet, desired string
}

func startAdminFleet(t *testing.T) adminFleet {
	t.Helper()
	dir := t.TempDir()
	key := harness.NewClientKey(t)
	bob := harness.NewClientKey(t)
	ids := map[string]any{
		"ops": map[string]any{
			"keys": []string{key.Public},
			"admin": map[string]any{"role": "operator", "scopes": []string{"identities"},
				"not_after": "2099-01-01T00:00:00Z", "signers": []string{key.Fingerprint}},
		},
		"bob": map[string]any{"keys": []string{bob.Public}},
	}
	identities := filepath.Join(dir, "identities.json")
	writeJSON(t, identities, ids)
	srv := harness.StartServer(t, harness.Extended("rust", "--extension-domain", ext.Domain,
		"--identities", identities, "--admin", "--admin-name", "gw",
		"--admin-max-grant", "30000")...)
	m := regexp.MustCompile(`Fingerprint (\S+)`).FindStringSubmatch(srv.Logs())
	if m == nil {
		t.Fatalf("no fingerprint in the node's log:\n%s", srv.Logs())
	}
	f := adminFleet{key: key, fleet: filepath.Join(dir, "fleet.json"),
		desired: filepath.Join(dir, "desired.json")}
	writeJSON(t, f.fleet, map[string]any{"fleet": "lab", "nodes": map[string]any{"gw": map[string]any{
		"url":         fmt.Sprintf("http://127.0.0.1:%d", srv.Port),
		"fingerprint": "SHA256:" + strings.TrimRight(m[1], "="),
	}}})
	return f
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// admin runs `chisel admin --extended …` with the fleet's files; its exit code and output.
func (f adminFleet) admin(t *testing.T, args ...string) (int, string) {
	t.Helper()
	all := append([]string{"admin", "--extended", "--extension-domain", ext.Domain,
		"--fleet", f.fleet, "--key", f.key.Path}, args...)
	p := harness.Spawn(t, harness.Cmd{Bin: harness.ClientBin(t), Args: all})
	code := p.WaitExit(t, 60*time.Second)
	return code, p.Logs()
}

// Without --extended, `chisel admin` is a usage error.
func TestExtAdminNeedsExtended(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	p := harness.Spawn(t, harness.Cmd{Bin: harness.ClientBin(t),
		Args: []string{"admin", "--fleet", "fleet.json", "describe"}})
	if code := p.WaitExit(t, 20*time.Second); code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, p.Logs())
	}
	if !strings.Contains(p.Logs(), "command admin requires --extended") {
		t.Fatalf("no usage error:\n%s", p.Logs())
	}
}

// Plan changes nothing, push applies, rollback goes back, and each exit code says how it went.
func TestExtAdminPlanPushRollback(t *testing.T) {
	harness.RequireCombo(t, "rust", "rust")
	f := startAdminFleet(t)
	push := func(max int) (int, string) {
		writeJSON(t, f.desired, map[string]any{"gw": map[string]any{
			"identities": map[string]any{"bob": map[string]any{"mappings": map[string]any{"max": max}}}}})
		return f.admin(t, "push", "--desired", f.desired)
	}
	writeJSON(t, f.desired, map[string]any{"gw": map[string]any{
		"identities": map[string]any{"bob": map[string]any{"mappings": map[string]any{"max": 2}}}}})
	if code, out := f.admin(t, "plan", "--desired", f.desired); code != 0 ||
		!strings.Contains(out, "identities.bob.mappings") {
		t.Fatalf("plan: exit %d:\n%s", code, out)
	}
	if code, out := push(2); code != 0 || !strings.Contains(out, "gw: applied generation 1") {
		t.Fatalf("push: exit %d:\n%s", code, out)
	}
	if code, out := push(3); code != 0 || !strings.Contains(out, "gw: applied generation 2") {
		t.Fatalf("second push: exit %d:\n%s", code, out)
	}
	if code, out := f.admin(t, "rollback", "gw"); code != 0 ||
		!strings.Contains(out, "gw: rolled back to generation 1, as generation 3") {
		t.Fatalf("rollback: exit %d:\n%s", code, out)
	}
	// The rollback moved the bundle in force behind the drift record: refused, exit 4.
	if code, out := push(4); code != 4 || !strings.Contains(out, "drifted") {
		t.Fatalf("push over drift: exit %d, want 4:\n%s", code, out)
	}
	writeJSON(t, f.desired, map[string]any{"nas": map[string]any{}})
	if code, out := f.admin(t, "push", "--desired", f.desired); code != 1 {
		t.Fatalf("a node not in the fleet file: exit %d, want 1:\n%s", code, out)
	}
}
