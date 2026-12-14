package matrix_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jpillora/chisel/conformance/matrix"
)

func names(cs []matrix.Combo) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name())
	}
	return out
}

func TestCombosAreClientServer(t *testing.T) {
	got := names(matrix.Combos())
	want := []string{"go-go", "rust-go", "go-rust", "rust-rust"}
	if !slices.Equal(got, want) {
		t.Fatalf("combos = %v, want %v", got, want)
	}
}

func envOf(env []string, key string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

// fakeRunner records the env of each invocation and returns canned output.
// Combos may run concurrently, so envs are kept sorted by port range, which
// is assigned in combo order (a stable sort keeps arrival order when unset).
type fakeRunner struct {
	mu   sync.Mutex
	envs [][]string
}

func (f *fakeRunner) run(env []string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envs = append(f.envs, env)
	slices.SortStableFunc(f.envs, func(a, b []string) int {
		return strings.Compare(envOf(a, "CHISEL_PORT_RANGE"), envOf(b, "CHISEL_PORT_RANGE"))
	})
	return []byte(`{"Action":"pass"}` + "\n"), nil
}

func TestRunWritesFourResultFilesWiringBins(t *testing.T) {
	dir := t.TempDir()
	goBin := filepath.Join(dir, "chisel-go")
	rustBin := filepath.Join(dir, "chisel-rust")
	for _, p := range []string{goBin, rustBin} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "results")
	fr := &fakeRunner{}
	res, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: goBin, Rust: rustBin}, OutDir: out, Runner: fr.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 4 || len(fr.envs) != 4 {
		t.Fatalf("results=%d runs=%d, want 4", len(res), len(fr.envs))
	}
	for i, c := range matrix.Combos() {
		if _, err := os.Stat(filepath.Join(out, c.Name()+".json")); err != nil {
			t.Errorf("missing result file for %s: %v", c.Name(), err)
		}
		env := fr.envs[i]
		bin := map[string]string{"go": goBin, "rust": rustBin}
		if got := envOf(env, "CHISEL_CLIENT_BIN"); got != bin[c.Client] {
			t.Errorf("%s client bin = %q", c.Name(), got)
		}
		if got := envOf(env, "CHISEL_SERVER_BIN"); got != bin[c.Server] {
			t.Errorf("%s server bin = %q", c.Name(), got)
		}
	}
}

func TestMissingRustBinaryDoesNotCrashAndPointsAtNonexistentPath(t *testing.T) {
	dir := t.TempDir()
	goBin := filepath.Join(dir, "chisel-go")
	if err := os.WriteFile(goBin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	res, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: goBin, Rust: filepath.Join(dir, "nope")}, OutDir: dir, Runner: fr.run})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 4 {
		t.Fatalf("results = %d, want 4", len(res))
	}
	for i, c := range matrix.Combos() {
		for _, k := range []string{"CHISEL_CLIENT_BIN", "CHISEL_SERVER_BIN"} {
			v := envOf(fr.envs[i], k)
			if v == "" {
				t.Fatalf("%s: %s unset (must be set so the harness doesn't fall back to Go)", c.Name(), k)
			}
			if c.Client == "rust" && k == "CHISEL_CLIENT_BIN" || c.Server == "rust" && k == "CHISEL_SERVER_BIN" {
				if _, err := os.Stat(v); err == nil {
					t.Errorf("%s: %s=%q exists, want nonexistent", c.Name(), k, v)
				}
			}
		}
	}
}

func TestFailingRunIsRecordedNotFatal(t *testing.T) {
	dir := t.TempDir()
	runner := func(env []string) ([]byte, error) {
		return []byte(`{"Action":"fail"}` + "\n"), matrix.ErrTestsFailed
	}
	res, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: "g", Rust: ""}, OutDir: dir, Runner: runner})
	if err != nil {
		t.Fatalf("test failures must not be an error: %v", err)
	}
	for _, r := range res {
		if r.Passed {
			t.Errorf("%s marked passed", r.Combo.Name())
		}
		if b, _ := os.ReadFile(r.File); !strings.Contains(string(b), "fail") {
			t.Errorf("%s: output not saved", r.Combo.Name())
		}
	}
}

// writeBin makes a stand-in executable at bin, creating its directory.
func writeBin(t *testing.T, bin string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The build output may be outside the repo: CARGO_TARGET_DIR says where (crs-1uzo).
func TestTargetDirFollowsCargoTargetDir(t *testing.T) {
	root := t.TempDir()
	out := t.TempDir()
	t.Setenv("CARGO_TARGET_DIR", out)
	if got := matrix.TargetDir(root); got != out {
		t.Fatalf("TargetDir = %q, want %q", got, out)
	}
	bin := filepath.Join(out, "release", "chisel")
	writeBin(t, bin)
	if p, ok := matrix.RustBinary(root); !ok || p != bin {
		t.Fatalf("RustBinary = %q, %v; want %q", p, ok, bin)
	}
}

// With no CARGO_TARGET_DIR and no workspace to ask, the default is root/target.
func TestTargetDirDefaultsToTargetUnderRoot(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CARGO_TARGET_DIR", "")
	if got, want := matrix.TargetDir(root), filepath.Join(root, "target"); got != want {
		t.Fatalf("TargetDir = %q, want %q", got, want)
	}
}

func TestRustBinaryDiscovery(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CARGO_TARGET_DIR", "")
	if p, ok := matrix.RustBinary(root); ok {
		t.Fatalf("found %q in empty tree", p)
	}
	bin := filepath.Join(matrix.TargetDir(root), "release", "chisel")
	writeBin(t, bin)
	if p, ok := matrix.RustBinary(root); !ok || p != bin {
		t.Fatalf("RustBinary = %q, %v; want %q", p, ok, bin)
	}
}

// Ambient CHISEL_*_BIN from the caller's shell must not leak into the combos:
// each child env carries exactly one value per key, the matrix's own.
func TestRunDoesNotLeakAmbientBinEnv(t *testing.T) {
	dir := t.TempDir()
	ambient := filepath.Join(dir, "ambient")
	if err := os.WriteFile(ambient, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHISEL_CLIENT_BIN", ambient)
	t.Setenv("CHISEL_SERVER_BIN", ambient)
	fr := &fakeRunner{}
	if _, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: "g", Rust: filepath.Join(dir, "nope")}, OutDir: dir, Runner: fr.run}); err != nil {
		t.Fatal(err)
	}
	for i, c := range matrix.Combos() {
		for _, k := range []string{"CHISEL_CLIENT_BIN", "CHISEL_SERVER_BIN"} {
			n := 0
			for _, kv := range fr.envs[i] {
				if strings.HasPrefix(kv, k+"=") {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: %s appears %d times in child env, want 1", c.Name(), k, n)
			}
			if got := envOf(fr.envs[i], k); got == ambient {
				t.Errorf("%s: %s leaked ambient value", c.Name(), k)
			}
		}
	}
}

func TestSelectCombos(t *testing.T) {
	all, err := matrix.SelectCombos("")
	if err != nil || !slices.Equal(names(all), names(matrix.Combos())) {
		t.Fatalf("empty spec = %v, %v; want all combos", names(all), err)
	}
	got, err := matrix.SelectCombos("rust-go, go-go")
	if err != nil || !slices.Equal(names(got), []string{"go-go", "rust-go"}) {
		t.Fatalf("got %v, %v; want stable order [go-go rust-go]", names(got), err)
	}
	if _, err := matrix.SelectCombos("rust-go,bogus"); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Fatalf("unknown combo error = %v, want it to name bogus", err)
	}
}

func TestRunOnlyRunsSelectedCombos(t *testing.T) {
	dir := t.TempDir()
	fr := &fakeRunner{}
	sel, _ := matrix.SelectCombos("rust-go")
	res, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: "g"}, OutDir: dir, Runner: fr.run, Combos: sel})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Combo.Name() != "rust-go" || len(fr.envs) != 1 {
		t.Fatalf("results=%v runs=%d, want only rust-go", res, len(fr.envs))
	}
	if _, err := os.Stat(filepath.Join(dir, "go-go.json")); err == nil {
		t.Error("go-go.json written although not selected")
	}
}

// Exact go test arguments per lane: the order matters to nobody but go test,
// yet pinning it keeps Args from drifting.
func TestLaneArgs(t *testing.T) {
	for _, c := range []struct {
		lane matrix.Lane
		want []string
	}{
		{matrix.Lane{}, []string{"test", "-json", "-count=1", "."}},
		{matrix.Lane{Run: "TestTLS"}, []string{"test", "-json", "-count=1", "-run", "TestTLS", "."}},
		{matrix.Lane{Count: 2}, []string{"test", "-json", "-count=2", "."}},
		{matrix.Lane{Slow: true, Run: "^TestSlow", Count: 2}, []string{"test", "-timeout", "30m", "-json", "-count=2", "-run", "^TestSlow", "."}},
		{matrix.Lane{Pkg: "./ext"}, []string{"test", "-json", "-count=1", "./ext"}},
	} {
		if got := c.lane.Args(); !slices.Equal(got, c.want) {
			t.Errorf("%+v: Args = %v, want %v", c.lane, got, c.want)
		}
	}
}

// All combos must be in flight at once, results stay in combo order, and each
// combo gets its own port range so FreePort cannot hand two combos one port.
func TestRunExecutesCombosConcurrentlyWithDisjointPortRanges(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var ranges []string
	arrived := make(chan struct{}, 4)
	release := make(chan struct{})
	runner := func(env []string) ([]byte, error) {
		mu.Lock()
		ranges = append(ranges, envOf(env, matrix.PortRangeEnv))
		mu.Unlock()
		arrived <- struct{}{}
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			return nil, errors.New("combos did not run concurrently")
		}
		return []byte(`{"Action":"pass"}` + "\n"), nil
	}
	go func() {
		for i := 0; i < 4; i++ {
			<-arrived
		}
		close(release)
	}()
	res, err := matrix.Run(matrix.Config{Bins: matrix.Bins{Go: "g"}, OutDir: dir, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names2(res), []string{"go-go", "rust-go", "go-rust", "rust-rust"}) {
		t.Errorf("result order = %v", names2(res))
	}
	var prevHi int
	slices.Sort(ranges)
	for _, r := range ranges {
		var lo, hi int
		if _, err := fmt.Sscanf(r, "%d-%d", &lo, &hi); err != nil || lo <= prevHi && prevHi != 0 || hi-lo < 1000 {
			t.Fatalf("bad or overlapping range %q (prev hi %d) in %v", r, prevHi, ranges)
		}
		prevHi = hi
	}
	if len(ranges) != 4 {
		t.Fatalf("ranges = %v", ranges)
	}
}

func names2(rs []matrix.Result) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Combo.Name())
	}
	return out
}

func TestPrebuiltBinsReadsBothEnvVars(t *testing.T) {
	env := map[string]string{"CHISEL_GO_BIN": "/b/go", "CHISEL_RUST_BIN": "/b/rust"}
	got, ok := matrix.PrebuiltBins(func(k string) string { return env[k] })
	if !ok || got != (matrix.Bins{Go: "/b/go", Rust: "/b/rust"}) {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
}

func TestPrebuiltBinsNeedsGoBin(t *testing.T) {
	// No Go binary means "build here"; a lone Rust path is not a prebuilt set.
	if _, ok := matrix.PrebuiltBins(func(string) string { return "" }); ok {
		t.Fatal("empty env must not count as prebuilt")
	}
	env := map[string]string{"CHISEL_RUST_BIN": "/b/rust"}
	if _, ok := matrix.PrebuiltBins(func(k string) string { return env[k] }); ok {
		t.Fatal("rust-only env must not count as prebuilt")
	}
}

// FromEnv is the one place the commands read COMBO, SLOW and RUN.
func TestFromEnvReadsCombosAndLane(t *testing.T) {
	env := map[string]string{"COMBO": "rust-go,go-go", "SLOW": "1"}
	sel, err := matrix.FromEnv(func(k string) string { return env[k] })
	if err != nil || !slices.Equal(sel.Names(), []string{"go-go", "rust-go"}) {
		t.Fatalf("names = %v, %v", sel.Names(), err)
	}
	if !sel.Slow || sel.ResultsDir != "results/slow" {
		t.Fatalf("lane = %+v", sel.Lane)
	}
	if _, err := matrix.FromEnv(func(k string) string { return map[string]string{"COMBO": "bogus"}[k] }); err == nil {
		t.Fatal("want an error for an unknown combo")
	}
}

func TestLaneDefaultIsTheFastLane(t *testing.T) {
	l := matrix.LaneFor(func(string) string { return "" })
	if l.Slow || l.Run != "" || l.ExpectDir != "expectations" || l.ResultsDir != "results" || len(l.Env) != 0 {
		t.Fatalf("default lane = %+v", l)
	}
}

func TestLaneRunFilterPassesThrough(t *testing.T) {
	l := matrix.LaneFor(func(k string) string {
		if k == "RUN" {
			return "TestTLS"
		}
		return ""
	})
	if l.Run != "TestTLS" {
		t.Fatalf("Run = %q", l.Run)
	}
}

// COUNT=n runs every test n times in one go test process, so a flapping test
// shows two different outcomes in one results file (see outcome.Flaky).
func TestLaneCountRunsEachTestNTimes(t *testing.T) {
	l := matrix.LaneFor(func(k string) string { return map[string]string{"COUNT": "2"}[k] })
	if args := l.Args(); !slices.Contains(args, "-count=2") || slices.Contains(args, "-count=1") {
		t.Fatalf("Args = %v", args)
	}
	if args := matrix.LaneFor(func(string) string { return "" }).Args(); !slices.Contains(args, "-count=1") {
		t.Fatalf("default Args = %v", args)
	}
}

// SLOW=1 selects the opt-in lane: only TestSlow* tests, CHISEL_SLOW=1 so they
// stop skipping, their own expectations and results, and a longer test timeout.
func TestLaneSlowSelectsSlowTestsAndOwnFiles(t *testing.T) {
	l := matrix.LaneFor(func(k string) string {
		if k == "SLOW" {
			return "1"
		}
		return ""
	})
	if !l.Slow || l.Run != "^TestSlow" || l.ExpectDir != "expectations/slow" || l.ResultsDir != "results/slow" {
		t.Fatalf("slow lane = %+v", l)
	}
	if !slices.Contains(l.Env, "CHISEL_SLOW=1") {
		t.Fatalf("slow lane env = %v", l.Env)
	}
	args := l.Args()
	if !slices.Contains(args, "-timeout") || !slices.Contains(args, "^TestSlow") {
		t.Fatalf("slow Args = %v", args)
	}
}

// CONFORMANCE_OS=macos|windows runs a platform lane (crs-82p): it expects Linux's list
// (ExpectDir unchanged) minus that platform's exclusions (ExcludeDir), so a new Linux test
// is expected everywhere without editing more files. Results go to their own directory.
// Windows sets OS=Windows_NT, so the variable is not called OS.
func TestLaneOSExcludesFromLinuxAndHasOwnResults(t *testing.T) {
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	l := matrix.LaneFor(env(map[string]string{"CONFORMANCE_OS": "windows", "OS": "Windows_NT"}))
	if l.ExpectDir != "expectations" || l.ExcludeDir != "expectations/windows" || l.ResultsDir != "results/windows" || l.Slow {
		t.Fatalf("windows lane = %+v", l)
	}
	l = matrix.LaneFor(env(map[string]string{"CONFORMANCE_OS": "macos", "SLOW": "1"}))
	if l.ExpectDir != "expectations/slow" || l.ExcludeDir != "expectations/macos/slow" || l.ResultsDir != "results/macos/slow" || !l.Slow {
		t.Fatalf("macos slow lane = %+v", l)
	}
	if l := matrix.LaneFor(env(map[string]string{"OS": "Windows_NT"})); l.ExpectDir != "expectations" || l.ExcludeDir != "" {
		t.Fatalf("OS alone must not change the lane: %+v", l)
	}
}

func TestFromEnvRejectsAnUnknownOS(t *testing.T) {
	_, err := matrix.FromEnv(func(k string) string { return map[string]string{"CONFORMANCE_OS": "linux"}[k] })
	if err == nil || !strings.Contains(err.Error(), "CONFORMANCE_OS") {
		t.Fatalf("err = %v, want one naming CONFORMANCE_OS (linux is the default lane, not a value)", err)
	}
}

// laneEnv is a getenv over vars.
func laneEnv(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// EXTENDED=1 (decision 0005 §5) reruns the whole parity suite with every Rust binary in
// extension mode, against the same expectations, so its results go to their own directory.
func TestLaneExtendedRerunsTheParitySuiteWithOwnResults(t *testing.T) {
	l := matrix.LaneFor(laneEnv(map[string]string{"EXTENDED": "1"}))
	if !l.Extended || l.Ext || l.ExportImpls || l.ExpectDir != "expectations" || l.ResultsDir != "results/extended" || l.Run != "" {
		t.Fatalf("extended lane = %+v", l)
	}
	if args := l.Args(); args[len(args)-1] != "." {
		t.Fatalf("extended Args = %v, want the parity package", args)
	}
}

// EXT=1 (decision 0005 §6) runs the extension suite, conformance/ext, against
// expectations/ext, and is the only lane that tells the tests which side is Rust.
func TestLaneExtRunsTheExtPackageWithImpls(t *testing.T) {
	l := matrix.LaneFor(laneEnv(map[string]string{"EXT": "1", "COUNT": "2"}))
	if !l.Ext || l.Extended || !l.ExportImpls || l.ExpectDir != "expectations/ext" || l.ResultsDir != "results/ext" {
		t.Fatalf("ext lane = %+v", l)
	}
	want := []string{"test", "-json", "-count=2", "./ext"}
	if args := l.Args(); !slices.Equal(args, want) {
		t.Fatalf("ext Args = %v, want %v", args, want)
	}
}

// The extension lanes stand alone: each has one set of expectations and results.
func TestFromEnvRejectsMixedExtensionLanes(t *testing.T) {
	for _, vars := range []map[string]string{
		{"EXT": "1", "EXTENDED": "1"},
		{"EXT": "1", "SLOW": "1"},
		{"EXTENDED": "1", "SLOW": "1"},
		{"EXT": "1", "CONFORMANCE_OS": "macos"},
		{"EXTENDED": "1", "CONFORMANCE_OS": "windows"},
	} {
		if _, err := matrix.FromEnv(laneEnv(vars)); err == nil {
			t.Errorf("%v: want an error", vars)
		}
	}
	for _, vars := range []map[string]string{{"EXT": "1"}, {"EXTENDED": "1", "COMBO": "rust-go"}} {
		if _, err := matrix.FromEnv(laneEnv(vars)); err != nil {
			t.Errorf("%v: %v", vars, err)
		}
	}
}

// With ExportImpls (the ext lane only) each combo's process learns which implementation
// each side is; otherwise the parity suite stays implementation-blind, even if the
// variables are set in the ambient environment.
func TestRunExportsImplsOnlyWhenAsked(t *testing.T) {
	t.Setenv("CHISEL_CLIENT_IMPL", "ambient")
	t.Setenv("CHISEL_SERVER_IMPL", "ambient")
	for _, export := range []bool{false, true} {
		fr := &fakeRunner{}
		_, err := matrix.Run(matrix.Config{OutDir: t.TempDir(), Runner: fr.run, ExportImpls: export})
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range matrix.Combos() {
			client, server := envOf(fr.envs[i], "CHISEL_CLIENT_IMPL"), envOf(fr.envs[i], "CHISEL_SERVER_IMPL")
			if export && (client != c.Client || server != c.Server) {
				t.Errorf("%s: impls = %q, %q", c.Name(), client, server)
			}
			if !export && (client != "" || server != "") {
				t.Errorf("%s: impls leaked into the parity suite: %q, %q", c.Name(), client, server)
			}
		}
	}
}

// Decision 0016 §10: CI builds chisel-ext-example beside the other binaries and hands it over
// in CHISEL_RUST_EXAMPLE_BIN.
func TestPrebuiltBinsReadsTheExampleBin(t *testing.T) {
	env := map[string]string{"CHISEL_GO_BIN": "/b/go", "CHISEL_RUST_BIN": "/b/rust", "CHISEL_RUST_EXAMPLE_BIN": "/b/example"}
	got, ok := matrix.PrebuiltBins(func(k string) string { return env[k] })
	if !ok || got != (matrix.Bins{Go: "/b/go", Rust: "/b/rust", Example: "/b/example"}) {
		t.Fatalf("got %+v ok=%v", got, ok)
	}
}

func TestExampleBinaryDiscovery(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CARGO_TARGET_DIR", "")
	if p, ok := matrix.ExampleBinary(root); ok {
		t.Fatalf("found %q in empty tree", p)
	}
	bin := filepath.Join(matrix.TargetDir(root), "release", "chisel-ext-example")
	writeBin(t, bin)
	if p, ok := matrix.ExampleBinary(root); !ok || p != bin {
		t.Fatalf("ExampleBinary = %q, %v; want %q", p, ok, bin)
	}
}

// The extension lane (ExportImpls) hands the example binary to its tests, a missing one as a
// path that does not exist so they fail; the parity suite never sees it, even from the
// ambient environment.
func TestRunExportsTheExampleBinOnlyToTheExtLane(t *testing.T) {
	t.Setenv(harnessExampleBinEnv, "ambient")
	dir := t.TempDir()
	example := filepath.Join(dir, "chisel-ext-example")
	writeBin(t, example)
	for _, tc := range []struct {
		export  bool
		example string
		want    func(string) bool
	}{
		{false, example, func(got string) bool { return got == "" }},
		{true, example, func(got string) bool { return got == example }},
		{true, filepath.Join(dir, "nope"), func(got string) bool {
			_, err := os.Stat(got)
			return got != "" && got != "ambient" && err != nil
		}},
	} {
		fr := &fakeRunner{}
		cfg := matrix.Config{Bins: matrix.Bins{Example: tc.example}, OutDir: t.TempDir(), Runner: fr.run, ExportImpls: tc.export}
		if _, err := matrix.Run(cfg); err != nil {
			t.Fatal(err)
		}
		for _, env := range fr.envs {
			if got := envOf(env, harnessExampleBinEnv); !tc.want(got) {
				t.Errorf("export=%v example=%q: the tests got %q", tc.export, tc.example, got)
			}
		}
	}
}

// harnessExampleBinEnv is harness.ExampleBinEnv, spelled out: the matrix must not import the
// harness.
const harnessExampleBinEnv = "CHISEL_EXAMPLE_BIN"
