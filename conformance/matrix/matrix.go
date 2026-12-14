// Package matrix runs the conformance suite across the four
// {go,rust} client x {go,rust} server combinations.
package matrix

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Combo is one client/server pairing. Impl values are "go" or "rust".
type Combo struct{ Client, Server string }

// Name is written client-server, e.g. "rust-go" is a Rust client against a Go server.
func (c Combo) Name() string { return c.Client + "-" + c.Server }

// Combos returns the four combinations in a stable order.
func Combos() []Combo {
	return []Combo{{"go", "go"}, {"rust", "go"}, {"go", "rust"}, {"rust", "rust"}}
}

// SelectCombos parses a comma-separated list of combo names (e.g.
// "rust-go,go-go"). Empty selects all. The result is in Combos() order.
func SelectCombos(spec string) ([]Combo, error) {
	if strings.TrimSpace(spec) == "" {
		return Combos(), nil
	}
	want := map[string]bool{}
	for _, n := range strings.Split(spec, ",") {
		want[strings.TrimSpace(n)] = true
	}
	var out []Combo
	for _, c := range Combos() {
		if want[c.Name()] {
			out = append(out, c)
			delete(want, c.Name())
		}
	}
	for n := range want {
		return nil, fmt.Errorf("unknown combo %q (valid: go-go, rust-go, go-rust, rust-rust)", n)
	}
	return out, nil
}

// PortRangeEnv names the env var carrying a combo's "lo-hi" FreePort range, so
// concurrently running combos never hand out the same port.
const PortRangeEnv = "CHISEL_PORT_RANGE"

// portRange gives combo index i its own slice of 20000-39999, below the
// kernel's ephemeral range (32768+ would clash, so stay under 32000).
func portRange(i int) string {
	const base, size = 20000, 2500
	return fmt.Sprintf("%d-%d", base+i*size, base+(i+1)*size-1)
}

// Bins holds the path to each implementation's binary. Rust may be empty or
// point at a file that does not exist yet. Example is chisel-ext-example (decision 0016
// §10), the Rust binary with the example extension registered, for the extension lane only.
type Bins struct{ Go, Rust, Example string }

// ErrTestsFailed is what a Runner returns when the suite ran but some tests failed.
var ErrTestsFailed = errors.New("tests failed")

// Runner runs the suite with the given environment and returns `go test -json` output.
// It returns ErrTestsFailed (or wraps it) when the suite ran with failures.
type Runner func(env []string) ([]byte, error)

// Config configures Run.
type Config struct {
	Bins   Bins
	OutDir string
	Runner Runner
	Combos []Combo // nil means all
	// ExportImpls tells each combo's tests which implementation each side is, through
	// ImplEnvs. Only the extension lane sets it: the parity suite stays implementation-blind.
	ExportImpls bool
}

// ImplEnvs name the variables carrying each side's implementation ("go" or "rust") in the
// extension lane (decision 0005 §6), for the client and the server.
var ImplEnvs = [2]string{"CHISEL_CLIENT_IMPL", "CHISEL_SERVER_IMPL"}

// ExampleEnv names the variable carrying Bins.Example to the extension lane's tests
// (harness.ExampleBinEnv).
const ExampleEnv = "CHISEL_EXAMPLE_BIN"

// Result is the outcome of one combo.
type Result struct {
	Combo  Combo
	File   string
	Passed bool
}

// Run runs the selected combos concurrently and writes OutDir/<combo>.json.
// Test failures are recorded in the results, not returned as errors. Results
// are in combo order.
func Run(cfg Config) ([]Result, error) {
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}
	combos := cfg.Combos
	if combos == nil {
		combos = Combos()
	}
	results := make([]Result, len(combos))
	errs := make([]error, len(combos))
	var wg sync.WaitGroup
	for i, c := range combos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = cfg.runCombo(i, c)
		}()
	}
	wg.Wait()
	return results, errors.Join(errs...)
}

func (cfg Config) runCombo(i int, c Combo) (Result, error) {
	env := append(cleanEnv(os.Environ()),
		"CHISEL_CLIENT_BIN="+cfg.binFor(c.Client),
		"CHISEL_SERVER_BIN="+cfg.binFor(c.Server),
		PortRangeEnv+"="+portRange(i),
	)
	if cfg.ExportImpls {
		env = append(env, ImplEnvs[0]+"="+c.Client, ImplEnvs[1]+"="+c.Server,
			ExampleEnv+"="+cfg.present(cfg.Bins.Example, "missing-example-binary"))
	}
	out, err := cfg.Runner(env)
	passed := err == nil
	if err != nil && !errors.Is(err, ErrTestsFailed) {
		return Result{Combo: c}, err
	}
	file := filepath.Join(cfg.OutDir, c.Name()+".json")
	if werr := os.WriteFile(file, out, 0o644); werr != nil {
		return Result{Combo: c}, werr
	}
	return Result{Combo: c, File: file, Passed: passed}, nil
}

// cleanEnv drops any ambient CHISEL_CLIENT_BIN/CHISEL_SERVER_BIN, port range and
// implementation variables, so only the matrix's own values reach the child.
func cleanEnv(env []string) []string {
	owned := []string{"CHISEL_CLIENT_BIN", "CHISEL_SERVER_BIN", PortRangeEnv, ImplEnvs[0], ImplEnvs[1], ExampleEnv}
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(owned, name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// binFor resolves an implementation to a binary path. A missing Rust binary
// maps to a path that does not exist, so the harness fails every test rather
// than silently falling back to Go.
func (c Config) binFor(impl string) string {
	if impl == "rust" {
		return c.present(c.Bins.Rust, "missing-rust-binary")
	}
	return c.Bins.Go
}

// present is the built binary p, or, if it is unset or absent, a path under OutDir named
// missing that does not exist.
func (c Config) present(p, missing string) string {
	if _, err := os.Stat(p); p == "" || err != nil {
		return filepath.Join(c.OutDir, missing)
	}
	return p
}

// TargetDir is where cargo puts the build output of the workspace at root: CARGO_TARGET_DIR
// if set, else the target_directory `cargo metadata` reports there, else root/target (no
// workspace to ask). The output may live outside the repo (a shared cache), so nothing may
// assume root/target.
func TargetDir(root string) string {
	if dir := os.Getenv("CARGO_TARGET_DIR"); dir != "" {
		return dir
	}
	cmd := exec.Command("cargo", "metadata", "--format-version", "1", "--no-deps")
	cmd.Dir = root
	if out, err := cmd.Output(); err == nil {
		var meta struct {
			TargetDirectory string `json:"target_directory"`
		}
		if json.Unmarshal(out, &meta) == nil && meta.TargetDirectory != "" {
			return meta.TargetDirectory
		}
	}
	return filepath.Join(root, "target")
}

// RustBinary returns the release binary built from the Cargo workspace at root, if present.
func RustBinary(root string) (string, bool) { return releaseBinary(root, "chisel") }

// ExampleBinary returns chisel-ext-example built from the Cargo workspace at root, if present.
func ExampleBinary(root string) (string, bool) { return releaseBinary(root, "chisel-ext-example") }

// ExampleBuildArgs is the cargo command line that builds ExampleBinary.
var ExampleBuildArgs = []string{"build", "--release", "-p", "chisel-rs-ext-example", "--features", "chisel-rs-ext-example/ext", "--bin", "chisel-ext-example"}

func releaseBinary(root, name string) (string, bool) {
	p := filepath.Join(TargetDir(root), "release", name)
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p, true
	}
	return "", false
}

// PrebuiltBins reads binaries built by an earlier CI job from CHISEL_GO_BIN,
// CHISEL_RUST_BIN and CHISEL_RUST_EXAMPLE_BIN (via getenv). ok is false unless
// CHISEL_GO_BIN is set, meaning the caller should build them itself.
func PrebuiltBins(getenv func(string) string) (Bins, bool) {
	goBin := getenv("CHISEL_GO_BIN")
	if goBin == "" {
		return Bins{}, false
	}
	return Bins{Go: goBin, Rust: getenv("CHISEL_RUST_BIN"), Example: getenv("CHISEL_RUST_EXAMPLE_BIN")}, true
}

// Lane is the set of tests a matrix/ratchet run covers: the fast default, or
// the opt-in slow lane (SLOW=1) for default-value and timing behaviours that
// need real waits (docs/slow-lane.md).
type Lane struct {
	Slow       bool
	Run        string   // `go test -run` pattern; empty runs everything
	Count      int      // runs of each test (go test -count), so flakes show; 1 by default
	ExpectDir  string   // where <combo>.txt expectations live
	ExcludeDir string   // a platform lane's <combo>.exclude files, subtracted from ExpectDir's lists ("" = none)
	ResultsDir string   // where <combo>.json results are written
	Env        []string // extra environment for the test process
	// Extended (EXTENDED=1, decision 0005 §5) reruns the parity suite with every Rust binary
	// started with --extended (cmd/matrix wraps it in cmd/extshim), against the same
	// expectations: extension mode alone must change nothing a test can see.
	Extended bool
	// Ext (EXT=1, decision 0005 §6) runs the extension suite, conformance/ext, against
	// expectations/ext, with ExportImpls set.
	Ext         bool
	ExportImpls bool   // tell the tests each side's implementation (Config.ExportImpls)
	Pkg         string // the package `go test` runs; "" is "." (the parity suite)
}

// LaneFor reads SLOW, RUN and COUNT via getenv. The slow lane runs only
// TestSlow* tests against expectations/slow, and sets CHISEL_SLOW=1 so they
// stop skipping. COUNT (default 1; FromEnv rejects a bad value) is how many
// times each test runs.
func LaneFor(getenv func(string) string) Lane {
	l := Lane{Run: getenv("RUN"), Count: 1, ExpectDir: "expectations", ResultsDir: "results"}
	if n, err := strconv.Atoi(getenv("COUNT")); err == nil && n > 0 {
		l.Count = n
	}
	// The extension lanes stand alone (FromEnv rejects mixing them with SLOW or a platform).
	if getenv("EXTENDED") != "" {
		l.Extended, l.ResultsDir = true, path.Join(l.ResultsDir, "extended")
		return l
	}
	if getenv("EXT") != "" {
		l.Ext, l.ExportImpls, l.Pkg = true, true, "./ext"
		l.ExpectDir, l.ResultsDir = path.Join(l.ExpectDir, "ext"), path.Join(l.ResultsDir, "ext")
		return l
	}
	// A platform lane (CONFORMANCE_OS) expects Linux's lists minus its own exclusions, and has its
	// own results. Linux, the gate, has no exclusions.
	if goos := getenv(OSEnv); goos != "" {
		l.ExcludeDir, l.ResultsDir = path.Join(l.ExpectDir, goos), path.Join(l.ResultsDir, goos)
	}
	if getenv("SLOW") == "" {
		return l
	}
	l.Slow, l.ExpectDir, l.ResultsDir = true, path.Join(l.ExpectDir, "slow"), path.Join(l.ResultsDir, "slow")
	if l.ExcludeDir != "" {
		l.ExcludeDir = path.Join(l.ExcludeDir, "slow")
	}
	l.Env = []string{"CHISEL_SLOW=1"}
	if l.Run == "" {
		l.Run = "^TestSlow"
	}
	return l
}

// OSEnv names the platform lane: "macos" or "windows" (crs-82p). Unset is Linux, whose
// expectations are the gate. Not "OS": Windows sets OS=Windows_NT itself.
const OSEnv = "CONFORMANCE_OS"

// PlatformLanes are the values OSEnv accepts.
var PlatformLanes = []string{"macos", "windows"}

// Args returns the `go test` arguments for the lane: JSON output, Count runs
// of each test (at least one), the Run filter if any, and a 30 minute timeout
// for the slow lane.
func (l Lane) Args() []string {
	args := []string{"test"}
	if l.Slow {
		args = append(args, "-timeout", "30m")
	}
	args = append(args, "-json", fmt.Sprintf("-count=%d", max(l.Count, 1)))
	if l.Run != "" {
		args = append(args, "-run", l.Run)
	}
	pkg := l.Pkg
	if pkg == "" {
		pkg = "."
	}
	return append(args, pkg)
}

// Selection is what one run of a conformance command covers: the lane and
// the combos. cmd/matrix, cmd/ratchet and cmd/summary all read it with FromEnv,
// so they always agree on which results and expectations they mean.
type Selection struct {
	Lane
	Combos []Combo
}

// FromEnv reads the lane (SLOW, RUN, COUNT; see LaneFor) and the combos (COMBO, a
// comma-separated list; empty selects all) via getenv.
func FromEnv(getenv func(string) string) (Selection, error) {
	if c := getenv("COUNT"); c != "" {
		if n, err := strconv.Atoi(c); err != nil || n < 1 {
			return Selection{}, fmt.Errorf("COUNT=%q: want a positive number of runs per test", c)
		}
	}
	if goos := getenv(OSEnv); goos != "" && !slices.Contains(PlatformLanes, goos) {
		return Selection{}, fmt.Errorf("%s=%q: want one of %v (Linux is the default lane)", OSEnv, goos, PlatformLanes)
	}
	ext, extended := getenv("EXT") != "", getenv("EXTENDED") != ""
	switch {
	case ext && extended:
		return Selection{}, errors.New("EXT=1 and EXTENDED=1 are separate lanes: run one at a time")
	case (ext || extended) && getenv("SLOW") != "":
		return Selection{}, errors.New("SLOW=1 cannot be combined with EXT=1 or EXTENDED=1")
	case (ext || extended) && getenv(OSEnv) != "":
		return Selection{}, fmt.Errorf("%s cannot be combined with EXT=1 or EXTENDED=1", OSEnv)
	}
	combos, err := SelectCombos(getenv("COMBO"))
	if err != nil {
		return Selection{}, err
	}
	return Selection{Lane: LaneFor(getenv), Combos: combos}, nil
}

// Names returns the selected combo names, in Combos() order.
func (s Selection) Names() []string {
	names := make([]string, len(s.Combos))
	for i, c := range s.Combos {
		names[i] = c.Name()
	}
	return names
}
