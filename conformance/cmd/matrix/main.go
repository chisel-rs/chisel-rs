// Command matrix builds both implementations and runs the conformance suite
// for the four client x server combos, writing go test -json output to
// conformance/results/<combo>.json.
//
// Exit status is non-zero only if go-go (the reference) fails or the matrix
// itself cannot run (set CHISEL_GO_BIN / CHISEL_RUST_BIN, and CHISEL_RUST_EXAMPLE_BIN for
// EXT=1, to skip the build); failures in Rust combos are expected until the port lands.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/jpillora/chisel/conformance/matrix"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "matrix:", err)
		os.Exit(1)
	}
}

func run() error {
	confDir, err := os.Getwd()
	if err != nil {
		return err
	}
	sel, err := matrix.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	root := filepath.Dir(confDir)
	tmp, err := os.MkdirTemp("", "chisel-matrix-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	bins, ok := matrix.PrebuiltBins(os.Getenv)
	if !ok {
		var err error
		if bins, err = build(root, tmp, sel.Ext); err != nil {
			return err
		}
	}
	if sel.Extended && bins.Rust != "" {
		if bins.Rust, err = buildShim(confDir, tmp, bins.Rust); err != nil {
			return err
		}
	}
	results, err := matrix.Run(matrix.Config{
		Combos:      sel.Combos,
		Bins:        bins,
		OutDir:      filepath.Join(confDir, sel.ResultsDir),
		Runner:      goTestRunner(confDir, sel.Lane),
		ExportImpls: sel.ExportImpls,
	})
	if err != nil {
		return err
	}
	return report(results)
}

// build compiles Go chisel into tmp and (incrementally) the Rust release
// binary, and with example chisel-ext-example for the extension lane. A failed or
// absent Rust build yields an empty path, which makes every Rust combo (or every
// test of the example) fail rather than crash the matrix.
func build(root, tmp string, example bool) (matrix.Bins, error) {
	goBin := filepath.Join(tmp, "chisel-go")
	if err := runIn(filepath.Join(root, "upstream", "chisel"), "go", "build", "-o", goBin, "."); err != nil {
		return matrix.Bins{}, fmt.Errorf("building Go chisel: %w", err)
	}
	if _, err := os.Stat(filepath.Join(root, "Cargo.toml")); err != nil {
		fmt.Fprintln(os.Stderr, "matrix: Cargo.toml not present, Rust combos will fail")
	} else if err := runIn(root, "cargo", "build", "--release"); err != nil {
		fmt.Fprintln(os.Stderr, "matrix: cargo build failed, treating Rust binary as missing:", err)
	}
	rustBin, _ := matrix.RustBinary(root)
	bins := matrix.Bins{Go: goBin, Rust: rustBin}
	if example {
		if err := runIn(root, "cargo", matrix.ExampleBuildArgs...); err != nil {
			fmt.Fprintln(os.Stderr, "matrix: building chisel-ext-example failed, treating it as missing:", err)
		}
		bins.Example, _ = matrix.ExampleBinary(root)
	}
	return bins, nil
}

// buildShim builds cmd/extshim into tmp for the EXTENDED=1 lane: the Rust binary rust,
// started with --extended after the subcommand (decision 0005 §5).
func buildShim(confDir, tmp, rust string) (string, error) {
	abs, err := filepath.Abs(rust)
	if err != nil {
		return "", err
	}
	shim := filepath.Join(tmp, "chisel-rust-extended")
	ldflags := fmt.Sprintf("-X 'main.target=%s'", abs)
	if err := runIn(confDir, "go", "build", "-ldflags", ldflags, "-o", shim, "./cmd/extshim"); err != nil {
		return "", fmt.Errorf("building the --extended shim: %w", err)
	}
	return shim, nil
}

// goTestRunner runs the lane's tests (see matrix.LaneFor) once per call.
func goTestRunner(confDir string, lane matrix.Lane) matrix.Runner {
	return func(env []string) ([]byte, error) {
		cmd := exec.Command("go", lane.Args()...)
		cmd.Dir = confDir
		cmd.Env = append(env, lane.Env...)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.Bytes(), matrix.ErrTestsFailed
		}
		return out.Bytes(), err
	}
}

func runIn(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

// report prints one line per combo and fails only if the go-go reference failed.
func report(results []matrix.Result) error {
	var refFailed bool
	for _, r := range results {
		status := "FAIL"
		if r.Passed {
			status = "ok"
		}
		fmt.Printf("%-10s %-4s %s\n", r.Combo.Name(), status, r.File)
		refFailed = refFailed || (r.Combo == matrix.Combos()[0] && !r.Passed)
	}
	if refFailed {
		return errors.New("go-go (reference) failed")
	}
	return nil
}
