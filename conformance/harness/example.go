package harness

import (
	"os"
	"testing"
)

// ExampleBinEnv names the variable carrying the path of chisel-ext-example (decision 0016
// §10): the stock chisel command line with the example extension registered, so
// `--extension example` turns it on. Only the extension lane (EXT=1) sets it.
const ExampleBinEnv = "CHISEL_EXAMPLE_BIN"

// UseExample runs every chisel-rs side of this test as chisel-ext-example instead of the
// stock binary, for the extension API's tests (decision 0016). A Go side stays Go chisel. It
// fails the test if the lane did not provide the binary, so a missing build is never a skip.
func UseExample(t *testing.T) {
	t.Helper()
	bin := os.Getenv(ExampleBinEnv)
	if bin == "" {
		t.Fatalf("%s is unset: the extension lane (EXT=1) builds chisel-ext-example", ExampleBinEnv)
	}
	if ClientImpl() == "rust" {
		t.Setenv("CHISEL_CLIENT_BIN", bin)
	}
	if ServerImpl() == "rust" {
		t.Setenv("CHISEL_SERVER_BIN", bin)
	}
}
