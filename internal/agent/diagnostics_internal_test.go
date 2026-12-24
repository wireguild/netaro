package agent

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestEngineDiagnostics(t *testing.T) {
	const marker = "netaro-test-credential"
	out, err := runTool(marker, "sh", "-c", `value=$(cat); echo "$value"; echo "$value" >&2; exit 7`)
	var failure *exec.ExitError
	if !errors.As(err, &failure) || failure.ExitCode() != 7 {
		t.Fatal("missing engine exit status")
	}
	if out != "" || strings.Contains(err.Error(), marker) || len(failure.Stderr) != 0 {
		t.Fatal("failed tool retained engine output")
	}
}

func TestEngineBoundsInheritedPipes(t *testing.T) {
	// A helper can exit with its output still open in a descendant.
	out, err := runTool("", "sh", "-c", "sleep 6 & printf partial")
	if !errors.Is(err, exec.ErrWaitDelay) || out != "" {
		t.Fatalf("got %q, %v; want discarded output and ErrWaitDelay", out, err)
	}
}
