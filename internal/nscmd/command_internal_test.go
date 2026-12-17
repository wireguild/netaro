package nscmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnterPreservesScopeAndCommandArguments(t *testing.T) {
	for _, tt := range []struct {
		scope Scope
		flags []string
	}{
		{Network, []string{"-n"}},
		{Native, []string{"-m", "-n", "-r", "-w"}},
		{Container, []string{"-m", "-n", "-p", "-r", "-w"}},
	} {
		command := []string{"tool with spaces", "-t", "literal argument"}
		want := slices.Concat([]string{"nsenter", "-t", "123"}, tt.flags, []string{"--"}, command)
		if got := Enter(123, tt.scope, command...); !slices.Equal(got, want) {
			t.Errorf("scope %d: argv = %q, want %q", tt.scope, got, want)
		}
	}
}

func TestRunWithCanceledContextDoesNotStartCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := Run(ctx, "", "sh", "-c", `: > "$1"`, "sh", marker); !errors.Is(err, context.Canceled) || out != "" {
		t.Errorf("canceled command returned stdout=%q error=%v, want empty stdout and context.Canceled", out, err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat marker after canceled command = %v, want os.ErrNotExist", err)
	}
}
func TestRunReturnsStdoutAndWrappedExitStatus(t *testing.T) {
	out, err := Run(t.Context(), "request\n", "sh", "-c", "read -r line; printf '%s' \"$line\"; printf ' diagnostic ' >&2; exit 7")
	var exit *exec.ExitError
	if out != "request" || !errors.As(err, &exit) || exit.ExitCode() != 7 || !strings.HasSuffix(err.Error(), " diagnostic") {
		t.Fatalf("stdout = %q, error = %v", out, err)
	}
}

func TestRunPreservesCancellationAfterCommandStarts(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, "", "sh", "-c", `printf diagnostic >&2; : > "$1"; exec sleep 30`, "sh", marker)
		done <- err
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("command exited before cancellation: %v", err)
		case <-deadline.C:
			t.Fatal("command did not start")
		case <-poll.C:
		}
	}
	cancel()
	select {
	case err := <-done:
		if _, ok := errors.AsType[*exec.ExitError](err); !errors.Is(err, context.Canceled) || !ok ||
			!strings.Contains(err.Error(), "diagnostic") {
			t.Fatalf("error = %v, want cancellation, the exit error and stderr", err)
		}
	case <-deadline.C:
		t.Fatal("command did not finish after cancellation")
	}
}

func TestRunBoundsWaitForInheritedOutputPipes(t *testing.T) {
	out, err := Run(t.Context(), "", "sh", "-c", "sleep 3 & printf ready")
	if out != "ready" || !errors.Is(err, exec.ErrWaitDelay) {
		t.Fatalf("stdout = %q, error = %v, want partial output and ErrWaitDelay", out, err)
	}
}

func TestRunKeepsCompleteUTF8InDiagnostics(t *testing.T) {
	prefix := strings.Repeat("x", 399)
	_, err := Run(t.Context(), "", "sh", "-c", `printf '%s' "$1" >&2; exit 7`, "sh", prefix+"Ошибка")
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 7 || !strings.HasSuffix(err.Error(), " "+prefix) {
		t.Fatalf("unexpected truncated diagnostic: %q", err)
	}
}

func TestNetNSArgs(t *testing.T) {
	command := []string{"tool", "one argument"}
	local := NetNS{PID: 123, HostLocal: true}

	if got := local.Args(command...); !slices.Equal(got, command) {
		t.Fatalf("host command = %q", got)
	}

	remote := NetNS{PID: 123}
	want := []string{"nsenter", "-t", "123", "-n", "--", "tool", "one argument"}
	if got := remote.Args(command...); !slices.Equal(got, want) {
		t.Fatalf("namespace command = %q, want %q", got, want)
	}
}
