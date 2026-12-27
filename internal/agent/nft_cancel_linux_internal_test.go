//go:build linux

package agent

import (
	"context"
	"errors"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNFTCancelAfterExit(t *testing.T) {
	for _, code := range []string{"0", "7"} {
		t.Run(code, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", "exit "+code)
			done := make(chan struct{})
			cmd.Cancel = func() error {
				defer close(done)
				return cancelNFT(cmd.Process)
			}
			check(t, cmd.Start())
			// Leave the child waitable until the cancellation callback has run,
			// simulating a descheduled waiter without relying on sleep timing.
			var info unix.Siginfo
			if err := unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != nil {
				_ = cmd.Wait()
				t.Fatal(err)
			}
			cancel()
			<-done
			err := cmd.Wait()
			if code == "0" {
				check(t, err)
				return
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 7 {
				t.Fatalf("lost nft failure: %v", err)
			}
		})
	}
}

func TestNFTCancelRunning(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, "sleep", "30")
	cmd.Cancel = func() error { return cancelNFT(cmd.Process) }
	check(t, cmd.Start())
	cancel()
	err := cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != -1 {
		t.Fatalf("expected running child to be killed, got %v", err)
	}
}
