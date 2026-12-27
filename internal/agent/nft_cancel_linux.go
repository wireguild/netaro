package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

// Linux can accept SIGKILL for an exited child while Wait is still pending.
// Reporting a successful kill makes os/exec replace exit 0 with the context
// error, which can trigger a second transaction for already installed rules.
func cancelNFT(p *os.Process) error {
	var info unix.Siginfo

	// Observe the exit without consuming the status owned by Cmd.Wait.
	err := unix.Waitid(unix.P_PID, p.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
	if err == nil && info.Signo == int32(unix.SIGCHLD) {
		return os.ErrProcessDone
	}

	return p.Kill()
}
