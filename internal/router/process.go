package router

import (
	"context"
	"os"
	"os/exec"
	"time"

	"github.com/wireguild/netaro/internal/awg"
)

type workerProcess struct {
	process *os.Process
	done    chan struct{}
}

// Workers outlive the reconcile call that started them. Their owner stops them during teardown.
func startWorker(t *awg.Target, args ...string) (*workerProcess, error) {
	args = t.NetNS().Args(args...)
	cmd := exec.CommandContext(context.Background(), args[0], args[1:]...) // #nosec G204 -- Only internal callers select the worker binary or namespace wrapper.

	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	worker := &workerProcess{process: cmd.Process, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(worker.done) }()

	return worker, nil
}

func (w *workerProcess) exited() bool {
	if w != nil {
		select {
		case <-w.done:
			return true
		default:
		}
	}

	return false
}

func (w *workerProcess) stop() {
	if w == nil {
		return
	}

	_ = w.process.Signal(os.Interrupt)
	select {
	case <-w.done:
	case <-time.After(200 * time.Millisecond):
		_ = w.process.Kill()
	}
}
