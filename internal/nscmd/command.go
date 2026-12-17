// Package nscmd runs commands locally or in a Linux process's namespaces.
package nscmd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Namespace scopes for commands executed in another process.
const (
	Network Scope = iota
	Native
	Container
)

// Scope selects the namespaces to enter.
type Scope uint8

// NetNS identifies the network namespace without changing the caller's filesystem.
// HostLocal selects the current namespace even when PID is set.
type NetNS struct {
	PID       int
	HostLocal bool
}

// Args prepares a command for this network namespace.
func (ns NetNS) Args(args ...string) []string {
	if ns.HostLocal {
		return args
	}

	return Enter(ns.PID, Network, args...)
}

// Run executes a command in this network namespace.
func (ns NetNS) Run(ctx context.Context, input string, args ...string) (string, error) {
	return Run(ctx, input, ns.Args(args...)...)
}

// Enter builds the arguments for nsenter.
func Enter(pid int, scope Scope, args ...string) []string {
	prefix := []string{"nsenter", "-t", strconv.Itoa(pid)}

	switch scope {
	case Network:
		prefix = append(prefix, "-n")
	case Native:
		prefix = append(prefix, "-m", "-n", "-r", "-w")
	case Container:
		prefix = append(prefix, "-m", "-n", "-p", "-r", "-w")
	default:
		panic("invalid namespace scope")
	}

	return append(append(prefix, "--"), args...)
}

// Run passes input to the command on standard input and returns its output.
func Run(ctx context.Context, input string, args ...string) (string, error) {
	const maxStderrBytes = 400

	if len(args) == 0 {
		return "", errors.New("missing command")
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...) // #nosec G204 -- Internal callers supply the executable and arguments separately.
	cmd.WaitDelay = time.Second

	var canceled atomic.Bool

	cancel := cmd.Cancel

	cmd.Cancel = func() error {
		err := cancel()
		if err == nil {
			canceled.Store(true)
		}

		return err
	}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}

	b, err := cmd.Output()
	if err != nil {
		// os/exec can return the killed process's exit status in place of
		// the context error. Preserve both when cancellation killed it.
		if canceled.Load() {
			err = fmt.Errorf("%w: %w", ctx.Err(), err)
		}

		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			if detail := strings.TrimSpace(string(exit.Stderr)); detail != "" {
				detail = strings.ToValidUTF8(detail[:min(len(detail), maxStderrBytes)], "")
				return string(b), fmt.Errorf("%s: %w %s", args[0], err, detail)
			}
		}

		return string(b), fmt.Errorf("%s: %w", args[0], err)
	}

	return string(b), nil
}
