package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func (d recorded) readClosingProxy(context.Context, domain.Resource) (map[string]reading, error) {
	return nil, domain.ErrInvalid
}

type stoppingProxy struct {
	proxyRetirementHost
	suspendErr error
	read       func(context.Context, domain.Resource) (map[string]reading, error)
}

func (h *stoppingProxy) suspend() error { return h.suspendErr }

func (h *stoppingProxy) readClosingProxy(ctx context.Context, v domain.Resource) (map[string]reading, error) {
	h.steps = append(h.steps, "read")
	return h.read(ctx, v)
}

func TestRestoreOnStopFinalReading(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Kind, s.Items[0].Address = "shadowsocks", ""
	s.Items[2].Address = ""
	h := &stoppingProxy{}
	h.recorded = recorded{}
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(h)
	check(t, err)
	h.steps = nil
	h.read = func(ctx context.Context, v domain.Resource) (map[string]reading, error) {
		if deadline, ok := ctx.Deadline(); !ok || ctx.Err() != nil || time.Until(deadline) > 5*time.Second || v.ID != s.Items[0].ID {
			t.Fatal("wrong process or shutdown budget")
		}
		return map[string]reading{s.Items[2].Email(): {rx: 42, tx: 7, started: "old"}}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(t, a.SaveHostState("shutdown", []byte(syncwire.ActionKeep)))
	a.shutdownOnCancel(ctx, nodestore.RoleAgent, h)
	check(t, a.SaveHostState("shutdown", []byte(syncwire.ActionRestore)))
	a.shutdownOnCancel(t.Context(), nodestore.RoleAgent, h)
	a.shutdownOnCancel(ctx, nodestore.RoleMaster, h)
	if len(h.steps) != 0 {
		t.Fatal(h.steps)
	}
	a.shutdownOnCancel(ctx, nodestore.RoleAgent, h)
	if strings.Join(h.steps, ",") != "block,read,stop" {
		t.Fatal(h.steps)
	}
	totals, err := a.PendingTotals(time.Now(), &s)
	check(t, err)
	if len(totals) != 1 || totals[0].Bytes != 49 {
		t.Fatal(totals)
	}
	// Even if the broad suspension failed, a successful per-profile
	// fence makes a final reading safe. Replaying a cumulative reading
	// must not double charge the profile.
	h.steps = nil
	h.suspendErr = domain.ErrInvalid
	if err = a.shutdown(h); !errors.Is(err, h.suspendErr) || strings.Join(h.steps, ",") != "block,read,stop" {
		t.Fatal(err, h.steps)
	}
	h.suspendErr = nil
	h.steps = nil
	h.read = func(context.Context, domain.Resource) (map[string]reading, error) {
		// Incomplete RX/TX pairs are omitted by the Xray decoder.
		return map[string]reading{}, nil
	}
	if err = a.shutdown(h); err == nil || strings.Join(h.steps, ",") != "block,read,stop" {
		t.Fatal("missing final counters must be reported without skipping cleanup", err, h.steps)
	}
	h.steps = nil
	h.read = func(context.Context, domain.Resource) (map[string]reading, error) {
		return nil, context.DeadlineExceeded
	}
	if err = a.shutdown(h); !errors.Is(err, context.DeadlineExceeded) || strings.Join(h.steps, ",") != "block,read,stop" {
		t.Fatal(err, h.steps)
	}
	totals, err = a.PendingTotals(time.Now(), &s)
	check(t, err)
	if len(totals) != 1 || totals[0].Bytes != 49 {
		t.Fatal(totals)
	}
}

// Deliver SIGTERM only to a child process. The gateway uses fixture commands
// for Docker and nft, but the normal proxy reader and durable accounting.
func TestRestoreOnStopSignal(t *testing.T) {
	const child = "NETARO_TEST_STOP_CHILD"
	if os.Getenv(child) != "yes" {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRestoreOnStopSignal$")
		cmd.Env = append(os.Environ(), child+"=yes")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	g := fakeTools(t)
	a := g.n
	s := example()
	s.Items[0].Kind, s.Items[0].Address = "shadowsocks", ""
	s.Items[2].Address = ""
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(recorded{})
	check(t, err)
	check(t, a.SaveHostState("shutdown", []byte(syncwire.ActionRestore)))
	email := s.Items[2].Email()
	t.Setenv("REPLY_STATS", fmt.Sprintf(`{"stat":[{"name":"user>>>%s>>>traffic>>>uplink","value":33},{"name":"user>>>%s>>>traffic>>>downlink","value":12}]}`, email, email))
	ctx, cancel := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer cancel()
	self, err := os.FindProcess(os.Getpid())
	check(t, err)
	defer self.Release()
	check(t, self.Signal(syscall.SIGTERM))
	<-ctx.Done()
	a.shutdownOnCancel(ctx, nodestore.RoleAgent, g)
	totals, err := a.PendingTotals(time.Now(), &s)
	check(t, err)
	if len(totals) != 1 || totals[0].Bytes != 45 {
		t.Fatal(totals)
	}
}

func TestClosingProxyCommandDeadline(t *testing.T) {
	g := fakeTools(t)
	v := example().Items[0]
	v.Kind = "shadowsocks"
	check(t, os.WriteFile(os.Getenv("PATH")+"/docker", []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0o700))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := g.readClosingProxy(ctx, v)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 3*time.Second {
		t.Fatal(err, time.Since(started))
	}
}
