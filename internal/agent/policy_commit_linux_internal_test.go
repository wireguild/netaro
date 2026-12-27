//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestLivePolicyCommit(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	const table = "test_policy_commit"
	const setup = "add table inet " + table + "\nadd set inet " + table + " policy_commit { type ipv6_addr; }\n"
	_, err := runTool(setup+"add element inet "+table+" policy_commit { fd00::1 }\n", "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)
	stalled := make(chan struct{})
	defer close(stalled)
	done := make(chan error, 1)
	go func() {
		done <- commitPolicy(table, "add chain inet "+table+" accepted\n", "fd00::1", "fd00::2", func(_ context.Context, input string) error {
			_, e := runTool(input, "nft", "-f", "-")
			if e == nil {
				<-stalled
			}
			return e
		})
	}()
	select {
	case err := <-done:
		check(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("committed policy still waiting for nft")
	}
	_, err = runTool("", "nft", "list", "chain", "inet", table, "accepted")
	check(t, err)
	failed := errors.New("uncommitted")
	err = commitPolicy(table, "", "fd00::2", "fd00::3", func(context.Context, string) error {
		_, e := runTool("add chain inet "+table+" unrelated\n", "nft", "-f", "-")
		if e != nil {
			return e
		}
		time.Sleep(650 * time.Millisecond)
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("accepted stale marker or unrelated change: %v", err)
	}

	var attempts atomic.Int32
	late := make(chan string, 1)
	before := nftGeneration()
	err = commitPolicy(table, "add chain inet "+table+" once\n", "fd00::2", "fd00::3", func(ctx context.Context, input string) error {
		if attempts.Add(1) == 1 {
			late <- input
			<-ctx.Done()
			return ctx.Err()
		}
		_, e := runToolContext(ctx, input, "nft", "-f", "-")
		return e
	})
	check(t, err)
	if attempts.Load() != 2 || nftGeneration() != before+1 {
		t.Fatal("expected one successful batch from two attempts")
	}
	if _, err = runTool(<-late, "nft", "-f", "-"); err == nil || nftGeneration() != before+1 {
		t.Fatal("late child could commit twice")
	}

	// The batch can commit between the final poll and cancellation.
	err = commitPolicy(table, "add chain inet "+table+" final_commit\n", "fd00::3", "fd00::4", func(ctx context.Context, input string) error {
		if _, e := runToolContext(ctx, input, "nft", "-f", "-"); e != nil {
			return e
		}
		return context.DeadlineExceeded
	})
	check(t, err)
	if !policyCommitted(table, "fd00::4", before+1) {
		t.Fatal("lost final commit")
	}
}

func TestLivePolicyTimedGrant(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	// A second submission would start the same relative lifetime again,
	// even though the original authorization has already expired.
	var attempts atomic.Int32
	release := make(chan struct{})
	failed := errors.New("not applied")
	err := commitPolicy("test_timed", "add element inet test_timed active_proxies { 1 timeout 200ms }\n", "fd00::1", "fd00::2", func(ctx context.Context, _ string) error {
		if attempts.Add(1) > 1 {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
		return failed
	})
	if !errors.Is(err, failed) || attempts.Load() != 1 {
		t.Fatalf("replayed timed grant: attempts=%d err=%v", attempts.Load(), err)
	}
}
