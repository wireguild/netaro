package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestMasterURL(t *testing.T) {
	for path, want := range map[string]string{
		syncwire.BotConnectPath:             "https://[2001:db8::1]:8443/bot-connect",
		syncwire.SyncPath:                   "https://[2001:db8::1]:8443/sync",
		syncwire.GatewayBackupPrefix + "gw": "https://[2001:db8::1]:8443/gateway-backup/gw",
	} {
		if got, err := masterURL("[2001:db8::1]:8443", path); err != nil || got != want {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
		for _, addr := range []string{"host", ":443", "host:", "host:0", "host:65536", "host:abc", "bad host:443", "user@host:443", "host/path:443", "host?x:443", "host#x:443"} {
			if _, err := masterURL(addr, path); err == nil {
				t.Errorf("accepted %q for %q", addr, path)
			}
		}
	}
}

func TestCanceledSyncWaitsForWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	incoming := make(chan syncResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		time.Sleep(10 * time.Millisecond)
		incoming <- syncResult{err: context.Canceled}
	}()
	result := (&Agent{}).waitForSync(ctx, incoming, syncwire.CommandJoin, nil, nil)
	<-finished
	if !errors.Is(result.err, context.Canceled) || len(incoming) != 0 {
		t.Fatalf("sync returned without consuming worker result: %v, queued %d", result.err, len(incoming))
	}
}

// net/http detaches connection establishment from the request context.
// Both stages must be bounded even when the caller has already timed out.
func TestSyncConnectionTimeouts(t *testing.T) {
	link, err := freshMaster(t).Invite()
	check(t, err)
	client, err := freshAgent(t, link).client()
	check(t, err)
	defer client.CloseIdleConnections()
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil || tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 || client.Timeout != 0 {
		t.Fatal("sync transport lacks independent dial or TLS handshake limits")
	}
}

func TestReleaseReceiptAfterRestart(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	digest := strings.Repeat("a", 64)
	job := syncwire.Job{ID: fixtureActivateID, Kind: rollout.Action, Target: fixtureGatewayID, Generation: 1, Input: []byte(digest)}
	_, err := a.DB.ExecContext(t.Context(), "INSERT INTO receipts(id,kind,target,generation,result) VALUES(?,?,?,?,?)", nodestore.IDKey(job.ID), job.Kind, nodestore.IDKey(job.Target), job.Generation, syncwire.JobDone)
	check(t, err)
	marker := filepath.Join(a.Dir, "activate-"+digest)
	check(t, os.Mkdir(marker, 0700))
	check(t, os.Mkdir(filepath.Join(a.Dir, "activate-"+strings.Repeat("b", 64)), 0700))
	for _, pending := range []bool{true, false} {
		if !pending {
			check(t, os.Remove(marker))
		}
		receipt, err := a.perform(job, nil)
		check(t, err)
		if receipt.Result != syncwire.JobDone || receipt.Input != nil {
			t.Fatal("lost saved receipt")
		}
		if a.restartPending(receipt, string(job.Input)) != pending {
			t.Fatalf("restart decision did not match activation marker, pending=%t", pending)
		}
	}
}

func TestSyncWorkerShutdownWaitsForCleanup(t *testing.T) {
	for _, worker := range []string{"versions", "download"} {
		t.Run(worker, func(t *testing.T) {
			var s syncSender
			var updates *updater
			if worker == "versions" {
				s.pendingVersions = make(chan map[string]string, 1)
			} else {
				updates = &updater{done: make(chan error, 1)}
			}
			ctx, stop := s.workerContext(t.Context(), updates)
			versions := s.pendingVersions
			var download chan error
			if updates != nil {
				download = updates.done
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				stop()
			}()
			// A restart ends Run even with a live parent. The worker must first
			// observe cancellation, then finish cleanup before the agent unlocks.
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("worker was not canceled")
			}
			if versions != nil {
				versions <- nil
			} else {
				download <- ctx.Err()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown did not finish")
			}
			if len(versions) != 0 || len(download) != 0 {
				t.Fatal("shutdown left a worker result unread")
			}
		})
	}
}
