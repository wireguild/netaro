package agent

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestJoinPreflight(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	m := freshMaster(t)
	invitation, err := m.Invite()
	check(t, err)
	for _, tc := range []string{"canceled", "address", "certificate", "epoch"} {
		t.Run(tc, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "gateway")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			addr := "127.0.0.1:443"
			link := invitation
			switch tc {
			case "canceled":
				cancel()
			case "address":
				addr = "missing-port"
			case "certificate":
				link.Server = nil
			case "epoch":
				link.Epoch = 0
			}
			err := Join(ctx, dir, addr, link)
			if err == nil || tc == "canceled" && !errors.Is(err, context.Canceled) {
				t.Errorf("unexpected join result: %v", err)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("invalid join occupied directory: %v", err)
			}
		})
	}
}

func TestJoinCanceledDuringExchange(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	m := freshMaster(t)
	link, err := m.Invite()
	check(t, err)
	a := freshAgent(t, link)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { cancel() }))
	s.TLS = m.Server("").TLSConfig.Clone()
	s.StartTLS()
	defer s.Close()
	err = a.Run(ctx, syncwire.CommandJoin, s.Listener.Addr().String(), link.Token)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("join without snapshot returned %v, want cancellation", err)
	}
	if _, _, err := a.Target(); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected target: %v", err)
	}
}

func TestJoinPersistsSnapshot(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	m := freshMaster(t)
	link, err := m.Invite()
	check(t, err)
	server := m.Server("")
	s := httptest.NewUnstartedServer(server.Handler)
	s.TLS = server.TLSConfig.Clone()
	s.StartTLS()
	defer s.Close()
	dir := filepath.Join(t.TempDir(), "gateway")
	check(t, Join(t.Context(), dir, s.Listener.Addr().String(), link))
	a, err := openAgent(dir)
	check(t, err)
	defer a.DB.Close()
	target, _, err := a.Target()
	check(t, err)
	if target.ID.String() != link.ID.String() || target.Epoch != link.Epoch {
		t.Fatalf("unexpected snapshot %q epoch %d", target.ID, target.Epoch)
	}
}

func TestJoinRetryPreservesIdentity(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, stage := range []string{"before_commit", "after_commit"} {
		t.Run(stage, func(t *testing.T) {
			m := freshMaster(t)
			link, err := m.Invite()
			check(t, err)
			dir := filepath.Join(t.TempDir(), "gateway")
			master := m.Server("")
			var calls atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if lock, err := LockAgent(r.Context(), dir); !errors.Is(err, filelock.ErrBusy) {
					if lock != nil {
						lock.Close()
					}
					t.Errorf("join did not hold agent lock: %v", err)
				}
				if calls.Add(1) == 1 {
					if stage == "after_commit" {
						recorder := httptest.NewRecorder()
						master.Handler.ServeHTTP(recorder, r)
						if recorder.Code != http.StatusOK {
							t.Errorf("registration failed: %d", recorder.Code)
						}
					}
					http.Error(w, "lost reply", http.StatusBadGateway)
					return
				}
				master.Handler.ServeHTTP(w, r)
			}))
			s.TLS = master.TLSConfig.Clone()
			s.StartTLS()
			defer s.Close()
			addr := s.Listener.Addr().String()
			if err := Join(t.Context(), dir, addr, link); err == nil {
				t.Fatal("expected lost reply")
			}
			identity := func() []byte {
				raw, err := os.ReadFile(filepath.Join(dir, "identity"))
				check(t, err)
				if bytes.Contains(raw, []byte(link.Token)) {
					t.Fatal("persisted invitation token")
				}
				return raw
			}
			first := identity()
			lock, err := LockAgent(t.Context(), dir)
			check(t, err)
			err = Join(t.Context(), dir, addr, link)
			check(t, lock.Close())
			if !errors.Is(err, filelock.ErrBusy) {
				t.Fatalf("join while agent running: %v", err)
			}
			pending := filepath.Join(dir, "pending")
			check(t, os.WriteFile(pending, []byte("pending"), 0600))
			if Join(t.Context(), dir, addr, link) == nil {
				t.Fatal("joined a restored node without confirmation")
			}
			check(t, os.Remove(pending))
			other := link
			other.Epoch++
			if Join(t.Context(), dir, addr, other) == nil || calls.Load() != 1 {
				t.Fatal("tried a different invitation")
			}
			check(t, Join(t.Context(), dir, addr, link))
			want := int32(3)
			if stage == "after_commit" {
				want = 2
			}
			if !bytes.Equal(identity(), first) || calls.Load() != want {
				t.Fatalf("identity changed or unexpected attempts: %d", calls.Load())
			}
			if Join(t.Context(), dir, addr, link) == nil || calls.Load() != want {
				t.Fatal("retried a completed registration")
			}
			a, err := openAgent(dir)
			check(t, err)
			defer a.DB.Close()
			target, _, err := a.Target()
			check(t, err)
			if target.ID.String() != link.ID.String() {
				t.Fatal("missing initial snapshot")
			}
		})
	}
}
