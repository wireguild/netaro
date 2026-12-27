package master

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestDialBotCancellation(t *testing.T) {
	n := &Master{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()

	for _, c := range []context.Context{ctx, expired} {
		if conn, err := n.dialBot(c, fixtureGwID, fixtureProxyID); conn != nil || !errors.Is(err, c.Err()) {
			t.Fatalf("got %v, %v, want no connection and %v", conn, err, c.Err())
		}
		n.botDials.Range(func(_, _ any) bool {
			t.Error("canceled dial still pending")
			return false
		})
	}
}

func TestPendingBotTicket(t *testing.T) {
	n := &Master{}
	dial := &botDial{gateway: fixtureGwID, exit: fixtureProxyID}
	n.botDials.Store(fixtureJobID, dial)
	h := syncwire.Hello{ID: fixtureOtherID, Epoch: 3, Report: &domain.Report{
		Applied: 5, Revision: 5, Status: []domain.Status{{ID: fixtureProxyID, State: domain.StateRunning}},
	}}
	pin := []byte("peer")
	if n.pendingBot(h, pin) != nil {
		t.Fatal("ticket assigned to another gateway")
	}
	h.ID = fixtureGwID
	h.Report.Applied--
	if n.pendingBot(h, pin) != nil {
		t.Fatal("ticket assigned before the current revision was applied")
	}
	h.Report.Applied++
	ticket := n.pendingBot(h, pin)
	if ticket == nil || ticket.ID != fixtureJobID || ticket.Exit != fixtureProxyID || ticket.Revision != 5 {
		t.Fatalf("unexpected ticket: %+v", ticket)
	}
	if peer := dial.assigned.Load(); peer == nil || peer.pin != string(pin) || peer.epoch != 3 || peer.revision != 5 {
		t.Fatal("ticket not bound to the reporting peer")
	}
	if n.pendingBot(h, pin) != nil {
		t.Fatal("duplicate assignment")
	}
}
