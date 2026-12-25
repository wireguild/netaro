package agent

import (
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestProbeReceiptRedelivery(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	r, err := a.reconcile(recorded{})
	check(t, err)
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Report: r}
	for _, tc := range []struct {
		id     string
		result string
		want   string
	}{
		{"018f0000-0000-7000-8000-6c6174650000", syncwire.Measurement(5*time.Second+time.Microsecond, "1.1.1.1"), "failed"},
		{"018f0000-0000-7000-8000-6f6e2d696d65", "probe/5000000/1.1.1.1", "probe/5000000/1.1.1.1"},
		{"018f0000-0000-7000-8000-756e6b6f776e", "unknown", "unknown"},
	} {
		_, err = m.DB.ExecContext(t.Context(), "INSERT INTO jobs VALUES(?,?,'probe',x'018f0000000070008000703000000000',1,'pending')", nodestore.IDKey(domain.LookupID(tc.id)), nodestore.IDKey(h.ID))
		check(t, err)
		_, err = a.DB.ExecContext(t.Context(), "INSERT INTO receipts VALUES(?,'probe',x'018f0000000070008000703000000000',1,?)", nodestore.IDKey(domain.LookupID(tc.id)), tc.result)
		check(t, err)
		j, err := m.nextJob(h)
		check(t, err)
		if j == nil || j.ID.String() != tc.id {
			t.Fatalf("missing %s: %+v", tc.id, j)
		}
		h.Receipt, err = a.perform(*j, nil)
		check(t, err)
		var saved string
		check(t, a.DB.QueryRowContext(t.Context(), "SELECT result FROM receipts WHERE id=?", nodestore.IDKey(domain.LookupID(tc.id))).Scan(&saved))
		if saved != tc.want {
			t.Fatalf("%s saved %q, want %q", tc.id, saved, tc.want)
		}
		next, err := m.nextJob(h)
		if err != nil || next != nil {
			t.Fatalf("master rejected %s receipt: %v, next %+v", tc.id, err, next)
		}
		var result string
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT result FROM jobs WHERE id=?", nodestore.IDKey(domain.LookupID(tc.id))).Scan(&result))
		if result != tc.want {
			t.Fatalf("%s result %q, want %q", tc.id, result, tc.want)
		}
	}
}
