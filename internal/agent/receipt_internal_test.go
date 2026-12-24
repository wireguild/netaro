package agent

import (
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
		{"late", syncwire.Measurement(5*time.Second+time.Microsecond, "1.1.1.1"), "failed"},
		{"on-time", "probe/5000000/1.1.1.1", "probe/5000000/1.1.1.1"},
		{"unknown", "unknown", "unknown"},
	} {
		_, err = m.DB.ExecContext(t.Context(), "INSERT INTO jobs VALUES(?,?,'probe','p0',1,'pending')", tc.id, h.ID)
		check(t, err)
		_, err = a.DB.ExecContext(t.Context(), "INSERT INTO receipts VALUES(?,'probe','p0',1,?)", tc.id, tc.result)
		check(t, err)
		j, err := m.nextJob(h)
		check(t, err)
		if j == nil || j.ID != tc.id {
			t.Fatalf("missing %s: %+v", tc.id, j)
		}
		h.Receipt, err = a.perform(*j, nil)
		check(t, err)
		var saved string
		check(t, a.DB.QueryRowContext(t.Context(), "SELECT result FROM receipts WHERE id=?", tc.id).Scan(&saved))
		if saved != tc.want {
			t.Fatalf("%s saved %q, want %q", tc.id, saved, tc.want)
		}
		next, err := m.nextJob(h)
		if err != nil || next != nil {
			t.Fatalf("master rejected %s receipt: %v, next %+v", tc.id, err, next)
		}
		var result string
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT result FROM jobs WHERE id=?", tc.id).Scan(&result))
		if result != tc.want {
			t.Fatalf("%s result %q, want %q", tc.id, result, tc.want)
		}
	}
}
