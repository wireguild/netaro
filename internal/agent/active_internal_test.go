package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Use real accounting, snapshot validation and report generation. Only
// replace kernel I/O and count the expensive host passes.
type meteredHost struct {
	cEngine
	router *router
	at     time.Time
}

func (h *meteredHost) route(idx map[uuid.UUID]domain.Resource, _ map[uuid.UUID]bool) error {
	h.routes++
	_, err := h.router.meter(idx, h.at)
	return err
}

func (h *meteredHost) ensure(v domain.Resource, idx map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if v.Kind == domain.KindProfile {
		return h.router.usage[v.ID], nil
	}
	return h.cEngine.ensure(v, idx)
}

func (h *meteredHost) pollUsage(now time.Time) (map[uuid.UUID]domain.Status, bool) {
	return h.router.pollUsage(now)
}

func TestActiveAccounting(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[2].Quota = 1000
	check(t, a.accept(domain.Pack(s)))
	rx, tx := 0, 0
	name := iface(fixtureClientID)
	g := newGateway(hostRuntime{n: a, execute: func(_, tool string, args ...string) (string, error) {
		if tool != "nft" || args[0] != "-j" {
			t.Fatalf("unexpected %s %v", tool, args)
		}
		return fmt.Sprintf(`{"nftables":[{"counter":{"name":"%srx","bytes":%d}},{"counter":{"name":"%stx","bytes":%d}}]}`, name, rx, name, tx), nil
	}})
	h := &meteredHost{recorded: recorded{}, router: &g.router, at: time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)}
	tick := func(want int) *domain.Report {
		t.Helper()
		r, e := a.periodicReconcile(h, h.at)
		check(t, e)
		if h.routes != want {
			t.Fatalf("full passes %d, want %d", h.routes, want)
		}
		h.at = h.at.Add(time.Second)
		return r
	}
	prev := tick(1)
	for i := 1; i < 4; i++ {
		rx += 100
		tx += 150
		r := tick(1)
		st := r.Status[2]
		if st.RX != uint64(rx) || st.TX != uint64(tx) || st.State != domain.StateRunning || st.PublicKey != prev.Status[2].PublicKey || prev.Status[2].RX == st.RX {
			t.Fatalf("incorrect or aliased report: %+v", st)
		}
		prev = r
	}
	rx += 250
	blocked := tick(2).Status[2]
	if blocked.Blocked != domain.BlockedMonthlyLimit || blocked.State != domain.StateStopped || blocked.RX+blocked.TX != 1000 {
		t.Fatalf("quota transition: %+v", blocked)
	}
}

func TestActiveAuditDeadline(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	h := &idleHost{recorded: recorded{}, quiet: true}
	now := time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)
	for i := range 25 {
		h.usage = map[uuid.UUID]domain.Status{fixtureClientID: {RX: uint64(i)}}
		r, err := a.periodicReconcile(h, now.Add(time.Duration(i)*time.Second))
		check(t, err)
		if h.routes != 1+i/8 || i%8 != 0 && r.Status[2].RX != uint64(i) {
			t.Fatalf("tick %d, passes %d, RX %d", i, h.routes, r.Status[2].RX)
		}
	}
}

func TestActiveSparseBatch(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	idx := example().ByID()
	var raw string
	g := newGateway(hostRuntime{n: a, execute: func(string, string, ...string) (string, error) { return raw, nil }})
	at := time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)
	data := func(delta int) string {
		text := ""
		var textSb102 strings.Builder
		for i := range 130 {
			id := fmt.Sprintf("018f0000-0000-7000-8000-%012x", i)
			p := idx[fixtureClientID]
			p.ID = domain.LookupID(id)
			p.Address = fmt.Sprintf("10.77.0.%d", i+2)
			idx[domain.LookupID(id)] = p
			rx := i
			if i == 129 {
				rx += delta
			}
			if i != 0 {
				textSb102.WriteString(",")
			}
			fmt.Fprintf(&textSb102, `{"counter":{"name":"%srx","bytes":%d}},{"counter":{"name":"%stx","bytes":1}}`, iface(domain.LookupID(id)), rx, iface(domain.LookupID(id)))
		}
		text += textSb102.String()
		return `{"nftables":[` + text + `]}`
	}
	raw = data(0)
	next := data(10)
	delete(idx, fixtureClientID)
	_, err := g.meter(idx, at)
	check(t, err)
	raw = next
	u, ok := g.pollUsage(at.Add(time.Second))
	if !ok || len(u) != 1 || u[uuid.MustParse("018f0000-0000-7000-8000-000000000081")].RX != 139 || g.usage[uuid.MustParse("018f0000-0000-7000-8000-000000000058")].RX != 88 {
		t.Fatalf("sparse update: %v %d", ok, len(u))
	}
	var changed int
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM samples WHERE observed>?", at.Unix()).Scan(&changed))
	if changed != 1 {
		t.Fatal("wrote idle samples", changed)
	}
	_, err = g.meter(idx, at.Add(2*time.Second))
	check(t, err)
	for i := range 130 {
		st := g.usage[domain.LookupID(fmt.Sprintf("018f0000-0000-7000-8000-%012x", i))]
		want := uint64(i)
		if i == 129 {
			want += 10
		}
		if st.RX != want || st.TX != 1 {
			t.Fatal("incorrect cumulative usage", i, st)
		}
	}
}

func TestActivePeerCache(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	g := newGateway(hostRuntime{n: a})
	v := example().Items[2].Peer()
	first, err := g.wg.peerKey(v)
	check(t, err)
	for range 2 {
		got, e := g.wg.peerKey(v)
		check(t, e)
		if got != first {
			t.Fatal("key changed")
		}
	}
	v.KeyGeneration++
	rotated, err := g.wg.peerKey(v)
	check(t, err)
	if rotated == first {
		t.Fatal("rotation skipped")
	}
	_, err = g.wg.peerKey(v)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "UPDATE secrets SET ciphertext=zeroblob(length(ciphertext)) WHERE id=?", nodestore.IDKey(v.ID))
	check(t, err)
	if _, err = g.wg.peerKey(v); err == nil {
		t.Fatal("cache hid damage")
	}
}

func TestActiveSharedQuota(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	idx := example().ByID()
	p := idx[fixtureClientID]
	p.Quota = 100
	idx[p.ID] = p
	p.ID, p.Device, p.Address = fixtureSecondID, fixtureOtherID, "10.77.0.3"
	idx[p.ID] = p
	rx := 0
	g := newGateway(hostRuntime{n: a, execute: func(string, string, ...string) (string, error) {
		return fmt.Sprintf(`{"nftables":[{"counter":{"name":"%srx","bytes":%d}},{"counter":{"name":"%stx","bytes":0}},{"counter":{"name":"%srx","bytes":0}},{"counter":{"name":"%stx","bytes":25}}]}`, iface(fixtureClientID), rx, iface(fixtureClientID), iface(fixtureSecondID), iface(fixtureSecondID)), nil
	}})
	at := time.Date(2026, 1, 16, 12, 0, 0, 0, time.UTC)
	_, err := g.meter(idx, at)
	check(t, err)
	rx = 74
	if u, ok := g.pollUsage(at.Add(time.Second)); !ok || u[fixtureSecondID].TX != 25 || u[fixtureClientID].RX != 74 {
		t.Fatal("incorrect shared usage")
	}
	rx++
	if _, ok := g.pollUsage(at.Add(2 * time.Second)); ok {
		t.Fatal("shared quota failed to trigger reconciliation")
	}
	_, err = g.meter(idx, at.Add(2*time.Second))
	check(t, err)
	for _, id := range []string{fixtureClientID.String(), fixtureSecondID.String()} {
		if g.usage[domain.LookupID(id)].Blocked != domain.BlockedMonthlyLimit {
			t.Fatal("unblocked peer", id)
		}
	}
	if g.usage[fixtureClientID].RX != 75 || g.usage[fixtureSecondID].TX != 25 {
		t.Fatal("charged twice")
	}
}

func TestRemovedInstanceCaches(t *testing.T) {
	w := fakeTools(t)
	w.execute = func(string, string, ...string) (string, error) { return "[]", nil }
	w.wg.peers[fixtureWgID] = map[string]string{"peer": "10.77.0.2/32"}
	w.xray.measured[fixtureSsID] = true
	check(t, w.remove(domain.Resource{ID: fixtureWgID, Kind: domain.KindWireGuard}))
	check(t, w.remove(domain.Resource{ID: fixtureSsID, Kind: "shadowsocks"}))
	if len(w.wg.peers) != 0 || len(w.xray.measured) != 0 {
		t.Fatal("retained state for removed listeners")
	}
}
