package agent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Isolate control-plane cost from system calls made by each engine.
type recorded map[uuid.UUID]domain.Resource

func (d recorded) remove(v domain.Resource) error { delete(d, v.ID); return nil }

func (d recorded) ensure(v domain.Resource, _ map[uuid.UUID]domain.Resource) (domain.Status, error) {
	d[v.ID] = v
	return domain.Status{}, nil
}

func TestLoad(t *testing.T) {
	if os.Getenv("NETARO_LOAD") == "" {
		t.Skip("set NETARO_LOAD=1")
	}
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	a := freshAgent(t, i)
	server := m.Server("")
	ts := httptest.NewUnstartedServer(server.Handler)
	ts.TLS = server.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	h := syncwire.Hello{ID: i.ID, Epoch: 1, Token: i.Token, Version: syncwire.Contract}
	s := example()
	s.Items[0].Address = "10.77.0.1/16"
	for j := 3; j <= 2001; j++ {
		p := s.Items[2]
		p.ID = domain.NewID()
		p.Device = p.ID
		p.Address = fmt.Sprintf("10.77.%d.%d", j/256, j%256)
		s.Items = append(s.Items, p)
	}
	tx, e := m.DB.BeginTx(t.Context(), nil)
	check(t, e)
	for _, v := range s.Items {
		if v.Kind == domain.KindProfile {
			_, e = tx.ExecContext(t.Context(), "INSERT OR IGNORE INTO users(id) VALUES(?)", nodestore.IDKey(v.Owner))
			check(t, e)
			_, e = tx.ExecContext(t.Context(), "INSERT INTO devices(id,owner) VALUES(?,?)", nodestore.IDKey(v.Device), nodestore.IDKey(v.Owner))
			check(t, e)
		}
		e = nodestore.InsertResource(tx, i.ID, v)
		check(t, e)
	}
	_, e = tx.ExecContext(t.Context(), "UPDATE gateways SET revision=1")
	check(t, e)
	check(t, tx.Commit())
	host := recorded{}
	count, total := 0, 0
	deliver := func() {
		start := time.Now()
		ans, e := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), h)
		check(t, e)
		h.Token = ""
		if ans.Snapshot == nil {
			t.Fatal("missing snapshot")
		}
		b, _ := json.Marshal(ans)
		total += len(b)
		count++
		check(t, a.accept(ans.Snapshot))
		before := time.Now()
		h.Report, e = a.reconcile(host)
		check(t, e)
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		t.Logf("rev=%d size=%d reconcile=%v elapsed=%v heap=%d", h.Report.Applied, len(b), time.Since(before), time.Since(start), mem.HeapAlloc)
	}
	edit := func(index int, deny bool) {
		v := &s.Items[index]
		v.Generation++
		v.Disabled = deny

		tx, e := m.DB.BeginTx(t.Context(), nil)
		check(t, e)
		e = nodestore.UpdateResource(tx, i.ID, *v)
		check(t, e)
		_, e = tx.ExecContext(t.Context(), "UPDATE gateways SET revision=revision+1")
		check(t, e)
		check(t, tx.Commit())
	}
	deliver()
	count, total = 0, 0
	edit(3, true)
	deliver()
	t.Log("single", count, total)
	count, total = 0, 0
	for j := range 100 {
		start := time.Now()
		if j == 49 {
			edit(2, true)
			deliver()
			if _, ok := host[fixtureClientID]; ok {
				t.Fatal("revocation missed")
			}
			t.Log("revocation", time.Since(start))
		} else {
			edit(4+j, true)
		}
	}
	deliver()
	if h.Report.Applied != 102 || len(host) != 1901 || count != 2 {
		t.Fatal(h.Report.Applied, len(host), count)
	}
	t.Log("burst", count, total)
}

func (d recorded) route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error { return nil }

func (d recorded) fence(map[uuid.UUID]domain.Resource, []domain.Resource) error { return nil }

func (d recorded) preflight(domain.Resource, domain.Resource) error { return nil }

func (d recorded) finalize(map[uuid.UUID]domain.Resource) error { return nil }

func (d recorded) suspend() error { return nil }
