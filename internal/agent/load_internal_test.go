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

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Isolate control-plane cost from system calls made by each engine.
type recorded map[string]domain.Resource

func (d recorded) remove(v domain.Resource) error { delete(d, v.ID); return nil }

func (d recorded) ensure(v domain.Resource, _ map[string]domain.Resource) (domain.Status, error) {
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
		p.ID = fmt.Sprintf("p%d", j)
		p.Device = p.ID
		p.Address = fmt.Sprintf("10.77.%d.%d", j/256, j%256)
		s.Items = append(s.Items, p)
	}
	tx, e := m.DB.BeginTx(t.Context(), nil)
	check(t, e)
	for _, v := range s.Items {
		b, _ := json.Marshal(v)
		_, e = tx.ExecContext(t.Context(), "INSERT INTO resources VALUES(?,?,?,?,?,NULL,NULL)", v.ID, i.ID, v.Kind, 1, b)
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
		b, _ := json.Marshal(v)
		tx, e := m.DB.BeginTx(t.Context(), nil)
		check(t, e)
		_, e = tx.ExecContext(t.Context(), "UPDATE resources SET generation=?,config=? WHERE id=?", v.Generation, b, v.ID)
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
			if _, ok := host["client"]; ok {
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

func (d recorded) route(map[string]domain.Resource, map[string]bool) error { return nil }

func (d recorded) fence(map[string]domain.Resource, []domain.Resource) error { return nil }

func (d recorded) preflight(domain.Resource, domain.Resource) error { return nil }

func (d recorded) finalize(map[string]domain.Resource) error { return nil }

func (d recorded) suspend() error { return nil }
