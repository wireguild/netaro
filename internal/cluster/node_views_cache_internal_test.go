package cluster

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/store"
)

func TestRecoverySnapshotRateLimitAcrossHosts(t *testing.T) {
	m, db := commandMasterFixture(t)
	synctest.Test(t, func(t *testing.T) {
		read := func(host, tag string) {
			t.Helper()
			if err := store.Write(t.Context(), db, "cluster/report/"+monitoredRouter, Report{LastSeen: time.Now()}); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequestWithContext(t.Context(), "GET", "https://"+host+"/api/v1/views/exits", nil)
			done := make(chan error, 1)
			go func() {
				_, err := m.readNodeView(t.Context(), r, monitoredRouter, "exits", "", true)
				done <- err
			}()
			synctest.Wait()
			m.liveMu.Lock()
			for id, op := range m.live[monitoredRouter] {
				op.Result = &Result{Code: 200, Body: json.RawMessage(`{"tag":"` + tag + `"}`)}
				m.live[monitoredRouter][id] = op
			}
			m.liveMu.Unlock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		check := func(tag string) {
			t.Helper()
			result, err := m.readCached(t.Context(), monitoredRouter, "v1/views/exits")
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Body) != `{"tag":"`+tag+`"}` {
				t.Errorf("cached %s, want %s", result.Body, tag)
			}
		}
		read("one.example", "first")
		read("two.example", "second")
		check("first")
		time.Sleep(time.Minute)
		read("two.example", "third")
		check("third")
	})
}
