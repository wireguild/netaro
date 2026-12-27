package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Hold the previous snapshot open to control which callers are queued.
func TestConsoleBatchBoundaries(t *testing.T) {
	for _, cancelLeader := range []bool{false, true} {
		ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
		previous := make(chan struct{})
		q := consoleQueue{active: previous}
		leader, cancel := context.WithCancel(ctx)
		calls := 0
		load := func(context.Context) ([]View, error) {
			calls++
			return []View{{ID: uuid.MustParse("018f0000-0000-7000-8000-b1e5780cb6de")}}, nil
		}
		type result struct {
			rows []consoleView
			body string
			err  error
		}
		read := func(c context.Context) <-chan result {
			done := make(chan result, 1)
			go func() { rows, data, err := q.read(c, load); done <- result{rows, string(data), err} }()
			return done
		}
		await := func(joined bool) {
			t.Helper()
			for {
				q.mu.Lock()
				ready := q.pending != nil && q.pending.joined == joined
				q.mu.Unlock()
				if ready {
					return
				}
				select {
				case <-ctx.Done():
					t.Fatal("request did not join queue")
				case <-time.After(time.Millisecond):
				}
			}
		}
		first := read(leader)
		await(false)
		second := read(ctx)
		await(true)
		if cancelLeader {
			cancel()
			if got := <-first; !errors.Is(got.err, context.Canceled) {
				t.Fatal(got.err)
			}
			close(previous)
			got := <-second
			if got.err != nil || len(got.rows) != 1 || got.rows[0].ID != uuid.MustParse("018f0000-0000-7000-8000-b1e5780cb6de") {
				t.Fatal("lost waiting caller", got.err)
			}
		} else {
			close(previous)
			a, b := <-first, <-second
			if a.err != nil || b.err != nil || a.body == "" || a.body != b.body {
				t.Fatal("did not share queued response", a.err, b.err)
			}
		}
		if calls != 1 {
			t.Fatal(calls)
		}
		if got := <-read(ctx); got.err != nil || len(got.rows) != 1 || calls != 2 {
			t.Fatal("served a cached response", got.err)
		}
		cancel()
		stop()
	}
}

func TestCompactConsolePermissions(t *testing.T) {
	n, _ := performanceGateway(t, 16)
	read := func(compact bool) consoleView {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/state", nil)
		r.Header.Set("Netaro-Directory", "shared")
		if compact {
			r.Header.Set("Netaro-Compact", "1")
		}
		w := httptest.NewRecorder()
		n.consoleState(w, r)
		var rows []consoleView
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 1 {
			t.Fatal(err, w.Code)
		}
		return rows[0]
	}
	legacy, compact := read(false), read(true)
	if len(legacy.Downloads) == 0 || len(legacy.Downloads) != len(compact.DownloadKinds) || compact.Downloads != nil || compact.States != nil {
		t.Fatal("unexpected permissions")
	}
	for id, formats := range legacy.Downloads {
		if !reflect.DeepEqual(formats, compact.FormatsByKind[compact.DownloadKinds[id]]) {
			t.Fatal(id)
		}
	}
	if len(compact.Report.Status) != len(legacy.States) {
		t.Fatal("missing states")
	}
	for _, st := range compact.Report.Status {
		if !reflect.DeepEqual(legacy.States[st.ID], st) {
			t.Fatal(st.ID)
		}
	}
}

func TestConsoleDownloadRestrictions(t *testing.T) {
	n, h := performanceGateway(t, 6)
	profiles := h.Report.Status[2:]
	profiles[1].State = domain.StateStopped
	profiles[2].Applied = 0
	profiles[3].Problem = "failed"
	profiles[4].Blocked = "quota"
	// Omit the last profile entirely.
	h.Report.Status = h.Report.Status[:len(h.Report.Status)-1]
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		return nodestore.RecordReport(tx, h.ID, h.Report, time.Now().Unix())
	}); err != nil {
		t.Fatal(err)
	}

	for _, compact := range []bool{false, true} {
		views, err := n.loadViews(t.Context(), viewOptions{accounts: true, compact: compact})
		if err != nil || len(views) != 1 {
			t.Fatal(err)
		}
		v := views[0]
		for i, st := range profiles {
			p := domain.Resource{ID: st.ID, Kind: domain.KindProfile, Generation: 1}
			if v.CanDownload(p) != (i == 0) || (v.DisabledState(p) == "отозван") != (i == 1) {
				t.Fatalf("compact=%t: wrong permissions or state for profile %d", compact, i)
			}
		}
		v.Stale = true
		if v.CanDownload(domain.Resource{ID: profiles[0].ID, Generation: 1}) {
			t.Fatalf("compact=%t: stale report allowed a download", compact)
		}
	}
}

func TestConsoleResourceRoundTrip(t *testing.T) {
	p := domain.Resource{Kind: domain.KindProfile, ID: domain.NewID(), Generation: 5, Address: "10.1.1.1", Address6: "fd00::1", Disabled: true, Device: domain.NewID(), Policy: domain.NewID(), Owner: domain.NewID(), Instance: domain.NewID(), KeyGeneration: 4, Quota: 700, Expires: 9, Global: 11, Suspended: true, PanelAccess: true, Inbound: "wireguard"}
	extended := p
	extended.ID = domain.NewID()
	extended.Endpoint = "example.net"
	items := []domain.Resource{p, extended, {ID: domain.NewID(), Kind: domain.KindPolicy}}
	for _, compact := range []bool{false, true} {
		raw, err := json.Marshal(consoleResponse([]consoleView{{compact: compact, Items: items}}))
		if err != nil {
			t.Fatal(err)
		}
		var got []consoleView
		if err = json.Unmarshal(raw, &got); err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Items, items) {
			t.Fatalf("compact=%t: resource fields changed: %v", compact, err)
		}
	}
}
