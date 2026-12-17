package panel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router/dnshistory"
	"github.com/wireguild/netaro/internal/store"
)

func TestHistoryExpiryAcrossYearBoundary(t *testing.T) {
	ctx := t.Context()
	p := openDemoPanel(t)
	now := time.Date(2027, 1, 31, 23, 59, 59, 0, time.UTC)
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if !retention.Start(now).Equal(start) {
		t.Fatal("wrong UTC boundary")
	}
	periods := data.Object{"2026-10": []int{20, 30}, "2026-11": []int{1, 2}, "2026-12": []int{3, 4}, "2027-01": []int{5, 6}}
	account := data.Object{"total": []int{29, 42}, "months": periods, "last": []int{20, 30}, "by_out": periods, "by_rule": periods}
	if err := p.documents().Write(trafficFile, data.Object{
		"clients": data.Object{"active": account, "deleted": account, "recent": account},
		"server":  account, "outs": data.Object{"direct": data.Object{"ipv4": account, "ipv6": account}},
		"rules": data.Object{"rule": account},
	}); err != nil {
		t.Fatal(err)
	}
	rule := data.Object{"period": "total", "quota": 100}
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["limits"])["active"] = rule
		st["deleted_clients"] = data.Object{"deleted": data.Object{"deletedAt": start.Unix() - 1}, "recent": data.Object{"deletedAt": start.Unix()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.writeEvents(eventState{Events: []panelEvent{{At: float64(start.Unix() - 1)}, {At: float64(start.Unix())}}}); err != nil {
		t.Fatal(err)
	}
	db, err := dnshistory.Open(p.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := dnshistory.Write(ctx, db, []dnshistory.Entry{{AtMS: start.UnixMilli() - 1}, {AtMS: start.UnixMilli()}}, 100); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := p.expireHistory(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	tr := p.trafficForView()
	clients := data.Map(tr["clients"])
	archive := data.Map(p.store.Snapshot()["deleted_clients"])
	if clients["deleted"] != nil || archive["deleted"] != nil || archive["recent"] == nil || clients["recent"] == nil {
		t.Fatal("wrong expired clients")
	}
	active := data.Map(clients["active"])
	direct := data.Map(data.Map(tr["outs"])["direct"])
	for _, raw := range []any{active, tr["server"], direct["ipv4"], direct["ipv6"], data.Map(tr["rules"])["rule"]} {
		rec := data.Map(raw)
		for _, field := range []string{"months", "by_out", "by_rule"} {
			if len(data.Map(rec[field])) != 3 || data.Map(rec[field])["2026-10"] != nil {
				t.Fatalf("bad retention for %s", field)
			}
		}
		if rx, tx := sumPair(rec["total"]); rx != 9 || tx != 12 {
			t.Fatalf("total %v %v", rx, tx)
		}
	}
	if _, _, used := limitUsage(rule, active, "2027-01"); used != 71 {
		t.Fatalf("lifetime quota usage %v", used)
	}
	if rx, tx := sumPair(active["last"]); rx != 20 || tx != 30 {
		t.Fatal("lost sampling baseline")
	}
	events, err := p.loadEvents()
	if err != nil || len(events.Events) != 1 || events.Events[0].At != float64(start.Unix()) {
		t.Fatal("wrong event retention", err)
	}
	page, err := dnshistory.Read(ctx, p.cfg.DataDir, 0, "")
	if err != nil || len(page.Items) != 1 || page.Items[0].AtMS != start.UnixMilli() {
		t.Fatal("wrong DNS retention", err)
	}
}

func TestOperationRetentionFinalizesInterruptedRecords(t *testing.T) {
	t.Run("files", func(t *testing.T) {
		checkOperationRetention(t, openDemoPanel(t))
	})
	t.Run("SQLite", func(t *testing.T) {
		dir := t.TempDir()
		db, err := store.Open(filepath.Join(dir, "node.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup.Close(db)

		p, err := OpenCluster(t.Context(), Config{DataDir: dir, Discovery: awg.Discovery{Demo: true, DataDir: dir}}, db)
		if err != nil {
			t.Fatal(err)
		}

		p.Reconcile(t.Context())
		checkOperationRetention(t, p)
	})
}

func checkOperationRetention(t *testing.T, p *Panel) {
	t.Helper()

	now := p.openedAt.UTC()
	old := now.AddDate(-1, 0, 0)
	recent := now.Add(-time.Hour)
	if p.db == nil {
		if err := os.MkdirAll(p.journal.Dir(), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	add := func(n int, started time.Time, epoch, state string, backup *operations.BackupIntent) string {
		t.Helper()
		id := fmt.Sprintf("%024x", n)
		if err := p.journal.Save(operations.Record{
			Epoch: epoch, Backup: backup,
			ID: id, State: state, Started: started,
		}); err != nil {
			t.Fatal(err)
		}

		return id
	}

	oldQueued := add(1, old, "previous", opstate.Queued, nil)
	oldRunning := add(2, old, "previous", opstate.Running, nil)
	recentRunning := add(3, recent, "previous", opstate.Running, nil)
	active := add(4, old, p.journal.Epoch(), opstate.Running, nil)
	backup := add(5, old, "previous", opstate.Queued, &operations.BackupIntent{Deadline: now.Add(time.Minute)})
	recovering := add(6, recent, "previous", opstate.Running, nil)

	// A persisted routing change can still reach the live engine after restart.
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st[keyRouting])["default"] = "block"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	pending, err := p.journal.Read(recovering)
	if err != nil {
		t.Fatal(err)
	}
	pending.SavedRevision = routingTag(data.Map(p.store.Snapshot()[keyRouting]))
	if err := p.journal.Save(pending); err != nil {
		t.Fatal(err)
	}

	start := retention.Start(now)
	if err := p.expireOperations(start, now); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{oldQueued, oldRunning} {
		if _, err := p.journal.Read(id); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expired operation %s: %v", id, err)
		}
	}
	terminal, err := p.journal.Read(recentRunning)
	if err != nil || terminal.State != opstate.Unknown || terminal.Code != opstate.InterruptedCode || terminal.Finished == nil ||
		!terminal.Finished.Equal(now) {
		t.Fatalf("interrupted operation = %+v, %v", terminal, err)
	}
	for _, id := range []string{active, backup, recovering} {
		if op, err := p.journal.Read(id); err != nil || !opstate.Active(op.State) || op.Finished != nil {
			t.Errorf("pending operation %s = %+v, %v", id, op, err)
		}
	}

	p.Reconcile(t.Context())
	if err := p.expireOperations(start, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if op, err := p.journal.Read(recovering); err != nil || op.State != opstate.Succeeded ||
		op.AppliedRevision != pending.SavedRevision || op.Finished == nil {
		t.Fatalf("recovered policy operation = %+v, %v", op, err)
	}

	later := now.AddDate(0, 4, 0)
	if err := p.expireOperations(retention.Start(later), later); err != nil {
		t.Fatal(err)
	}
	if _, err := p.journal.Read(recentRunning); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retention did not remove the finalized operation: %v", err)
	}
}

func TestTrafficRetentionOnlyCountsCalendarMonths(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	account := data.Object{"total": []float64{90, 100}}
	for _, field := range []string{"months", "by_out", "by_rule"} {
		account[field] = data.Object{
			"2026-11": []float64{1, 2}, "2026-12": []float64{3, 4}, "2027-01": []float64{5, 6},
			"2026-13": []float64{40, 40}, "2027-00": []float64{41, 48},
		}
	}
	trimTraffic(data.Object{"server": account}, nil, now)
	for _, field := range []string{"months", "by_out", "by_rule"} {
		periods := data.Map(account[field])
		if len(periods) != 3 || periods["2026-11"] == nil || periods["2026-12"] == nil || periods["2027-01"] == nil {
			t.Errorf("%s retained %v", field, periods)
		}
	}
	if rx, tx := sumPair(account["total"]); rx != 9 || tx != 12 {
		t.Errorf("retained traffic = %v/%v, want 9/12", rx, tx)
	}
}
