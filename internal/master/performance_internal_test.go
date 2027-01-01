package master

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func performanceGateway(t testing.TB, count int) (*Master, syncwire.Hello) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "master")
	password, err := nodestore.InitMaster(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Admin = password
	n := &Master{Store: db}
	ctx := t.Context()
	gateway := fixtureGatewayID
	if _, err = n.CreateDemoGateway(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	s := domain.Snapshot{ID: gateway, Epoch: 1, Items: []domain.Resource{
		{ID: fixtureWgID, Kind: domain.KindWireGuard, Generation: 1, Address: "10.77.0.1/16", Endpoint: "198.18.1.1", Port: 51820},
		{ID: fixtureAllowID, Kind: domain.KindPolicy, Generation: 1, Direct: true},
	}}
	for i := range count {
		user, device := domain.NewID(), domain.NewID()
		if err = nodestore.CreateUser(tx, user, fmt.Sprintf("User%d", i)); err != nil {
			t.Fatal(err)
		}
		if err = nodestore.SetGlobalLimit(tx, user, 1<<30); err != nil {
			t.Fatal(err)
		}
		if err = nodestore.CreateDevice(tx, device, user); err != nil {
			t.Fatal(err)
		}
		s.Items = append(s.Items, domain.Resource{ID: domain.NewID(), Kind: domain.KindProfile, Generation: 1, Address: fmt.Sprintf("10.77.%d.%d", i/250, i%250+2), Global: 1 << 30, Device: device, Owner: user, Policy: fixtureAllowID, Instance: fixtureWgID, KeyGeneration: 1})
	}
	if err = s.Validate(); err != nil {
		t.Fatal(err)
	}
	var totals []syncwire.Total
	now := time.Now().UTC()
	report := &domain.Report{FailedDeletes: []uuid.UUID{}}
	for _, v := range s.Items {
		if err = nodestore.InsertResource(tx, gateway, v); err != nil {
			t.Fatal(err)
		}
		if v.Kind == domain.KindProfile {
			totals = append(totals, syncwire.Total{Owner: syncwire.OwnerID(v.Owner), Month: now.Format("2006-01"), At: now.Unix()})
		}
		report.Status = append(report.Status, domain.Status{ID: v.ID, Generation: 1, Applied: 1, State: domain.StateRunning, Measured: time.Now().Unix(), RX: 1024, TX: 2048})
	}
	if err = nodestore.RecordReport(tx, gateway, report, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return n, syncwire.Hello{ID: gateway, Epoch: 1, Report: report, Totals: totals}
}

func BenchmarkGateway(b *testing.B) {
	for _, count := range []int{8, 512, 2048} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			n, h := performanceGateway(b, count)
			b.Run("Views", func(b *testing.B) {
				for b.Loop() {
					views, err := n.loadViews(b.Context(), viewOptions{accounts: true, names: true})
					if err != nil || len(views) != 1 || len(views[0].Accounts) != count || len(views[0].Items) != count+2 || views[0].index[fixtureWgID].Address != "10.77.0.1/16" {
						b.Fatal("invalid view", err)
					}
				}
			})
			b.Run("Report", func(b *testing.B) {
				for b.Loop() {
					tx, err := n.DB.BeginTx(b.Context(), nil)
					if err != nil {
						b.Fatal(err)
					}
					reply, err := Delivery(tx, h)
					if err != nil || reply != nil {
						tx.Rollback()
						b.Fatal("invalid report", err)
					}
					if err = tx.Commit(); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("NewMinute", func(b *testing.B) {
				// Roll back each new bucket so the history size stays constant.
				now := time.Now().Unix() + 3600
				for b.Loop() {
					tx, err := n.DB.BeginTx(b.Context(), nil)
					if err != nil {
						b.Fatal(err)
					}
					if err = recordTraffic(tx, h.ID, h.Report.Status, now); err != nil {
						tx.Rollback()
						b.Fatal(err)
					}
					if err = tx.Rollback(); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Aggregate", func(b *testing.B) {
				now := time.Unix(h.Totals[0].At, 0)
				for b.Loop() {
					for i := range h.Totals {
						h.Totals[i].Seq++
						h.Totals[i].Bytes++
					}
					tx, err := n.DB.BeginTx(b.Context(), nil)
					if err != nil {
						b.Fatal(err)
					}
					grants, accepted, err := Aggregate(tx, h, now)
					if err != nil || len(grants) != count || len(accepted) != count || grants[0].Owner != h.Totals[0].Owner || grants[0].Limit != 1<<30 {
						tx.Rollback()
						b.Fatal("bad aggregate", err)
					}
					if err = tx.Commit(); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

func BenchmarkParallelViews(b *testing.B) {
	n, _ := performanceGateway(b, 256)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			views, err := n.loadViews(b.Context(), viewOptions{accounts: true, names: true})
			if err != nil || len(views) != 1 || len(views[0].Accounts) != 256 || views[0].index[fixtureAllowID].Kind != domain.KindPolicy {
				b.Error("invalid parallel view", err)
				return
			}
		}
	})
}

// A minute lookup must stay selective as the gateway accumulates history.
func BenchmarkTrafficHistory(b *testing.B) {
	n, h := performanceGateway(b, 256)
	const bucket = 10000
	_, err := n.DB.ExecContext(b.Context(), `WITH RECURSIVE minutes(t) AS (
 VALUES(?1-239) UNION ALL SELECT t+1 FROM minutes WHERE t<?1)
 INSERT INTO traffic(gateway,id,bucket,measured,generation,rx,tx,checkpoint)
 SELECT gateway,id,t,t*60,generation,1,2,(t%30=0) FROM resources CROSS JOIN minutes WHERE gateway=?2`, bucket, nodestore.IDKey(h.ID))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		tx, err := n.DB.BeginTx(b.Context(), nil)
		if err != nil {
			b.Fatal(err)
		}
		if err = nodestore.WriteTraffic(b.Context(), tx, h.ID, bucket, true, h.Report.Status); err != nil {
			tx.Rollback()
			b.Fatal(err)
		}
		if err = tx.Rollback(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHostHistory(b *testing.B) {
	n, h := performanceGateway(b, 8)
	ctx := b.Context()
	// HostMetrics uses a rolling six-hour cutoff. Keep all 360 minute
	// buckets above it even when the benchmark runs for several minutes.
	now := time.Now().Add(24 * time.Hour).Unix()
	cpu := 43.75
	m := syncwire.HostMetrics{GatewayIP: "192.0.2.1", CPU: &cpu, Used: 1 << 32, Total: 1 << 34, SyncMicros: 1523, Release: "1.2.3", EngineAvailable: map[string]string{"wg": "1.0", "awg": "2.0"}}
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	for i := range 360 {
		if err = saveMetrics(tx, h.ID, &m, now-int64(i)*60); err != nil {
			b.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		b.Fatal(err)
	}
	b.Run("Read", func(b *testing.B) {
		for b.Loop() {
			points, e := n.metrics(b.Context(), h.ID, "6h")
			if e != nil || len(points) != 360 || points[0].SyncMicros != m.SyncMicros {
				b.Fatal(e, len(points))
			}
		}
	})
	b.Run("Write", func(b *testing.B) {
		tx, e := n.DB.BeginTx(b.Context(), nil)
		if e != nil {
			b.Fatal(e)
		}
		defer tx.Rollback()
		for b.Loop() {
			m.Uptime++
			if e = saveMetrics(tx, h.ID, &m, now); e != nil {
				b.Fatal(e)
			}
		}
	})
}
