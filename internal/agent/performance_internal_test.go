package agent

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"uuid"

	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func BenchmarkAgentCycle(b *testing.B) {
	for _, count := range []int{8, 512, 2048} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			dir := filepath.Join(b.TempDir(), "agent")
			if err := nodestore.Init(dir, nodestore.RoleAgent, nodestore.Invitation{ID: fixtureGwID, Epoch: 1}); err != nil {
				b.Fatal(err)
			}
			n, err := openAgent(dir)
			if err != nil {
				b.Fatal(err)
			}
			defer n.Close()
			s := example()
			s.Items[0].Address = "10.77.0.1/16"
			template := s.Items[2]
			s.Items = s.Items[:2]
			for i := range count {
				p := template
				p.ID, p.Device, p.Owner = domain.NewID(), domain.NewID(), domain.NewID()
				p.Global = 1 << 30
				p.Address = fmt.Sprintf("10.77.%d.%d", i/250, i%250+2)
				s.Items = append(s.Items, p)
			}
			env := domain.Pack(s)
			if err := n.accept(env); err != nil {
				b.Fatal(err)
			}
			b.Run("Reconcile", func(b *testing.B) {
				host := recorded{}
				if _, err := n.reconcile(host); err != nil {
					b.Fatal(err)
				}
				for b.Loop() {
					report, err := n.reconcile(host)
					if err != nil || report.Applied != s.Revision || len(report.Status) != count+2 || len(host) != count+2 || host[template.Instance].Address != "10.77.0.1/16" {
						b.Fatal("bad reconciliation", err)
					}
				}
			})
			b.Run("Inventory", func(b *testing.B) {
				for b.Loop() {
					items, e := n.Inventory(false)
					if e != nil || len(items) != count+2 {
						b.Fatal(e, len(items))
					}
				}
			})
			b.Run("Restore", func(b *testing.B) {
				for b.Loop() {
					if e := n.RestoreInventory(); e != nil {
						b.Fatal(e)
					}
				}
			})
			b.Run("Target", func(b *testing.B) {
				for b.Loop() {
					got, _, err := n.Target()
					if err != nil || len(got.Items) != len(s.Items) || got.Items[count+1].Owner != s.Items[count+1].Owner {
						b.Fatal("bad target", err)
					}
				}
			})
			b.Run("Validate", func(b *testing.B) {
				for b.Loop() {
					if err := s.Validate(); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Totals", func(b *testing.B) {
				now := time.Now().UTC()
				initial, err := n.PendingTotals(now, &s)
				if err != nil || len(initial) != count {
					b.Fatal("bad initial totals", err)
				}
				seq := initial[count-1].Seq
				for b.Loop() {
					totals, err := n.PendingTotals(now, &s)
					seq++
					if err != nil || len(totals) != count || totals[count-1].Seq != seq || totals[0].Owner == uuid.Nil() || totals[0].Month != now.Format("2006-01") {
						b.Fatal("bad totals", err)
					}
				}
			})
			b.Run("Acknowledge", func(b *testing.B) {
				batch, err := n.PendingTotals(time.Now().UTC(), &s)
				if err != nil || len(batch) != count {
					b.Fatal("bad batch", err)
				}
				for b.Loop() {
					if err := n.AcknowledgeTotals(batch); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Charge", func(b *testing.B) { benchmarkCharge(b, n, s, 0) })
			b.Run("ChargeQuota", func(b *testing.B) { benchmarkCharge(b, n, s, 1<<40) })
		})
	}
}

func benchmarkCharge(b *testing.B, n *Agent, s domain.Snapshot, quota int64) {
	index := s.ByID()
	profiles := s.Items[2:]
	samples := make(map[uuid.UUID]reading, len(profiles))
	for _, p := range profiles {
		p.Quota = quota
		index[p.ID] = p
		samples[p.ID] = reading{}
	}

	var rx int64
	if err := n.DB.QueryRowContext(b.Context(), "SELECT coalesce(max(rx),0) FROM samples").Scan(&rx); err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	charge := func() map[uuid.UUID]domain.Status {
		rx += 1024
		for key := range samples {
			samples[key] = reading{rx: rx}
		}
		st, err := n.charge(index, samples, now)
		if err != nil || len(st) != len(profiles) || st[profiles[0].ID].RX != uint64(rx) {
			b.Fatal("bad charge", err)
		}
		return st
	}
	last := charge() // Create baselines and monthly rows before timing updates.
	for b.Loop() {
		last = charge()
	}
	for id := range samples {
		if last[id].RX != uint64(rx) || last[id].Blocked != domain.BlockedGlobalConfirmation {
			b.Fatal("unexpected usage", id, last[id])
		}
	}
	var rows int
	var total int64
	if err := n.DB.QueryRowContext(b.Context(), "SELECT count(*),sum(rx) FROM usage").Scan(&rows, &total); err != nil || rows != len(profiles) || total != rx*int64(rows) {
		b.Fatal("bad persisted usage", err, rows, total)
	}
	b.ReportMetric(float64(rows), "rows/op")
}

func inspectionFixture() [2]map[netip.Addr]clientPolicy {
	var sets [2]map[netip.Addr]clientPolicy
	domains := map[string][]string{}
	for j := range 128 {
		domains[fmt.Sprintf("site%d.example", j)] = []string{fmt.Sprintf("192.0.2.%d", j+1)}
	}
	for k := range sets {
		sets[k] = make(map[netip.Addr]clientPolicy, 2048)
		index := inspectionDomains(domains)
		for j := range 2048 {
			ip := netip.AddrFrom4([4]byte{10, 77, byte(j >> 8), byte(j)})
			sets[k][ip] = clientPolicy{id: uuid.UUID(ip.As16()), policy: uuid.MustParse("018f0000-0000-7000-8000-cb73c0b07e8c"), strict: true, domains: index}
		}
	}
	return sets
}

func BenchmarkInspectionRefresh(b *testing.B) {
	sets := inspectionFixture()
	w := router{hostRuntime: &hostRuntime{}}
	w.inspection.stop = func() {}
	w.inspection.clients = sets[0]

	for b.Loop() {
		if err := w.installInspection(sets[1]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLifecycle(b *testing.B) {
	dir := b.TempDir()
	if err := nodestore.Init(dir, nodestore.RoleAgent, nodestore.Invitation{ID: fixtureGwID, Epoch: 1}); err != nil {
		b.Fatal(err)
	}
	a, err := openAgent(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer a.Close()
	l := lifecycle{Good: example().Items[0], Generation: 2, Image: "wg", Attempts: 3, Next: 1720000000, Reason: "busy"}
	if e := a.SaveLifecycle(fixtureWgID, l); e != nil {
		b.Fatal(e)
	}
	b.Run("Read", func(b *testing.B) {
		for b.Loop() {
			got, e := a.life(fixtureWgID)
			if e != nil || got.Next != l.Next || got.Good.ID != l.Good.ID {
				b.Fatal(e)
			}
		}
	})
	b.Run("Write", func(b *testing.B) {
		for b.Loop() {
			l.Next++
			if e := a.SaveLifecycle(fixtureWgID, l); e != nil {
				b.Fatal(e)
			}
		}
	})
}
