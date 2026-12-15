package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/store"
)

func BenchmarkAdminRead(b *testing.B) {
	for _, peers := range []int{20, 1000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			private, key := config.Keys()
			p := benchmarkPanelWithPeer(b, peers, 100, key)
			accounts := data.Object{}
			if err := p.store.Update(func(st data.Object) error {
				data.Map(st["keys"])[key] = private
				for _, peer := range p.current().config.Peers {
					data.Map(st["shares"])[data.Token(24)] = data.Object{"pk": peer.Key}
					accounts[peer.Key] = data.Object{"by_rule": data.Object{month(): data.Object{"fixture": []int{1200, 300}}}}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			if err := p.documents().Write(trafficFile, data.Object{keyClients: accounts}); err != nil {
				b.Fatal(err)
			}
			signer := authtest.New(b)
			handler := p.Handler()
			raw, _ := json.Marshal(data.Object{"password": p.cfg.Password})
			req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, "/api/v1/session", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			login := signer.Serve(b, handler, req)
			cookie := login.Result().Cookies()[0]
			base := "/api/v1/clients/" + peerID(key)
			token := shareToken(p.store.Snapshot(), key)
			for _, workload := range []struct {
				name, path string
			}{
				{"map", "/api/v1/map"},
				{"client-page", "/api/v1/clients?limit=20"},
				{"client-search", "/api/v1/clients?q=10.8.0.2&sort=name"},
				{"client-detail", base + "/configuration"},
				{"client-card", base},
				{"client-profile", base + "/profile"},
				{"client-rules", base + "/rule-traffic"},
				{"share-page", "/s/" + token},
				{"share-data", "/s/api/" + token},
			} {
				b.Run(workload.name, func(b *testing.B) {
					r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, workload.path, nil)
					r.AddCookie(cookie)
					b.ReportAllocs()
					for b.Loop() {
						w := signer.Serve(b, handler, r)
						if w.Code != http.StatusOK {
							b.Fatalf("GET %s returned %d", workload.path, w.Code)
						}
					}
				})
			}
		})
	}
}

func BenchmarkClientCatalogLimits(b *testing.B) { benchmarkClientCatalogLimits(b, 1000) }

func BenchmarkClientCatalogLimits10K(b *testing.B) { benchmarkClientCatalogLimits(b, 10000) }

func BenchmarkClientCatalogCursor(b *testing.B) {
	p := benchmarkPanel(b, 1000, 100)
	n, rev := p.current(), p.store.Revision()
	q := catalogQuery{limit: 20, sort: "ip"}
	first, err := p.pickClientPage(q, n, rev, nil, 1799900000)
	if err != nil {
		b.Fatal(err)
	}
	q.cursor = data.String(first.metadata["nextCursor"])
	if q.cursor == "" {
		b.Fatal("missing cursor")
	}
	b.ReportAllocs()
	for b.Loop() {
		page, err := p.pickClientPage(q, n, rev, nil, 1799900000)
		if err != nil || len(page.addresses) != 20 || page.addresses[0].index != n.clientAddresses[20].index {
			b.Fatalf("cursor page size=%d err=%v", len(page.addresses), err)
		}
	}
}

// BenchmarkSQLiteCatalogFirstPage measures both opening a fresh revision and
// reading its first page. The network and SQLite connection stay warm.
func BenchmarkSQLiteCatalogFirstPage(b *testing.B) {
	benchmarkSQLiteCatalogPage(b, 1000, catalogPageBenchmark{})
}

func BenchmarkSQLiteCatalogFirstPage10K(b *testing.B) {
	benchmarkSQLiteCatalogPage(b, 10000, catalogPageBenchmark{})
}

func BenchmarkSQLiteCatalogAfterEdit(b *testing.B) {
	for _, peers := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) { benchmarkSQLiteCatalogPage(b, peers, catalogPageBenchmark{repeat: true}) })
	}
}

func BenchmarkSQLiteCatalogAfterInsert(b *testing.B) {
	for _, peers := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			benchmarkSQLiteCatalogPage(b, peers, catalogPageBenchmark{repeat: true, insert: true})
		})
	}
}

func BenchmarkCatalogInsertTraffic(b *testing.B) {
	for _, peers := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			benchmarkSQLiteCatalogPage(b, peers, catalogPageBenchmark{repeat: true, insert: true, withTraffic: true})
		})
	}
}

func BenchmarkCatalogInsertSparse(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("limits-%d", count), func(b *testing.B) {
			benchmarkSQLiteCatalogPage(b, count, catalogPageBenchmark{repeat: true, insert: true, unlimited: count - 1})
		})
	}
}

type catalogPageBenchmark struct {
	repeat, insert, withTraffic bool
	unlimited                   int
}

// BenchmarkCatalogRevision measures a SQLite edit followed by a burst of
// first-page readers. The burst metric excludes the write and worker setup.
func BenchmarkCatalogRevision(b *testing.B) {
	for _, changeLimits := range []bool{false, true} {
		b.Run(fmt.Sprintf("limits-%t", changeLimits), func(b *testing.B) { benchmarkCatalogRevision(b, changeLimits, 1000) })
	}
}

func BenchmarkCatalogRevision10K(b *testing.B) {
	benchmarkCatalogRevision(b, true, 10000)
}

func BenchmarkCatalogInsert(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("limits-%d", count), func(b *testing.B) {
			const batch = 32
			const now = 1799900000
			p := benchmarkPanel(b, count+batch, 100)
			n := p.current()
			db, err := store.Open(filepath.Join(b.TempDir(), "state.sqlite"))
			if err != nil {
				b.Fatal(err)
			}
			defer cleanup.Close(db)
			s, err := state.OpenSQLite(db)
			if err != nil {
				b.Fatal(err)
			}
			if err := s.Update(func(st data.Object) error {
				limits := data.Map(st["limits"])
				for _, peer := range n.config.Peers[:count] {
					limits[peer.Key] = data.Object{"quota": 10 << 30, "period": "month", "expires": now - 1}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			query := catalogQuery{limit: 20, sort: "ip"}
			s.Revision().ClientLimits()
			var writes, bursts time.Duration
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				if i == batch {
					b.StopTimer()
					if err := s.Update(func(st data.Object) error {
						for _, peer := range n.config.Peers[count:] {
							delete(data.Map(st["limits"]), peer.Key)
						}
						return nil
					}); err != nil {
						b.Fatal(err)
					}
					s.Revision().ClientLimits()
					i = 0
					b.StartTimer()
				}
				key := n.config.Peers[count+i].Key
				start := time.Now()
				err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
					rule["expires"] = now + 1
					return nil
				})
				writes += time.Since(start)
				if err != nil {
					b.Fatal(err)
				}
				i++
				bursts += benchmarkCatalogBurst(b, p, n, s.Revision(), query, now, 12, i)
			}
			b.ReportMetric(float64(writes.Nanoseconds())/float64(b.N), "ns/write")
			b.ReportMetric(float64(bursts.Nanoseconds())/float64(b.N), "ns/burst")
		})
	}
}

func benchmarkClientCatalogLimits(b *testing.B, peers int) {
	for _, limited := range []bool{false, true} {
		b.Run(fmt.Sprintf("limits-%t", limited), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 100)
			n := p.current()
			if limited {
				if err := p.store.Update(func(st data.Object) error {
					limits := data.Map(st["limits"])
					for _, peer := range n.config.Peers {
						limits[peer.Key] = data.Object{"quota": 10 << 30, "period": "month", "expires": 1800000000}
					}
					return nil
				}); err != nil {
					b.Fatal(err)
				}
			}
			revision := p.store.Revision()
			query := catalogQuery{limit: 20, sort: "ip"}
			b.ReportAllocs()
			for b.Loop() {
				page, err := p.pickClientPage(query, n, revision, nil, 1799900000)
				if err != nil || len(page.addresses) != 20 {
					b.Fatalf("page size=%d err=%v", len(page.addresses), err)
				}
			}
		})
	}
}

func benchmarkSQLiteCatalogPage(b *testing.B, count int, mode catalogPageBenchmark) {
	peers := count + mode.unlimited
	if mode.insert {
		peers++
	}
	p := benchmarkPanel(b, peers, 100)
	n := p.current()
	db, err := store.Open(filepath.Join(b.TempDir(), "state.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer cleanup.Close(db)
	s, err := state.OpenSQLite(db)
	if err != nil {
		b.Fatal(err)
	}
	key := n.config.Peers[n.clientAddresses[0].index].Key
	if err := s.Update(func(st data.Object) error {
		limits := data.Map(st["limits"])
		for _, peer := range n.config.Peers {
			if len(limits) == count {
				break
			}
			if mode.insert && peer.Key == key {
				continue
			}
			limits[peer.Key] = data.Object{"quota": 10 << 30, "period": "month", "expires": 1800000000}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	query := catalogQuery{limit: 20, sort: "ip"}
	if mode.repeat {
		s.Revision().ClientLimits()
		expires, want := 1799899999, count-1
		if mode.insert {
			expires, want = 1800000000, count+1
		}
		if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
			rule["expires"] = expires
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		var traffic data.Object
		if mode.withTraffic {
			traffic = make(data.Object, peers)
			n.live = make(map[string]data.Object, peers)
			m := month()
			for _, peer := range n.config.Peers {
				n.live[peer.Key] = data.Object{"handshake": float64(1799899980)}
				traffic[peer.Key] = data.Object{"months": data.Object{m: []float64{1024, 2048}}}
			}
		}
		revision := s.Revision()
		b.ReportAllocs()
		for b.Loop() {
			page, err := p.pickClientPage(query, n, revision, traffic, 1799900000)
			if err != nil || len(page.addresses) != 20 || page.metadata["soonCount"] != want {
				b.Fatalf("page size=%d soon=%v err=%v", len(page.addresses), page.metadata["soonCount"], err)
			}
		}
		return
	}
	var pages time.Duration
	b.ReportAllocs()
	for b.Loop() {
		current, err := state.OpenSQLite(db)
		if err != nil {
			b.Fatal(err)
		}
		start := time.Now()
		page, err := p.pickClientPage(query, n, current.Revision(), nil, 1799900000)
		pages += time.Since(start)
		if err != nil || len(page.addresses) != 20 {
			b.Fatalf("page size=%d err=%v", len(page.addresses), err)
		}
	}
	b.ReportMetric(float64(pages.Nanoseconds())/float64(b.N), "ns/first-page")
}

func benchmarkCatalogRevision(b *testing.B, changeLimits bool, peers int) {
	for _, readers := range []int{1, 4, 12} {
		b.Run(fmt.Sprintf("readers-%d", readers), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 100)
			n := p.current()
			db, err := store.Open(filepath.Join(b.TempDir(), "state.sqlite"))
			if err != nil {
				b.Fatal(err)
			}
			defer cleanup.Close(db)
			s, err := state.OpenSQLite(db)
			if err != nil {
				b.Fatal(err)
			}
			const now = 1799900000
			if err := s.Update(func(st data.Object) error {
				limits := data.Map(st["limits"])
				for i, peer := range n.config.Peers {
					limits[peer.Key] = data.Object{"quota": (i + 1) << 20, "period": "month", "expires": now - 1 - i}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			query := catalogQuery{limit: 20, sort: "ip"}
			key := n.config.Peers[n.clientAddresses[0].index].Key
			var elapsed, writes time.Duration
			want := 0
			edits := 0
			s.Revision().ClientLimits()
			b.ReportAllocs()
			for b.Loop() {
				edits++
				if changeLimits {
					want = 1 - want
				}
				begin := time.Now()
				if changeLimits {
					err = s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
						rule["expires"] = now - 1 + 2*want
						return nil
					})
				} else {
					err = s.Update(func(st data.Object) error {
						data.Map(st["settings"])["revision"] = edits
						return nil
					})
				}
				if err != nil {
					b.Fatal(err)
				}
				writes += time.Since(begin)
				rev := s.Revision()
				elapsed += benchmarkCatalogBurst(b, p, n, rev, query, now, readers, want)
			}
			b.ReportMetric(float64(writes.Nanoseconds())/float64(b.N), "ns/write")
			b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "ns/burst")
		})
	}
}

func benchmarkCatalogBurst(b *testing.B, p *Panel, n network, rev state.Revision, query catalogQuery, now float64, readers, want int) time.Duration {
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(readers)
	for range readers {
		done.Go(func() {
			ready.Done()
			<-start
			page, err := p.pickClientPage(query, n, rev, nil, now)
			if err != nil || len(page.addresses) != 20 || page.metadata["soonCount"] != want {
				b.Errorf("page size=%d soon=%v want=%d err=%v", len(page.addresses), page.metadata["soonCount"], want, err)
			}
		})
	}
	ready.Wait()
	at := time.Now()
	close(start)
	done.Wait()
	return time.Since(at)
}
