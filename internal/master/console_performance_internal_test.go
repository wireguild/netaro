package master

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

func BenchmarkConsoleState(b *testing.B) {
	n, _ := performanceGateway(b, 256)
	for _, clients := range []int{1, 4, 12} {
		b.Run(strconv.Itoa(clients), func(b *testing.B) {
			samples := make([]time.Duration, b.N)
			var wg sync.WaitGroup
			ready := make(chan struct{})
			for id := range clients {
				wg.Go(func() {
					r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/console/state", nil)
					r.Header.Set("Netaro-Directory", "shared")
					r.Header.Set("Netaro-Compact", "1")
					<-ready
					for i := id; i < b.N; i += clients {
						w := httptest.NewRecorder()
						start := time.Now()
						n.consoleState(w, r)
						samples[i] = time.Since(start)
						if w.Code != 200 || w.Body.Len() < 10000 {
							b.Errorf("invalid response %d, %d", w.Code, w.Body.Len())
							return
						}
					}
				})
			}
			b.ResetTimer()
			close(ready)
			wg.Wait()
			b.StopTimer()
			slices.Sort(samples)
			for _, p := range []int{50, 95, 99} {
				b.ReportMetric(float64(samples[len(samples)*p/100].Nanoseconds())/1000, "p"+strconv.Itoa(p)+"-us")
			}
		})
	}
}

// Exercise the same report transaction as sync while the dashboard is busy.
func BenchmarkConsoleSync(b *testing.B) {
	n, h := performanceGateway(b, 256)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/console/state", nil)
			r.Header.Set("Netaro-Directory", "shared")
			r.Header.Set("Netaro-Compact", "1")
			for {
				select {
				case <-stop:
					return
				default:
				}
				w := httptest.NewRecorder()
				n.consoleState(w, r)
				if w.Code != http.StatusOK {
					b.Error(w.Code)
					return
				}
			}
		})
	}
	defer func() { close(stop); wg.Wait() }()
	times := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		tx, err := n.DB.BeginTx(b.Context(), nil)
		if err != nil {
			b.Fatal(err)
		}
		reply, err := Delivery(tx, h)
		if err != nil || reply != nil {
			tx.Rollback()
			b.Fatal("bad report", err)
		}
		if err = tx.Commit(); err != nil {
			b.Fatal(err)
		}
		times[i] = time.Since(start)
	}
	b.StopTimer()
	slices.Sort(times)
	b.ReportMetric(float64(times[len(times)*95/100].Nanoseconds())/1000, "sync-p95-us")
}
