package panel

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
)

const panelSoakDuration = 130 * time.Second

// TestPanelSoak spans two proof renewal windows. Keep the sustained rate
// below the proof budget and report any final HTTP error without retrying it.
func TestPanelSoak(t *testing.T) {
	if os.Getenv("NETARO_TEST_SOAK") != "1" {
		t.Skip("set NETARO_TEST_SOAK=1 for a 130s loopback run")
	}
	checkPanelLoad(t, panelSoakDuration, 30*time.Millisecond)
}

// TestPanelBurst exercises the same handlers without pacing. Each run
// creates a fresh fixture with a fixed workload of 27,000 requests.
func TestPanelBurst(t *testing.T) {
	if os.Getenv("NETARO_TEST_SOAK") != "1" {
		t.Skip("set NETARO_TEST_SOAK=1 for loopback load")
	}
	checkPanelLoad(t, 0, 0)
}

// TestPanelProofWindow targets 1,000 signed requests/s across two renewals.
func TestPanelProofWindow(t *testing.T) {
	if os.Getenv("NETARO_TEST_SOAK") != "1" {
		t.Skip("set NETARO_TEST_SOAK=1 for a 130s proof window run")
	}
	checkPanelLoad(t, panelSoakDuration, 12*time.Millisecond)
}

func checkPanelLoad(t *testing.T, duration, interval time.Duration) {
	t.Helper()
	const (
		clients       = 12
		burstRequests = 27_000
	)
	p := benchmarkPanel(t, 1000, 6000)
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	var dials, failures atomic.Int64
	dialer := net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{MaxIdleConnsPerHost: clients, MaxConnsPerHost: clients, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		c, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			failures.Add(1)
		}
		return c, err
	}}
	defer tr.CloseIdleConnections()
	defer func() { t.Logf("dials=%d failed=%d", dials.Load(), failures.Load()) }()

	var end time.Time
	workers := make([]func(), 0, clients)
	ready := make(chan struct{})
	samples := make([][]time.Duration, clients)
	for i := range clients {
		b := authtest.New(t)
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{Transport: tr, Jar: jar, Timeout: 5 * time.Second}
		res, err := b.Post(c, srv.URL+"/api/v1/session", "application/json", strings.NewReader(`{"password":"benchmark-fixture"}`))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("login %d: %v", res.StatusCode, err)
		}
		workers = append(workers, func() {
			<-ready
			var tick *time.Ticker
			if duration > 0 {
				tick = time.NewTicker(interval)
				defer tick.Stop()
			}
			for x := 0; ; x++ {
				if tick == nil {
					if x == burstRequests/clients {
						return
					}
				} else if !time.Now().Before(end) {
					return
				}
				at := time.Now()
				path := "/api/v1/clients?limit=20"
				if (x+i)%3 == 0 {
					path = "/api/v1/map"
				}
				r, err := b.Get(c, srv.URL+path)
				if err != nil {
					t.Error(err)
					return
				}
				_, err = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if err != nil || r.StatusCode != http.StatusOK {
					t.Errorf("client %d request %d status %d: %v", i, x, r.StatusCode, err)
					return
				}
				samples[i] = append(samples[i], time.Since(at))
				if tick != nil {
					<-tick.C
				}
			}
		})
	}
	var wg sync.WaitGroup
	for _, worker := range workers {
		wg.Go(worker)
	}
	start := time.Now()
	end = start.Add(duration)
	close(ready)
	wg.Wait()
	elapsed := time.Since(start)
	all := slices.Concat(samples...)
	slices.Sort(all)
	n := len(all)
	if failures.Load() != 0 {
		t.Errorf("%d dial failures", failures.Load())
	}
	stats := p.auth.ProofCacheStats()
	t.Logf("proof cache: %+v", stats)
	if stats.Accepted != uint64(n) || stats.Saturated != 0 || stats.Replayed != 0 {
		t.Errorf("unexpected proof accounting for %d requests", n)
	}
	if duration == 0 && n != burstRequests || duration > 0 && n < int(duration/interval)*clients*95/100 {
		t.Fatalf("insufficient load: %d", n)
	}
	t.Logf("requests=%d rate=%.1f/s p50=%s p95=%s p99=%s max=%s", n, float64(n)/elapsed.Seconds(), all[n/2], all[n*95/100], all[n*99/100], all[n-1])
}
