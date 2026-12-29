package master

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Each wave models simultaneous readers and a single operator. Keep the
// schedule independent of response time and include dispatch lag in latency.
func BenchmarkAPIMixed(b *testing.B) {
	const readers = 8
	const period = 150 * time.Millisecond
	const token = "local-mixed"
	n, h := performanceGateway(b, 2048)
	var journal string
	var mode int
	if err := n.DB.QueryRowContext(b.Context(), "PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		b.Fatalf("expected WAL, got %q: %v", journal, err)
	}
	if err := n.DB.QueryRowContext(b.Context(), "PRAGMA synchronous").Scan(&mode); err != nil || mode != 2 {
		b.Fatalf("expected FULL (2), got %d: %v", mode, err)
	}
	tx, err := n.DB.BeginTx(b.Context(), nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	key := domain.NewID()
	if _, err = nodestore.IssueReadToken(b.Context(), tx, key, domain.Digest([]byte(token)), 3600); err != nil {
		b.Fatal(err)
	}
	if _, err = nodestore.BindOperator(b.Context(), tx, key, h.ID); err != nil {
		b.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		b.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(n.ServeAdmin))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		b.Fatal("unexpected transport")
	}
	transport.MaxIdleConnsPerHost = readers + 1
	views, err := n.Views()
	if err != nil || len(views) != 1 {
		b.Fatal("bad fixture", err)
	}
	rev := views[0].Revision
	initial, err := json.Marshal(views)
	if err != nil {
		b.Fatal(err)
	}
	// The server generation and revision grow and the disabled flag toggles.
	// All profiles and status records must still be transferred.
	minBytes := int64(len(initial) - 16)
	maxBytes := int64(len(initial) + 64)
	call := func(wave int, write bool) {
		method := http.MethodGet
		want := http.StatusOK
		var body io.Reader
		if write {
			method, want = http.MethodPost, http.StatusNoContent
			action := ActionStop
			if wave%2 == 1 {
				action = actionStart
			}
			body = strings.NewReader(fmt.Sprintf(`{"Action":%q,"Gateway":"%s","Revision":%d,"Resource":{"ID":"%s"}}`, action, h.ID, rev+wave, fixtureWgID))
		}
		r, err := http.NewRequestWithContext(b.Context(), method, server.URL+apiPath, body)
		if err != nil {
			b.Error(err)
			return
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", jsonType)
		resp, err := client.Do(r)
		if err != nil {
			b.Error(err)
			return
		}
		defer resp.Body.Close()
		size, err := io.Copy(io.Discard, resp.Body)
		if err != nil || resp.StatusCode != want || write && size != 0 || !write && (size < minBytes || size > maxBytes) {
			b.Errorf("%s %d: %d bytes, %v", method, resp.StatusCode, size, err)
		}
	}
	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() { call(0, false) })
	}
	wg.Wait()
	get, post := make([]time.Duration, b.N*readers), make([]time.Duration, b.N)
	getHTTP, postHTTP := make([]time.Duration, len(get)), make([]time.Duration, len(post))
	lag := make([]time.Duration, b.N)
	// In the Docker diagnostic only, sample a separate file on the same
	// mount when a POST has already stalled. Never hold up the next POST
	// waiting for the probe. Each callback owns its own sample slot.
	var probe *os.File
	if os.Getenv("NETARO_TEST_SYNC_PROBE") == "1" {
		probe, err = os.CreateTemp(b.TempDir(), "sync-*")
		if err != nil {
			b.Fatal(err)
		}
		defer probe.Close()
	}
	var probes sync.WaitGroup
	type sample struct {
		late, write, syncTime time.Duration
		at                    time.Time
	}
	var samples []sample
	if probe != nil {
		samples = make([]sample, b.N)
	}
	b.ResetTimer()
	start := time.Now()
	// One operator must commit revision i before submitting i+1. Include
	// any backlog in the latency instead of shifting the offered schedule.
	wg.Go(func() {
		for i := range b.N {
			due := start.Add(time.Duration(i)*period + 2*time.Millisecond)
			time.Sleep(time.Until(due))
			var timer *time.Timer
			if probe != nil {
				probes.Add(1)
				const delay = 250 * time.Millisecond
				dueProbe := time.Now().Add(delay)
				timer = time.AfterFunc(delay, func() {
					defer probes.Done()
					at := time.Now()
					if _, err := probe.WriteAt([]byte{1}, int64(i)); err != nil {
						b.Error(err)
						return
					}
					t := time.Now()
					if err := probe.Sync(); err != nil {
						b.Error(err)
					}
					samples[i] = sample{late: at.Sub(dueProbe), write: t.Sub(at), syncTime: time.Since(t), at: at}
				})
			}
			dispatched := time.Now()
			call(i, true)
			end := time.Now()
			if timer != nil && timer.Stop() {
				probes.Done()
			}
			post[i] = end.Sub(due)
			postHTTP[i] = end.Sub(dispatched)
		}
	})
	for i := range b.N {
		at := start.Add(time.Duration(i) * period)
		time.Sleep(time.Until(at))
		lag[i] = time.Since(at)
		for j := range readers {
			wg.Go(func() {
				dispatched := time.Now()
				call(i, false)
				end := time.Now()
				get[i*readers+j] = end.Sub(at)
				getHTTP[i*readers+j] = end.Sub(dispatched)
			})
		}
	}
	wg.Wait()
	b.StopTimer()
	probes.Wait()
	// Earlier revisions must be acknowledged before dispatch. Keep the
	// samples paired until we have separated backlog from scheduler delay.
	var backlog, dispatch time.Duration
	worst := 0
	for i, total := range post {
		var queued time.Duration
		if i > 0 {
			queued = max(0, post[i-1]-period)
		}
		backlog = max(backlog, queued)
		dispatch = max(dispatch, total-postHTTP[i]-queued)
		if total > post[worst] {
			worst = i
		}
	}
	b.ReportMetric(float64(backlog.Microseconds()), "POST-backlog-max-us")
	b.ReportMetric(float64(dispatch.Microseconds()), "POST-dispatch-max-us")
	if post[worst] >= time.Second {
		b.Logf("wave %d POST %v including %v before dispatch and %v HTTP", worst, post[worst], post[worst]-postHTTP[worst], postHTTP[worst])
	}
	if probe != nil {
		// Testing truncates benchmark logs. Keep the worst POST visible
		// even if many shorter waits preceded it.
		var slow []int
		var maxSync, maxWrite, maxLate time.Duration
		for i, v := range samples {
			if v.at.IsZero() {
				continue
			}
			slow = append(slow, i)
			maxSync = max(maxSync, v.syncTime)
			maxWrite = max(maxWrite, v.write)
			maxLate = max(maxLate, v.late)
		}
		slices.SortFunc(slow, func(i, j int) int { return cmp.Compare(postHTTP[j], postHTTP[i]) })
		for _, i := range slow {
			v := samples[i]
			b.Logf("wave %d POST %v, probe at %s, timer lag %v, write %v, sync %v", i, postHTTP[i], v.at.UTC().Format(time.RFC3339Nano), v.late, v.write, v.syncTime)
		}
		b.ReportMetric(float64(len(slow)), "sync-probes")
		b.ReportMetric(float64(maxSync.Microseconds()), "probe-max-us")
		b.ReportMetric(float64(maxWrite.Microseconds()), "probe-write-max-us")
		b.ReportMetric(float64(maxLate.Microseconds()), "probe-lag-max-us")
	}
	b.ReportMetric(readers+1, "requests/op")
	got, err := n.Views()
	if err != nil || len(got) != 1 || got[0].Revision != rev+b.N || got[0].index[fixtureWgID].Disabled != (b.N%2 == 1) {
		b.Fatal("missing writes", err)
	}
	reportAPILatency(b, "GET-", get)
	reportAPILatency(b, "POST-", post)
	reportAPILatency(b, "GET-http-", getHTTP)
	reportAPILatency(b, "POST-http-", postHTTP)
	b.ReportMetric(float64(slices.Max(lag).Microseconds()), "dispatch-max-us")
}

func reportAPILatency(b *testing.B, prefix string, times []time.Duration) {
	slices.Sort(times)
	// A single stall can disappear below p99 in a long run.
	firstSlow, _ := slices.BinarySearch(times, time.Second)
	b.ReportMetric(float64(len(times)-firstSlow), prefix+"at-least-1s")
	b.ReportMetric(float64(times[len(times)-1].Nanoseconds())/1000, prefix+"max-us")
	for _, p := range []int{50, 95, 99} {
		// Avoid reporting the maximum as a tail percentile in short runs.
		if len(times)*(100-p) < 100 {
			continue
		}
		sample := times[(len(times)*p-1)/100]
		b.ReportMetric(float64(sample.Nanoseconds())/1000, fmt.Sprintf("%sp%d-us", prefix, p))
	}
}
