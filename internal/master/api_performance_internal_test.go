package master

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

// A long GET benchmark must not cross the freshness boundary. The Stale
// flag changes the JSON length by one byte even with no writes.
func ageAPIReport(b *testing.B, tx *sql.Tx, h syncwire.Hello) {
	b.Helper()
	seen := time.Now().Unix() - domain.GatewayFreshnessSeconds - 1
	if err := nodestore.RecordReport(tx, h.ID, h.Report, seen); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkAdminAPI(b *testing.B) {
	for _, count := range []int{8, 2048} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			n, h := performanceGateway(b, count)
			tx, err := n.DB.BeginTx(b.Context(), nil)
			if err != nil {
				b.Fatal(err)
			}
			defer tx.Rollback()
			ageAPIReport(b, tx, h)
			const token = "benchmark-read"
			if _, err := nodestore.IssueReadToken(b.Context(), tx, domain.NewID(), domain.Digest([]byte(token)), 3600); err != nil {
				b.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				b.Fatal(err)
			}
			request := func() *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, apiPath, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				n.ServeAdmin(w, r)
				return w
			}
			first := request()
			var views []View
			if err := json.Unmarshal(first.Body.Bytes(), &views); err != nil {
				b.Fatal(first.Code, err)
			}
			if len(views) != 1 || views[0].ID != h.ID || len(views[0].Items) != count+2 ||
				len(views[0].States) != count+2 || views[0].States[fixtureWgID].RX != 1024 {
				b.Fatal("incomplete API response")
			}
			for b.Loop() {
				w := request()
				if w.Code != http.StatusOK || w.Body.Len() != first.Body.Len() {
					b.Fatal("unexpected API response", w.Code, w.Body.Len())
				}
			}
			b.ReportMetric(float64(count), "profiles/op")
		})
	}
}

func TestAPIViewDNSHistory(t *testing.T) {
	n, h := performanceGateway(t, 1)
	check := func(wantHistory int) {
		t.Helper()
		full, err := n.Views()
		if err != nil {
			t.Fatal(err)
		}
		api, err := n.loadViews(t.Context(), viewOptions{api: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(api) != 1 || len(api[0].Report.DNSHistory) != wantHistory ||
			(wantHistory > 0 && api[0].Report.DNSHistory[0].Client != "10.77.0.2") {
			t.Fatal("unexpected DNS history")
		}
		want, err := json.Marshal(full)
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(api)
		if err != nil || string(got) != string(want) {
			t.Fatal("API JSON differs from full view", err)
		}
	}
	check(0)

	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	policy, ok, err := nodestore.FindResource(tx, h.ID, fixtureAllowID)
	if err != nil || !ok {
		t.Fatal("missing policy", err)
	}
	policy.DNSHistory = true
	policy.DNS = "1.1.1.1"
	if err := nodestore.UpdateResource(tx, h.ID, policy); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	valid := domain.DNSObservation{Policy: policy.ID, Profile: h.Report.Status[2].ID, Client: "10.77.0.2", Name: "example.org", At: now}
	invalid := valid
	invalid.Client = "10.77.0.3"
	h.Report.DNSHistory = []domain.DNSObservation{valid, invalid}
	if err := nodestore.RecordReport(tx, h.ID, h.Report, now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	check(1)
}

func BenchmarkAPIHTTP(b *testing.B) {
	for _, count := range []int{8, 2048} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			b.Run(method+"/"+strconv.Itoa(count), func(b *testing.B) {
				n, h := performanceGateway(b, count)
				tx, err := n.DB.BeginTx(b.Context(), nil)
				if err != nil {
					b.Fatal(err)
				}
				defer tx.Rollback()
				if method == http.MethodGet {
					ageAPIReport(b, tx, h)
				}
				key := domain.NewID()
				const token = "local-operator"
				if _, err := nodestore.IssueReadToken(b.Context(), tx, key, domain.Digest([]byte(token)), 3600); err != nil {
					b.Fatal(err)
				}
				if _, err := nodestore.BindOperator(b.Context(), tx, key, h.ID); err != nil {
					b.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					b.Fatal(err)
				}
				server := httptest.NewServer(http.HandlerFunc(n.ServeAdmin))
				defer server.Close()
				client := server.Client()
				client.Timeout = 10 * time.Second
				views, err := n.Views()
				if err != nil || len(views) != 1 || len(views[0].Items) != count+2 {
					b.Fatal("invalid fixture", err)
				}
				expected, err := json.Marshal(views)
				if err != nil {
					b.Fatal(err)
				}
				rev := views[0].Revision
				call := func(i int) {
					var body io.Reader
					want := http.StatusOK
					if method == http.MethodPost {
						action := ActionStop
						if i%2 == 1 {
							action = actionStart
						}
						body = strings.NewReader(fmt.Sprintf(`{"Action":%q,"Gateway":"%s","Revision":%d,"Resource":{"ID":"%s"}}`, action, h.ID, rev+i, fixtureWgID))
						want = http.StatusNoContent
					}
					r, err := http.NewRequestWithContext(b.Context(), method, server.URL+apiPath, body)
					if err != nil {
						b.Fatal(err)
					}
					r.Header.Set("Authorization", "Bearer "+token)
					r.Header.Set("Content-Type", jsonType)
					resp, err := client.Do(r)
					if err != nil {
						b.Fatal(err)
					}
					defer resp.Body.Close()
					if resp.StatusCode != want {
						msg, _ := io.ReadAll(resp.Body)
						b.Fatal(i, resp.StatusCode, string(msg))
					}
					if method == http.MethodGet && i == 0 {
						data, err := io.ReadAll(resp.Body)
						if err != nil || !slices.Equal(data, append(expected, '\n')) {
							b.Fatal("JSON mismatch", err)
						}
						return
					}
					size, err := io.Copy(io.Discard, resp.Body)
					if err != nil || method == http.MethodGet && size != int64(len(expected)+1) || method == http.MethodPost && size != 0 {
						b.Fatal(size, err)
					}
				}
				call(0)
				call(1)
				i := 2
				var samples []time.Duration
				for b.Loop() {
					start := time.Now()
					call(i)
					samples = append(samples, time.Since(start))
					i++
				}
				if method == http.MethodPost {
					got, err := n.Views()
					if err != nil || len(got) != 1 || got[0].Revision != rev+i || got[0].index[fixtureWgID].Disabled != (i%2 == 1) {
						b.Fatal("missing change", err)
					}
				}
				reportAPILatency(b, "", samples)
			})
		}
	}
}

func TestAPIStream(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, 2000} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()
			views := []View{{RequiredFeatures: []string{strings.Repeat("<&>привет", size)}}}
			want := httptest.NewRecorder()
			if err := json.NewEncoder(want).Encode(views); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				got := httptest.NewRecorder()
				writeAPI(got, views)
				if !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) {
					t.Fatal("stream changed JSON")
				}
			}
		})
	}
}

func TestAPIBatchProfileChanges(t *testing.T) {
	n, h := performanceGateway(t, 2)
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		return nodestore.StoreGatewayFeatures(t.Context(), tx, h.ID, h.Epoch, syncwire.AgentFeatures)
	}); err != nil {
		t.Fatal(err)
	}
	views, err := n.Views()
	if err != nil || len(views) != 1 {
		t.Fatal("invalid fixture", err)
	}
	first, second := h.Report.Status[2].ID, h.Report.Status[3].ID
	change := Change{Gateway: h.ID, Revision: views[0].Revision, Action: disableProfile, Resource: domain.Resource{ID: first},
		Batch: []Change{{Action: disableProfile, Resource: domain.Resource{ID: first}}}}
	browser := testsession.New(t)
	cookie := browser.Login(t, n.ServeAdmin, n.Admin)
	submit := func(want int, disabled bool, revision int) {
		t.Helper()
		data, err := json.Marshal(change)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, apiPath, bytes.NewReader(data))
		r.Header.Set("Content-Type", jsonType)
		r.AddCookie(cookie)
		browser.Prepare(n.ServeAdmin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body)
		}
		got, err := n.Views()
		if err != nil || len(got) != 1 || got[0].Revision != revision || got[0].index[first].Disabled != disabled || got[0].index[second].Disabled != disabled {
			t.Fatal("unexpected state after batch", err)
		}
	}
	// The second pause fails and must roll back the first one.
	submit(http.StatusConflict, false, change.Revision)
	change.Batch[0].Resource.ID = second
	submit(http.StatusNoContent, true, change.Revision+1)
}

type failedAPIWriter struct{ *httptest.ResponseRecorder }

func (failedAPIWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestAPIStreamAbortsOnWriteError(t *testing.T) {
	defer func() {
		if got := recover(); got != any(http.ErrAbortHandler) {
			t.Fatalf("expected HTTP abort, got %v", got)
		}
	}()
	writeAPI(failedAPIWriter{httptest.NewRecorder()}, []View{{}})
}

func TestQueuedAPIReads(t *testing.T) {
	n, h := performanceGateway(t, 8)
	const token = "local-read"
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		_, err := nodestore.IssueReadToken(t.Context(), tx, domain.NewID(), domain.Digest([]byte(token)), 3600)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, apiPath, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		return w
	}
	// Hold both readers before their transaction starts.
	gate := make(chan struct{})
	n.apiQueue.active = gate
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- read() }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n.apiQueue.mu.Lock()
		joined := n.apiQueue.pending != nil && n.apiQueue.pending.joined
		n.apiQueue.mu.Unlock()
		if joined || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(gate)
	first, second := <-responses, <-responses
	if first.Code != http.StatusOK || second.Code != http.StatusOK || first.Header().Get("Content-Length") != strconv.Itoa(first.Body.Len()) || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("expected a shared response")
	}
	full, err := n.Views()
	if err != nil || len(full) != 1 {
		t.Fatal(err)
	}
	want, err := json.Marshal(full)
	if err != nil || !bytes.Equal(first.Body.Bytes(), append(want, '\n')) {
		t.Fatal("shared JSON differs from full view", err)
	}

	if err := n.Change(Change{Gateway: h.ID, Revision: full[0].Revision, Action: ActionStop, Resource: domain.Resource{ID: fixtureWgID}}); err != nil {
		t.Fatal(err)
	}
	var updated []View
	got := read()
	if err := json.Unmarshal(got.Body.Bytes(), &updated); err != nil || len(updated) != 1 || updated[0].Revision != full[0].Revision+1 {
		t.Fatal("stale response after write", err)
	}
}

// A WAL writer may be waiting for durable storage. Readers must still see
// the last committed revision, including through the authorization path.
func TestAPIReadDuringWrite(t *testing.T) {
	n, h := performanceGateway(t, 8)
	const token = "local-overlap"
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		_, err := nodestore.IssueReadToken(t.Context(), tx, domain.NewID(), domain.Digest([]byte(token)), 3600)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read := func() int {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, apiPath, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		var views []View
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &views) != nil || len(views) != 1 || views[0].ID != h.ID {
			t.Fatalf("GET /api failed, status %d, context %v", w.Code, ctx.Err())
		}
		return views[0].Revision
	}
	before := read()
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := nodestore.AdvanceRevision(t.Context(), tx, h.ID); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != before {
		t.Fatalf("uncommitted revision %d, want %d", got, before)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != before+1 {
		t.Fatalf("stale revision %d, want %d", got, before+1)
	}
}

func TestValidationReadsCurrentTransaction(t *testing.T) {
	n, h := performanceGateway(t, 8)
	for _, invalid := range []bool{false, true, false} {
		tx, err := n.DB.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if invalid {
			server, ok, err := nodestore.FindResource(tx, h.ID, fixtureWgID)
			if err != nil || !ok {
				t.Fatal("missing server", err)
			}
			// Existing peers would be outside the edited tunnel.
			server.Address = "10.78.0.1/16"
			if err := nodestore.UpdateResource(tx, h.ID, server); err != nil {
				t.Fatal(err)
			}
		}
		err = n.validator.Validate(tx, h.ID, 0)
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		if (err != nil) != invalid {
			t.Fatalf("invalid=%v, validation returned %v", invalid, err)
		}
	}
}
