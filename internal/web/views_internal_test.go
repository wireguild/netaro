package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type streamRecorder struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (*streamRecorder) SetWriteDeadline(time.Time) error { return nil }

func (w *streamRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.cancel()
}

func TestViewStreamFramesEveryJSONLine(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &streamRecorder{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/stream", nil)
	var streams ViewStreams
	streams.ServeEvents(w, req, time.Second, func(context.Context) error { return nil },
		func(context.Context) (StreamEvent, error) {
			return StreamEvent{Name: "state", ID: "first", Data: json.RawMessage("{\r\n  \"ok\": true\r}\n")}, nil
		}, func(err error) { t.Errorf("stream failed: %v", err) })
	const want = "id: first\nevent: state\ndata: {\ndata:   \"ok\": true\ndata: }\ndata: \n\n"
	if got := w.Body.String(); got != want {
		t.Errorf("stream body = %q, want %q", got, want)
	}
}

func TestViewCacheSharesReadWhenOneCallerCancels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache ViewCache[int]
		var calls atomic.Int32
		unblock := make(chan struct{})
		load := func(ctx context.Context, _ int) (int, error) {
			calls.Add(1)
			select {
			case <-unblock:
				return 42, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		first, cancel := context.WithCancel(t.Context())
		defer cancel()
		exited := make(chan error, 1)
		go func() {
			_, err := cache.Read(first, "overview", time.Second, false, load)
			exited <- err
		}()
		synctest.Wait()
		type observation struct {
			value int
			err   error
		}
		done := make(chan observation, 1)
		go func() {
			value, err := cache.Read(t.Context(), "overview", time.Second, false, load)
			done <- observation{value, err}
		}()
		synctest.Wait()
		cancel()
		if err := <-exited; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled subscriber returned %v", err)
		}
		close(unblock)
		got := <-done
		if got.value != 42 || got.err != nil || calls.Load() != 1 {
			t.Fatalf("shared read = %+v after %d loads", got, calls.Load())
		}
	})
}

func TestViewCacheKeepsLastSuccessAndExpiresAfterCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache ViewCache[int]
		const ttl = time.Second
		attemptErr := errors.New("temporarily unavailable")
		first, err := cache.Read(t.Context(), "filtered", ttl, false, func(context.Context, int) (int, error) {
			time.Sleep(3 * ttl)
			return 42, nil
		})
		if first != 42 || err != nil {
			t.Fatalf("initial result = %d, %v", first, err)
		}
		again, err := cache.Read(t.Context(), "filtered", ttl, false, func(context.Context, int) (int, error) {
			return 0, attemptErr
		})
		if again != 42 || err != nil {
			t.Fatalf("freshly completed result = %d, %v", again, err)
		}
		time.Sleep(ttl)
		_, err = cache.Read(t.Context(), "filtered", ttl, false, func(_ context.Context, previous int) (int, error) {
			if previous != 42 {
				t.Errorf("last success lost before first error: %d", previous)
			}
			return 0, attemptErr
		})
		if !errors.Is(err, attemptErr) {
			t.Fatalf("failed sample = %v", err)
		}
		time.Sleep(ttl)
		fallback, err := cache.Read(t.Context(), "filtered", ttl, false, func(_ context.Context, previous int) (int, error) {
			return previous, nil
		})
		if fallback != 42 || err != nil {
			t.Fatalf("fallback after failed sample = %d, %v", fallback, err)
		}
		time.Sleep(ttl)
		_, err = cache.Read(t.Context(), "filtered", ttl, false, func(context.Context, int) (int, error) {
			return 0, ErrViewInvalidated
		})
		if !errors.Is(err, ErrViewInvalidated) {
			t.Fatalf("invalidated sample = %v", err)
		}
		time.Sleep(ttl)
		fallback, err = cache.Read(t.Context(), "filtered", ttl, false, func(_ context.Context, previous int) (int, error) {
			return previous, nil
		})
		if fallback != 0 || err != nil {
			t.Fatalf("invalidated sample remained available: %d, %v", fallback, err)
		}
	})
}

func TestViewCacheZeroIntervalSharesOnlyInFlightRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache ViewCache[int]
		var calls atomic.Int32
		release := make(chan struct{})
		load := func(_ context.Context, previous int) (int, error) {
			if previous != 0 {
				t.Errorf("a finished observation was retained: %d", previous)
			}
			n := calls.Add(1)
			<-release
			return int(n), nil
		}
		results := make(chan int, 2)
		for range 2 {
			go func() {
				value, err := cache.Read(t.Context(), "shared", 0, false, load)
				if err != nil {
					t.Errorf("concurrent read: %v", err)
				}
				results <- value
			}()
		}
		synctest.Wait()
		close(release)
		if first, second := <-results, <-results; first != 1 || second != 1 {
			t.Fatalf("concurrent reads used different observations: %d, %d", first, second)
		}
		cache.mu.Lock()
		entries := len(cache.entries)
		cache.mu.Unlock()
		if entries != 0 {
			t.Fatalf("cache still contains %d finished observations", entries)
		}
		if value, err := cache.Read(t.Context(), "shared", 0, false, load); value != 2 || err != nil {
			t.Fatalf("later read must take a new observation, got %d, %v", value, err)
		}
	})
}

func TestViewCacheForcedReadWaitsForANewObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache ViewCache[int]
		release := make(chan struct{})
		type observation struct {
			value int
			err   error
		}
		start := func(fresh bool, load func(context.Context, int) (int, error)) <-chan observation {
			done := make(chan observation, 1)
			go func() {
				value, err := cache.Read(t.Context(), "clients", time.Minute, fresh, load)
				done <- observation{value, err}
			}()
			synctest.Wait()
			return done
		}
		initial := start(false, func(ctx context.Context, _ int) (int, error) {
			select {
			case <-release:
				return 10, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		})
		// Give the forced read a later start time on the synthetic clock.
		time.Sleep(time.Millisecond)
		forced := start(true, func(_ context.Context, previous int) (int, error) {
			if previous != 10 {
				t.Errorf("forced loader received previous value %d, want 10", previous)
			}
			return 20, nil
		})
		select {
		case got := <-forced:
			close(release)
			t.Fatalf("forced read returned before the in-flight observation completed: %+v", got)
		default:
		}
		close(release)
		if got := <-initial; got.value != 10 || got.err != nil {
			t.Errorf("initial read = %+v, want 10 and no error", got)
		}
		if got := <-forced; got.value != 20 || got.err != nil {
			t.Errorf("forced read = %+v, want 20 and no error", got)
		}
	})
}

func TestClientViewUsesDocumentedRefreshInterval(t *testing.T) {
	if got := ViewInterval("clients"); got != 2*time.Second {
		t.Fatalf("client refresh interval = %s, want 2s", got)
	}
}

func TestViewQuerySeparatesResumeRevision(t *testing.T) {
	query, since, err := ViewQuery("q=one+two&limit=3&since=v1", "clients")
	if err != nil || since != "v1" || query.Encode() != "limit=3&q=one+two" {
		t.Fatalf("query=%v since=%q err=%v", query, since, err)
	}
	for _, tc := range []struct{ raw, view string }{
		{"q=a&q=b", "clients"}, {"limit=1", "server"}, {"since=a&since=b", "events"}, {"q=%zz", "clients"},
	} {
		if _, _, err := ViewQuery(tc.raw, tc.view); !errors.Is(err, ErrViewQuery) {
			t.Errorf("%s?%s: %v", tc.view, tc.raw, err)
		}
	}
}

func TestViewValidatorsFollowSelectedRepresentation(t *testing.T) {
	frame, err := NewViewFrame(map[string]any{"tag": "v1", "clients": []string{"one"}, "now": 42})
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, since, header, validator string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "/views/clients?since="+since, nil)
		if header != "" {
			r.Header.Set(header, validator)
		}
		w := httptest.NewRecorder()
		frame.ServeHTTP(w, r)
		if w.Code != wantStatus {
			t.Fatalf("%s since=%q with %s=%q: status = %d, want %d, body = %s",
				method, since, header, validator, w.Code, wantStatus, w.Body)
		}
		return w
	}
	full := get(http.MethodGet, "old", "", "", http.StatusOK)
	tag := full.Header().Get("ETag")
	var snapshot struct{ Clients []string }
	if err := json.Unmarshal(full.Body.Bytes(), &snapshot); err != nil || len(snapshot.Clients) != 1 || snapshot.Clients[0] != "one" || tag == "" {
		t.Fatalf("full response: %s, %v", full.Body, err)
	}
	short := get(http.MethodGet, "v1", "If-None-Match", tag, http.StatusOK)
	deltaTag := short.Header().Get("ETag")
	var delta struct {
		Same    bool
		Now     int
		Clients []string
	}
	if err := json.Unmarshal(short.Body.Bytes(), &delta); err != nil || !delta.Same || delta.Now != 42 || delta.Clients != nil || deltaTag == "" || deltaTag == tag {
		t.Fatalf("delta: %s, %v", short.Body, err)
	}
	if cached := get(http.MethodGet, "v1", "If-None-Match", "W/"+deltaTag, http.StatusNotModified); cached.Body.Len() != 0 {
		t.Errorf("HTTP 304 returned %d bytes, want no body", cached.Body.Len())
	}
	get(http.MethodGet, "v1", "If-Match", tag, http.StatusPreconditionFailed)
	if head := get(http.MethodHead, "v1", "", "", http.StatusOK); head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(short.Body.Len()) || head.Header().Get("ETag") != deltaTag {
		t.Errorf("HEAD returned %d bytes with headers %v, want an empty body, length %d and ETag %q",
			head.Body.Len(), head.Header(), short.Body.Len(), deltaTag)
	}
}
