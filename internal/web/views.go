package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	viewCacheLimit  = 128
	viewReadTimeout = 9 * time.Second
)

// ErrViewQuery indicates invalid view parameters.
var ErrViewQuery = errors.New("invalid view parameters")

// Errors returned when a view cannot serve the requested sample.
var (
	ErrViewBusy        = errors.New("view reads are busy")
	ErrViewInvalidated = errors.New("the previous view can no longer be served")
)

// ViewPath recognizes the same set of views on a panel and on a master.
func ViewPath(path string) (name string, stream bool, ok bool) {
	name, ok = strings.CutPrefix(path, "views/")
	if !ok {
		return "", false, false
	}

	name, stream = strings.CutSuffix(name, "/stream")

	return name, stream, slices.Contains([]string{tokenClients, tokenExits, tokenRouting, tokenServer, tokenSystem, tokenEvents}, name)
}

// ViewInterval returns the sampling interval for a view.
func ViewInterval(view string) time.Duration {
	switch view {
	case tokenExits:
		return time.Second
	case "overview", tokenClients:
		return 2 * time.Second
	case "operation", tokenEngine, tokenUpdate:
		return 2 * time.Second
	case "cluster", tokenEvents, tokenLists:
		return 3 * time.Second
	case "share", tokenRuleTraffic:
		return 10 * time.Second
	default:
		return 5 * time.Second
	}
}

// LiveResource accepts only safe, finite reads that can run behind an SSE feed.
func LiveResource(path string) (string, bool) {
	switch {
	case path == KernelInstallationResource:
		return tokenEngine, true
	case path == UpdateStatusResource:
		return tokenUpdate, true
	case path == routingListsResource:
		return tokenLists, true
	case strings.HasPrefix(path, "clients/") && strings.HasSuffix(path, "/rule-traffic") && strings.Count(path, "/") == 2,
		strings.HasPrefix(path, "routing/rules/") && strings.HasSuffix(path, "/destinations") && strings.Count(path, "/") == 3:
		return tokenRuleTraffic, true
	case path == tokenEvents || strings.HasPrefix(path, "incidents/"):
		return tokenEvents, true
	case path == tokenOperations || strings.HasPrefix(path, "operations/"):
		return "operation", true
	case strings.HasPrefix(path, "exits/") && strings.HasSuffix(path, "/history"):
		return tokenHistory, true
	default:
		return "", false
	}
}

// LiveSampleInterval returns the sampling interval for a live resource and query.
func LiveSampleInterval(category string, query url.Values) time.Duration {
	if category == tokenHistory {
		switch query.Get("range") {
		case "24h", "7d", "30d", "3mo":
			return time.Minute
		}
	}

	return ViewInterval(category)
}

// ViewQuery returns only parameters that affect the sampled data. A resume
// revision selects the representation of that sample at delivery time.
func ViewQuery(raw, view string) (url.Values, string, error) {
	const maxViewQueryBytes = 8 << 10

	query, err := url.ParseQuery(raw)
	if err != nil || len(raw) > maxViewQueryBytes {
		return nil, "", ErrViewQuery
	}

	for name, values := range query {
		if len(values) != 1 || name != "since" && (view != tokenClients ||
			!slices.Contains([]string{"q", tokenStatus, "sort", "soon", "limit", "cursor"}, name)) {
			return nil, "", ErrViewQuery
		}
	}

	since := query.Get("since")
	query.Del("since")

	return query, since, nil
}

// ViewFrame contains both JSON representations of one observation.
type ViewFrame struct {
	revision    string
	full, short viewJSON
	plain       bool
}

// NewViewFrame encodes a view snapshot for delivery.
func NewViewFrame(snapshot data.Object) (*ViewFrame, error) {
	return NewDeltaFrame(snapshot, ViewUpdate(snapshot))
}

// NewDeltaFrame encodes a full snapshot and its incremental update.
func NewDeltaFrame(snapshot, update data.Object) (*ViewFrame, error) {
	tag := data.String(snapshot["tag"])
	if tag == "" {
		return nil, errors.New("view snapshot has no revision")
	}

	full, err := encodeView(snapshot)
	if err != nil {
		return nil, err
	}

	short, err := encodeView(update)
	if err != nil {
		return nil, err
	}

	return &ViewFrame{revision: tag, full: full, short: short}, nil
}

// NewJSONFrame is for streams whose observations are already small resources.
func NewJSONFrame(value any) (*ViewFrame, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(raw)
	tag := hex.EncodeToString(sum[:])
	rep := viewJSON{raw, `"` + tag + `"`}

	return &ViewFrame{revision: tag, full: rep, short: rep, plain: true}, nil
}

// Revision returns the view revision.
func (f *ViewFrame) Revision() string { return f.revision }

// SnapshotJSON returns the encoded full snapshot.
func (f *ViewFrame) SnapshotJSON() json.RawMessage { return f.full.data }

// UpdateJSON returns the encoded incremental representation.
func (f *ViewFrame) UpdateJSON() json.RawMessage { return f.short.data }

// ServeHTTP serves the requested representation with conditional HTTP support.
func (f *ViewFrame) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rep := f.representation(r.URL.Query().Get("since"))

	w.Header().Set("Content-Type", httpserver.JSONContentType)
	w.Header().Set("Cache-Control", privateRepresentationCacheControl)
	w.Header().Set(etag.ETagHeader, rep.etag)

	if etag.IfMatchFailed(r.Header, rep.etag) {
		httpserver.WriteError(w, http.StatusPreconditionFailed, "err.revision_conflict", "", nil)
		return
	}

	if etag.Matches(etag.IfNoneMatch(r.Header), rep.etag, true) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(rep.data)))
		return
	}

	_, _ = w.Write(rep.data)
}

func (f *ViewFrame) representation(since string) viewJSON {
	if since == f.revision {
		return f.short
	}

	return f.full
}

// ViewUpdate extracts the fields used for incremental view updates.
func ViewUpdate(snapshot data.Object) data.Object {
	engine := data.Map(snapshot[tokenEngine])

	update := data.Object{
		"same": true, "tag": snapshot["tag"], "now": snapshot["now"], tokenSystem: snapshot[tokenSystem],
		"speeds": snapshot["speeds"], "last_reconcile": engine["last_reconcile"], "last_apply": engine["last_apply"],
	}
	for _, key := range []string{"overview_telemetry", "exit_rates", "server_dns", "nodeStale", "staleReason", "observedAt"} {
		if value, ok := snapshot[key]; ok {
			update[key] = value
		}
	}

	return update
}

type viewJSON struct {
	data []byte
	etag string
}

func encodeView(value data.Object) (viewJSON, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return viewJSON{}, err
	}

	sum := sha256.Sum256(raw)

	return viewJSON{raw, `"` + hex.EncodeToString(sum[:]) + `"`}, nil
}

// ViewCache shares recent samples across readers of the same view.
type ViewCache[T any] struct {
	mu      sync.Mutex
	entries map[string]*viewCacheEntry[T]
}

type viewCacheEntry[T any] struct {
	at       time.Time
	finished time.Time
	done     chan struct{}
	value    T
	lastGood T
	err      error
}

// Read shares one bounded observation across requests. A forced read waits
// for an observation that started after the caller requested a fresh value.
// With a zero interval, only concurrent readers share the observation.
func (c *ViewCache[T]) Read(ctx context.Context, key string, interval time.Duration, fresh bool, load func(context.Context, T) (T, error)) (T, error) {
	var zero T

	since := time.Time{}
	if fresh {
		since = time.Now()
	}

	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}

		entry, err := c.entry(ctx, key, interval, since, load)
		if err != nil {
			return zero, err
		}

		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-entry.done:
			if !entry.at.Before(since) {
				return entry.value, entry.err
			}
		}
	}
}

func (c *ViewCache[T]) entry(ctx context.Context, key string, interval time.Duration, since time.Time, load func(context.Context, T) (T, error)) (*viewCacheEntry[T], error) {
	var previous T

	c.mu.Lock()
	defer c.mu.Unlock()

	if old := c.entries[key]; old != nil {
		select {
		case <-old.done:
			previous = old.lastGood
			if !old.at.Before(since) && time.Since(old.finished) < interval {
				return old, nil
			}
		default:
			return old, nil
		}
	} else if len(c.entries) >= viewCacheLimit {
		var (
			oldestKey string
			oldest    time.Time
		)

		for candidate, entry := range c.entries {
			select {
			case <-entry.done:
				if oldest.IsZero() || entry.at.Before(oldest) {
					oldestKey, oldest = candidate, entry.at
				}
			default:
			}
		}

		if oldest.IsZero() {
			return nil, ErrViewBusy
		}

		delete(c.entries, oldestKey)
	}

	if c.entries == nil {
		c.entries = make(map[string]*viewCacheEntry[T])
	}

	entry := &viewCacheEntry[T]{at: time.Now(), done: make(chan struct{}), lastGood: previous}
	c.entries[key] = entry

	go func() {
		// Canceling an individual browser request must not disrupt other readers.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), viewReadTimeout)
		defer cancel()

		entry.value, entry.err = load(ctx, previous)
		if entry.err == nil {
			entry.lastGood = entry.value
		} else if errors.Is(entry.err, ErrViewInvalidated) {
			var zero T

			entry.lastGood = zero
		}

		entry.finished = time.Now()

		if interval == 0 {
			c.mu.Lock()
			delete(c.entries, key)
			close(entry.done)
			c.mu.Unlock()
		} else {
			close(entry.done)
		}
	}()

	return entry, nil
}

// ViewStreams manages live subscriptions to panel data.
type ViewStreams struct{ active atomic.Int32 }

// StreamEvent is one complete application event. An empty event is a heartbeat.
type StreamEvent struct {
	Name string
	ID   string
	Data json.RawMessage
}

// Serve streams view snapshots and updates.
func (s *ViewStreams) Serve(w http.ResponseWriter, r *http.Request, view string, authorize func(context.Context) error, read func(context.Context) (*ViewFrame, error), fail func(error)) {
	previous := ""

	s.ServeEvents(w, r, ViewInterval(view), authorize, func(ctx context.Context) (StreamEvent, error) {
		frame, err := read(ctx)
		if err != nil {
			return StreamEvent{}, err
		}

		payload := frame.representation(previous).data
		if frame.plain && previous == frame.revision {
			payload = []byte(`{"same":true}`)
		}

		previous = frame.revision

		return StreamEvent{Name: "state", Data: payload}, nil
	}, fail)
}

// ServeEvents sends events at the requested interval and rechecks authorization.
func (s *ViewStreams) ServeEvents(w http.ResponseWriter, r *http.Request, interval time.Duration, authorize func(context.Context) error, next func(context.Context) (StreamEvent, error), fail func(error)) {
	const (
		lifetime     = 90 * time.Second // Both public server and Unix proxy have a 130s WriteTimeout.
		writeTimeout = 5 * time.Second
		maxStreams   = 32
	)

	defer s.active.Add(-1)

	if s.active.Add(1) > maxStreams {
		w.Header().Set("Retry-After", "15")
		fail(ErrViewBusy)

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), lifetime)
	defer cancel()

	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(14 * time.Second)); err != nil {
		fail(ErrViewBusy)
		return
	}

	started := false

	check := func() bool {
		if ctx.Err() != nil {
			return false
		}

		if err := authorize(ctx); err != nil {
			if !started {
				fail(err)
			}

			return false
		}

		return true
	}
	for check() {
		event, err := next(ctx)
		if err != nil {
			if !started {
				fail(err)
			}

			return
		}

		if !check() {
			return
		}

		if !started {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store, no-transform")
			w.Header().Set("X-Accel-Buffering", "no")
		}

		if err := controller.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			return
		}

		var eventHeader string

		switch {
		case event.Name == "":
			eventHeader = ": heartbeat\n\n"
		case event.ID == "":
			eventHeader = "event: " + event.Name + "\ndata: "
		default:
			eventHeader = "id: " + event.ID + "\nevent: " + event.Name + "\ndata: "
		}

		if _, err := io.WriteString(w, eventHeader); err != nil {
			return
		}

		if event.Name != "" {
			if err := writeStreamData(w, event.Data); err != nil {
				return
			}

			if _, err := io.WriteString(w, "\n\n"); err != nil {
				return
			}
		}

		if controller.Flush() != nil || controller.SetWriteDeadline(time.Time{}) != nil {
			return
		}

		started = true

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// writeStreamData follows the initial data field with one field per content line.
func writeStreamData(w io.Writer, data []byte) error {
	for {
		end := bytes.IndexAny(data, "\r\n")
		if end < 0 {
			_, err := w.Write(data)
			return err
		}

		if _, err := w.Write(data[:end]); err != nil {
			return err
		}

		if _, err := io.WriteString(w, "\ndata: "); err != nil {
			return err
		}

		if data[end] == '\r' && end+1 < len(data) && data[end+1] == '\n' {
			end++
		}

		data = data[end+1:]
	}
}
