package web

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/networkmap"
)

func TestMapTopologyRevisionOnlyTracksGraph(t *testing.T) {
	shape := &networkmap.RouterShape{Clients: 2000, Exits: []networkmap.Exit{{ID: "one", Name: "SOCKS5"}}}
	graph := MapTopology{Routers: []MapRouter{{ID: "router", Name: "Router", Shape: shape}}}
	first, err := NewMapSnapshot(graph, []MapRouterSample{{Online: true}}, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewMapSnapshot(graph, []MapRouterSample{{Stale: true, Runtime: &networkmap.RouterStats{ClientsOnline: 74}}}, "2027-01")
	if err != nil {
		t.Fatal(err)
	}
	if first.revision != second.revision || string(first.payload) != string(second.payload) {
		t.Fatal("presence, measurements, and billing period changed the graph")
	}
	update, err := second.updates(&first.topology, first.revision, nil)
	if err != nil || update.Patch != nil || update.Reset || !strings.Contains(string(update.Stats), `"stale":true`) {
		t.Fatalf("unexpected statistics update: %+v: %v", update, err)
	}
	if strings.Contains(string(first.payload), "clientsOnline") || strings.Contains(string(first.payload), "runtime") {
		t.Fatalf("bootstrap contains runtime data: %s", first.payload)
	}
}

func TestMapReplacesOnlyChangedRoutersAndResetsWhenBaseIsUnavailable(t *testing.T) {
	shared := MapRouter{ID: "shared", Name: "Unchanged"}
	before, err := NewMapSnapshot(MapTopology{Routers: []MapRouter{{ID: "gone", Name: "Removed"}, shared}}, make([]MapRouterSample, 2), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	added := MapRouter{ID: "add", Name: "Added"}
	after, err := NewMapSnapshot(MapTopology{Routers: []MapRouter{added, shared}}, make([]MapRouterSample, 2), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	update, err := after.updates(&before.topology, before.revision, nil)
	if err != nil || update.TopologyRevision != after.revision || update.Patch == nil || update.Patch.FromRevision != before.revision ||
		len(update.Patch.Upsert) != 1 || update.Patch.Upsert[0] != added ||
		len(update.Patch.Remove) != 1 || update.Patch.Remove[0] != "gone" {
		t.Fatalf("unexpected topology patch: %+v", update.Patch)
	}
	if reset, err := after.updates(nil, before.revision, nil); err != nil || !reset.Reset || reset.Patch != nil || len(reset.Stats) != 0 {
		t.Fatalf("unexpected reset response: %+v", reset)
	}
}

func TestMapConditionalGETOmitsUnchangedJSON(t *testing.T) {
	body := json.RawMessage(`{"topologyRevision":"revision"}`)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/map", nil)
	req.Header.Set("If-None-Match", `W/"revision"`)
	rec := httptest.NewRecorder()
	MapJSON(rec, req, body, "revision")
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("conditional GET returned %d %q", rec.Code, rec.Body.String())
	}
}

func TestMapGETUsesFieldDeltaOnlyWithMatchingScopeAndCursor(t *testing.T) {
	graph := MapTopology{Routers: []MapRouter{{ID: "router", Name: "Router"}}}
	zero, busy := 0.0, 7.0
	exits := map[string]networkmap.ExitStats{"exit": {Address: "192.0.2.1", Status: "online"}, "removed": {Status: "online"}}
	before, err := NewMapSnapshot(graph, []MapRouterSample{{Seen: true, Runtime: &networkmap.RouterStats{
		CPU: &busy, Memory: &busy, Exits: exits, Clients: networkmap.Rates{RxBps: &busy},
	}}}, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	after, err := NewMapSnapshot(graph, []MapRouterSample{{Seen: true, Runtime: &networkmap.RouterStats{
		CPU: &zero, Memory: &busy, Exits: map[string]networkmap.ExitStats{"exit": exits["exit"]},
	}}}, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	var feed MapFeed
	feed.remember("correct", before, "", "")
	read := func(scope, cursor string) (mapUpdate, string) {
		t.Helper()
		path := "/api/v1/map/updates?since=" + before.revision + "&after=" + cursor
		r, w := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil), httptest.NewRecorder()
		r.Header.Set("Accept-Encoding", "gzip, identity;q=0")
		feed.Serve(w, r, nil, time.Second, scope, func(context.Context) error { return nil },
			func(context.Context) (*MapSnapshot, error) { return after, nil }, func(err error) { t.Fatal(err) })
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("GET returned %d, headers %v", w.Code, w.Header())
		}
		reader, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup.Close(reader)
		var frame mapUpdate
		if err := json.NewDecoder(reader).Decode(&frame); err != nil {
			t.Fatalf("decode gzip map response: %v", err)
		}
		return frame, w.Header().Get("ETag")
	}
	delta, deltaTag := read("correct", before.cursor)
	if delta.FromCursor != before.cursor || delta.Cursor != after.cursor || delta.Month != nil || delta.Reset || delta.Patch != nil {
		t.Fatalf("unexpected delta envelope: %+v", delta)
	}
	want := `{"router":{"runtime":{"clients":{"rxBps":null},"cpu":0,"exits":{"removed":null}}}}`
	if got := string(delta.Stats); got != want {
		t.Fatalf("delta = %s, want %s", got, want)
	}
	full, fullTag := read("another", before.cursor)
	if full.FromCursor != "" || full.Cursor != after.cursor || full.Month == nil || !strings.Contains(string(full.Stats), `"seen":true`) {
		t.Fatalf("incorrect full snapshot for unknown cursor: %+v", full)
	}
	reused, reusedTag := read("correct", before.cursor)
	if deltaTag == "" || deltaTag == fullTag || reusedTag != deltaTag ||
		reused.FromCursor != delta.FromCursor || string(reused.Stats) != want {
		t.Fatalf("gzip response reused the wrong representation: %+v, tag %q", reused, reusedTag)
	}
	current, currentTag := read("correct", after.cursor)
	currentAgain, currentAgainTag := read("correct", after.cursor)
	if current.FromCursor != after.cursor || current.Cursor != after.cursor || len(current.Stats) != 0 ||
		currentAgain.FromCursor != current.FromCursor || currentAgain.Cursor != current.Cursor || len(currentAgain.Stats) != 0 ||
		currentTag == "" || currentAgainTag != currentTag {
		t.Fatalf("unexpected current-cursor responses: %+v and %+v", current, currentAgain)
	}
	wrongScope, wrongScopeTag := read("unrelated", after.cursor)
	if wrongScope.FromCursor != "" || wrongScope.Month == nil || wrongScopeTag == currentTag {
		t.Fatalf("current cursor was accepted in the wrong scope: %+v", wrongScope)
	}
}

func TestMapGzipHasIndependentValidatorAndHead(t *testing.T) {
	payload, _ := json.Marshal(map[string]string{"value": strings.Repeat("compressible", 300)})
	serve := func(method, accept, tag string) *httptest.ResponseRecorder {
		t.Helper()
		r, w := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/map/updates", nil), httptest.NewRecorder()
		r.Header.Set("Accept-Encoding", accept)
		r.Header.Set("If-None-Match", tag)
		MapJSON(w, r, payload, "identity-tag")
		return w
	}
	plain := serve(http.MethodGet, "gzip;q=0", "")
	zipped := serve(http.MethodGet, "gzip", plain.Header().Get("ETag"))
	tag := zipped.Header().Get("ETag")
	if zipped.Code != 200 || zipped.Header().Get("Vary") != "Accept-Encoding" || zipped.Header().Get("Content-Encoding") != "gzip" ||
		tag == "" || tag == plain.Header().Get("ETag") || zipped.Body.Len() >= len(payload) {
		t.Fatalf("unexpected gzip response: %v, %d", zipped.Header(), zipped.Code)
	}
	reader, err := gzip.NewReader(zipped.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(reader)
	if decoded, err := io.ReadAll(reader); err != nil || string(decoded) != string(payload) {
		t.Fatalf("gzip round trip = %s: %v", decoded, err)
	}
	if w := serve(http.MethodHead, "gzip", ""); w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("ETag") != tag ||
		w.Header().Get("Content-Length") != zipped.Header().Get("Content-Length") {
		t.Fatalf("unexpected HEAD: %v, %d", w.Header(), w.Code)
	}
	if w := serve(http.MethodGet, "gzip", tag); w.Code != 304 || w.Body.Len() != 0 {
		t.Fatalf("unexpected conditional gzip response: %d %s", w.Code, w.Body)
	}
}

func TestMapConcurrentDeltasKeepTheirBase(t *testing.T) {
	t.Parallel()
	graph, before, after := benchmarkMapData(3)
	next, err := NewMapSnapshot(graph, after, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	for i, month := range []string{"2026-11", "2026-12"} {
		t.Run(month, func(t *testing.T) {
			t.Parallel()
			base, err := NewMapSnapshot(graph, before, month)
			if err != nil {
				t.Fatal(err)
			}
			for range 50 {
				frame, err := next.updates(nil, base.revision, base)
				if err != nil || frame.FromCursor != base.cursor || (frame.Month != nil) != (i == 0) {
					t.Fatalf("delta for %s: %+v: %v", base.cursor, frame, err)
				}
				const want = `{"router-0":{"runtime":{"cpu":0.12}},"router-1":{"runtime":{"cpu":1.12}},"router-2":{"runtime":{"cpu":2.12}}}`
				if string(frame.Stats) != want {
					t.Fatalf("stats for %s = %s, want %s", base.cursor, frame.Stats, want)
				}
			}
		})
	}
}

func TestMapBroadChangeDoesNotRetainUnusedDelta(t *testing.T) {
	graph, before, _ := benchmarkMapData(3)
	old, err := NewMapSnapshot(graph, before, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewMapSnapshot(graph, make([]MapRouterSample, len(before)), "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		frame, err := next.updates(nil, old.revision, old)
		if err != nil || frame.FromCursor != "" || frame.Month == nil || !strings.Contains(string(frame.Stats), `"seen":false`) {
			t.Fatalf("expected full snapshot: %+v: %v", frame, err)
		}
		entry := next.deltas[0]
		cached, err := entry.load()
		if err != nil || entry.from != old.cursor || !cached.full || len(cached.stats) != 0 {
			t.Fatalf("snapshot retained an unused delta: %+v: %v", cached, err)
		}
	}
}

func TestMapBootstrapMatchesCanonicalEncoding(t *testing.T) {
	for _, graph := range []MapTopology{
		{},
		{Routers: []MapRouter{}, Fenced: true},
		{Routers: []MapRouter{{ID: "router", Name: "special < & \" 漢字"}}},
	} {
		snapshot, err := NewMapSnapshot(graph, make([]MapRouterSample, len(graph.Routers)), "2026-12")
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(struct {
			MapTopology
			TopologyRevision string `json:"topologyRevision"`
		}{graph, snapshot.revision})
		if err != nil || string(snapshot.payload) != string(wire) {
			t.Fatalf("bootstrap = %s, want %s: %v", snapshot.payload, wire, err)
		}
	}
}

func TestMapStreamResumesFromGETAfterTopologyChange(t *testing.T) {
	graph, before, after := benchmarkMapData(3)
	initial, err := NewMapSnapshot(graph, before, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	graph.Routers = append([]MapRouter(nil), graph.Routers...)
	graph.Routers[0].Name = "Renamed router"
	changed, err := NewMapSnapshot(graph, after, "2026-12")
	if err != nil {
		t.Fatal(err)
	}

	var current atomic.Pointer[MapSnapshot]
	current.Store(initial)
	var streams ViewStreams
	var feed MapFeed
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feed.Serve(w, r, &streams, time.Second, "workspace", func(context.Context) error { return nil },
			func(context.Context) (*MapSnapshot, error) { return current.Load(), nil },
			func(err error) { http.Error(w, err.Error(), http.StatusServiceUnavailable) })
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second

	readStream := func(revision, resume string) (string, mapUpdate) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/map/stream?since="+revision, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resume != "" {
			req.Header.Set("Last-Event-ID", resume)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(resp.Body, resp.Body.Close()) }()
		reader := bufio.NewReader(resp.Body)
		id, idErr := reader.ReadString('\n')
		event, eventErr := reader.ReadString('\n')
		data, dataErr := reader.ReadString('\n')
		if resp.StatusCode != http.StatusOK || idErr != nil || eventErr != nil || dataErr != nil || event != "event: sync\n" {
			t.Fatalf("stream status=%d id=%q event=%q data=%q, errors %v %v %v", resp.StatusCode, id, event, data, idErr, eventErr, dataErr)
		}
		var frame mapUpdate
		if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "data: ")), &frame); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(strings.TrimPrefix(id, "id: ")), frame
	}
	// The initial bootstrap registers the topology before the stream is opened.
	respRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/map", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(respRequest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	cleanup.ReportClose(resp.Body, resp.Body.Close())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap returned %s: %v", resp.Status, err)
	}
	id, first := readStream(initial.revision, "")
	if id != initial.cursor || first.FromCursor != "" || len(first.Stats) == 0 {
		t.Fatalf("unexpected initial stream: id=%q frame=%+v", id, first)
	}

	current.Store(changed)
	respRequestNext, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/map/updates?since="+initial.revision+"&after="+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = client.Do(respRequestNext)
	if err != nil {
		t.Fatal(err)
	}
	var fallback mapUpdate
	err = json.NewDecoder(resp.Body).Decode(&fallback)
	cleanup.ReportClose(resp.Body, resp.Body.Close())
	if resp.StatusCode != http.StatusOK || err != nil || fallback.Cursor != changed.cursor ||
		fallback.FromCursor != initial.cursor || fallback.Patch == nil || fallback.Patch.FromRevision != initial.revision ||
		len(fallback.Patch.Upsert) != 1 || fallback.Patch.Upsert[0].Name != "Renamed router" {
		t.Fatalf("unexpected GET fallback: status=%d, frame=%+v: %v", resp.StatusCode, fallback, err)
	}

	id, resumed := readStream(changed.revision, fallback.Cursor)
	if id != changed.cursor || resumed.FromCursor != fallback.Cursor || resumed.Patch != nil || len(resumed.Stats) != 0 {
		t.Fatalf("unexpected resume from GET cursor: id=%q frame=%+v", id, resumed)
	}
}

func TestMapIfMatchPrecedesIfNoneMatch(t *testing.T) {
	payload := json.RawMessage(`{"routers":[]}`)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, test := range []struct {
			name  string
			match string
			want  int
		}{
			{"different tag", `"old"`, http.StatusPreconditionFailed},
			{"weak tag", `W/"current"`, http.StatusPreconditionFailed},
			{"empty list", "", http.StatusPreconditionFailed},
			{"matching tag", `"current"`, http.StatusNotModified},
		} {
			t.Run(method+"/"+test.name, func(t *testing.T) {
				r := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/map", nil)
				r.Header.Set("If-Match", test.match)
				r.Header.Set("If-None-Match", `"current"`)
				w := httptest.NewRecorder()
				MapJSON(w, r, payload, "current")
				if w.Code != test.want {
					t.Fatalf("status = %d, want %d", w.Code, test.want)
				}
			})
		}
	}
}

func TestMapIfMatchUsesSelectedEncoding(t *testing.T) {
	payload, err := json.Marshal(strings.Repeat("map", 1024))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/map", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("If-Match", `"identity"`)
	w := httptest.NewRecorder()
	MapJSON(w, r, payload, "identity")
	if w.Code != http.StatusPreconditionFailed || w.Header().Get("Content-Encoding") != "" {
		t.Fatalf("conditional gzip GET returned %d and %v", w.Code, w.Header())
	}
}

func TestMapFrameCacheTransitions(t *testing.T) {
	graph, rows, changed := benchmarkMapData(4)
	var feed MapFeed
	snapshot := func(month string, samples []MapRouterSample) *MapSnapshot {
		t.Helper()
		s, err := NewMapSnapshot(graph, samples, month)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := snapshot("2025-12", rows)
	for i := range 2 * len(feed.frames) {
		next := snapshot(time.Date(2026, time.January+time.Month(i), 1, 0, 0, 0, 0, time.UTC).Format("2006-01"), changed)
		want, tag, err := next.encodeUpdate(nil, base.revision, base)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, etag, err := feed.updateJSON(next, nil, base.revision, base)
			if err != nil || etag != tag || string(got) != string(want) {
				t.Fatalf("transition %d: %s %v", i, etag, err)
			}
		}
		frame, ok := feed.cachedFrame(base.cursor, next.cursor)
		if !ok {
			t.Fatal("missing cached update")
		}
		position := feed.nextFrame
		feed.rememberFrame(frame)
		if position != feed.nextFrame {
			t.Fatal("duplicate displaced another transition")
		}
	}
}

func TestMapDeltaDistinguishesZeroRAMAndUnavailable(t *testing.T) {
	graph := MapTopology{Routers: []MapRouter{{ID: "gateway"}}}
	snapshot := func(memory *float64) *MapSnapshot {
		t.Helper()
		value, err := NewMapSnapshot(graph, []MapRouterSample{{Online: true, Runtime: &networkmap.RouterStats{Status: "online", Memory: memory, CPU: new(15.0)}}}, "2026-12")
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	absent, empty := snapshot(nil), snapshot(new(0.0))
	for _, tc := range []struct {
		from, to *MapSnapshot
		want     string
	}{
		{absent, empty, `{"gateway":{"runtime":{"memory":0}}}`},
		{empty, absent, `{"gateway":{"runtime":{"memory":null}}}`},
	} {
		update, err := tc.to.updates(nil, tc.from.revision, tc.from)
		if err != nil || update.FromCursor != tc.from.cursor || string(update.Stats) != tc.want {
			t.Errorf("RAM update %s, error %v, want %s", update.Stats, err, tc.want)
		}
	}
}

func TestMapHistoryResolvesBaseBeforeEviction(t *testing.T) {
	var feed MapFeed
	first := &MapSnapshot{cursor: "first", revision: "r"}
	if got := feed.remember("A", first, "r", "first"); got != nil {
		t.Fatal("a new sample resolved its own cursor")
	}
	if got := feed.remember("B", first, "r", "first"); got != nil {
		t.Fatal("cursor crossed scopes")
	}
	for i := range 30 {
		feed.remember("A", &MapSnapshot{cursor: strconv.Itoa(i), revision: "r"}, "", "")
	}
	next := &MapSnapshot{cursor: "next", revision: "r"}
	if got := feed.remember("A", next, "r", "first"); got != first {
		t.Fatal("oldest base was evicted before lookup")
	}
	if got := feed.remember("A", next, "r", "first"); got != nil {
		t.Fatal("evicted cursor resolved")
	}
	if got := feed.remember("A", next, "other", "next"); got != nil {
		t.Fatal("cursor crossed revisions")
	}
}

func BenchmarkMapFeed(b *testing.B) {
	for _, count := range []int{3, 32, 128} {
		topology, beforeData, afterData := benchmarkMapData(count)
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			const month = "2026-12"
			b.Run("Snapshot", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := NewMapSnapshot(topology, afterData, month); err != nil {
						b.Fatal(err)
					}
				}
			})
			before, err := NewMapSnapshot(topology, beforeData, month)
			if err != nil {
				b.Fatal(err)
			}
			after, err := NewMapSnapshot(topology, afterData, month)
			if err != nil {
				b.Fatal(err)
			}
			b.Run("ColdFallback", func(b *testing.B) {
				var feed MapFeed
				requests := make([]*http.Request, 8)
				for i := range requests {
					other, err := NewMapSnapshot(topology, beforeData, fmt.Sprintf("2026-%02d", i+1))
					if err != nil {
						b.Fatal(err)
					}
					feed.remember("workspace", other, "", "")
					requests[i] = httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/v1/map/updates?since="+other.revision+"&after="+other.cursor, nil)
					requests[i].Header.Set("Accept-Encoding", "gzip")
				}
				authorize := func(context.Context) error { return nil }
				read := func(context.Context) (*MapSnapshot, error) { return after, nil }
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					w := httptest.NewRecorder()
					feed.Serve(w, requests[i], nil, time.Second, "workspace", authorize, read, func(err error) { b.Error(err) })
					if w.Code != http.StatusOK {
						b.Errorf("update returned %d", w.Code)
					}
					i = (i + 1) % len(requests)
				}
			})
			b.Run("Fallback", func(b *testing.B) {
				var feed MapFeed
				feed.remember("workspace", before, "", "")
				req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/v1/map/updates?since="+before.revision+"&after="+before.cursor, nil)
				req.Header.Set("Accept-Encoding", "gzip")
				authorize := func(context.Context) error { return nil }
				read := func(context.Context) (*MapSnapshot, error) { return after, nil }
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						w := httptest.NewRecorder()
						feed.Serve(w, req, nil, time.Second, "workspace", authorize, read, func(err error) { b.Error(err) })
						if w.Code != http.StatusOK {
							b.Errorf("update returned %d", w.Code)
						}
					}
				})
			})
		})
	}
}

func BenchmarkMapMixedCursors(b *testing.B) {
	for _, bases := range []int{4, 12} {
		b.Run(fmt.Sprintf("bases-%d", bases), func(b *testing.B) {
			topology, beforeData, afterData := benchmarkMapData(128)
			after, err := NewMapSnapshot(topology, afterData, "2026-12")
			if err != nil {
				b.Fatal(err)
			}
			var feed MapFeed
			requests := make([]*http.Request, bases)
			for i := range requests {
				before, err := NewMapSnapshot(topology, beforeData, fmt.Sprintf("2025-%02d", i+1))
				if err != nil {
					b.Fatal(err)
				}
				feed.remember("workspace", before, "", "")
				requests[i] = httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/map/updates?since="+before.revision+"&after="+before.cursor, nil)
				requests[i].Header.Set("Accept-Encoding", "gzip")
			}
			authorize := func(context.Context) error { return nil }
			read := func(context.Context) (*MapSnapshot, error) { return after, nil }
			var sequence atomic.Uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					w := httptest.NewRecorder()
					r := requests[sequence.Add(1)%uint64(len(requests))]
					feed.Serve(w, r, nil, time.Second, "workspace", authorize, read, func(err error) { b.Error(err) })
					if w.Code != http.StatusOK {
						b.Errorf("GET returned %d", w.Code)
					}
				}
			})
		})
	}
}

func BenchmarkMapCurrentCursor(b *testing.B) {
	topology, _, samples := benchmarkMapData(128)
	snapshot, err := NewMapSnapshot(topology, samples, "2026-12")
	if err != nil {
		b.Fatal(err)
	}
	var feed MapFeed
	feed.remember("workspace", snapshot, "", "")
	req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/map/updates?since="+snapshot.revision+"&after="+snapshot.cursor, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	authorize := func(context.Context) error { return nil }
	read := func(context.Context) (*MapSnapshot, error) { return snapshot, nil }
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			w := httptest.NewRecorder()
			feed.Serve(w, req, nil, time.Second, "workspace", authorize, read, func(err error) { b.Error(err) })
			if w.Code != http.StatusOK {
				b.Errorf("GET returned %d", w.Code)
			}
		}
	})
}

// TestMapHTTPSoak exercises the real SSE and GET handlers on a private HTTPS
// listener. Opt in with NETARO_MAP_SOAK=30s, or a longer duration.
func TestMapHTTPSoak(t *testing.T) {
	setting := os.Getenv("NETARO_MAP_SOAK")
	if setting == "" {
		t.Skip("set NETARO_MAP_SOAK to a duration to run the HTTPS load test")
	}
	duration, err := time.ParseDuration(setting)
	if err != nil || duration < 2*time.Second || duration > 60*time.Second {
		t.Fatalf("NETARO_MAP_SOAK must be between 2s and 60s: %q", setting)
	}
	clients := 16
	if value := os.Getenv("NETARO_MAP_GET_CLIENTS"); value != "" {
		clients, err = strconv.Atoi(value)
		if err != nil || clients < 1 || clients > 32 {
			t.Fatalf("NETARO_MAP_GET_CLIENTS must be between 1 and 32: %q", value)
		}
	}
	const (
		scope    = "isolated"
		month    = "2026-12"
		interval = 250 * time.Millisecond
		streams  = 8
	)
	topology, baselineData, next := benchmarkMapData(128)
	first, err := NewMapSnapshot(topology, baselineData, month)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[MapSnapshot]
	current.Store(first)
	var feed MapFeed
	var active ViewStreams
	feed.remember(scope, first, "", "")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feed.Serve(w, r, &active, interval, scope, func(context.Context) error { return nil },
			func(context.Context) (*MapSnapshot, error) { return current.Load(), nil },
			func(err error) { http.Error(w, err.Error(), http.StatusServiceUnavailable) })
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	firstReadRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/map", nil)
	if err != nil {
		t.Fatal(err)
	}
	firstRead, err := client.Do(firstReadRequest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, firstRead.Body)
	cleanup.ReportClose(firstRead.Body, firstRead.Body.Close())
	if err != nil || firstRead.StatusCode != http.StatusOK || firstRead.ProtoMajor != 2 {
		t.Fatalf("map bootstrap: %s %s %v", firstRead.Proto, firstRead.Status, err)
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	goroutinesBefore := runtime.NumGoroutine()
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	var wg sync.WaitGroup
	var events, heartbeats, samples atomic.Int64
	var published sync.WaitGroup
	published.Go(func() {
		timer := time.NewTicker(interval)
		defer timer.Stop()
		sequence := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				sequence++
				cpu := float64(sequence%100) + 0.125
				for _, sample := range next {
					sample.Runtime.CPU = &cpu
				}
				snapshot, err := NewMapSnapshot(topology, next, month)
				if err != nil {
					t.Error(err)
					return
				}
				current.Store(snapshot)
				samples.Add(1)
			}
		}
	})
	for range streams {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/map/stream?since="+first.revision, nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { cleanup.ReportClose(resp.Body, resp.Body.Close()) }()
			if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
				t.Errorf("stream returned %s (%s)", resp.Status, resp.Header.Get("Content-Type"))
				return
			}
			var last, id string
			scanner := bufio.NewScanner(resp.Body)
			scanner.Buffer(make([]byte, 4096), 1<<20)
			for scanner.Scan() {
				line := scanner.Bytes()
				if strings.HasPrefix(string(line), ": heartbeat") {
					heartbeats.Add(1)
				}
				if value, ok := strings.CutPrefix(string(line), "id: "); ok {
					id = value
				}
				data, ok := strings.CutPrefix(string(line), "data: ")
				if !ok {
					continue
				}
				var frame struct{ FromCursor string }
				if err := json.Unmarshal([]byte(data), &frame); err != nil {
					t.Error(err)
					return
				}
				if len(id) != 64 || (frame.FromCursor != "" && frame.FromCursor != last) {
					t.Errorf("SSE id=%q base=%q, expected base %q or full frame", id, frame.FromCursor, last)
					return
				}
				last = id
				events.Add(1)
			}
			if ctx.Err() == nil || (scanner.Err() != nil && !errors.Is(scanner.Err(), ctx.Err())) {
				t.Errorf("stream closed before client shutdown: %v", scanner.Err())
			}
		})
	}
	// Keep the allocations for percentile sampling bounded regardless of RPS.
	histories := make([][]time.Duration, clients)
	failures := make([]int, clients)
	counts := make([]int, clients)
	sampled := make([]int, clients)
	for i := range clients {
		histories[i] = make([]time.Duration, 16384)
		wg.Go(func() {
			cursor := first.cursor
			for ctx.Err() == nil {
				url := server.URL + "/map/updates?since=" + first.revision + "&after=" + cursor
				start := time.Now()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					t.Error(err)
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					if ctx.Err() == nil {
						failures[i]++
					}
					continue
				}
				var frame struct {
					Cursor     string
					FromCursor string
				}
				err = json.NewDecoder(resp.Body).Decode(&frame)
				cleanup.ReportClose(resp.Body, resp.Body.Close())
				if err != nil || resp.StatusCode != http.StatusOK || len(frame.Cursor) != 64 ||
					(frame.FromCursor != "" && frame.FromCursor != cursor) {
					if ctx.Err() == nil {
						failures[i]++
					}
					continue
				}
				cursor = frame.Cursor
				if counts[i]%32 == 0 {
					histories[i][sampled[i]%len(histories[i])] = time.Since(start)
					sampled[i]++
				}
				counts[i]++
			}
		})
	}
	wg.Wait()
	published.Wait()
	run := time.Since(begin)
	client.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for active.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if active.active.Load() != 0 {
		t.Errorf("SSE handlers still active after client cancellation: %d", active.active.Load())
	}
	runtime.ReadMemStats(&after)
	total, failed := 0, 0
	var latencies []time.Duration
	for i, durations := range histories {
		total += counts[i]
		failed += failures[i]
		latencies = append(latencies, durations[:min(sampled[i], len(durations))]...)
	}
	if failed != 0 || total < clients || events.Load() <= streams || samples.Load() < 3 {
		t.Fatalf("incomplete load: GET=%d failed=%d events=%d published=%d", total, failed, events.Load(), samples.Load())
	}
	slices.Sort(latencies)
	t.Logf("clients=%d sse=%d get=%d rps=%.1f p50=%s p95=%s p99=%s heap_at_stop_mib=%.2f alloc_mib_s=%.2f gc=%d gc_pause=%s goroutines=%d→%d sse_events=%d heartbeats=%d snapshots=%d",
		clients, streams, total, float64(total)/run.Seconds(), latencies[len(latencies)*50/100], latencies[len(latencies)*95/100],
		latencies[len(latencies)*99/100], float64(after.HeapAlloc)/(1<<20), float64(after.TotalAlloc-before.TotalAlloc)/(1<<20)/run.Seconds(),
		after.NumGC-before.NumGC, time.Duration(after.PauseTotalNs-before.PauseTotalNs), goroutinesBefore, runtime.NumGoroutine(),
		events.Load(), heartbeats.Load(), samples.Load())
	if dir := os.Getenv("NETARO_MAP_PROFILE_DIR"); dir != "" {
		file, err := os.Create(filepath.Join(dir, "goroutine.pprof"))
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup.Close(file)
		if err := pprof.Lookup("goroutine").WriteTo(file, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func benchmarkMapData(count int) (MapTopology, []MapRouterSample, []MapRouterSample) {
	topology := MapTopology{Routers: make([]MapRouter, count)}
	before, after := make([]MapRouterSample, count), make([]MapRouterSample, count)
	memory, latency, throughput := 47.8, 24.9, 34982.7
	for i := range topology.Routers {
		cpu, updatedCPU := float64(i%100)+0.01, float64(i%100)+0.12
		shape := &networkmap.RouterShape{Address: "192.0.2.1", Interface: "eth0", Clients: 8, Direct: true}
		stats := networkmap.RouterStats{
			Status: "online", CPU: &cpu, Memory: &memory, ClientsOnline: 5,
			Clients: networkmap.Rates{RxBps: &throughput, TxBps: &throughput},
			Direct:  networkmap.ExitStats{Status: "online", LatencyMs: &latency},
			Exits:   make(map[string]networkmap.ExitStats),
		}
		for j := range 4 {
			id := fmt.Sprintf("exit-%d", j)
			shape.Exits = append(shape.Exits, networkmap.Exit{ID: id, Name: "SOCKS " + id, Kind: "socks5", Enabled: true})
			stats.Exits[id] = networkmap.ExitStats{
				Status: "online", Address: "192.0.2.2", LatencyMs: &latency,
				RxBps: &throughput, TxBps: &throughput,
			}
		}
		topology.Routers[i] = MapRouter{ID: fmt.Sprintf("router-%d", i), Name: fmt.Sprintf("Router %d", i), Shape: shape}
		before[i] = MapRouterSample{Online: true, Seen: true, Runtime: &stats}
		updatedStats := stats
		updatedStats.CPU = &updatedCPU
		after[i] = MapRouterSample{Online: true, Seen: true, Runtime: &updatedStats}
	}
	return topology, before, after
}

// BenchmarkMapPublish includes the first consumer so deferring work from
// snapshot creation to delivery is visible in the same measurement.
func BenchmarkMapPublish(b *testing.B) {
	topology, initial, updated := benchmarkMapData(128)
	for _, mode := range []string{"full", "one", "all"} {
		b.Run(mode, func(b *testing.B) {
			const month = "2026-12"
			left, right := slices.Clone(initial), slices.Clone(updated)
			if mode == "one" {
				copy(right[1:], left[1:])
			}
			base, err := NewMapSnapshot(topology, left, month)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				next, err := NewMapSnapshot(topology, right, month)
				if err != nil {
					b.Fatal(err)
				}
				if mode == "full" {
					_, err = next.fullStats()
				} else {
					_, err = next.buildStatsDelta(base)
				}
				if err != nil {
					b.Fatal(err)
				}
				base = next
				left, right = right, left
			}
		})
	}
}

func TestMapSnapshotFreezesSamplesBeforeFirstRead(t *testing.T) {
	t.Parallel()
	graph, before, after := benchmarkMapData(3)
	base, err := NewMapSnapshot(graph, before, "2026-12")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := NewMapSnapshot(graph, after, "2026-12")
	if err != nil {
		t.Fatal(err)
	}

	// The publisher may reuse its measurements immediately after construction.
	*after[0].Runtime.CPU = 99
	*before[0].Runtime.CPU = 99
	for _, full := range []bool{true, false} {
		t.Run(fmt.Sprintf("full=%t", full), func(t *testing.T) {
			t.Parallel()
			var raw json.RawMessage
			if full {
				payload, err := snapshot.fullStats()
				if err != nil {
					t.Fatal(err)
				}
				raw = payload
			} else {
				delta, err := snapshot.buildStatsDelta(base)
				if err != nil {
					t.Fatal(err)
				}
				raw = delta.stats
			}
			var samples map[string]MapRouterSample
			if err := json.Unmarshal(raw, &samples); err != nil {
				t.Fatal(err)
			}
			stats := samples["router-0"].Runtime
			if stats == nil || stats.CPU == nil || *stats.CPU != 0.12 {
				t.Fatalf("snapshot did not retain the published CPU: %s", raw)
			}
		})
	}
}
