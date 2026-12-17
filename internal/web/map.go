package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/web/encoding"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// MapRouter represents one router in the topology.
type MapRouter struct {
	ID    string                  `json:"id"`
	Name  string                  `json:"name"`
	Shape *networkmap.RouterShape `json:"shape,omitempty"`
}

// MapRouterSample pairs a router with its measurements.
type MapRouterSample struct {
	Online     bool                    `json:"online"`
	Seen       bool                    `json:"seen"`
	Stale      bool                    `json:"stale"`
	MonthBytes *float64                `json:"monthBytes,omitempty"`
	Runtime    *networkmap.RouterStats `json:"runtime,omitempty"`
}

// MapTopology describes the network structure shared by map updates.
type MapTopology struct {
	Routers []MapRouter `json:"routers"`
	Fenced  bool        `json:"fenced"`
}

type mapTopologyPatch struct {
	FromRevision string      `json:"fromRevision"`
	Upsert       []MapRouter `json:"upsert,omitempty"`
	Remove       []string    `json:"remove,omitempty"`
	Fenced       bool        `json:"fenced"`
}

type mapUpdate struct {
	TopologyRevision string            `json:"topologyRevision"`
	Patch            *mapTopologyPatch `json:"patch,omitempty"`
	Reset            bool              `json:"reset,omitempty"`
	Month            *string           `json:"month,omitempty"`
	Stats            json.RawMessage   `json:"stats,omitempty"`
	Cursor           string            `json:"cursor,omitempty"`
	FromCursor       string            `json:"fromCursor,omitempty"`
}

// MapSnapshot combines a topology revision with a set of measurements.
type MapSnapshot struct {
	topology   MapTopology
	revision   string
	payload    json.RawMessage
	stats      map[string]*mapSample
	statTags   map[string]string
	fullStats  func() (json.RawMessage, error)
	statsBytes int
	month      string
	cursor     string

	// Several clients can share a transition even when their cursors differ.
	deltaMu   sync.Mutex
	deltas    [4]mapDeltaEntry
	nextDelta int

	currentUpdate struct {
		once sync.Once
		wire json.RawMessage
		tag  string
		err  error
	}
}

// Keep the immutable wire sample until a consumer needs its fields.
// Concurrent cursors share the expansion and release the original bytes.
type mapSample struct {
	once   sync.Once
	raw    []byte
	fields mapFields
	err    error
}

func (s *mapSample) decode() (mapFields, error) {
	if s == nil {
		return nil, nil
	}

	s.once.Do(func() {
		s.fields, s.err = data.DecodeFloatObjectBytes(s.raw)
		s.raw = nil
	})

	return s.fields, s.err
}

type mapStatsDelta struct {
	stats json.RawMessage
	full  bool
}

type mapDeltaEntry struct {
	from string
	load func() (mapStatsDelta, error)
}

// MapFeed serves map snapshots and incremental updates.
type MapFeed struct {
	mu        sync.Mutex
	snapshots []mapHistoryEntry
	samples   []mapSampleEntry

	frames    [16]mapFrame
	nextFrame int

	gzipMu   sync.Mutex
	gzip     [4]mapGzipEntry
	nextGzip int
}

type mapFrame struct {
	from, to string
	wire     json.RawMessage
	tag      string
}

type mapGzipEntry struct {
	revision string
	load     func() ([]byte, string)
}

type mapHistoryEntry struct {
	scope    string
	revision string
	topology MapTopology
}

type mapSampleEntry struct {
	scope    string
	snapshot *MapSnapshot
}

// NewMapSnapshot combines topology and router samples for an accounting month.
func NewMapSnapshot(topology MapTopology, samples []MapRouterSample, month string) (*MapSnapshot, error) {
	if len(topology.Routers) != len(samples) {
		return nil, errors.New("map topology and measurements have different sizes")
	}

	raw, err := json.Marshal(topology)
	if err != nil {
		return nil, err
	}

	revision := mapHash(raw)
	// Append the revision to the already encoded topology object.
	const revisionField = `,"topologyRevision":"`

	payload := make(json.RawMessage, 0, len(raw)-1+len(revisionField)+len(revision)+2)
	payload = append(payload, raw[:len(raw)-1]...)
	payload = append(payload, revisionField...)
	payload = append(payload, revision...)
	payload = append(payload, '"', '}')
	stats := make(map[string]*mapSample, len(topology.Routers))
	statsBytes := 2

	tags := make(map[string]string, len(topology.Routers))
	for i, node := range topology.Routers {
		raw, err := json.Marshal(samples[i]) //nolint:gosec // The equal length check above guarantees a sample for every router.
		if err != nil {
			return nil, err
		}

		stats[node.ID] = &mapSample{raw: raw}
		statsBytes += len(raw) + len(node.ID) + 4
		tags[node.ID] = mapHash(raw)
	}

	cursor, err := json.Marshal([]any{revision, month, tags})
	if err != nil {
		return nil, err
	}

	fullStats := sync.OnceValues(func() (json.RawMessage, error) {
		if len(stats) == 0 {
			return nil, nil
		}

		fields := make(map[string]mapFields, len(stats))
		for id, sample := range stats {
			value, err := sample.decode()
			if err != nil {
				return nil, err
			}

			fields[id] = value
		}

		return json.Marshal(fields)
	})

	return &MapSnapshot{
		topology: topology, revision: revision, payload: payload, stats: stats, statTags: tags, fullStats: fullStats,
		statsBytes: statsBytes, month: month, cursor: mapHash(cursor),
	}, nil
}

// Serve handles a map read or event stream.
func (h *MapFeed) Serve(w http.ResponseWriter, r *http.Request, streams *ViewStreams, interval time.Duration, scope string,
	authorize func(context.Context) error, read func(context.Context) (*MapSnapshot, error), fail func(error),
) {
	stream := strings.HasSuffix(r.URL.Path, "/stream")

	update := stream || strings.HasSuffix(r.URL.Path, "/updates")
	if r.Method != http.MethodGet && (stream || r.Method != http.MethodHead) {
		allow := "GET, HEAD"
		if stream {
			allow = http.MethodGet
		}

		w.Header().Set("Allow", allow)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return
	}

	since, after, err := mapQuery(r.URL.RawQuery, update, stream)
	if err != nil || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
		return
	}

	if stream {
		previous := since
		resume := r.Header.Get("Last-Event-ID")

		var last *MapSnapshot

		streams.ServeEvents(w, r, interval, authorize, func(ctx context.Context) (StreamEvent, error) {
			snapshot, err := read(ctx)
			if err != nil {
				return StreamEvent{}, err
			}

			h.remember(scope, snapshot, "", "")

			if last != nil && last.cursor == snapshot.cursor {
				return StreamEvent{}, nil
			}

			base := last
			if base == nil && resume == snapshot.cursor && since == snapshot.revision {
				base = snapshot
			}

			var topology *MapTopology
			if previous != snapshot.revision {
				topology = h.find(scope, previous)
			}

			update, err := snapshot.updates(topology, previous, base)
			if err != nil {
				return StreamEvent{}, err
			}

			name := mapEventName(update.Reset, last == nil)

			wire, err := json.Marshal(update)
			if err != nil {
				return StreamEvent{}, err
			}

			if !update.Reset {
				previous, last = snapshot.revision, snapshot
			}

			return StreamEvent{Name: name, ID: snapshot.cursor, Data: wire}, nil
		}, fail)

		return
	}

	snapshot, err := read(r.Context())
	if err == nil {
		err = authorize(r.Context())
	}

	if err != nil {
		fail(err)
		return
	}

	if !update {
		h.remember(scope, snapshot, "", "")
		writeMapJSON(w, r, snapshot.payload, snapshot.revision, h.compress)

		return
	}

	base := h.remember(scope, snapshot, since, after)

	var topology *MapTopology
	if since != snapshot.revision {
		topology = h.find(scope, since)
	}

	wire, tag, err := h.updateJSON(snapshot, topology, since, base)
	if err != nil {
		fail(err)
		return
	}

	writeMapJSON(w, r, wire, tag, h.compress)
}

func (h *MapFeed) compress(payload json.RawMessage, revision string) ([]byte, string) {
	// Keep the cache bounded even for feeds with very large snapshots.
	const maxCachedGzipInputBytes = 64 << 10
	if len(payload) > maxCachedGzipInputBytes {
		return gzipMapPayload(payload, revision)
	}

	h.gzipMu.Lock()
	for _, entry := range h.gzip {
		if entry.load != nil && entry.revision == revision {
			h.gzipMu.Unlock()
			return entry.load()
		}
	}
	// OnceValues releases the uncompressed payload after use. Concurrent
	// readers of the same revision share its compression and strong ETag.
	load := sync.OnceValues(func() ([]byte, string) { return gzipMapPayload(payload, revision) })
	h.gzip[h.nextGzip] = mapGzipEntry{revision, load}
	h.nextGzip = (h.nextGzip + 1) % len(h.gzip)
	h.gzipMu.Unlock()

	return load()
}

// Resolve the requested base before inserting the new sample, which may evict it.
func (h *MapFeed) remember(scope string, snapshot *MapSnapshot, revision, cursor string) *MapSnapshot {
	const maxRevisions, maxSamples = 16, 32

	h.mu.Lock()
	defer h.mu.Unlock()

	var base *MapSnapshot

	found := false

	for _, entry := range slices.Backward(h.samples) {
		if entry.scope != scope {
			continue
		}

		if entry.snapshot.cursor == snapshot.cursor {
			found = true
		}

		if cursor != "" && entry.snapshot.cursor == cursor && entry.snapshot.revision == revision {
			base = entry.snapshot
		}

		if found && (cursor == "" || base != nil) {
			break
		}
	}

	if !found {
		if len(h.samples) == maxSamples {
			copy(h.samples, h.samples[1:])
			h.samples = h.samples[:maxSamples-1]
		}

		h.samples = append(h.samples, mapSampleEntry{scope, snapshot})
	}

	for _, entry := range h.snapshots {
		if entry.scope == scope && entry.revision == snapshot.revision {
			return base
		}
	}

	entry := mapHistoryEntry{scope: scope, revision: snapshot.revision, topology: snapshot.topology}

	if len(h.snapshots) >= maxRevisions {
		copy(h.snapshots, h.snapshots[1:])
		h.snapshots[len(h.snapshots)-1] = entry
	} else {
		h.snapshots = append(h.snapshots, entry)
	}

	return base
}

func (h *MapFeed) find(scope, revision string) *MapTopology {
	h.mu.Lock()
	defer h.mu.Unlock()

	for _, entry := range h.snapshots {
		if entry.scope == scope && entry.revision == revision {
			return &entry.topology
		}
	}

	return nil
}

func (h *MapFeed) updateJSON(snapshot *MapSnapshot, previous *MapTopology, since string, base *MapSnapshot) (json.RawMessage, string, error) {
	if since == snapshot.revision && base != nil && base.cursor == snapshot.cursor {
		// Serve has resolved the cursor in the caller's scope. Requests for
		// this same snapshot can reuse the complete frame and its ETag.
		cached := &snapshot.currentUpdate
		cached.once.Do(func() {
			cached.wire, cached.tag, cached.err = snapshot.encodeUpdate(nil, since, snapshot)
		})

		return cached.wire, cached.tag, cached.err
	}

	// Both cursors include the topology revision, month and sample hashes.
	// Only reuse a frame after resolving the base within the caller's scope.
	if base == nil || since != snapshot.revision {
		return snapshot.encodeUpdate(previous, since, base)
	}

	if frame, ok := h.cachedFrame(base.cursor, snapshot.cursor); ok {
		return frame.wire, frame.tag, nil
	}

	wire, tag, err := snapshot.encodeUpdate(previous, since, base)
	// Cap retained payloads at 256 KiB per feed. Never hold the history
	// lock while computing a delta or serializing it.
	const maxCachedFrameBytes = 16 << 10
	if err == nil && cap(wire) <= maxCachedFrameBytes {
		h.rememberFrame(mapFrame{from: base.cursor, to: snapshot.cursor, wire: wire, tag: tag})
	}

	return wire, tag, err
}

func (h *MapFeed) cachedFrame(from, to string) (mapFrame, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for _, frame := range h.frames {
		if frame.from == from && frame.to == to && frame.wire != nil {
			return frame, true
		}
	}

	return mapFrame{}, false
}

func (h *MapFeed) rememberFrame(frame mapFrame) {
	h.mu.Lock()
	defer h.mu.Unlock()

	// Concurrent misses must not evict other cursors with duplicate frames.
	for _, old := range h.frames {
		if old.from == frame.from && old.to == frame.to {
			return
		}
	}

	h.frames[h.nextFrame] = frame
	h.nextFrame = (h.nextFrame + 1) % len(h.frames)
}

// Routers exposes the immutable topology of an observation.
func (snapshot *MapSnapshot) Routers() []MapRouter { return snapshot.topology.Routers }

func (snapshot *MapSnapshot) updates(previous *MapTopology, since string, base *MapSnapshot) (mapUpdate, error) {
	out := mapUpdate{TopologyRevision: snapshot.revision}
	if since != snapshot.revision && (previous == nil || previous.Fenced != snapshot.topology.Fenced) {
		out.Reset = true
		return out, nil
	}

	if base != nil {
		delta, err := snapshot.statsDelta(base)
		if err != nil {
			return mapUpdate{}, err
		}

		if !delta.full {
			out.Stats, out.FromCursor = delta.stats, base.cursor
			if base.month != snapshot.month {
				out.Month = &snapshot.month
			}
		}
	}

	if out.FromCursor == "" {
		stats, err := snapshot.fullStats()
		if err != nil {
			return mapUpdate{}, err
		}

		out.Stats, out.Month = stats, &snapshot.month
	}

	if since == snapshot.revision {
		return out, nil
	}

	patch := &mapTopologyPatch{FromRevision: since, Fenced: snapshot.topology.Fenced}

	old := make(map[string]MapRouter, len(previous.Routers))
	for _, node := range previous.Routers {
		old[node.ID] = node
	}

	for _, node := range snapshot.topology.Routers {
		oldNode, found := old[node.ID]
		if !found || !sameMapRouter(oldNode, node) {
			patch.Upsert = append(patch.Upsert, node)
		}

		delete(old, node.ID)
	}

	for id := range old {
		patch.Remove = append(patch.Remove, id)
	}

	slices.Sort(patch.Remove)
	out.Patch = patch

	return out, nil
}

func (snapshot *MapSnapshot) statsDelta(previous *MapSnapshot) (mapStatsDelta, error) {
	if previous.cursor == snapshot.cursor {
		return mapStatsDelta{full: snapshot.useFullStats(previous.cursor, 0)}, nil
	}

	load := snapshot.deltaLoader(previous)

	return load()
}

// Protect the cache lookup and insertion only. Clients with different bases
// can compute concurrently, while clients with a shared base wait for one result.
func (snapshot *MapSnapshot) deltaLoader(previous *MapSnapshot) func() (mapStatsDelta, error) {
	snapshot.deltaMu.Lock()
	defer snapshot.deltaMu.Unlock()

	for _, entry := range snapshot.deltas {
		if entry.load != nil && entry.from == previous.cursor {
			return entry.load
		}
	}
	// OnceValues releases the closure (and the base snapshot it references)
	// as soon as the delta is computed.
	load := sync.OnceValues(func() (mapStatsDelta, error) { return snapshot.buildStatsDelta(previous) })
	snapshot.deltas[snapshot.nextDelta] = mapDeltaEntry{from: previous.cursor, load: load}
	snapshot.nextDelta = (snapshot.nextDelta + 1) % len(snapshot.deltas)

	return load
}

func (snapshot *MapSnapshot) useFullStats(baseCursor string, deltaBytes int) bool {
	// A newly available runtime or a broad change can be smaller as a full snapshot.
	return max(deltaBytes, len("null"))+len(baseCursor)+16 >= snapshot.statsBytes
}

func (snapshot *MapSnapshot) buildStatsDelta(previous *MapSnapshot) (mapStatsDelta, error) {
	var changed map[string]mapFields

	for id, tag := range snapshot.statTags {
		if previous.statTags[id] == tag {
			continue
		}

		after, err := snapshot.stats[id].decode()
		if err != nil {
			return mapStatsDelta{}, err
		}

		before, err := previous.stats[id].decode()
		if err != nil {
			return mapStatsDelta{}, err
		}

		if delta := mapFieldDelta(before, after); len(delta) != 0 {
			if changed == nil {
				changed = make(map[string]mapFields)
			}

			changed[id] = delta
		}
	}
	// Topology removals prune their statistics on the client in the same frame.
	var delta json.RawMessage

	if len(changed) != 0 {
		var err error

		delta, err = json.Marshal(changed)
		if err != nil {
			return mapStatsDelta{}, err
		}
	}

	if snapshot.useFullStats(previous.cursor, len(delta)) {
		return mapStatsDelta{full: true}, nil
	}

	return mapStatsDelta{stats: delta}, nil
}

func (snapshot *MapSnapshot) encodeUpdate(previous *MapTopology, since string, base *MapSnapshot) (json.RawMessage, string, error) {
	frame, err := snapshot.updates(previous, since, base)
	if err != nil {
		return nil, "", err
	}

	if !frame.Reset {
		frame.Cursor = snapshot.cursor
	}

	wire, err := json.Marshal(frame)
	if err != nil {
		return nil, "", err
	}

	return wire, mapHash(wire), nil
}

// MapJSON writes a map response for the given revision.
func MapJSON(w http.ResponseWriter, r *http.Request, payload json.RawMessage, revision string) {
	writeMapJSON(w, r, payload, revision, gzipMapPayload)
}

// A merge patch omits unchanged members and uses null to remove an existing
// member. Full samples omit unavailable values so zero and absence stay distinct.
type mapFields map[string]any

func mapQuery(raw string, update, stream bool) (since, after string, err error) {
	if raw == "" {
		return "", "", nil
	}

	query, err := url.ParseQuery(raw)

	valid := func(key string) bool {
		value := query.Get(key)
		return len(query[key]) == 1 && len(value) == 2*sha256.Size && strings.Trim(value, "0123456789abcdef") == ""
	}
	if err != nil || !update || !valid("since") {
		return "", "", ErrViewQuery
	}

	if len(query) != 1 && (stream || len(query) != 2 || !valid("after")) {
		return "", "", ErrViewQuery
	}

	return query.Get("since"), query.Get("after"), nil
}

func writeMapJSON(w http.ResponseWriter, r *http.Request, payload json.RawMessage, revision string,
	compress func(json.RawMessage, string) ([]byte, string),
) {
	gzip, identity := encoding.GzipWeights(r.Header.Values(encoding.AcceptEncodingHeader))
	w.Header().Add("Vary", encoding.AcceptEncodingHeader)
	w.Header().Set("Cache-Control", privateRepresentationCacheControl)

	encoded := false

	if gzip > 0 && (identity < 0 || gzip >= identity) && (len(payload) >= 256 || identity == 0) {
		compressed, tag := compress(payload, revision)
		if len(compressed) < len(payload) || identity == 0 {
			payload, revision, encoded = compressed, tag, true
		}
	}

	if !encoded && identity == 0 {
		httpserver.WriteError(w, http.StatusNotAcceptable, "err.bad_value", "", nil)
		return
	}

	tag := `"` + revision + `"`
	if etag.IfMatchFailed(r.Header, tag) {
		httpserver.WriteError(w, http.StatusPreconditionFailed, "err.revision_conflict", "", nil)
		return
	}

	if encoded {
		w.Header().Set(encoding.ContentEncodingHeader, encoding.GzipEncoding)
	}

	w.Header().Set(etag.ETagHeader, tag)

	if etag.Matches(etag.IfNoneMatch(r.Header), tag, true) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", httpserver.JSONContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))

	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func gzipMapPayload(payload json.RawMessage, _ string) ([]byte, string) {
	compressed := encoding.Gzip(payload)
	return compressed, mapHash(compressed)
}

func sameMapRouter(a, b MapRouter) bool {
	if a.ID != b.ID || a.Name != b.Name {
		return false
	}

	return networkmap.SameShape(a.Shape, b.Shape)
}

func mapFieldDelta(before, after mapFields) mapFields {
	var changed mapFields

	set := func(key string, value any) {
		if changed == nil {
			changed = make(mapFields)
		}

		changed[key] = value
	}
	for key, value := range after {
		previous, exists := before[key]
		if nested, ok := value.(map[string]any); ok {
			if old, ok := previous.(map[string]any); ok {
				if delta := mapFieldDelta(old, nested); len(delta) != 0 {
					set(key, delta)
				}
			} else {
				set(key, value)
			}
		} else if !exists || !reflect.DeepEqual(previous, value) {
			set(key, value)
		}
	}

	for key := range before {
		if _, exists := after[key]; !exists {
			set(key, nil)
		}
	}

	return changed
}

func mapHash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func mapEventName(reset, first bool) string {
	name := tokenUpdate
	if reset {
		name = "reset"
	} else if first {
		name = "sync"
	}

	return name
}
