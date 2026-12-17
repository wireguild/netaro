// Package state owns the persisted panel settings and their backup representation.
package state

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
)

// DefaultListUpdateHours sets the default interval between routing list refreshes.
const DefaultListUpdateHours = 24

const stateFile = "state.json"

const limitsPerPage = 128

// Billing periods stored in client quota rules.
const (
	LimitPeriodMonth = "month"
	LimitPeriodTotal = "total"
)

// Store publishes immutable revisions of panel settings.
type Store struct {
	dir   string
	repo  *store.PanelRepository
	mu    sync.Mutex
	state atomic.Pointer[storedState]
}

type storedState struct {
	raw       []byte
	object    data.Object
	limits    *limitIndex
	routeKeys func() []string
	version   int64
	// A non-nil overlay marks a snapshot backed by individual SQLite rows.
	edits data.Object
}

// Revision identifies an immutable snapshot. Revisions can be compared when
// work prepared from a snapshot needs to be checked against the current state.
type Revision struct{ state *storedState }

// ClientLimit contains the scalar fields used to evaluate a client's quota
// and expiry without copying the full settings map.
type ClientLimit struct {
	Expires, Quota float64
	Total          bool
}

type limitPage [limitsPerPage]ClientLimit

// ClientLimits provides read-only lookups during a catalog scan.
// Positions stay fixed while the set of keys is unchanged. Revisions share
// the position map and all pages except the one containing an edited rule.
type ClientLimits struct {
	byKey map[string]int
	added *addedPositions
	pages []*limitPage
}

// A shallow copy on an unchanged SQLite reload shares the same initializer.
// Only a revision actually scanned by a reader primes the next write.
type limitIndex struct {
	once  sync.Once
	used  atomic.Bool
	value ClientLimits
}

// ReloadCandidate holds settings before and after a proposed reload.
type ReloadCandidate struct {
	before, after Revision
}

// Open opens file-backed settings in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, stateFile)

	current, err := readState(path)
	if err != nil {
		backup, backupErr := readState(path + ".bak")
		switch {
		case backupErr == nil:
			current = backup
		case errors.Is(err, os.ErrNotExist) && errors.Is(backupErr, os.ErrNotExist):
			current, err = prepareState(data.Object{})
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("read configuration: %w", err)
		}
	}

	s := &Store{dir: dir}
	s.state.Store(current)

	return s, nil
}

// OpenSQLite opens settings in the supplied database.
func OpenSQLite(db *sql.DB) (*Store, error) {
	s := &Store{repo: &store.PanelRepository{DB: db}}

	current, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		current, err = prepareState(data.Object{})
	}

	if err != nil {
		return nil, err
	}

	s.state.Store(current)

	return s, nil
}

// Snapshot returns a detached copy of this revision.
func (r Revision) Snapshot() data.Object {
	result := cloneObject(r.state.object)
	for key, rule := range r.state.edits {
		data.Map(result[KeyLimits])[key] = cloneValue(rule)
	}

	return result
}

// Field returns a detached value at path from the same immutable revision.
func (r Revision) Field(path ...string) any {
	var value any = r.state.object
	if len(path) > 0 && path[0] == KeyLimits && len(r.state.edits) != 0 {
		if len(path) == 1 {
			all := cloneObject(data.Map(r.state.object[KeyLimits]))
			maps.Copy(all, cloneObject(r.state.edits))

			return all
		}

		value = r.state.limit(path[1])
		path = path[2:]
	} else if len(path) == 0 {
		return r.Snapshot()
	}

	for _, key := range path {
		value = data.Map(value)[key]
	}

	return cloneValue(value)
}

// ClientShareToken looks up a single client without copying the share registry.
func (r Revision) ClientShareToken(key string) string {
	for token, raw := range data.Map(r.state.object[KeyShares]) {
		if data.String(data.Map(raw)["pk"]) == key {
			return token
		}
	}

	return ""
}

// ClientRoutes returns detached policies for computing routing references.
// Clients inheriting the default without rules contribute no references.
func (r Revision) ClientRoutes() data.Object {
	keys := r.state.routeKeys()
	clients := data.Map(r.state.object[KeyClients])

	routes := make(data.Object, len(keys))
	for _, key := range keys {
		routes[key] = cloneObject(data.Map(clients[key]))
	}

	return routes
}

// Cache only keys from the immutable client tree. Limit-only changes share
// that tree, while callers still receive detached policies on every read.
func clientRouteKeys(clients data.Object) []string {
	var keys []string

	for key, raw := range clients {
		client := data.Map(raw)
		out := data.String(client["outbound"])

		if (out == "" || out == policy.OutboundInherit) && len(data.Array(client["rules"])) == 0 {
			continue
		}

		keys = append(keys, key)
	}

	return keys
}

// ClientLimit returns quota and expiration settings for a client.
func (r Revision) ClientLimit(key string) ClientLimit {
	return parseClientLimit(r.state.limit(key))
}

// ClientLimits returns the immutable index for this revision.
func (r Revision) ClientLimits() ClientLimits {
	index := r.state.limits
	if index == nil {
		return ClientLimits{}
	}

	index.once.Do(func() {
		if index.value.byKey == nil {
			index.value = buildLimits(data.Map(r.state.object[KeyLimits]), r.state.edits)
		}

		index.used.Store(true)
	})

	return index.value
}

func parseClientLimit(raw any) ClientLimit {
	v := data.Map(raw)

	return ClientLimit{
		Expires: limitNumber(v["expires"]), Quota: limitNumber(v["quota"]), Total: v["period"] == LimitPeriodTotal,
	}
}

// Expiration timestamps and quotas usually decode as decimal integers.
// Up to 15 digits fit exactly in a float64. Preserve Number's handling
// of fractions, exponents, signs, larger integers and string values.
func limitNumber(value any) float64 {
	if n, ok := value.(json.Number); ok && len(n) <= 15 {
		var integer uint64

		for i := 0; i < len(n); i++ {
			digit := n[i] - '0'
			if digit > 9 {
				return data.Number(value)
			}

			integer = integer*10 + uint64(digit)
		}

		return float64(integer)
	}

	return data.Number(value)
}

// Empty reports whether this revision has no indexed limits.
func (limits ClientLimits) Empty() bool { return len(limits.pages) == 0 }

// Get returns the zero value for a client without limits.
func (limits ClientLimits) Get(key string) ClientLimit {
	pos, ok := limits.byKey[key]
	if !ok && limits.added != nil {
		pos, ok = limits.added.lookup(key)
	}

	if !ok {
		return ClientLimit{}
	}

	return limits.pages[pos/limitsPerPage][pos%limitsPerPage]
}

func (limits ClientLimits) position(key string) (int, bool) {
	if pos, ok := limits.byKey[key]; ok {
		return pos, true
	}

	return limits.added.lookup(key)
}

func (limits ClientLimits) with(key string, value ClientLimit) ClientLimits {
	pos, ok := limits.position(key)
	if !ok {
		limits.added, pos = limits.added.insert(key, len(limits.byKey))
	}

	limits.pages = slices.Clone(limits.pages)

	page := pos / limitsPerPage
	if page == len(limits.pages) {
		limits.pages = append(limits.pages, new(limitPage))
	} else {
		copyPage := *limits.pages[page]
		limits.pages[page] = &copyPage
	}

	limits.pages[page][pos%limitsPerPage] = value

	return limits
}

// Reuse the immutable index for unrelated edits. A generic update can
// change any number of keys, including removals.
func (previous ClientLimits) refresh(raw data.Object) ClientLimits {
	count := len(previous.byKey)
	if previous.added != nil {
		count += previous.added.count
	}

	if len(raw) != count {
		return buildLimits(raw, nil)
	}

	var pages []*limitPage

	for key, item := range raw {
		pos, ok := previous.position(key)
		if !ok {
			return buildLimits(raw, nil)
		}

		page, slot := pos/limitsPerPage, pos%limitsPerPage
		old := previous.pages[page][slot]

		next := parseClientLimit(item)
		if math.Float64bits(old.Expires) == math.Float64bits(next.Expires) &&
			math.Float64bits(old.Quota) == math.Float64bits(next.Quota) && old.Total == next.Total {
			continue
		}

		if pages == nil {
			pages = slices.Clone(previous.pages)
		}

		if pages[page] == previous.pages[page] {
			copyPage := *pages[page]
			pages[page] = &copyPage
		}

		pages[page][slot] = next
	}

	if pages != nil {
		previous.pages = pages
	}

	return previous
}

func buildLimits(raw, edits data.Object) ClientLimits {
	count := len(raw)
	for key := range edits {
		if _, ok := raw[key]; !ok {
			count++
		}
	}

	pages := (count + limitsPerPage - 1) / limitsPerPage

	result := ClientLimits{byKey: make(map[string]int, count), pages: make([]*limitPage, pages)}
	for i := range result.pages {
		result.pages[i] = new(limitPage)
	}

	for key, item := range raw {
		pos := len(result.byKey)
		result.byKey[key] = pos
		result.pages[pos/limitsPerPage][pos%limitsPerPage] = parseClientLimit(item)
	}

	for key, item := range edits {
		pos, ok := result.byKey[key]
		if !ok {
			pos = len(result.byKey)
			result.byKey[key] = pos
		}

		result.pages[pos/limitsPerPage][pos%limitsPerPage] = parseClientLimit(item)
	}

	return result
}

func (s *storedState) limit(key string) any {
	if rule, ok := s.edits[key]; ok {
		return rule
	}

	return data.Map(s.object[KeyLimits])[key]
}

func (next *storedState) canReuseLimits(previous *storedState) bool {
	return next.limits != nil && previous.limits != nil && next.limits != previous.limits && previous.limits.used.Load()
}

func (next *storedState) reuseLimits(previous *storedState) {
	next.limits.value = previous.limits.value.refresh(data.Map(next.object[KeyLimits]))
}

// Snapshot returns a copy of the proposed settings.
func (r ReloadCandidate) Snapshot() data.Object { return r.after.Snapshot() }

// PreviousSnapshot returns a copy of the settings before the proposed reload.
func (r ReloadCandidate) PreviousSnapshot() data.Object { return r.before.Snapshot() }

// Revision returns the current immutable revision.
func (s *Store) Revision() Revision { return Revision{s.state.Load()} }

// Snapshot returns a detached copy of the current settings.
func (s *Store) Snapshot() data.Object { return s.Revision().Snapshot() }

// BackupSnapshot fills required fields on a detached copy, even before the
// first edit of a sparse SQLite document.
func (s *Store) BackupSnapshot() data.Object { return defaults(s.Snapshot()) }

// Reload publishes the primary configuration only after validation succeeds.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	next, err := s.read()
	if err != nil {
		return err
	}

	s.publish(next)

	return nil
}

// PrepareReload reads the candidate without blocking application writers.
func (s *Store) PrepareReload() (ReloadCandidate, error) {
	before := s.Revision()

	next, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		return ReloadCandidate{before: before, after: before}, nil
	}

	if err != nil {
		return ReloadCandidate{}, err
	}

	return ReloadCandidate{before: before, after: Revision{next}}, nil
}

// ApplyReload serializes network publication with edits to the saved state.
func (s *Store) ApplyReload(next ReloadCandidate, apply func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if next.before != s.Revision() {
		return errors.New("state changed while preparing the reload")
	}

	if err := apply(); err != nil {
		return err
	}

	s.publish(next.after.state)

	return nil
}

// Update applies a change to the saved settings.
func (s *Store) Update(change func(data.Object) error) error {
	return s.update(change, false)
}

// UpdateSettings restricts the edit to the settings object. Split SQLite
// revisions can keep their immutable limit rows and pending edits untouched.
func (s *Store) UpdateSettings(change func(data.Object) error) error {
	return s.update(func(root data.Object) error {
		settings := data.Map(root[KeySettings])
		if settings == nil {
			settings = data.Object{}
			root[KeySettings] = settings
		}

		return change(settings)
	}, true)
}

func (s *Store) update(change func(data.Object) error, settingsOnly bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	previous := s.state.Load()

	var current data.Object

	if settingsOnly && previous.edits != nil {
		root := maps.Clone(previous.object)
		delete(root, KeyLimits)
		current = cloneObject(root)
	} else {
		current = s.Snapshot()
	}

	if err := change(current); err != nil {
		return err
	}

	defaults(current)

	if previous.edits != nil && (settingsOnly || previous.sameLimits(data.Map(current[KeyLimits]))) {
		return s.updateSettings(previous, current)
	}

	raw, err := s.marshal(current)
	if err != nil {
		return err
	}

	next, err := decodeState(raw)
	if err != nil {
		return err
	}

	if err := s.save(previous, next, nil, nil); err != nil {
		return err
	}

	s.state.Store(next)

	return nil
}

// UpdateClientLimit edits only one client's rule. The callback sees the same
// immutable revision that will be updated, so preconditions run under the lock.
func (s *Store) UpdateClientLimit(key string, change func(Revision, data.Object) error) error {
	if !utf8.ValidString(key) {
		return errors.New("invalid client key")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	previous := s.state.Load()
	old := data.Map(previous.limit(key))

	rule := cloneObject(old)
	if rule == nil {
		rule = data.Object{}
	}

	if err := change(Revision{previous}, rule); err != nil {
		return err
	}

	// Normalize numbers and detach any values retained by the callback.
	encoded, err := json.Marshal(rule)
	if err != nil {
		return err
	}

	edited, err := data.Decode(bytes.NewReader(encoded))
	if err != nil {
		return err
	}

	next, err := s.limitRevision(previous, key, edited)
	if err != nil {
		return err
	}

	if err := s.save(previous, next, &key, encoded); err != nil {
		return err
	}

	s.state.Store(next)

	return nil
}

// Replace saves next as the new settings revision.
func (s *Store) Replace(next data.Object) error {
	if next == nil {
		return errMissingState
	}

	return s.Update(func(current data.Object) error {
		clear(current)

		for k, v := range next {
			current[k] = cloneValue(v)
		}

		return nil
	})
}

// ReplaceSQLite stores next and runs extra in the same SQLite transaction.
func (s *Store) ReplaceSQLite(ctx context.Context, next data.Object, extra func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prepared, err := prepareState(cloneObject(next))
	if err != nil {
		return err
	}

	prepared.version, err = s.repo.Replace(ctx, s.state.Load().version, prepared.object, extra)
	if err != nil {
		return err
	}

	prepared.edits = data.Object{}
	prepared.raw = nil

	s.publish(prepared)

	return nil
}

// publish runs under the store writer lock. Never wait for a cold reader
// or retain a reference to the previous revision.
func (s *Store) publish(next *storedState) {
	previous := s.state.Load()
	if next.canReuseLimits(previous) {
		next.reuseLimits(previous)
	}

	s.state.Store(next)
}

// Only serialize the detached root. Reuse the immutable rule tree, edits and
// lazy index, never a value the callback may still hold.
func (s *Store) updateSettings(previous *storedState, current data.Object) error {
	root := maps.Clone(current)
	delete(root, KeyLimits)

	raw, err := json.Marshal(root)
	if err != nil {
		return err
	}

	next, err := decodeState(raw)
	if err != nil {
		return err
	}

	next.version, err = s.repo.SaveSettings(context.Background(), previous.version, next.object)
	if err != nil {
		return err
	}

	next.raw = nil
	next.object[KeyLimits] = previous.object[KeyLimits]
	next.edits = previous.edits
	next.limits = previous.limits
	s.state.Store(next)

	return nil
}

func (s *Store) marshal(current data.Object) ([]byte, error) {
	if s.repo != nil {
		// Match the compact bytes read back on SQLite reload.
		return json.Marshal(current)
	}

	return json.MarshalIndent(current, "", "  ")
}

func (s *Store) limitRevision(previous *storedState, key string, edited data.Object) (*storedState, error) {
	if previous.edits != nil {
		return previous.withLimit(key, edited), nil
	}

	// defaults writes only the root, settings and routing. Other subtrees
	// already have JSON types and can be shared by immutable revisions.
	current := maps.Clone(previous.object)
	current[KeySettings] = maps.Clone(data.Map(current[KeySettings]))
	current[KeyRouting] = maps.Clone(data.Map(current[KeyRouting]))
	current[KeyLimits] = maps.Clone(data.Map(current[KeyLimits]))
	defaults(current)
	data.Map(current[KeyLimits])[key] = edited

	if err := validateState(current); err != nil {
		return nil, err
	}

	raw, err := s.marshal(current)
	if err != nil {
		return nil, err
	}

	next := &storedState{object: current, raw: raw, routeKeys: previous.routeKeys, limits: &limitIndex{}}

	return next, nil
}

func (s *Store) save(previous, next *storedState, limitKey *string, encoded []byte) error {
	if next.canReuseLimits(previous) {
		if limitKey != nil {
			next.limits.value = previous.limits.value.with(*limitKey, parseClientLimit(next.limit(*limitKey)))
		} else {
			// Only the general update needs to scan all rules. Overlap that
			// scan with persistence, joining it even on a failed write.
			var pending sync.WaitGroup

			pending.Go(func() { next.reuseLimits(previous) })
			defer pending.Wait()
		}
	}

	if s.repo != nil {
		var err error
		if limitKey != nil && previous.edits != nil {
			next.version, err = s.repo.SaveLimit(context.Background(), previous.version, *limitKey, encoded)
		} else {
			next.version, err = s.repo.Replace(context.Background(), previous.version, next.object, nil)
			next.edits = data.Object{}
		}

		next.raw = nil

		return err
	}

	path := filepath.Join(s.dir, stateFile)
	if err := atomicfile.Write(path+".bak", previous.raw, 0o600); err != nil {
		return err
	}

	return atomicfile.Write(path, next.raw, 0o600)
}

func (s *Store) read() (*storedState, error) {
	if s.repo == nil {
		return readState(filepath.Join(s.dir, stateFile))
	}

	previous := s.state.Load()

	var prior int64
	if previous != nil {
		prior = previous.version
	}

	snapshot, err := s.repo.Load(context.Background(), prior)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, os.ErrNotExist
	}

	if err != nil {
		return nil, err
	}

	if previous != nil && snapshot.Version == prior {
		next := *previous
		return &next, nil
	}

	current, err := validatedState(snapshot.Object, nil)
	if err != nil {
		return nil, err
	}

	current.version = snapshot.Version
	if snapshot.Split && hasDefaults(snapshot.Object) {
		current.edits = data.Object{}
	}

	return current, nil
}

func readState(path string) (*storedState, error) {
	doc, err := datafile.Read(path)
	if err != nil {
		return nil, err
	}

	return prepareState(doc)
}

func prepareState(state data.Object) (*storedState, error) {
	if err := Validate(state); err != nil {
		return nil, err
	}

	raw, err := json.Marshal(defaults(state))
	if err != nil {
		return nil, err
	}

	return decodeState(raw)
}

// Decode before publishing so the stored object has JSON types and owns its data.
func decodeState(raw []byte) (*storedState, error) {
	object, err := data.DecodeObjectBytes(raw, 0)
	if err != nil {
		return nil, err
	}

	return validatedState(object, raw)
}

func validatedState(object data.Object, raw []byte) (*storedState, error) {
	if err := validateState(object); err != nil {
		return nil, err
	}

	clients := data.Map(object[KeyClients])

	current := &storedState{raw: raw, object: object, routeKeys: sync.OnceValue(func() []string { return clientRouteKeys(clients) })}
	if len(data.Map(object[KeyLimits])) != 0 {
		current.limits = &limitIndex{}
	}

	return current, nil
}

func cloneObject(object data.Object) data.Object {
	if object == nil {
		return nil
	}

	result := make(data.Object, len(object))
	for key, value := range object {
		result[key] = cloneValue(value)
	}

	return result
}

func cloneValue(value any) any {
	switch v := value.(type) {
	case data.Object:
		return cloneObject(v)
	case []data.Object:
		if v == nil {
			return v
		}

		result := make([]data.Object, len(v))
		for i, item := range v {
			result[i] = cloneObject(item)
		}

		return result
	case []any:
		if v == nil {
			return v
		}

		result := make([]any, len(v))
		for i, item := range v {
			result[i] = cloneValue(item)
		}

		return result
	default:
		return value
	}
}

// Imported sparse documents need one full write on the first edit.
func hasDefaults(state data.Object) bool {
	probe := maps.Clone(state)
	probe[KeySettings] = maps.Clone(data.Map(state[KeySettings]))
	probe[KeyRouting] = maps.Clone(data.Map(state[KeyRouting]))

	return !applyDefaults(probe)
}

func defaults(state data.Object) data.Object {
	applyDefaults(state)

	return state
}

func applyDefaults(state data.Object) bool {
	changed := false

	for _, key := range objectKeys() {
		if data.Map(state[key]) == nil {
			changed = true
			state[key] = data.Object{}
		}
	}

	for _, key := range arrayKeys() {
		if !hasArray(state[key]) {
			changed = true
			state[key] = []any{}
		}
	}

	routing, settings := data.Map(state[KeyRouting]), data.Map(state[KeySettings])
	if data.String(routing["default"]) == "" {
		changed = true
		routing["default"] = policy.OutboundDirect
	}

	if !hasArray(routing["rules"]) {
		changed = true
		routing["rules"] = []any{}
	}

	if settings["list_update_hours"] == nil {
		changed = true
		settings["list_update_hours"] = json.Number(strconv.Itoa(DefaultListUpdateHours))
	}

	if settings["exit_history_enabled"] == nil {
		changed = true
		settings["exit_history_enabled"] = true
	}

	if settings["exit_history_raw_hours"] == nil {
		changed = true
		settings["exit_history_raw_hours"] = json.Number(strconv.Itoa(defaultExitHistoryHours))
	}

	if state["version"] == nil {
		changed = true
		state["version"] = json.Number("1")
	}

	return changed
}

func hasArray(value any) bool {
	switch items := value.(type) {
	case []any:
		return items != nil
	case []data.Object:
		return items != nil
	default:
		return false
	}
}
