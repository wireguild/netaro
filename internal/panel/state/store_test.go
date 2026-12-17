package state_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/store"
)

func TestStoreSnapshotsAreIsolated(t *testing.T) {
	store := openStore(t, t.TempDir())
	row := data.Object{"name": "first", "empty": []string{}, "number": json.Number("9007199254740993"), "null": nil}
	if err := store.Update(func(st data.Object) error {
		st["extra"] = []data.Object{row}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	row["name"] = "changed after commit"
	previous := data.Rows(store.Snapshot()["extra"])[0]
	if previous["name"] != "first" || previous["number"] != json.Number("9007199254740993") || previous["null"] != nil || data.Array(previous["empty"]) == nil {
		t.Fatalf("snapshot did not preserve the committed JSON values: %#v", previous)
	}
	previous["name"] = "changed in snapshot"
	if got := data.Rows(store.Snapshot()["extra"])[0]["name"]; got != "first" {
		t.Errorf("mutation leaked into the store: %q", got)
	}
	revision := store.Revision()
	data.Rows(revision.Field("extra"))[0]["name"] = "changed in field"
	if got := data.Rows(revision.Field("extra"))[0]["name"]; got != "first" {
		t.Errorf("field mutation leaked into the revision: %q", got)
	}
	if got := revision.Field("extra", "name"); got != nil {
		t.Errorf("field through an array = %v, want nil", got)
	}
}

func TestStoreReloadPublishesOnlyValidState(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	setRevision(t, store, "before")
	path := filepath.Join(dir, "state.json")
	valid := []byte(`{"settings":{"revision":"after"}}`)
	if err := atomicfile.Write(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	got := store.Snapshot()
	if revision(store) != "after" || data.Map(got["routing"])["default"] != "direct" {
		t.Fatalf("reload did not publish the new state with defaults: %v", got)
	}
	if !bytes.Equal(readStateBytes(t, path), valid) {
		t.Error("reload rewrote the state file")
	}
	if err := atomicfile.Write(path, []byte(`{"settings":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err == nil {
		t.Fatal("reload accepted invalid JSON")
	}
	if got := revision(store); got != "after" {
		t.Errorf("revision after failed reload = %q, want after", got)
	}
	setRevision(t, store, "updated")
	backup, err := datafile.Read(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if got := data.Map(backup["settings"])["revision"]; got != "after" {
		t.Errorf("backup revision = %q, want after", got)
	}
}

func TestStoreReplacePreservesCallerStateAndNulls(t *testing.T) {
	store := openStore(t, t.TempDir())
	settings := data.Object{}
	rules := data.Object{"rules": []data.Object{{"outbound": "direct", "dns": []string{"tls://example.test"}}}}
	state := data.Object{
		"settings": settings, "routing": rules, "extra": []data.Object{nil}, "empty": []any(nil),
		"lists": []data.Object{{"id": "test"}},
	}
	if err := store.Replace(state); err != nil {
		t.Fatal(err)
	}
	if len(settings) != 0 || rules["default"] != nil {
		t.Errorf("Replace modified caller maps: settings=%v routing=%v", settings, rules)
	}
	got := store.Snapshot()
	if rows := data.Array(got["extra"]); len(rows) != 1 || rows[0] != nil || got["empty"] != nil {
		t.Errorf("Replace changed JSON nulls: extra=%#v empty=%#v", got["extra"], got["empty"])
	}
	storedRules := data.Rows(data.Map(got["routing"])["rules"])
	if len(storedRules) != 1 || len(data.Strings(storedRules[0]["dns"])) != 1 || data.Find(got["lists"], "test") == nil {
		t.Errorf("Replace lost Go object arrays: rules=%v lists=%v", storedRules, got["lists"])
	}
}

func TestStoreReplaceSQLitePreservesCallerState(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	settings, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("extra transaction write failed")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "with failed transaction", err: failure},
		{name: "with committed transaction"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := settings.Revision()
			input := data.Object{"settings": data.Object{"review": true}, "routing": data.Object{"strict": true}, "extra": nil}
			if err := settings.ReplaceSQLite(ctx, input, func(*sql.Tx) error { return tc.err }); !errors.Is(err, tc.err) {
				t.Fatalf("replace = %v, want %v", err, tc.err)
			}
			if len(input) != 3 || len(data.Map(input["settings"])) != 1 || len(data.Map(input["routing"])) != 1 {
				t.Errorf("ReplaceSQLite changed the caller's object: %v", input)
			}
			if tc.err != nil {
				if settings.Revision() != before {
					t.Error("an unsuccessful transaction published new state")
				}
				return
			}
			got := settings.Snapshot()
			if value, present := got["extra"]; !present || value != nil || data.Map(got["routing"])["default"] != "direct" {
				t.Errorf("the committed state must keep nulls and receive defaults: %v", got)
			}
		})
	}
}

func TestReplaceDistinguishesMissingAndEmptyState(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	setRevision(t, s, "before")
	before := s.Revision()
	if err := s.Replace(nil); err == nil {
		t.Error("accepted a missing document")
	}
	if s.Revision() != before || revision(openStore(t, dir)) != "before" {
		t.Fatal("missing document replaced the previous settings")
	}
	if err := s.Replace(data.Object{}); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, dir)
	if revision(reopened) != "" || reopened.Revision().Field("routing", "default") != "direct" {
		t.Fatal("empty object did not replace settings with defaults")
	}
}

func TestReplaceSQLiteRejectsMissingState(t *testing.T) {
	db := sqliteWithLimitCount(t, 1)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	if err := s.ReplaceSQLite(t.Context(), nil, func(*sql.Tx) error {
		t.Error("ran additional writes for missing state")
		return nil
	}); err == nil {
		t.Fatal("accepted a missing state document")
	}
	reopened, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	if s.Revision() != before || !reflect.DeepEqual(reopened.Snapshot(), before.Snapshot()) {
		t.Fatal("missing document replaced the previous settings")
	}
}

func TestStoreReadDuringUpdateSeesPreviousCommit(t *testing.T) {
	store := openStore(t, t.TempDir())
	setRevision(t, store, "before")
	entered := make(chan struct{})
	commit := make(chan struct{})
	release := sync.OnceFunc(func() { close(commit) })
	defer release()
	updated := make(chan error, 1)
	go func() {
		updated <- store.Update(func(st data.Object) error {
			data.Map(st["settings"])["revision"] = "after"
			close(entered)
			<-commit
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-updated:
		t.Fatalf("update returned before invoking the callback: %v", err)
	case <-time.After(time.Second):
		t.Fatal("update did not enter the callback")
	}
	observed := make(chan string, 1)
	go func() { observed <- revision(store) }()
	read := false
	select {
	case got := <-observed:
		read = true
		if got != "before" {
			t.Errorf("read before commit = %q, want before", got)
		}
	case <-time.After(time.Second):
		t.Error("snapshot blocked until the writer completed")
	}
	release()
	select {
	case err := <-updated:
		if err != nil {
			t.Fatalf("commit after releasing the callback: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("update did not complete after releasing the callback")
	}
	if !read {
		select {
		case <-observed:
		case <-time.After(time.Second):
			t.Fatal("snapshot still blocked after the update completed")
		}
	}
	if got := revision(store); got != "after" {
		t.Errorf("read after commit = %q, want after", got)
	}
}

func TestStoreUpdateKeepsCommittedStateOnFailure(t *testing.T) {
	t.Run("rejected_edit", func(t *testing.T) {
		dir := t.TempDir()
		store := openStore(t, dir)
		setRevision(t, store, "committed")
		file := filepath.Join(dir, "state.json")
		before := readStateBytes(t, file)
		reject := errors.New("reject edit")
		err := store.Update(func(st data.Object) error {
			data.Map(st["settings"])["revision"] = "discarded"
			return reject
		})
		if !errors.Is(err, reject) {
			t.Fatalf("update error = %v, want %v", err, reject)
		}
		if got := revision(store); got != "committed" {
			t.Errorf("in-memory revision = %q, want committed", got)
		}
		if got := readStateBytes(t, file); !bytes.Equal(got, before) {
			t.Error("rejected edit modified the persisted state")
		}
	})
	t.Run("destination_cannot_be_replaced", func(t *testing.T) {
		dir := t.TempDir()
		store := openStore(t, dir)
		if err := os.Mkdir(filepath.Join(dir, "state.json"), 0o700); err != nil {
			t.Fatal(err)
		}
		err := store.Update(func(st data.Object) error {
			data.Map(st["settings"])["revision"] = "discarded"
			return nil
		})
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) || linkErr.Op != "rename" {
			t.Fatalf("commit error = %v, want failed rename", err)
		}
		if got := revision(store); got != "" {
			t.Errorf("in-memory revision after failed commit = %q, want empty", got)
		}
		if files, err := filepath.Glob(filepath.Join(dir, ".netaro-*")); err != nil || len(files) != 0 {
			t.Errorf("temporary files after failed commit = %v, err=%v, want none", files, err)
		}
	})
}

func TestStoreOpenRecoversPreviousCommit(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	setRevision(t, store, "first")
	setRevision(t, store, "second")
	if got := revision(openStore(t, dir)); got != "second" {
		t.Fatalf("reopened revision = %q, want second", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := revision(openStore(t, dir)); got != "first" {
		t.Errorf("recovered revision = %q, want first", got)
	}
}

func BenchmarkStoreSnapshot(b *testing.B) {
	for _, clients := range []int{20, 500} {
		b.Run(fmt.Sprintf("clients-%d", clients), func(b *testing.B) {
			store := benchmarkStore(b, clients)
			b.ReportAllocs()
			for b.Loop() {
				if got := len(data.Map(store.Snapshot()["clients"])); got != clients {
					b.Fatalf("snapshot clients=%d, want %d", got, clients)
				}
			}
		})
	}
}

func BenchmarkStoreSnapshotParallel(b *testing.B) {
	store := benchmarkStore(b, 500)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if len(data.Map(store.Snapshot()["clients"])) != 500 {
				b.Error("snapshot did not contain all clients")
			}
		}
	})
}

func BenchmarkStoreUpdate(b *testing.B) {
	store := benchmarkStore(b, 500)
	revision := 0
	b.ReportAllocs()
	for b.Loop() {
		revision++
		if err := store.Update(func(st data.Object) error {
			data.Map(st["settings"])["revision"] = revision
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestReloadRejectsWrongConfigurationTypesAndKeepsActiveRouting(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t, dir)
	if err := store.Update(func(state data.Object) error {
		state["routing"] = data.Object{"default": "block"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, rejected := range []string{
		`{"routing":[]}`,
		`{"routing":{"default":true}}`,
		`{"routing":{"default":[]}}`,
		`{"routing":{"default":"direct","rules":[{"outbound":"block","enabled":"false"}]}}`,
		`{"routing":{"default":"direct","rules":[{"outbound":"block","lists":"list-id"}]}}`,
		`{"clients":{"peer":[]}}`,
		`{"routing":{"default":"block","rules":[{"id":"deny","lists":["site"]}]}}`,
		`{"lists":[{"id":"../site"}]}`,
		`{"upstreams":[{"id":"exit/1"}]}`,
		`{"upstreams":[{"id":"exit","own_list":"../site"}]}`,
		`{"routing":{"rules":[{"id":"invalid/id","outbound":"block"}]}}`,
		`{"clients":{"peer":{"rules":[{"id":"invalid|id","outbound":"block"}]}}}`,
		`{"lists":[{"id":"ru"}]}`,
		`{"lists":[{"id":"l0123456789ab"}]}`,
		`{"upstreams":[{"id":"u0123456789ab"}]}`,
		`{"routing":{"rules":[{"id":"r_0123456789","outbound":"direct"}]}}`,
		`{"lists":[{"id":"l9m4e2mr0ui3e8a215n4g"}]}`,
		`{"upstreams":[{"id":"u9m4e2mr0ui3e8a215n4g"}]}`,
		`{"routing":{"rules":[{"id":"r_9m4e2mr0ui3e8a215n4g","outbound":"direct"}]}}`,
		`{"routing":{"rules":[{"outbound":"block"},{"id":"","outbound":"direct"}]}}`,
	} {
		if err := atomicfile.Write(filepath.Join(dir, "state.json"), []byte(rejected), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.Reload(); err == nil {
			t.Errorf("reload accepted %s", rejected)
		}
		if got := data.Map(store.Snapshot()["routing"])["default"]; got != "block" {
			t.Fatalf("rejected reload changed the route to %v", got)
		}
	}
	valid := []byte(`{"lists":[{"id":"9m4e2mr0ui3e8a215n4g","kind":"country","source":"ru"}],"routing":{"rules":[{"id":"9m4e2mr0ui3e8a215n50","outbound":"block","lists":["9m4e2mr0ui3e8a215n4g"]}]}}`)
	if err := atomicfile.Write(filepath.Join(dir, "state.json"), valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatalf("reload rejected valid routing IDs: %v", err)
	}
}

func BenchmarkSQLiteState(b *testing.B) {
	db, err := store.Open(filepath.Join(b.TempDir(), "state.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer cleanup.Close(db)
	s, err := state.OpenSQLite(db)
	if err != nil {
		b.Fatal(err)
	}
	if err = s.Replace(benchmarkStore(b, 500).Snapshot()); err != nil {
		b.Fatal(err)
	}
	b.Run("update", func(b *testing.B) {
		revision := 0
		for b.Loop() {
			revision++
			if err := s.Update(func(st data.Object) error { data.Map(st["settings"])["revision"] = revision; return nil }); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("open", func(b *testing.B) {
		for b.Loop() {
			if _, err := state.OpenSQLite(db); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("reload", func(b *testing.B) {
		for b.Loop() {
			if err := s.Reload(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestSQLiteReloadTracksExternalWrites(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	const key = "counter"
	if err := s.Update(func(st data.Object) error { st[key] = json.Number("9007199254740993"); return nil }); err != nil {
		t.Fatal(err)
	}
	pending, err := s.PrepareReload()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Reload(); err != nil {
		t.Fatal(err)
	}
	if err = s.ApplyReload(pending, func() error { return nil }); err == nil {
		t.Fatal("stale revision accepted")
	}
	if got := s.Snapshot()[key]; got != json.Number("9007199254740993") {
		t.Fatalf("counter = %v", got)
	}
	if err = store.Write(t.Context(), db, "panel/state", data.Object{key: 7}); err != nil {
		t.Fatal(err)
	}
	if err = s.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot()[key]; got != json.Number("7") {
		t.Fatalf("external change lost: %v", got)
	}
	before := s.Revision()
	for _, raw := range []string{"", "null", "{} {}", "{"} {
		if _, err = db.ExecContext(t.Context(), "UPDATE documents SET value=? WHERE name='panel/state'", []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if err = s.Reload(); err == nil || s.Revision() != before {
			t.Fatalf("invalid input %q changed state or returned no error", raw)
		}
	}
}

func TestClientLimitNumericForms(t *testing.T) {
	s := openStore(t, t.TempDir())
	values := []any{json.Number("0"), json.Number("-0"), json.Number("-42"), json.Number("1800000000"),
		json.Number("999999999999999"), json.Number("1000000000000000"), json.Number("9007199254740993"),
		json.Number("12.125"), json.Number("1e10"), "2048", "bad", nil}
	if err := s.Update(func(st data.Object) error {
		limits := data.Map(st["limits"])
		for i, value := range values {
			limits[strconv.Itoa(i)] = data.Object{"expires": value, "quota": value}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rev := s.Revision()
	index := rev.ClientLimits()
	for i, value := range values {
		key := strconv.Itoa(i)
		want := math.Float64bits(data.Number(value))
		for _, got := range []state.ClientLimit{rev.ClientLimit(key), index.Get(key)} {
			if math.Float64bits(got.Expires) != want || math.Float64bits(got.Quota) != want {
				t.Errorf("input %v: got %+v, want %v", value, got, data.Number(value))
			}
		}
	}
}

func TestClientLimitFollowsRevision(t *testing.T) {
	s := openStore(t, t.TempDir())
	before := s.Revision()
	if err := s.Update(func(st data.Object) error {
		st["limits"] = data.Object{"client": data.Object{"quota": 10 << 30, "expires": 1800000000, "period": "total"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	limited := s.Revision()
	if err := s.Update(func(st data.Object) error { delete(data.Map(st["limits"]), "client"); return nil }); err != nil {
		t.Fatal(err)
	}
	want := state.ClientLimit{Quota: 10 << 30, Expires: 1800000000, Total: true}
	if got := limited.ClientLimit("client"); got != want {
		t.Fatalf("limit = %+v, want %+v", got, want)
	}
	for _, rev := range []state.Revision{before, s.Revision()} {
		if got := rev.ClientLimits().Get("client"); got != (state.ClientLimit{}) || got != rev.ClientLimit("client") {
			t.Fatalf("unexpected limit %+v", got)
		}
	}
}

func TestConcurrentClientLimitsAfterSQLiteReload(t *testing.T) {
	db := sqliteWithLimits(t)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	after := s.Revision()
	if err := s.Update(func(st data.Object) error {
		delete(data.Map(st["limits"]), "client-0999")
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Trigger concurrent first scans on both snapshots after publishing an edit.
	start := make(chan struct{})
	var readers sync.WaitGroup
	for _, rev := range []state.Revision{before, after, s.Revision()} {
		for range 4 {
			readers.Go(func() {
				<-start
				limits := rev.ClientLimits()
				for _, key := range []string{"client-0000", "client-0999", "missing"} {
					if got, want := limits.Get(key), rev.ClientLimit(key); got != want {
						t.Errorf("%s: indexed %+v, direct %+v", key, got, want)
					}
				}
			})
		}
	}
	close(start)
	readers.Wait()
	if before.ClientLimits().Get("client-0999").Quota != 10<<30 || s.Revision().ClientLimits().Get("client-0999").Quota != 0 {
		t.Fatal("limit leaked across revisions")
	}
}

func BenchmarkSQLiteOpenWithLimits(b *testing.B) { benchmarkSQLiteOpen(b, 1000) }

func BenchmarkSQLiteOpenWithLimits10K(b *testing.B) { benchmarkSQLiteOpen(b, 10000) }

func BenchmarkSQLiteStateWithLimits(b *testing.B) {
	db := sqliteWithLimits(b)
	b.ReportAllocs()
	for b.Loop() {
		current, err := state.OpenSQLite(db)
		if err != nil {
			b.Fatal(err)
		}
		if current.Revision().ClientLimit("client-0999").Quota != 10<<30 {
			b.Fatal("missing quota")
		}
	}
}

func TestWarmClientLimitsAcrossRevisions(t *testing.T) {
	db := sqliteWithLimits(t)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	const first = "client-0000"
	const last = "client-0999"
	original := s.Revision().ClientLimits()
	if err := s.Update(func(st data.Object) error {
		data.Map(st["settings"])["revision"] = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unchanged := s.Revision().ClientLimits()
	if err := s.Update(func(st data.Object) error {
		data.Map(st["limits"])[first] = data.Object{"expires": json.Number("-0"), "quota": 42, "period": "total"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	edited := s.Revision().ClientLimits()
	if got := edited.Get(first); !math.Signbit(got.Expires) || got.Quota != 42 || !got.Total {
		t.Fatalf("edited limit: %+v", got)
	}
	if err := s.Update(func(st data.Object) error {
		limits := data.Map(st["limits"])
		delete(limits, last)
		limits["replacement"] = data.Object{"quota": 25}
		data.Map(limits[first])["expires"] = 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	swapped := s.Revision().ClientLimits()
	if swapped.Get(last) != (state.ClientLimit{}) || swapped.Get("replacement").Quota != 25 || math.Signbit(swapped.Get(first).Expires) {
		t.Fatal("incorrect limits after key replacement")
	}
	if err := store.Write(t.Context(), db, "panel/state", data.Object{"limits": data.Object{"replacement": data.Object{"quota": 50}}}); err != nil {
		t.Fatal(err)
	}
	candidate, err := s.PrepareReload()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyReload(candidate, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	reloaded := s.Revision().ClientLimits()
	if reloaded.Get(first) != (state.ClientLimit{}) || reloaded.Get("replacement").Quota != 50 {
		t.Fatal("incorrect limits after external reload")
	}
	if err := s.ReplaceSQLite(t.Context(), data.Object{}, func(*sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if s.Revision().ClientLimits().Get("replacement") != (state.ClientLimit{}) {
		t.Fatal("removed limits still visible")
	}
	for _, old := range []state.ClientLimits{original, unchanged} {
		if old.Get(first).Quota != 10<<30 || old.Get(last).Quota != 10<<30 {
			t.Fatal("earlier revision mutated")
		}
	}
	if edited.Get(last).Quota != 10<<30 || swapped.Get("replacement").Quota != 25 || reloaded.Get("replacement").Quota != 50 {
		t.Fatal("published index mutated")
	}
}

func TestWarmClientLimitsFailedSQLiteWrite(t *testing.T) {
	db := sqliteWithLimits(t)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	before.ClientLimits()
	if _, err := db.ExecContext(t.Context(), "DROP TABLE documents"); err != nil {
		t.Fatal(err)
	}
	const key = "client-0000"
	if err := s.Update(func(st data.Object) error {
		data.Map(data.Map(st["limits"])[key])["quota"] = 12
		return nil
	}); err == nil {
		t.Fatal("expected write failure")
	}
	if s.Revision() != before || before.ClientLimits().Get(key).Quota != 10<<30 {
		t.Fatal("failed write changed the published index")
	}
}

func TestUpdateClientLimitSnapshotAndPersistence(t *testing.T) {
	db := sqliteWithLimits(t)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	original := before.ClientLimits()
	const key = "client-0000"
	var retained data.Object
	if err := s.UpdateClientLimit(key, func(rev state.Revision, rule data.Object) error {
		if rev != before {
			t.Fatal("unexpected base revision")
		}
		retained = rule
		rule["quota"] = 123
		rule["period"] = "total"
		rule["extra"] = data.Object{"count": 7}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	retained["quota"] = 555
	data.Map(retained["extra"])["count"] = 9
	edited := s.Revision()
	want := state.ClientLimit{Quota: 123, Expires: 1800000000, Total: true}
	if got := edited.ClientLimits().Get(key); got != want || got != edited.ClientLimit(key) {
		t.Fatalf("edited limit %+v", got)
	}
	if edited.Field("limits", key, "extra", "count") != json.Number("7") {
		t.Fatal("edited rule aliased callback values")
	}
	if err := s.UpdateClientLimit("new", func(_ state.Revision, rule data.Object) error { rule["expires"] = 12345; return nil }); err != nil {
		t.Fatal(err)
	}
	latest := s.Revision()
	if latest.ClientLimits().Get("new").Expires != 12345 || edited.ClientLimits().Get("new") != (state.ClientLimit{}) {
		t.Fatal("insert affected wrong revision")
	}
	if before.ClientLimit(key).Quota != 10<<30 || original.Get(key).Quota != 10<<30 || latest.ClientLimits().Get("client-0999") != original.Get("client-0999") {
		t.Fatal("unrelated limit or old revision mutated")
	}
	reopened, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reopened.Snapshot(), latest.Snapshot()) {
		t.Fatal("reopened snapshot differs from committed revision")
	}
}

func TestUpdateClientLimitRollsBack(t *testing.T) {
	db := sqliteWithLimits(t)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	before.ClientLimits()
	const key = "client-0000"
	reject := errors.New("reject")
	if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error { delete(rule, "quota"); return reject }); !errors.Is(err, reject) {
		t.Fatal(err)
	}
	if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error { rule["quota"] = math.NaN(); return nil }); err == nil {
		t.Fatal("invalid number accepted")
	}
	if _, err := db.ExecContext(t.Context(), "DROP TABLE documents"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error { rule["quota"] = 999; return nil }); err == nil {
		t.Fatal("expected write error")
	}
	if before != s.Revision() || before.ClientLimit(key).Quota != 10<<30 || before.ClientLimits().Get(key).Quota != 10<<30 {
		t.Fatal("failed edit changed revision")
	}
}

func TestUpdateClientLimitSparseSQLite(t *testing.T) {
	db := sqliteWithLimits(t)
	doc := data.Object{"settings": data.Object{}, "routing": data.Object{}}
	if err := store.Write(t.Context(), db, "panel/state", doc); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	if err := s.UpdateClientLimit("peer", func(_ state.Revision, rule data.Object) error {
		rule["quota"] = 42
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before.Snapshot(), doc) {
		t.Fatal("defaults mutated the sparse revision")
	}
	reopened, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reopened.Snapshot(), s.Snapshot()) || s.Revision().ClientLimits().Get("peer").Quota != 42 {
		t.Fatal("first limit or default fields changed on reload")
	}
}

func BenchmarkSQLiteLimitEdit(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			s, err := state.OpenSQLite(sqliteWithLimitCount(b, count))
			if err != nil {
				b.Fatal(err)
			}
			s.Revision().ClientLimits()
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				key := fmt.Sprintf("client-%04d", (i*7919)%count)
				i++
				if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
					rule["quota"] = i
					return nil
				}); err != nil {
					b.Fatal(err)
				}
				if s.Revision().ClientLimits().Get(key).Quota != float64(i) {
					b.Fatal("wrong quota")
				}
			}
		})
	}
}

func TestClientLimitEditsAcrossCompactionAndReload(t *testing.T) {
	db := sqliteWithLimitCount(t, 260)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	first := s.Revision()
	for i := range 140 {
		key := fmt.Sprintf("client-%04d", i)
		if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
			rule["quota"] = i
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Start cold, then keep the index warm through several compactions.
		if i >= 10 && s.Revision().ClientLimits().Get(key).Quota != float64(i) {
			t.Fatalf("stale quota at %d", i)
		}
	}
	rev := s.Revision()
	if first.ClientLimits().Get("client-0139").Quota != 10<<30 {
		t.Fatal("original revision changed")
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	want := reopened.Snapshot()
	if !reflect.DeepEqual(rev.Field(), want) || !reflect.DeepEqual(s.Snapshot(), want) || !reflect.DeepEqual(rev.Field("limits"), want["limits"]) {
		t.Fatal("snapshot differs from stored document")
	}
	for i := range 140 {
		key := fmt.Sprintf("client-%04d", i)
		if rev.ClientLimits().Get(key).Quota != float64(i) || rev.Field("limits", key, "quota") != json.Number(strconv.Itoa(i)) {
			t.Fatalf("missing edit at %d", i)
		}
	}
	if err := s.Update(func(st data.Object) error {
		delete(data.Map(st["limits"]), "client-0001")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	delete(data.Map(want["limits"]), "client-0001")
	if !reflect.DeepEqual(s.Snapshot(), want) || s.Revision().ClientLimits().Get("client-0001") != (state.ClientLimit{}) {
		t.Fatal("generic edit lost pending changes or retained removed client")
	}
}

func TestClientLimitEditAmbiguousAndEscapedKeys(t *testing.T) {
	db := sqliteWithLimitCount(t, 0)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	const key = "a\"\\\n<&☃"
	if err := s.Update(func(st data.Object) error {
		st["other"] = data.Object{key: data.Object{"quota": 1}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, quota := range []int{1, 1234567, 2, 42} {
		if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
			rule["quota"] = quota
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		raw, err := store.ReadRaw(t.Context(), db, "panel/state")
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(s.Snapshot())
		if err != nil || !bytes.Equal(raw, want) || s.Revision().Field("other", key, "quota") != json.Number("1") {
			t.Fatalf("incorrect encoded document after quota %d", quota)
		}
	}
	before := s.Revision()
	before.ClientLimits()
	if _, err := db.ExecContext(t.Context(), "DROP TABLE documents"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error { rule["quota"] = 999; return nil }); err == nil || s.Revision() != before || before.ClientLimits().Get(key).Quota != 42 {
		t.Fatal("failed incremental write changed snapshot")
	}
}

func TestConcurrentClientLimitEdits(t *testing.T) {
	db := sqliteWithLimitCount(t, 3)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	const key = "client-0001"
	increment := func(_ state.Revision, rule data.Object) error {
		rule["quota"] = data.Number(rule["quota"]) + 1
		return nil
	}
	var readers sync.WaitGroup
	start := make(chan struct{})
	for i := 1; i <= 16; i++ {
		if err := s.UpdateClientLimit(key, increment); err != nil {
			t.Fatal(err)
		}
		rev := s.Revision()
		for range 4 {
			readers.Go(func() {
				<-start
				want := float64(10<<30 + i)
				if rev.ClientLimits().Get(key).Quota != want || rev.ClientLimit(key).Quota != want {
					t.Errorf("stale quota for edit %d", i)
				}
			})
		}
	}
	close(start)
	for range 16 {
		if err := s.UpdateClientLimit(key, increment); err != nil {
			t.Error(err)
		}
	}
	readers.Wait()
	if s.Revision().ClientLimits().Get(key).Quota != 10<<30+32 {
		t.Fatal("lost edits")
	}
}

// BenchmarkSQLiteFirstLimitEdit includes a fresh open on every iteration.
// Report the first write separately, without warming the catalog index.
func BenchmarkSQLiteFirstLimitEdit(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			db := sqliteWithLimitCount(b, count)
			var elapsed time.Duration
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				s, err := state.OpenSQLite(db)
				if err != nil {
					b.Fatal(err)
				}
				i++
				begin := time.Now()
				err = s.UpdateClientLimit("client-0000", func(_ state.Revision, rule data.Object) error {
					rule["quota"] = i
					return nil
				})
				elapsed += time.Since(begin)
				if err != nil {
					b.Fatal(err)
				}
				if s.Revision().ClientLimit("client-0000").Quota != float64(i) {
					b.Fatal("incorrect first edit")
				}
			}
			b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "ns/write")
		})
	}
}

func TestConcurrentClientLimitInsertSQLite(t *testing.T) {
	db := sqliteWithLimitCount(t, 127)
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	base := s.Revision()
	base.ClientLimits()
	var readers sync.WaitGroup
	defer readers.Wait()
	for i := range 32 {
		key := strconv.Itoa(i)
		if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
			rule["quota"] = i + 1
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		rev := s.Revision()
		rev.ClientLimits()
		readers.Go(func() {
			index := rev.ClientLimits()
			for j := range 32 {
				want := float64(0)
				if j <= i {
					want = float64(j + 1)
				}
				if index.Get(strconv.Itoa(j)).Quota != want {
					t.Errorf("revision %d key %d", i, j)
				}
			}
		})
	}
	current := s.Revision()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 32 {
		key := strconv.Itoa(i)
		if base.ClientLimits().Get(key) != (state.ClientLimit{}) || current.ClientLimits().Get(key) != reopened.Revision().ClientLimit(key) || s.Revision().ClientLimits().Get(key).Quota != float64(i+1) {
			t.Fatalf("inconsistent key %s after reload", key)
		}
	}
	before := s.Revision()
	if _, err := db.ExecContext(t.Context(), "DROP TABLE documents"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateClientLimit("failed", func(_ state.Revision, rule data.Object) error { rule["quota"] = 1; return nil }); err == nil || s.Revision() != before || before.ClientLimits().Get("failed") != (state.ClientLimit{}) {
		t.Fatal("failed insert changed the published index")
	}
}

func TestSplitSparseDefaultsOnFirstEdit(t *testing.T) {
	db := sqliteWithLimitCount(t, 0)
	repo := store.PanelRepository{DB: db}
	original, err := repo.Load(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Replace(t.Context(), original.Version, data.Object{"limits": data.Object{}}, nil); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	if err := s.UpdateClientLimit("a", func(_ state.Revision, rule data.Object) error {
		rule["quota"] = 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after, err := repo.Load(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if before.Field("version") != nil || after.Object["version"] == nil || !reflect.DeepEqual(after.Object, s.Snapshot()) {
		t.Fatal("defaults were not persisted atomically with the first edit")
	}
}

// BenchmarkSQLiteSettingsWithLimits measures an unrelated settings update
// while the catalog is warm and a full set of client rules is persisted.
func BenchmarkSQLiteSettingsWithLimits(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			db := sqliteWithLimitCount(b, count)
			s, err := state.OpenSQLite(db)
			if err != nil {
				b.Fatal(err)
			}
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				i++
				if err := s.UpdateSettings(func(settings data.Object) error {
					settings["list_update_hours"] = 12 + i%2
					return nil
				}); err != nil {
					b.Fatal(err)
				}
				if s.Revision().ClientLimits().Get("client-0000").Quota != 10<<30 {
					b.Fatal("lost client quota")
				}
			}
		})
	}
}

func TestSQLiteSettingsKeepRules(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprintf("scoped-%t", scoped), func(t *testing.T) {
			checkSQLiteSettingsKeepRules(t, scoped)
		})
	}
}

func checkSQLiteSettingsKeepRules(t *testing.T, scoped bool) {
	db := sqliteWithLimitCount(t, 2)
	open := func() *state.Store {
		t.Helper()
		s, err := state.OpenSQLite(db)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	for _, key := range []string{"client-0000", "new"} {
		if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
			rule["quota"] = 42
			rule["extra"] = []any{nil, data.Object{"n": json.Number("9007199254740993")}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	stale := open()
	before := s.Revision()
	old := before.Snapshot()
	before.ClientLimits()
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `
CREATE TRIGGER no_delete BEFORE DELETE ON client_limits BEGIN SELECT RAISE(ABORT,'delete'); END;
CREATE TRIGGER no_insert BEFORE INSERT ON client_limits BEGIN SELECT RAISE(ABORT,'insert'); END;
CREATE TRIGGER no_edit BEFORE UPDATE ON client_limits BEGIN SELECT RAISE(ABORT,'edit'); END;`); err != nil {
		t.Fatal(err)
	}
	var retained data.Object
	update := func(target *state.Store) error {
		if scoped {
			return target.UpdateSettings(func(settings data.Object) error {
				retained = settings
				settings["list_update_hours"] = 22
				return nil
			})
		}
		return target.Update(func(obj data.Object) error {
			retained = obj
			data.Map(obj["settings"])["list_update_hours"] = 22
			return nil
		})
	}
	if err := update(s); err != nil {
		t.Fatal(err)
	}
	if !scoped {
		data.Map(retained["limits"])["new"] = nil
		retained = data.Map(retained["settings"])
	}
	retained["list_update_hours"] = 1
	want := before.Snapshot()
	data.Map(want["settings"])["list_update_hours"] = json.Number("22")
	if !reflect.DeepEqual(old, before.Snapshot()) || !reflect.DeepEqual(s.Snapshot(), want) ||
		!reflect.DeepEqual(open().Snapshot(), want) || s.Revision().ClientLimits().Get("new").Quota != 42 {
		t.Fatal("snapshot or persisted rules changed")
	}
	if err := update(stale); !errors.Is(err, store.ErrStateChanged) {
		t.Fatalf("stale update: %v", err)
	}
	if err := stale.Reload(); err != nil || !reflect.DeepEqual(stale.Snapshot(), want) {
		t.Fatalf("reload: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_root BEFORE UPDATE ON documents BEGIN SELECT RAISE(ABORT,'root'); END;`); err != nil {
		t.Fatal(err)
	}
	rev := s.Revision()
	if err := update(s); err == nil || rev != s.Revision() || !reflect.DeepEqual(open().Snapshot(), want) {
		t.Fatal("failed write published or left an invalid split marker")
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_root; DROP TRIGGER no_insert; DROP TRIGGER no_delete; DROP TRIGGER no_edit;`); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(obj data.Object) error {
		extra, ok := data.Map(data.Map(obj["limits"])["new"])["extra"].([]any)
		if !ok || len(extra) != 2 {
			t.Fatal("missing nested values")
		}
		data.Map(extra[1])["n"] = json.Number("9007199254740994")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := open().Snapshot(); !reflect.DeepEqual(got, s.Snapshot()) || reflect.DeepEqual(got, want) {
		t.Fatal("nested rule change lost")
	}
}

func TestStorePreservesEncryptedRuleDNS(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	settings, err := state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1", "tls://example.test", "https://example.test/dns-query"}
	if err := settings.Update(func(state data.Object) error {
		data.Map(state["routing"])["rules"] = []data.Object{{"outbound": "direct", "dns": slices.Clone(want)}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	settings, err = state.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	rules := data.Rows(data.Map(settings.Snapshot()["routing"])["rules"])
	if len(rules) != 1 || !slices.Equal(data.Strings(rules[0]["dns"]), want) {
		t.Fatalf("reopened rule DNS = %v", rules)
	}
}

func TestStoreRejectsMalformedRuleDNS(t *testing.T) {
	for _, tc := range []struct {
		name string
		dns  []any
	}{
		{"mixed_types", []any{"tls://example.test", 7}},
		{"only_number", []any{7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings, err := state.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			revision, before := settings.Revision(), settings.Snapshot()
			err = settings.Update(func(obj data.Object) error {
				data.Map(obj["routing"])["rules"] = []data.Object{{"outbound": "direct", "dns": tc.dns}}
				return nil
			})
			if err == nil {
				t.Errorf("Update accepted malformed DNS %#v", tc.dns)
			}
			if settings.Revision() != revision {
				t.Error("rejected update changed the revision")
			}
			if !reflect.DeepEqual(before, settings.Snapshot()) {
				t.Error("rejected update changed the settings")
			}
		})
	}
}

func TestClientRoutesAndSharesFollowRevision(t *testing.T) {
	s := openStore(t, t.TempDir())
	if err := s.Update(func(st data.Object) error {
		st["clients"] = data.Object{
			"a": data.Object{"outbound": "inherit", "note": "local only"},
			"b": data.Object{"outbound": "direct"},
			"c": data.Object{"rules": []any{data.Object{"id": "test", "outbound": "block"}}},
		}
		st["shares"] = data.Object{"old": data.Object{"pk": "a"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	routes := before.ClientRoutes()
	if len(routes) != 2 || routes["a"] != nil || data.Map(routes["b"])["outbound"] != "direct" {
		t.Fatalf("unexpected routes: %v", routes)
	}
	rules := data.Rows(data.Map(routes["c"])["rules"])
	if len(rules) != 1 {
		t.Fatal("omitted rule without an explicit default")
	}
	rules[0]["outbound"] = "direct"
	if err := s.Update(func(st data.Object) error {
		delete(data.Map(st["clients"]), "c")
		st["shares"] = data.Object{"new": data.Object{"pk": "a"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := data.Rows(before.Field("clients", "c", "rules"))[0]["outbound"]; got != "block" {
		t.Fatal("route mutation leaked into the revision")
	}
	if got := data.Rows(data.Map(before.ClientRoutes()["c"])["rules"]); len(got) != 1 || got[0]["outbound"] != "block" || s.Revision().ClientRoutes()["c"] != nil {
		t.Fatal("route selection or data leaked across reads")
	}
	if before.ClientShareToken("a") != "old" || s.Revision().ClientShareToken("a") != "new" || before.ClientShareToken("b") != "" {
		t.Fatal("share lookup crossed revisions or clients")
	}
}

func openStore(t *testing.T, dir string) *state.Store {
	t.Helper()
	store, err := state.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	return store
}

func setRevision(t *testing.T, store *state.Store, name string) {
	t.Helper()
	if err := store.Update(func(st data.Object) error {
		data.Map(st["settings"])["revision"] = name
		return nil
	}); err != nil {
		t.Fatalf("commit revision %q: %v", name, err)
	}
}

func revision(store *state.Store) string {
	return data.String(data.Map(store.Snapshot()["settings"])["revision"])
}

func readStateBytes(t *testing.T, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	return b
}

func benchmarkStore(b *testing.B, count int) *state.Store {
	b.Helper()
	store, err := state.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	clients := make(data.Object, count)
	for n := range count {
		clients[fmt.Sprintf("client-%03d", n)] = data.Object{"outbound": "inherit", "rules_mode": "custom", "rules": []any{
			data.Object{"id": "local", "outbound": "direct", "lists": []string{"local", "services"}, "enabled": true},
			data.Object{"id": "video", "outbound": "exit1", "lists": []string{"video"}, "enabled": true},
		}}
	}
	if err := store.Update(func(st data.Object) error { st["clients"] = clients; return nil }); err != nil {
		b.Fatal(err)
	}
	return store
}

func sqliteWithLimits(b testing.TB) *sql.DB { return sqliteWithLimitCount(b, 1000) }

func sqliteWithLimitCount(b testing.TB, count int) *sql.DB {
	b.Helper()
	db, err := store.Open(filepath.Join(b.TempDir(), "state.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { cleanup.Close(db) })
	s, err := state.OpenSQLite(db)
	if err != nil {
		b.Fatal(err)
	}
	limits := make(data.Object, count)
	for i := range count {
		limits[fmt.Sprintf("client-%04d", i)] = data.Object{"quota": 10 << 30, "expires": 1800000000, "period": "month"}
	}
	if err := s.Update(func(st data.Object) error { st["limits"] = limits; return nil }); err != nil {
		b.Fatal(err)
	}
	return db
}

func benchmarkSQLiteOpen(b *testing.B, count int) {
	db := sqliteWithLimitCount(b, count)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := state.OpenSQLite(db); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUpdateSettingsRollbackAndIsolation(t *testing.T) {
	dir := t.TempDir()
	db := sqliteWithLimitCount(t, 2)
	for _, useSQLite := range []bool{false, true} {
		t.Run(fmt.Sprintf("sqlite-%t", useSQLite), func(t *testing.T) {
			open := func() *state.Store {
				if !useSQLite {
					return openStore(t, dir)
				}
				s, err := state.OpenSQLite(db)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			input := data.Object{"value": "original"}
			if err := s.UpdateSettings(func(settings data.Object) error {
				settings["extension"] = input
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			input["value"] = "changed"
			rev := s.Revision()
			stop := errors.New("stop")
			err := s.UpdateSettings(func(settings data.Object) error {
				data.Map(settings["extension"])["value"] = "discard"
				return stop
			})
			if !errors.Is(err, stop) || s.Revision() != rev {
				t.Fatalf("aborted edit changed revision or error: %v", err)
			}
			for _, r := range []state.Revision{rev, open().Revision()} {
				if got := r.Field("settings", "extension", "value"); got != "original" {
					t.Fatalf("settings leaked a mutation: %v", got)
				}
			}
		})
	}
}

func BenchmarkClientRoutes(b *testing.B) {
	for _, custom := range []int{0, 100, 10000} {
		b.Run(fmt.Sprintf("custom-%d", custom), func(b *testing.B) {
			s, err := state.Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			if err := s.Update(func(st data.Object) error {
				clients := make(data.Object, 10000)
				for i := range 10000 {
					out := "inherit"
					if i < custom {
						out = "direct"
					}
					clients[strconv.Itoa(i)] = data.Object{"outbound": out}
				}
				st["clients"] = clients
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			rev := s.Revision()
			for b.Loop() {
				if len(rev.ClientRoutes()) != custom {
					b.Fatal("wrong route count")
				}
			}
		})
	}
}

func TestConcurrentClientRoutesAcrossLimitEdit(t *testing.T) {
	for _, sqlite := range []bool{false, true} {
		t.Run(fmt.Sprintf("sqlite-%t", sqlite), func(t *testing.T) {
			var s *state.Store
			if sqlite {
				var err error
				s, err = state.OpenSQLite(sqliteWithLimits(t))
				if err != nil {
					t.Fatal(err)
				}
			} else {
				s = openStore(t, t.TempDir())
			}
			const key = "client-0000"
			if err := s.Update(func(st data.Object) error {
				st["clients"] = data.Object{key: data.Object{"outbound": "direct"}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			before := s.Revision()
			if err := s.UpdateClientLimit(key, func(_ state.Revision, rule data.Object) error {
				rule["quota"] = 123
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for _, rev := range []state.Revision{before, s.Revision()} {
				for range 8 {
					wg.Go(func() {
						route := data.Map(rev.ClientRoutes()[key])
						if route["outbound"] != "direct" {
							t.Errorf("unexpected route %v", route)
							return
						}
						route["outbound"] = "block"
					})
				}
			}
			wg.Wait()
		})
	}
}
