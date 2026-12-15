package state

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

// Exclude encoding and SQLite to measure the cost of publishing one warm index.
func BenchmarkWarmLimitIndexEdit(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			raw := make(data.Object, count)
			for i := range count {
				raw[strconv.Itoa(i)] = data.Object{"quota": i}
			}
			previous := Revision{&storedState{object: data.Object{keyLimits: raw}, limits: &limitIndex{}}}
			index := previous.ClientLimits()
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				i++
				index = index.with("0", ClientLimit{Quota: float64(i)})
				if index.Get("0").Quota != float64(i) {
					b.Fatalf("wrong quota %d", i)
				}
			}
		})
	}
}

func TestLimitIndexSharesOnlyUnchangedPages(t *testing.T) {
	raw := make(data.Object, 2*limitsPerPage)
	for i := range 2 * limitsPerPage {
		raw[strconv.Itoa(i)] = data.Object{"quota": i + 1}
	}
	original := buildLimits(raw, nil)
	key := "0"
	page := original.byKey[key] / limitsPerPage
	edited := original.with(key, ClientLimit{Quota: 500})
	if edited.Get(key).Quota != 500 || original.Get(key).Quota != 1 {
		t.Fatal("single edit affected the wrong index")
	}
	if edited.pages[page] == original.pages[page] || edited.pages[1-page] != original.pages[1-page] {
		t.Fatal("only the edited page should be copied")
	}
	added := edited.with("extra", ClientLimit{Quota: 600})
	if len(added.pages) != 3 || added.Get("extra").Quota != 600 || edited.Get("extra") != (ClientLimit{}) {
		t.Fatal("insert at a page boundary changed the original index")
	}
	if _, ok := edited.byKey["extra"]; ok {
		t.Fatal("insert mutated shared positions")
	}

	// Change two entries on the same page in a generic transaction.
	for k, pos := range original.byKey {
		if pos < 2 {
			raw[k] = data.Object{"quota": 999}
		}
	}
	refreshed := original.refresh(raw)
	for k, pos := range original.byKey {
		if refreshed.Get(k) != parseClientLimit(raw[k]) || original.Get(k).Quota == 999 {
			t.Fatalf("incorrect refresh at position %d", pos)
		}
	}
	if refreshed.pages[1] != original.pages[1] {
		t.Fatal("generic update copied an unrelated page")
	}
}

// Insert distinct keys in batches to keep the size comparable across runs.
func BenchmarkWarmLimitIndexInsert(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			raw := make(data.Object, count)
			for i := range count {
				raw[strconv.Itoa(i)] = data.Object{"quota": i}
			}
			base := buildLimits(raw, nil)
			var keys [128]string
			for i := range keys {
				keys[i] = strconv.Itoa(count + i)
			}
			index := base
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				key := keys[i]
				index = index.with(key, ClientLimit{Quota: float64(i + 1)})
				if index.Get(key).Quota != float64(i+1) {
					b.Fatal("missing quota")
				}
				i++
				if i == len(keys) {
					index = base
					i = 0
				}
			}
		})
	}
}

func TestInsertedPositionsAcrossCollisionsAndRefresh(t *testing.T) {
	raw := data.Object{"base": data.Object{"quota": 1}}
	base := buildLimits(raw, nil)
	index := base
	// More distinct keys than buckets guarantees collisions for every seed.
	const count = 4097
	for i := range count {
		key := strconv.Itoa(i)
		raw[key] = data.Object{"quota": i + 2}
		index = index.with(key, ClientLimit{Quota: float64(i + 2)})
	}
	if len(index.byKey) != 1 || index.added.count != count || base.added != nil || base.Get("0") != (ClientLimit{}) {
		t.Fatal("added positions leaked into base map")
	}
	for key, rule := range raw {
		if index.Get(key) != parseClientLimit(rule) {
			t.Fatalf("missing key %s", key)
		}
	}
	edited := index.with("0", ClientLimit{Quota: 9000})
	if edited.added != index.added || edited.Get("0").Quota != 9000 || index.Get("0").Quota != 2 {
		t.Fatal("editing added key changed its position or previous revision")
	}
	raw["0"] = data.Object{"quota": 7000}
	refreshed := edited.refresh(raw)
	if refreshed.added != index.added || refreshed.Get("0").Quota != 7000 || edited.Get("0").Quota != 9000 {
		t.Fatal("generic refresh lost added key or modified an old page")
	}
	delete(raw, "0")
	raw["new"] = data.Object{"quota": 11}
	replaced := refreshed.refresh(raw)
	if replaced.Get("0") != (ClientLimit{}) || replaced.Get("new").Quota != 11 || refreshed.Get("0").Quota != 7000 {
		t.Fatal("same-size key replacement retained obsolete positions")
	}
}

func TestSQLiteSettingsShareLazyIndex(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "panel.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	s, err := OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(obj data.Object) error {
		data.Map(obj[keyLimits])["client"] = data.Object{"quota": 10}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	idx := s.state.Load().limits
	for _, warm := range []bool{false, true} {
		if warm {
			s.Revision().ClientLimits()
		}
		if err := s.Update(func(obj data.Object) error {
			data.Map(obj["settings"])["exit_history_enabled"] = warm
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if s.state.Load().limits != idx || idx.used.Load() != warm {
			t.Fatal("settings replaced or initialized the limit index")
		}
	}
}
