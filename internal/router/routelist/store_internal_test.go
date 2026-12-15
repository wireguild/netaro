package routelist

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
)

const testListID = "9m4e2mr0ui3e8a215n4g"

func TestCompilerKeepsPreviousPlanAndReadsNewCacheContents(t *testing.T) {
	dir := t.TempDir()
	source := Source{ID: testListID, Kind: KindDomains, Text: "https://lists.example/domains"}
	path := cachePath(dir, source)
	if err := atomicfile.Write(path, []byte("first.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	networks := data.Object{"id": "networks", "kind": KindManual, "source": "198.51.100.0/24"}
	sites := data.Object{"id": source.ID, "kind": source.Kind, "source": source.Text}
	var compiler Compiler
	before := compiler.CompileStored(store.Runtime{Dir: dir}, []data.Object{networks, sites})
	if err := atomicfile.Write(path, []byte("other.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	networks["source"] = "203.0.113.0/24"
	after := compiler.CompileStored(store.Runtime{Dir: dir}, []data.Object{networks, sites})
	if !before.ContainsDomain(source.ID, "first.example") || before.ContainsDomain(source.ID, "other.example") ||
		after.ContainsDomain(source.ID, "first.example") || !after.ContainsDomain(source.ID, "other.example") ||
		!before.ContainsIP("networks", netip.MustParseAddr("198.51.100.1")) ||
		!after.ContainsIP("networks", netip.MustParseAddr("203.0.113.1")) {
		t.Fatalf("compiled sets do not match their source revisions: before=%+v after=%+v", before, after)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	deleted := compiler.CompileStored(store.Runtime{Dir: dir}, []data.Object{sites})
	if deleted.ContainsDomain(source.ID, "other.example") || len(deleted.Networks) != 0 {
		t.Fatalf("removed source survived recompilation: %+v", deleted)
	}
}

func TestSaveDoesNotReportEntriesWhenCacheWriteFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lists"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	update, err := Prepare(t.Context(), Source{ID: testListID, Kind: "manual", Text: "192.0.2.0/24"}, nil, nil)
	if err != nil {
		t.Fatalf("prepare usable list: %v", err)
	}
	if count, err := update.SaveStored(store.Runtime{Dir: dir}); err == nil || count != 0 {
		t.Errorf("save with unavailable cache directory = (%d, %v), want no entries written and an error", count, err)
	}
}

func TestCompilerKeepsCachedEntriesDuringTemporaryReadFailure(t *testing.T) {
	dir := t.TempDir()
	storage := store.Runtime{Dir: dir}
	source := Source{ID: testListID, Kind: KindURL, Text: "https://lists.example/networks"}
	path := cachePath(dir, source)
	if err := atomicfile.Write(path, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := data.Object{"id": source.ID, "kind": source.Kind, "source": source.Text}
	manual := data.Object{"id": "manual", "kind": KindManual, "source": "203.0.113.0/24"}
	addr := netip.MustParseAddr("192.0.2.1")
	var compiler Compiler
	before := compiler.CompileStored(storage, []data.Object{manual, remote})
	if !before.ContainsIP(source.ID, addr) {
		t.Fatal("fixture did not load the saved list")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	// Reordering the configuration and updating another list shouldn't
	// discard the saved entries for this unchanged source.
	manual["source"] = "198.51.100.0/24"
	updated := compiler.CompileStored(storage, []data.Object{remote, manual})
	if !updated.ContainsIP(source.ID, addr) || !updated.ContainsIP("manual", netip.MustParseAddr("198.51.100.1")) {
		t.Error("did not preserve the unreadable list alongside the updated manual list")
	}
	source.Text = "https://lists.example/replacement"
	remote["source"] = source.Text
	if err := os.Mkdir(cachePath(dir, source), 0o700); err != nil {
		t.Fatal(err)
	}
	replacement := compiler.CompileStored(storage, []data.Object{remote, manual})
	if replacement.ContainsIP(source.ID, addr) {
		t.Error("replacement reused cache contents from a different source")
	}
}

func TestCacheRejectsInvalidIDBeforeFileOperations(t *testing.T) {
	dir := t.TempDir()
	source := Source{ID: "../other", Kind: KindManual, Text: "192.0.2.0/24"}
	update, err := Prepare(t.Context(), source, nil, nil)
	if err != nil {
		t.Fatalf("prepare usable list contents: %v", err)
	}
	if count, err := update.SaveStored(store.Runtime{Dir: dir}); err == nil || count != 0 {
		t.Errorf("cache write with invalid ID = (%d, %v)", count, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Errorf("invalid ID produced cache files: %v, %v", files, err)
	}
}

func TestPartialRefreshKeepsUnreadableCache(t *testing.T) {
	dir := t.TempDir()
	input := Source{ID: testListID, Kind: KindDomains, Text: "https://example.org/domains"}
	path := cachePath(dir, input)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), path); err != nil {
		t.Fatal(err)
	}
	partial := Update{source: input, entries: []string{"partial.test"}, partial: os.ErrDeadlineExceeded}
	if count, err := partial.SaveStored(store.Runtime{Dir: dir}); count != 0 || err == nil {
		t.Fatalf("partial refresh published %d entries, err=%v", count, err)
	}
	if _, err := os.Readlink(path); err != nil {
		t.Fatalf("replaced unreadable cache: %v", err)
	}
}

func TestSubscriptionUndoRestoresSQLiteCache(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "list.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	storage := store.Runtime{DB: db}
	update := Update{source: Source{ID: testListID, Kind: KindSubscription}, entries: []string{"new.example"}}
	path := cachePath("", update.source)
	for _, old := range [][]byte{nil, {}, []byte("old.example\n")} {
		if old != nil {
			if err := storage.Write(path, old); err != nil {
				t.Fatal(err)
			}
		}
		_, undo, err := update.SaveSubscription(storage)
		if err != nil || undo == nil {
			t.Fatalf("save failed or missing undo: %v", err)
		}
		if err := undo(); err != nil {
			t.Fatalf("undo with previous cache %q: %v", old, err)
		}
		got, err := storage.Read(path)
		if old == nil {
			if !os.IsNotExist(err) {
				t.Fatalf("unexpected cache %q, err %v", got, err)
			}
		} else if err != nil || string(got) != string(old) {
			t.Fatalf("cache %q, err %v, want %q", got, err, old)
		}
	}
}

func TestUpdateSummaryMatchesStoredList(t *testing.T) {
	storage := store.Runtime{Dir: t.TempDir()}
	for _, input := range []Source{
		{testListID, KindDomains, "z.example\na.example"},
		{testListID, KindManual, "192.0.2.0/24\n2001:db8::/32\n192.0.2.0/24"},
	} {
		u, err := Prepare(t.Context(), input, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := u.SaveStored(storage); err != nil {
			t.Fatal(err)
		}
		entry := ReadStored(storage, data.Object{"id": input.ID, "kind": input.Kind, "source": input.Text})
		first, count := u.Summary()
		if input.Kind == KindDomains {
			if len(entry.Domains) == 0 || first != entry.Domains[0] || first != "z.example" {
				t.Fatal(first, entry.Domains)
			}
		} else if first != "" || count != 256 {
			t.Fatalf("first %q, addresses %d", first, count)
		}
	}
}

func TestSubscriptionLegacyCacheMustMatchMetadata(t *testing.T) {
	storage := store.Runtime{Dir: t.TempDir()}
	src := Source{testListID, KindSubscription, "domains https://example.test/list"}
	old := Update{source: src, entries: []string{"legacy.example"}}
	if _, err := old.SaveStored(storage); err != nil {
		t.Fatal(err)
	}
	row := data.Object{"id": src.ID, "source": src.Text, "kind": src.Kind, "version": old.Version()}
	if entry := ReadStored(storage, row); len(entry.Domains) != 1 || entry.Domains[0] != "legacy.example" {
		t.Fatal(entry)
	}
	newer := Update{source: src, entries: []string{"new.example"}}
	if _, _, err := newer.StageSubscription(storage); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Restore(storage, old.Version()); err != nil {
		t.Fatal(err)
	}
	row["version"] = newer.Version()
	if entry := ReadStored(storage, row); len(entry.Domains) != 1 || entry.Domains[0] != "new.example" {
		t.Fatal(entry)
	}
	newer.source.Forget(storage, newer.Version())
	if HasStoredList(storage, row) || len(ReadStored(storage, row).Domains) != 0 {
		t.Fatal("legacy data substituted for missing version")
	}
}

func TestCompilerNeverSubstitutesAnotherSubscriptionVersion(t *testing.T) {
	storage := store.Runtime{Dir: t.TempDir()}
	src := Source{testListID, KindSubscription, "domains https://example.test/list"}
	first := Update{source: src, entries: []string{"one.example"}}
	second := Update{source: src, entries: []string{"two.example"}}
	if _, _, err := first.StageSubscription(storage); err != nil {
		t.Fatal(err)
	}
	row := data.Object{"id": src.ID, "source": src.Text, "kind": src.Kind, "version": first.Version()}
	var compiler Compiler
	compile := func() policy.Lists { return compiler.CompileStored(storage, []data.Object{row}) }
	if !compile().ContainsDomain(src.ID, "one.example") {
		t.Fatal("missing initial subscription")
	}
	row["version"] = second.Version()
	if err := os.Mkdir(filepath.Join(storage.Dir, src.historicalPath(second.Version())), 0700); err != nil {
		t.Fatal(err)
	}
	if compile().ContainsDomain(src.ID, "one.example") {
		t.Fatal("substituted the previous revision after a read error")
	}
}

func TestCompiledListWireFormatAndRevision(t *testing.T) {
	var compiler Compiler
	set := compiler.CompileStored(store.Runtime{Dir: t.TempDir()}, []data.Object{{"id": "networks", "kind": KindManual, "source": "198.51.100.0/24"}})
	const wire = `{"Networks":{"networks":["198.51.100.0/24"]},"Domains":{}}`
	encoded, err := json.Marshal(set)
	if err != nil || string(encoded) != wire {
		t.Fatalf("compiled lists encoded as %s, error %v", encoded, err)
	}
	if set.ContentRevision() != sha256.Sum256([]byte(wire)) {
		t.Fatal("revision must hash the serialized lists")
	}
}

func TestUpdateOverlayDoesNotChangeTheActiveList(t *testing.T) {
	names := make([]string, 128)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example", i)
	}
	set := policy.Lists{Domains: map[string][]string{"replace": names, "keep": names}}
	set.PrepareIndex()
	update := Update{
		source:  Source{ID: "replace", Kind: KindDomains, Text: "https://lists.example/domains"},
		entries: []string{"new.example"},
	}
	added, removed := update.Compare(Entry{Domains: names})
	if added != 1 || removed != len(names) {
		t.Fatalf("unexpected differences: +%d -%d", added, removed)
	}
	draft := update.ApplyTo(set)
	if !draft.ContainsDomain("replace", "host.new.example") ||
		draft.ContainsDomain("replace", names[0]) ||
		!draft.ContainsDomain("keep", names[0]) ||
		!set.ContainsDomain("replace", names[0]) ||
		set.ContainsDomain("replace", "new.example") {
		t.Fatal("overlay did not isolate the updated list")
	}
}

func TestSubscriptionSummarySkipsDomainExclusions(t *testing.T) {
	for _, tt := range []struct {
		feed, body, first string
		addresses         uint64
	}{
		{"cidr", "192.0.2.0/24", "", 256},
		{"domains", "site.example", "site.example", 0},
	} {
		src := Source{testListID, KindSubscription, tt.feed + " https://example.test/data\nexclude:skip.site.example"}
		values, err := subscriptionEntries(src.Text, func(string) (string, error) { return tt.body, nil })
		if err != nil {
			t.Fatal(err)
		}
		update := Update{source: src, entries: values}
		first, addresses := update.Summary()
		if first != tt.first || addresses != tt.addresses {
			t.Errorf("%s summary = (%q, %d), want (%q, %d)", tt.feed, first, addresses, tt.first, tt.addresses)
		}
	}
}

func BenchmarkCachedNetworkEntry(b *testing.B) {
	var source strings.Builder
	for i := range 40000 {
		fmt.Fprintf(&source, "198.%d.%d.0/25\n", i>>8, i&255)
	}
	in := listInput{id: testListID, kind: KindURL, cached: source.String(), cachePresent: true}
	b.ReportAllocs()
	for b.Loop() {
		if got := len(in.entry().Networks); got != 40000 {
			b.Fatalf("got %d entries", got)
		}
	}
}
