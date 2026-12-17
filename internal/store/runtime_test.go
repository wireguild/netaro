package store_test

import (
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/store"
)

func TestRuntimeRecordLifecycle(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			r := testRuntime(t, backend == "sqlite")
			const key = "lists/example.json"
			for _, value := range []string{"initial", "replacement"} {
				if err := r.WriteJSON(key, map[string]string{"version": value}); err != nil {
					t.Fatalf("write %q: %v", value, err)
				}
				got, err := r.Object(key)
				if err != nil || got["version"] != value {
					t.Fatalf("read after writing %q = %v, %v", value, got, err)
				}
			}
			if stamp, err := r.Updated(key); err != nil || stamp.IsZero() {
				t.Fatalf("Updated(%q) = %v, %v, want a modification time", key, stamp, err)
			}
			if err := r.WriteJSON(key, make(chan int)); err == nil {
				t.Fatal("expected error for non-JSON value")
			}
			if got, err := r.Object(key); err != nil || got["version"] != "replacement" {
				t.Fatalf("after failed serialization got %v, %v, want previous record", got, err)
			}
			for i := 1; i <= 2; i++ {
				if err := r.Remove(key); err != nil {
					t.Fatalf("remove attempt %d: %v", i, err)
				}
			}
			if _, err := r.Read(key); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("read removed record: %v, want fs.ErrNotExist", err)
			}
			if _, err := r.Updated(key); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("stat removed record: %v, want fs.ErrNotExist", err)
			}
		})
	}
}

func TestRuntimeCreateJSONPreservesExistingJournal(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			r := testRuntime(t, backend == "sqlite")

			const key = "port-change.json"
			if err := r.CreateJSON(key, "original"); err != nil {
				t.Fatal(err)
			}
			if err := r.CreateJSON(key, "second"); !errors.Is(err, fs.ErrExist) {
				t.Errorf("duplicate create: %v, want fs.ErrExist", err)
			}
			var got string
			if err := r.ReadJSON(key, &got); err != nil || got != "original" {
				t.Fatalf("journal after duplicate create = %q, %v, want original", got, err)
			}
		})
	}
}

func TestRuntimeRemovePrefixKeepsNeighboringLists(t *testing.T) {
	r := testRuntime(t, true)
	const prefix = "lists/abc."
	for _, name := range []string{prefix + "cidrs", prefix + "domains", "lists/abcd.cidrs", "other/lists/abc.domains"} {
		if err := r.Write(name, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RemovePrefix(prefix); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{prefix + "cidrs", prefix + "domains"} {
		if _, err := r.Read(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Read(%q) error = %v, want fs.ErrNotExist", name, err)
		}
	}
	for _, name := range []string{"lists/abcd.cidrs", "other/lists/abc.domains"} {
		if got, err := r.Read(name); err != nil || string(got) != name {
			t.Errorf("neighbor %q changed: %q, %v", name, got, err)
		}
	}
}

func TestRuntimeRemovePrefixWithUnicode(t *testing.T) {
	r := testRuntime(t, true)
	const key = "lists/сеть.1"
	if err := r.Write(key, []byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := r.RemovePrefix("lists/сеть."); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(key); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("after removal: %v", err)
	}
}

func TestRuntimeRemovePrefixRequiresSQLite(t *testing.T) {
	if err := testRuntime(t, false).RemovePrefix("lists/"); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("file removal: %v", err)
	}
}

func TestRuntimeDatabasePath(t *testing.T) {
	for _, sqlite := range []bool{false, true} {
		r := testRuntime(t, sqlite)
		want := ""
		if sqlite {
			path, err := filepath.EvalSymlinks(filepath.Join(r.Dir, "state.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			want = path
		}
		got, err := r.DatabasePath(t.Context())
		if err != nil || got != want {
			t.Fatalf("path %q, want %q, err=%v", got, want, err)
		}
	}
}

func TestRuntimePruneKeepsOnlySelectedMatches(t *testing.T) {
	for _, tc := range []struct {
		name string
		keep []string
	}{
		{"none", nil}, {"empty", []string{}}, {"one", []string{"lists/сеть.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testRuntime(t, true)
			for _, name := range []string{"lists/сеть.1", "lists/сеть.2", "lists/сеть.11", "other/сеть.1"} {
				if err := r.Write(name, []byte(name)); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Prune("lists/сеть.?", tc.keep); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]bool{"lists/сеть.1": len(tc.keep) > 0, "lists/сеть.2": false, "lists/сеть.11": true, "other/сеть.1": true} {
				got, err := r.Read(name)
				if want && (err != nil || string(got) != name) || !want && !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("after pruning %q: value %q, err %v, want present=%t", name, got, err, want)
				}
			}
		})
	}
}

func testRuntime(t *testing.T, sqlite bool) store.Runtime {
	t.Helper()
	r := store.Runtime{Dir: t.TempDir()}
	if sqlite {
		db, err := store.Open(filepath.Join(r.Dir, "state.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Errorf("close runtime database: %v", err)
			}
		})
		r.DB = db
	}
	return r
}

func TestRenewAddressesPreservesLegacyAndClearsWithDocument(t *testing.T) {
	for _, sqlite := range []bool{false, true} {
		r := testRuntime(t, sqlite)
		const name = "dns-set.json"
		a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
		end := time.Now().Add(time.Hour)
		known := map[netip.Addr]time.Time{a: end}
		if err := r.WriteJSON(name, known); err != nil {
			t.Fatal(err)
		}
		known[b] = end
		if err := r.RenewAddresses(t.Context(), name, known, map[netip.Addr]time.Time{b: end}); err != nil {
			t.Fatal(err)
		}
		known[a] = end.Add(time.Hour)
		if err := r.RenewAddresses(t.Context(), name, known, map[netip.Addr]time.Time{a: known[a]}); err != nil {
			t.Fatal(err)
		}
		if got, err := r.LearnedAddresses(name); err != nil || !got[a].Equal(known[a]) || !got[b].Equal(end) {
			t.Fatal(got)
		}
		if err := r.Remove(name); err != nil {
			t.Fatal(err)
		}
		if got, err := r.LearnedAddresses(name); err != nil || len(got) != 0 {
			t.Fatal(got)
		}
	}
}
