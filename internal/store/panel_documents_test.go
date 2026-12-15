package store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/store"
)

func TestPanelDocuments(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			dir := t.TempDir()
			docs := store.PanelDocuments{Dir: dir}
			if backend == "sqlite" {
				db, err := store.Open(filepath.Join(dir, "state.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := db.Close(); err != nil {
						t.Error(err)
					}
				})
				docs.DB = db
			}
			const name = "operations/example.json"
			const value = json.Number("9007199254740993")
			if err := docs.Write(name, map[string]json.Number{"id": value}); err != nil {
				t.Fatal(err)
			}
			if docs.DB != nil {
				got, err := store.Read[map[string]json.Number](t.Context(), docs.DB, "panel/operations/example.json")
				if err != nil || got["id"] != value {
					t.Fatalf("database document = %v, %v", got, err)
				}
			} else {
				raw, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(raw) != "{\n  \"id\": 9007199254740993\n}\n" {
					t.Fatalf("file = %q, %v", raw, err)
				}
			}
			raw, changed, err := docs.ReadIfChanged(name, nil)
			if err != nil || !changed || len(raw) == 0 {
				t.Fatalf("first read = %q, %v, %v", raw, changed, err)
			}
			if _, changed, err := docs.ReadIfChanged(name, raw); err != nil || changed {
				t.Fatalf("identical document changed = %v, %v", changed, err)
			}

			got, err := docs.Object(name)
			if err != nil || got["id"] != value {
				t.Fatalf("decoded document = %v, %v", got, err)
			}
			for range 2 {
				if err := docs.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := docs.Read(name); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("read after removal = %v, want fs.ErrNotExist", err)
			}
		})
	}
}

func TestPanelDocumentLargeFileChanges(t *testing.T) {
	docs := store.PanelDocuments{Dir: t.TempDir()}
	const block = 64 << 10
	previous := bytes.Repeat([]byte("a"), 2*block)
	for _, tc := range []struct {
		name         string
		length, edit int
	}{
		{"unchanged", len(previous), -1}, {"first", len(previous), 0}, {"boundary", len(previous), block},
		{"last", len(previous), len(previous) - 1}, {"append", len(previous) + 1, -1},
		{"shorter", block + 1, -1}, {"empty", 0, -1}, {"replaced", block - 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := bytes.Repeat([]byte("a"), tc.length)
			if tc.edit >= 0 {
				want[tc.edit] = 'b'
			}
			if err := os.WriteFile(filepath.Join(docs.Dir, "doc"), want, 0o600); err != nil {
				t.Fatal(err)
			}
			got, changed, err := docs.ReadIfChanged("doc", previous)
			if err != nil || changed == bytes.Equal(want, previous) || changed && !bytes.Equal(got, want) {
				t.Fatalf("read %d bytes, changed=%t, err=%v", len(got), changed, err)
			}
			if len(got) > 0 {
				got[0] = 'x'
			}
			if previous[0] != 'a' {
				t.Fatal("read aliased the cached document")
			}
		})
	}
}

func BenchmarkPanelDocumentRefresh(b *testing.B) {
	docs := store.PanelDocuments{Dir: b.TempDir()}
	payload := bytes.Repeat([]byte("x"), 1<<20)
	if err := docs.Write("traffic.json", map[string]string{"value": string(payload)}); err != nil {
		b.Fatal(err)
	}
	previous, err := docs.Read("traffic.json")
	if err != nil {
		b.Fatal(err)
	}
	for _, name := range []string{"unchanged", "changed"} {
		b.Run(name, func(b *testing.B) {
			cached := bytes.Clone(previous)
			changed := name == "changed"
			if changed {
				cached[len(cached)/2] = 'y'
			}
			b.SetBytes(int64(len(previous)))
			b.ReportAllocs()
			for b.Loop() {
				raw, different, err := docs.ReadIfChanged("traffic.json", cached)
				if err != nil || changed != different || changed && len(raw) != len(previous) {
					b.Fatalf("read %d bytes, changed=%t, err=%v", len(raw), different, err)
				}
			}
		})
	}
}
