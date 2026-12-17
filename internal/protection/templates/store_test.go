package templates_test

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/protection/templates"
	"github.com/wireguild/netaro/internal/store"
)

func TestRevisionAllowsOneWriter(t *testing.T) {
	for _, backend := range []string{"files", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			storage := store.Runtime{Dir: t.TempDir()}
			if backend == "sqlite" {
				db, err := store.Open(filepath.Join(storage.Dir, "node.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer cleanup.Close(db)
				storage.DB = db
			}
			s := templates.New(storage)
			initial, err := s.Load()
			if err != nil {
				t.Fatal(err)
			}
			results := make(chan error, 2)
			for _, name := range []string{"a", "b"} {
				go func() {
					results <- s.Save(templates.Collection{Revision: initial.Revision, Items: []templates.Template{{Name: name, Policy: protection.Default()}}})
				}()
			}
			first, second := <-results, <-results
			if (first == nil) == (second == nil) {
				t.Fatalf("expected one successful write, got %v and %v", first, second)
			}
			got, err := templates.New(storage).Load()
			if err != nil || len(got.Items) != 1 || got.Revision == initial.Revision {
				t.Fatalf("reopened collection: %+v, %v", got, err)
			}
		})
	}
}
