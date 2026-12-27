package frontend_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"path"
	"testing"

	"github.com/wireguild/netaro/frontend"
)

func TestEmbeddedAssets(t *testing.T) {
	files := frontend.Files()
	if !frontend.Enabled {
		entries, err := fs.ReadDir(files, ".")
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected empty console, got %v, %v", entries, err)
		}
		return
	}

	entries, err := fs.ReadDir(files, "assets")
	if err != nil {
		t.Fatal(err)
	}
	// Include lazy chunks that are not referenced directly from index.html.
	for _, entry := range entries {
		name := path.Join("assets", entry.Name())
		if path.Ext(name) != ".js" && path.Ext(name) != ".css" {
			continue
		}
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) < 1024 {
			continue
		}
		encoded, err := fs.ReadFile(files, "gzip/"+name)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data, err := io.ReadAll(io.LimitReader(reader, int64(len(raw))+1))
		reader.Close()
		if err != nil || !bytes.Equal(data, raw) {
			t.Errorf("gzip mismatch for %s: %v", name, err)
		}
	}
}
