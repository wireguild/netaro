package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

// PanelDocuments stores panel JSON files or their equivalents in the documents table.
// Runtime observations use a separate table and a different file format.
type PanelDocuments struct {
	Dir string
	DB  *sql.DB
}

// PanelDocumentName returns the database key for a panel file, including for transactional writes.
func PanelDocumentName(path string) string { return "panel/" + path }

// Read returns the document bytes or os.ErrNotExist for a missing document.
func (p PanelDocuments) Read(path string) ([]byte, error) {
	if p.DB == nil {
		if !filepath.IsLocal(path) {
			return nil, os.ErrInvalid
		}

		return os.ReadFile(filepath.Join(p.Dir, path)) // #nosec G703 -- IsLocal above rejects absolute paths and parent traversal.
	}

	raw, err := Read[json.RawMessage](context.Background(), p.DB, PanelDocumentName(path))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, os.ErrNotExist
	}

	return raw, err
}

// ReadIfChanged compares a document with a cached copy. Use the returned bytes
// only when changed is true and err is nil.
func (p PanelDocuments) ReadIfChanged(path string, previous []byte) ([]byte, bool, error) {
	if p.DB != nil {
		return ReadRawIfChanged(context.Background(), p.DB, PanelDocumentName(path), previous)
	}

	const block = 64 << 10
	if len(previous) < block {
		raw, err := p.Read(path)
		return raw, !bytes.Equal(previous, raw), err
	}

	if !filepath.IsLocal(path) {
		return nil, false, os.ErrInvalid
	}

	f, err := os.Open(filepath.Join(p.Dir, path)) // #nosec G703 -- IsLocal above rejects absolute paths and parent traversal.
	if err != nil {
		return nil, false, err
	}
	defer cleanup.Close(f)

	// Recheck the contents even when size and mtime match. Keep reading the
	// same open file if a concurrent writer atomically replaces the path.
	var buf [block]byte
	for offset := 0; ; {
		n, err := f.Read(buf[:])
		if errors.Is(err, io.EOF) {
			if offset == len(previous) {
				return nil, false, nil
			}

			return bytes.Clone(previous[:offset]), true, nil
		}

		if err != nil {
			return nil, false, err
		}

		if n > len(previous)-offset || !bytes.Equal(buf[:n], previous[offset:offset+n]) {
			var raw bytes.Buffer

			size := len(previous)
			if info, statErr := f.Stat(); statErr == nil && info.Size() >= 0 && info.Size() < 1<<31-bytes.MinRead {
				size = int(info.Size())
			}

			raw.Grow(size + bytes.MinRead)
			raw.Write(previous[:offset])
			raw.Write(buf[:n])
			_, err = raw.ReadFrom(f)

			return raw.Bytes(), true, err
		}

		offset += n
	}
}

// Object decodes one panel document, preserving JSON numbers.
func (p PanelDocuments) Object(path string) (data.Object, error) {
	raw, err := p.Read(path)
	if err != nil {
		return nil, err
	}

	return data.Decode(bytes.NewReader(raw))
}

// Write replaces a panel document.
func (p PanelDocuments) Write(path string, value any) error {
	if p.DB == nil {
		return datafile.Write(filepath.Join(p.Dir, path), value)
	}

	return Write(context.Background(), p.DB, PanelDocumentName(path), value)
}

// Remove deletes a panel document if present.
func (p PanelDocuments) Remove(path string) error {
	if p.DB != nil {
		return Delete(context.Background(), p.DB, PanelDocumentName(path))
	}

	err := os.Remove(filepath.Join(p.Dir, path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	return err
}
