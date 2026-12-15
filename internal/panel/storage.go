package panel

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func (p *Panel) readStoredBytes(path string) ([]byte, error) {
	if p.db == nil {
		if !filepath.IsLocal(path) {
			return nil, os.ErrInvalid
		}

		return os.ReadFile(filepath.Join(p.cfg.DataDir, path)) // #nosec G703 -- IsLocal above rejects absolute paths and parent traversal.
	}

	raw, err := store.Read[json.RawMessage](context.Background(), p.db, "panel/"+path)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, os.ErrNotExist
	}

	return raw, err
}

func (p *Panel) readStored(path string) (data.Object, error) {
	raw, err := p.readStoredBytes(path)
	if err != nil {
		return nil, err
	}

	return data.Decode(bytes.NewReader(raw))
}

func (p *Panel) writeStored(path string, value any) error {
	if p.db == nil {
		return data.Write(filepath.Join(p.cfg.DataDir, path), value)
	}

	return store.Write(context.Background(), p.db, "panel/"+path, value)
}

func (p *Panel) removeStored(path string) error {
	if p.db != nil {
		return store.Delete(context.Background(), p.db, "panel/"+path)
	}

	err := os.Remove(filepath.Join(p.cfg.DataDir, path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	return err
}

func (p *Panel) runtimeStorage() store.Runtime { return store.Runtime{Dir: p.cfg.DataDir, DB: p.db} }
