package cluster

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/wireguild/netaro/internal/store"
)

type controlSnapshot struct {
	token []byte
	value control
}

// readSyncControl checks the SQLite document on every read so changes from
// another process (including fencing) remain visible. Synchronization only
// reads snapshots. Transactions still decode a private document to edit.
func (m *Master) readSyncControl(ctx context.Context) (control, error) {
	previous := m.syncControl.Load()

	var known []byte
	if previous != nil {
		known = previous.token
	}
	// A single statement reads the token and document from the same snapshot.
	// CASE skips materializing the BLOB entirely on unchanged reads.
	token, raw, err := store.MasterSnapshot(ctx, m.db, known, masterDocument)
	if err != nil {
		return control{}, err
	}

	if previous != nil && bytes.Equal(token, known) {
		return previous.value, nil
	}

	var value control

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err := decoder.Decode(&value); err != nil {
		return control{}, fmt.Errorf("decode %s: %w", masterDocument, err)
	}

	m.syncControl.CompareAndSwap(previous, &controlSnapshot{token: token, value: value})

	return value, nil
}

func (m *Master) changeControl(ctx context.Context, change func(*control) error) error {
	return m.updateControl(ctx, func(_ *sql.Tx, c *control) error {
		return change(c)
	})
}

func (m *Master) updateControl(ctx context.Context, change func(*sql.Tx, *control) error) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	c, err := readControl(ctx, tx)
	if err != nil {
		return err
	}

	if c.ID == "" {
		return errors.New("master is not initialized")
	}

	if c.Fenced {
		return ErrFenced
	}

	c.Version++
	if err := change(tx, &c); err != nil {
		return err
	}

	if err := archiveCompleted(ctx, tx, &c); err != nil {
		return err
	}

	if err := store.Write(ctx, tx, masterDocument, c); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	m.wakePolls("")

	return nil
}
