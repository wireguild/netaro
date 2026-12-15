// Package operations manages the persistent journal of panel commands.
package operations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
)

// Journal serializes operation admission, recovery and completion.
type Journal struct {
	mu       sync.Mutex
	dir      string
	db       *sql.DB
	epoch    string
	retryTTL time.Duration
}

// New creates a journal backed by db or, if db is nil, by files in dir.
func New(dir string, db *sql.DB, retryTTL time.Duration) *Journal {
	return &Journal{dir: dir, db: db, epoch: data.Token(12), retryTTL: retryTTL}
}

// Epoch returns the identifier for this journal instance.
func (p *Journal) Epoch() string { return p.epoch }

// BusyError identifies an operation that is already running.
type BusyError struct{ ID string }

// Error returns a message that includes the active operation ID.
func (e BusyError) Error() string { return "operation already running: " + e.ID }

// ErrConflict indicates that the same retry key was used for a different request.
var ErrConflict = errors.New("operation request changed")

// ErrChanged indicates that the operation record changed before the requested transition.
var ErrChanged = errors.New("operation record changed before completion")

// Dir returns the directory used for file-backed operation records.
func (p *Journal) Dir() string { return filepath.Join(p.dir, "operations") }

// Read loads the stored record for id.
func (p *Journal) Read(id string) (Record, error) {
	var record Record

	name := filepath.Join("operations", id+".json")
	if !filepath.IsLocal(name) {
		return record, os.ErrInvalid
	}

	if p.db != nil {
		raw, err := store.Read[json.RawMessage](context.Background(), p.db, "panel/"+name)
		if errors.Is(err, sql.ErrNoRows) {
			return record, os.ErrNotExist
		}

		if err != nil {
			return record, err
		}

		err = json.Unmarshal(raw, &record)

		return record, err
	}

	raw, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		return record, err
	}

	err = json.Unmarshal(raw, &record)

	return record, err
}

// Save writes an operation record to the journal.
func (p *Journal) Save(op Record) error {
	name := filepath.Join("operations", op.ID+".json")
	if p.db != nil {
		return store.Write(context.Background(), p.db, "panel/"+name, op)
	}

	return data.Write(filepath.Join(p.dir, name), op)
}

// IDs lists the operation IDs stored in the journal.
func (p *Journal) IDs() ([]string, error) {
	var ids []string

	if p.db != nil {
		names, err := store.OperationNames(context.Background(), p.db)
		if err != nil {
			return nil, err
		}

		for _, name := range names {
			ids = append(ids, strings.TrimSuffix(filepath.Base(name), ".json"))
		}

		return ids, nil
	}

	entries, err := os.ReadDir(p.Dir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if id, found := strings.CutSuffix(entry.Name(), ".json"); found && !entry.IsDir() {
			ids = append(ids, id)
		}
	}

	return ids, nil
}

// Begin looks up a retry or records a new operation. The boolean reports whether the request
// reused an existing record.
func (p *Journal) Begin(legacyID, retryKey, kind, scope string, payload any, configure func(*Record), readStatus func(string) (Status, error)) (Record, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	dir := p.Dir()
	if p.db == nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Record{}, false, err
		}
	}

	var fingerprint string

	id := data.Token(opstate.CommandIDBytes)

	if legacyID != "" {
		body, _ := json.Marshal(payload)

		if retryKey == "" {
			id = legacyID
		}

		fingerprint = fmt.Sprintf("%x", sha256.Sum256(append([]byte(kind+"\x00"), body...)))
		if legacy, err := p.Read(legacyID); err == nil && legacy.RetryKey == "" {
			return retryOperation(legacy, fingerprint, readStatus)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Record{}, false, err
		}
	}

	ids, err := p.IDs()
	if err != nil {
		return Record{}, false, err
	}

	now := time.Now().UTC()

	var (
		previous Record
		busyID   string
	)

	for _, existing := range ids {
		prev, err := p.Read(existing)
		if err != nil {
			continue
		}

		active := opstate.Active(prev.State) && (prev.Epoch == p.epoch || prev.CanResumeBackup())
		if retryKey != "" && prev.RetryKey == retryKey && (active || now.Before(prev.Started.Add(p.retryTTL))) &&
			(previous.ID == "" || prev.Started.After(previous.Started)) {
			previous = prev
		}

		if active &&
			(prev.Scope == scope || (scope == "restore" || prev.Scope == "restore") && !strings.HasPrefix(scope, "probe:") && !strings.HasPrefix(prev.Scope, "probe:")) {
			busyID = prev.ID
		}
	}

	if previous.ID != "" {
		return retryOperation(previous, fingerprint, readStatus)
	}

	if busyID != "" {
		return Record{}, false, BusyError{ID: busyID}
	}

	op := Record{ID: id, Kind: kind, State: opstate.Queued, Started: now, Epoch: p.epoch, Scope: scope, Fingerprint: fingerprint, RetryKey: retryKey}
	if configure != nil {
		configure(&op)
	}

	return op, false, p.Save(op)
}

func retryOperation(previous Record, fingerprint string, readStatus func(string) (Status, error)) (Record, bool, error) {
	if previous.Fingerprint != fingerprint {
		return Record{}, false, ErrConflict
	}

	visible, err := readStatus(previous.ID)
	previous.Status = visible

	return previous, true, err
}
