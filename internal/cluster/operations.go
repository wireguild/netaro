package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	maxPendingOperations  = 4096
	dashboardFailureLimit = 25
)

// OperationKeyTTL sets the retention period for operation idempotency keys.
const OperationKeyTTL = 24 * time.Hour

var errOperationAlreadyScheduled = errors.New("operation already scheduled")

type archivedOperation struct {
	Node        string    `json:"node"`
	Revision    uint64    `json:"revision"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Operation   Operation `json:"operation"`
}

func actionFingerprint(action Action) string {
	// These fields are either part of the idempotency key or outside sameAction.
	action.ShareBase = ""
	action.Session, action.KeyScope, action.RequestKey, action.Host = "", "", "", ""

	mediaType, _, _ := mime.ParseMediaType(action.RequestContentType())
	if mediaType == httpserver.JSONMediaType {
		// Older actions omitted the field and the node supplied this default.
		action.ContentType = nil
	}

	raw, _ := json.Marshal(action)

	return tokenDigest(string(raw))
}

func archiveCompleted(ctx context.Context, tx *sql.Tx, c *control) error {
	for node, jobs := range c.Operations {
		pending := jobs[:0]
		for _, job := range jobs {
			if job.Result == nil && job.monitorExpired(time.Now()) {
				if job.Action.telegramBackup() && !job.Dispatched {
					job.Result = operationProblem(http.StatusConflict, web.TelegramBackupExpiredCode)
				} else {
					job.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(`{"state":"` + opstate.Unknown + `","code":"` + opstate.TrackingLostCode + `"}`)}
				}
			}

			if job.Result == nil || job.Version == 0 && !job.Command {
				pending = append(pending, job)
				continue
			}

			entry := archivedOperation{Node: node, Revision: c.Version, Operation: job}
			if job.Action.RequestKey != "" {
				entry.Fingerprint = actionFingerprint(job.Action)
			}

			entry.Operation.Action.Body = nil
			if err := writeArchivedOperation(ctx, tx, entry); err != nil {
				return err
			}
		}

		if len(pending) == 0 {
			delete(c.Operations, node)
		} else {
			clear(jobs[len(pending):])
			c.Operations[node] = pending
		}
	}

	return nil
}

func writeArchivedOperation(ctx context.Context, tx *sql.Tx, entry archivedOperation) error {
	op := entry.Operation
	if entry.Node == "" || op.ID == "" || op.Result == nil || op.Version == 0 && !op.Command || op.Version > entry.Revision {
		return errors.New("invalid archived cluster operation")
	}

	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	key := sql.NullString{String: op.Action.RequestKey, Valid: op.Action.RequestKey != ""}

	scope := op.Action.Session
	if op.Action.KeyScope != "" && key.Valid {
		// The existing index supports browser-scoped lookups. A NULL request_key
		// lets a new operation reuse its key after expiry while retaining history.
		scope, key = op.Action.archiveKey(), sql.NullString{}
	}

	return store.ArchiveOperation(ctx, tx, entry.Node, op.ID, entry.Revision, scope, key, op.Result.Code, raw)
}

func readArchivedOperation(row interface{ Scan(...any) error }) (archivedOperation, error) {
	var (
		entry archivedOperation
		raw   []byte
	)
	if err := row.Scan(&raw); err != nil {
		return entry, err
	}

	err := json.Unmarshal(raw, &entry)

	return entry, err
}

func (a Action) archiveKey() string {
	return tokenDigest("operation-key:" + a.KeyScope + "\x00" + a.RequestKey)
}

func (a Action) sameRequestKey(older Action) bool {
	if a.RequestKey == "" || a.RequestKey != older.RequestKey {
		return false
	}

	if older.KeyScope != "" {
		return a.KeyScope == older.KeyScope
	}

	return a.Session == older.Session
}

func archivedRetry(ctx context.Context, db store.Queryer, node string, action Action, now time.Time) (Operation, error) {
	entry, err := archivedRequest(ctx, db, node, action, now)
	if err != nil {
		return Operation{}, err
	}

	if entry.Fingerprint != actionFingerprint(action) {
		return Operation{}, ErrConflict
	}

	op := entry.Operation
	op.Action.Body = action.Body

	return op, nil
}

func archivedRequest(ctx context.Context, db store.Queryer, node string, action Action, now time.Time) (archivedOperation, error) {
	var (
		entry archivedOperation
		err   error
	)
	if action.KeyScope != "" {
		entry, err = readArchivedOperation(store.ArchiveByScope(ctx, db, node, action.archiveKey()))
		if err == nil && !now.Before(entry.Operation.Submitted.Add(OperationKeyTTL)) {
			return archivedOperation{}, sql.ErrNoRows
		}

		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return archivedOperation{}, err
		}
	}

	if action.KeyScope == "" || errors.Is(err, sql.ErrNoRows) {
		entry, err = readArchivedOperation(store.ArchiveByRequest(ctx, db, node, action.Session, action.RequestKey))
	}

	return entry, err
}

func operationResult(ctx context.Context, db store.Queryer, c control, node, id string) (*Result, error) {
	jobs := c.Operations[node]
	if pos := slices.IndexFunc(jobs, func(op Operation) bool { return op.ID == id }); pos != -1 {
		return jobs[pos].Result, nil
	}

	entry, err := readArchivedOperation(store.ArchiveByID(ctx, db, node, id))

	return entry.Operation.Result, err
}

func recentOperationFailures(ctx context.Context, db *sql.DB, node string, revision uint64) ([]Operation, error) {
	rows, err := store.ArchiveFailures(ctx, db, node, revision, dashboardFailureLimit)
	if err != nil {
		return nil, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	var failures []Operation

	for rows.Next() {
		entry, err := readArchivedOperation(rows)
		if err != nil {
			return nil, err
		}

		failures = append(failures, entry.Operation)
	}

	return failures, rows.Err()
}

func replicaArchive(ctx context.Context, db *sql.Tx, revision uint64) ([]archivedOperation, error) {
	rows, err := store.ArchiveThrough(ctx, db, revision)
	if err != nil {
		return nil, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	var archive []archivedOperation

	for rows.Next() {
		entry, err := readArchivedOperation(rows)
		if err != nil {
			return nil, err
		}

		archive = append(archive, entry)
	}

	return archive, rows.Err()
}
