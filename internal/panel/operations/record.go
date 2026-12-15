package operations

import (
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
)

// Status is the operation state and result exposed to clients.
type Status struct {
	ID              string      `json:"operationId"`
	Kind            string      `json:"kind"`
	State           string      `json:"state"`
	Started         time.Time   `json:"startedAt"`
	Finished        *time.Time  `json:"finishedAt,omitempty"`
	SavedRevision   string      `json:"savedRevision,omitempty"`
	AppliedRevision string      `json:"appliedRevision,omitempty"`
	Recovering      bool        `json:"recovering,omitempty"`
	Code            string      `json:"code,omitempty"`
	Params          data.Object `json:"params,omitempty"`
	Result          any         `json:"result,omitempty"`
}

// Record includes the status and the metadata needed to track, retry, or resume an
// operation.
type Record struct {
	Status
	Epoch       string        `json:"epoch"`
	Scope       string        `json:"scope"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	RetryKey    string        `json:"retry_key,omitempty"`
	Backup      *BackupIntent `json:"telegram_backup,omitempty"`
}

// BackupIntent holds the configuration revision and deadline for a queued Telegram backup.
type BackupIntent struct {
	Revision    string    `json:"revision"`
	Deadline    time.Time `json:"deadline"`
	FromCluster bool      `json:"from_cluster,omitempty"`
}

// CanResumeBackup reports whether op represents a queued local backup that can be resumed.
func (op Record) CanResumeBackup() bool {
	return op.Backup != nil && !op.Backup.FromCluster && op.State == opstate.Queued
}

// InterruptedInstaller reports whether op represents an installer job interrupted before its
// outcome was known.
func InterruptedInstaller(op Record) bool {
	return opstate.Installer(op.Kind) && op.State == opstate.Unknown && op.Code == opstate.InterruptedCode
}
