// Package opstate defines the operation vocabulary shared by the panel journal,
// cluster command tracking and HTTP API.
package opstate

import (
	"time"

	"github.com/wireguild/netaro/internal/ascii"
)

// KeyTTL is the retention period for idempotency keys in both operation journals.
const KeyTTL = 24 * time.Hour

// Operation IDs are hex encodings of the bytes generated for each operation kind.
const (
	CommandIDBytes = 12
	ClusterIDBytes = 16
)

// Operation states and result codes used by both the node and the master.
const (
	Queued    = "queued"
	Running   = "running"
	Succeeded = "succeeded"
	Failed    = "failed"
	Unknown   = "unknown"

	InterruptedCode  = "operation.interrupted"
	TrackingLostCode = "operation.tracking_lost"
	FailedCode       = "operation.failed"
)

// RoutingApplyKind identifies a routing change in node and cluster operation records.
const RoutingApplyKind = "routing.apply"

// Installer kinds are persisted as resource paths.
const (
	UpdateKind             = "system/updates"
	KernelInstallationKind = "server/engine/installations"
)

// ValidID reports whether id has the expected operation ID format.
func ValidID(id string) bool {
	return ValidCommandID(id) || len(id) == 2*ClusterIDBytes && ascii.All(id, ascii.LowerHex)
}

// Active reports whether an operation is queued or running.
func Active(state string) bool {
	return state == Queued || state == Running
}

// Terminal reports whether the state is a known final outcome.
func Terminal(state string) bool {
	return state == Succeeded || state == Failed || state == Unknown
}

// ValidCommandID accepts only the shorter IDs used by the local journal.
func ValidCommandID(id string) bool {
	return len(id) == 2*CommandIDBytes && ascii.All(id, ascii.LowerHex)
}

// Installer reports whether kind is a software update or kernel installation.
func Installer(kind string) bool {
	return kind == UpdateKind || kind == KernelInstallationKind
}
