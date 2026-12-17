// Package cluster connects a Netaro master to its managed VPN nodes.
package cluster

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	masterDocument      = "cluster/master"
	recoveryDocument    = "cluster/recovery-key"
	nodeDocument        = "cluster/node"
	reportPrefix        = "cluster/report/"
	observedPrefix      = "cluster/observed/"
	cachedPrefix        = "cluster/cached/"
	cachedViewFormat    = cachedPrefix + "%s/%s"
	maxPayload          = 64 << 20
	maxSyncReply        = maxPayload * 4
	remoteActionTimeout = 15 * time.Second
	shortPollInterval   = 2 * time.Second
	pollMinHold         = 10 * time.Second
	pollMaxHold         = 15 * time.Second
	onlineFor           = pollMaxHold + 8*time.Second
)

const maxResultStatusCode = 599

// Errors returned during node enrollment and cluster operations.
var (
	ErrUnknownNode = errors.New("unknown or revoked node")
	ErrInvitation  = errors.New("invitation is invalid or expired")
	ErrOffline     = errors.New("node is offline")
	ErrConflict    = errors.New("the node has a newer configuration and requires review")
	ErrAction      = errors.New("unsupported node operation")
	ErrFenced      = errors.New("master has been stopped for a handover")
)

// Node represents an enrolled VPN node.
type Node struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Joined          time.Time `json:"joined"`
	Revoked         bool      `json:"revoked,omitempty"`
	NeedsEnrollment bool      `json:"needs_enrollment,omitempty"`
}

type invitation struct {
	Name    string    `json:"name"`
	Expires time.Time `json:"expires"`
}

type control struct {
	RevocationRetries map[string]map[string]int64 `json:"revocation_retries,omitempty"`
	PublicURL         string                      `json:"public_url,omitempty"`
	MasterNode        string                      `json:"master_node,omitempty"`
	ID                string                      `json:"id"`
	Epoch             uint64                      `json:"epoch"`
	Version           uint64                      `json:"version"`
	RestoredVersion   uint64                      `json:"restored_version,omitempty"`
	Fenced            bool                        `json:"fenced,omitempty"`
	RetryGeneration   string                      `json:"retry_generation,omitempty"`
	Nodes             map[string]Node             `json:"nodes"`
	Invites           map[string]invitation       `json:"invites"`
	Operations        map[string][]Operation      `json:"operations"`
	Reconciled        map[string]uint64           `json:"reconciled,omitempty"`
	RestoreConflicts  map[string]bool             `json:"restore_conflicts,omitempty"`
	Users             map[string]User             `json:"users,omitempty"`
	Bundles           map[string]bundle           `json:"bundles,omitempty"`
	Configurations    map[string]json.RawMessage  `json:"configurations,omitempty"`
}

// Action describes a request for a node to execute.
type Action struct {
	RevokeProfile    string          `json:"revoke_profile,omitempty"`
	Method           string          `json:"method"`
	Path             string          `json:"path,omitempty"`
	Command          web.NodeCommand `json:"command,omitzero"`
	Query            string          `json:"query,omitempty"`
	Body             json.RawMessage `json:"body,omitempty"`
	IfMatch          string          `json:"if_match,omitempty"`
	IfNoneMatch      string          `json:"if_none_match,omitempty"`
	Session          string          `json:"session,omitempty"`
	KeyScope         string          `json:"key_scope,omitempty"`
	RequestKey       string          `json:"request_key,omitempty"`
	Host             string          `json:"host,omitempty"`
	ShareBase        string          `json:"share_base,omitempty"`
	TelegramInitData string          `json:"telegram_init_data,omitempty"`
	ContentType      *string         `json:"content_type,omitempty"`
}

// Operation tracks an action from scheduling through completion.
type Operation struct {
	liveDone chan struct{} // Only in-process reads and actions, protected by Master.liveMu.

	ID               string    `json:"id"`
	Version          uint64    `json:"version"`
	Action           Action    `json:"action"`
	Submitted        time.Time `json:"submitted"`
	Deadline         time.Time `json:"deadline"`
	Result           *Result   `json:"result,omitempty"`
	ReconcileVersion uint64    `json:"reconcile_version,omitempty"`
	Command          bool      `json:"command,omitempty"`
	Local            bool      `json:"local,omitempty"`
	Running          bool      `json:"running,omitempty"`
	PanelOperationID string    `json:"panel_operation_id,omitempty"`
	Dispatched       bool      `json:"dispatched,omitempty"`
}

// Result contains the response to a node action.
type Result struct {
	Code        int             `json:"code"`
	Body        json.RawMessage `json:"body"`
	ETag        string          `json:"etag,omitempty"`
	Location    string          `json:"location,omitempty"`
	Allow       string          `json:"allow,omitempty"`
	ContentType string          `json:"content_type,omitempty"`
}

// MonthlyTraffic summarizes traffic for an accounting month.
type MonthlyTraffic struct {
	Month string  `json:"month"`
	Bytes float64 `json:"bytes"`
}

// Report carries node state to the master.
type Report struct {
	LastSeen          time.Time       `json:"last_seen"`
	Result            *Result         `json:"result,omitempty"`
	MonthlyTraffic    *MonthlyTraffic `json:"monthly_traffic,omitempty"`
	MapIncarnation    string          `json:"map_incarnation,omitempty"`
	MapLease          string          `json:"map_lease,omitempty"`
	RunningID         string          `json:"running_id,omitempty"`
	PanelOperationID  string          `json:"panel_operation_id,omitempty"`
	ResultID          string          `json:"result_id,omitempty"`
	Configuration     json.RawMessage `json:"configuration,omitempty"`
	BackupVersion     uint64          `json:"backup_version"`
	BackupEpoch       uint64          `json:"backup_epoch,omitempty"`
	AppliedVersion    uint64          `json:"applied_version"`
	AppliedEpoch      uint64          `json:"applied_epoch"`
	Epoch             uint64          `json:"epoch"`
	Wait              bool            `json:"wait,omitempty"`
	Busy              bool            `json:"busy,omitempty"`
	ReadingAllowed    bool            `json:"reading_allowed,omitempty"`
	SeparateReplica   bool            `json:"separate_replica,omitempty"`
	ConflictRestore   bool            `json:"conflict_restore,omitempty"`
	ConditionalWrites bool            `json:"conditional_writes,omitempty"`
}

type response struct {
	PublicURL       string     `json:"public_url,omitempty"`
	MapLease        string     `json:"map_lease,omitempty"`
	Snapshot        *Replica   `json:"snapshot,omitempty"`
	SnapshotVersion uint64     `json:"snapshot_version,omitempty"`
	Operation       *Operation `json:"operation,omitempty"`
	Cluster         string     `json:"cluster"`
	AckResult       string     `json:"ack_result,omitempty"`
	Epoch           uint64     `json:"epoch"`
	LongPoll        bool       `json:"long_poll,omitempty"`
	Fenced          bool       `json:"fenced,omitempty"`
	Conflict        bool       `json:"conflict,omitempty"`
}

// Replica holds cluster state for recovery.
type Replica struct {
	Cluster    string `json:"cluster"`
	Epoch      uint64 `json:"epoch"`
	Version    uint64 `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
}

// User represents a cluster user.
type User struct {
	DeletedAt int64             `json:"deletedAt,omitempty"`
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Devices   map[string]Device `json:"devices"`
}

// Device associates a user device with its profiles.
type Device struct {
	Name     string             `json:"name"`
	Profiles map[string]Profile `json:"profiles"`
}

// Profile describes a VPN profile for a device.
type Profile struct {
	RemovedAt int64  `json:"removedAt,omitempty"`
	Node      string `json:"node"`
	Operation string `json:"operation"`
	Removal   string `json:"removal,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
	Replace   bool   `json:"replace,omitempty"`
	Removed   bool   `json:"removed,omitempty"`
}

type bundle struct {
	User    string    `json:"user"`
	Device  string    `json:"device"`
	Expires time.Time `json:"expires"`
}

// Open opens the cluster database.
func Open(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	db, err := store.Open(filepath.Join(dir, "cluster.sqlite"))
	if err != nil {
		return nil, err
	}

	if err := store.PrepareCluster(context.Background(), db); err != nil {
		return nil, errors.Join(err, db.Close())
	}

	return db, nil
}

func (n Node) permitted() bool { return n.ID != "" && !n.Revoked && !n.NeedsEnrollment }

func (c control) permitsNode(id string) bool { return id != c.MasterNode && c.Nodes[id].permitted() }

func (c control) operationScope() string {
	return tokenDigest("browser-operation-v1:" + c.ID + ":" + c.RetryGeneration)
}

// RequestContentType supplies the default for older jobs and internal callers.
func (a Action) RequestContentType() string {
	if a.ContentType == nil {
		return httpserver.JSONMediaType
	}

	return *a.ContentType
}

// Endpoint returns the adapter path for a live request or a queued command.
func (a Action) Endpoint() string {
	if a.Command == (web.NodeCommand{}) {
		return a.Path
	}

	if path := a.Command.PanelPath(); path != "" {
		return web.NodeAPIPrefix + path
	}

	return ""
}

func (a Action) publicShareRead() bool {
	return a.Method == http.MethodGet && strings.HasPrefix(a.Endpoint(), web.ShareEndpointPrefix)
}

func (op Operation) monitorExpired(now time.Time) bool {
	if !op.Command || op.Deadline.IsZero() {
		return false
	}

	if op.Action.telegramBackup() && !op.Dispatched {
		return !op.Deadline.After(now)
	}

	if op.Local {
		return now.After(op.Deadline.Add(localResultGrace))
	}

	if op.Running && op.Action.Endpoint() == web.NodeAPIPrefix+web.UpdateResource {
		return now.After(op.Deadline.Add(installjob.UpdateTimeout + time.Minute))
	}

	if op.Running && op.Action.Endpoint() == web.NodeAPIPrefix+web.KernelInstallationResource {
		return now.After(op.Deadline.Add(installjob.KernelInstallationTimeout + time.Minute))
	}

	return now.After(op.Deadline.Add(5 * time.Minute))
}

func (op Operation) transientRead() bool {
	return op.Version == 0 && op.Action.Method == http.MethodGet && op.Action.RequestKey == ""
}

func (op Operation) viewRead() bool {
	if !op.transientRead() {
		return false
	}

	path, versioned := strings.CutPrefix(op.Action.Endpoint(), web.NodeAPIPrefix)
	if !versioned {
		return op.Action.publicShareRead()
	}

	if path == keyClients {
		return true
	}

	// Editors read immutable configuration snapshots too. They must remain
	// available while a background command is running, just like page views.
	if resource, ok := web.NodeResource(path, http.MethodGet); ok && resource.Revisioned && resource.Allows(http.MethodGet) && !resource.Master {
		return true
	}

	_, stream, valid := web.ViewPath(path)
	if valid && !stream {
		return true
	}

	_, supported := web.LiveResource(path)

	return supported && !strings.HasSuffix(path, "/stream")
}

func newControl() control {
	return control{
		ID: data.Token(16), Epoch: 1, Version: 1, Nodes: map[string]Node{}, Invites: map[string]invitation{},
		Operations: map[string][]Operation{}, Reconciled: map[string]uint64{}, Users: map[string]User{},
	}
}

func readControl(ctx context.Context, db store.Queryer) (control, error) {
	return store.Read[control](ctx, db, masterDocument)
}

func readReport(ctx context.Context, db store.Queryer, node string) (Report, error) {
	report, err := store.Read[Report](ctx, db, reportPrefix+node)
	if errors.Is(err, sql.ErrNoRows) {
		return Report{}, nil
	}

	return report, err
}

const tokenDigestLength = 2 * sha256.Size

func tokenDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func safeLabel(label string) bool {
	return label == strings.TrimSpace(label) && len(label) >= 1 && len(label) <= 128 && !strings.ContainsAny(label, "\x00\r\n\t")
}
