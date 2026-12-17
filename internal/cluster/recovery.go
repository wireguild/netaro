package cluster

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
)

const recoveryExportDocument = "cluster/recovery-export-pending"

const (
	securityReplicaVersion = 4
	replicaOverheadBytes   = 12 + 16 // Random GCM nonce and authentication tag.
	recoveryKeySize        = 32
)

const interruptedOperationBody = `{"state":"` + opstate.Unknown + `","code":"` + opstate.InterruptedCode + `"}`

var errNoRecoveryReplica = errors.New("node has not received a recovery copy")

type recoveryState struct {
	Control  control             `json:"control"`
	Password json.RawMessage     `json:"password"`
	TOTP     json.RawMessage     `json:"totp,omitempty"`
	Passkeys json.RawMessage     `json:"passkeys,omitempty"`
	Limits   json.RawMessage     `json:"login_limits,omitempty"`
	TLS      json.RawMessage     `json:"tls,omitempty"`
	Archive  []archivedOperation `json:"operation_archive,omitempty"`
}

// ExportInitialRecoveryKey resumes only an unfinished initial export. The
// installer can check for unfinished work without requesting a password.
func ExportInitialRecoveryKey(ctx context.Context, db *sql.DB, password func() (string, error), export func([]byte) error) error {
	return exportInitialKey(ctx, db, password, export, false)
}

// InitPanel installs one master with its own local gateway.
func InitPanel(ctx context.Context, db *sql.DB, password func() (string, error), export func([]byte) error) error {
	return exportInitialKey(ctx, db, password, export, true)
}

// Promote restores master state on a node from a replica.
func Promote(ctx context.Context, db *sql.DB, replica Replica, key []byte, password string) error {
	raw, version, err := replica.decrypt(key)
	if err != nil {
		return err
	}

	var recovered recoveryState
	if err := json.Unmarshal(raw, &recovered); err != nil {
		return err
	}

	c := recovered.Control
	if c.ID == "" || c.ID != replica.Cluster || c.Epoch != replica.Epoch || c.Version != replica.Version || len(recovered.Password) == 0 {
		return errors.New("replica metadata does not match its contents")
	}

	var credentials any = recovered.Password

	totp, limits, passkeys := recovered.TOTP, recovered.Limits, recovered.Passkeys
	if version < 4 {
		passkeys = nil
	}

	if version < 3 || !c.Fenced {
		if password == "" {
			return errors.New("emergency promotion requires a new admin password via --password-file")
		}

		credentials, err = auth.RecoveryPassword(ctx, password, recovered.Password)
		if err != nil {
			return err
		}

		totp, limits, passkeys = nil, nil, nil

		c.resetForEmergencyPromotion()
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	if err := requireRole(ctx, tx, RoleSlave); err != nil {
		return err
	}

	node, err := store.Read[nodeState](ctx, tx, nodeDocument)
	if err != nil {
		return err
	}

	if err := c.verifyPromotion(ctx, tx, node, replica); err != nil {
		return err
	}

	c.Epoch++
	c.RestoredVersion = c.Version
	c.Version++
	c.Fenced = false

	c.Reconciled = map[string]uint64{}
	if c.Users == nil {
		c.Users = map[string]User{}
	}

	if err := store.ClearObservations(ctx, tx, reportPrefix, cachedPrefix, observedPrefix); err != nil {
		return err
	}

	if err := store.ClearArchive(ctx, tx); err != nil {
		return err
	}

	if err := recovered.restoreOperations(ctx, tx, &c, replica.Version, node); err != nil {
		return err
	}

	if err := auth.ClearSessions(ctx, tx); err != nil {
		return err
	}

	if err := writeNodeAccess(ctx, tx, c); err != nil {
		return err
	}

	entries := map[string]any{roleDocument: RoleMaster, masterDocument: c, recoveryDocument: key, auth.PasswordDocument: credentials, auth.TOTPDocument: totp, auth.LimitsDocument: limits, auth.PasskeysDocument: passkeys}
	for name, value := range entries {
		if err := store.Write(ctx, tx, name, value); err != nil {
			return err
		}
	}

	if len(recovered.TLS) > 0 {
		if err := store.WriteRuntime(ctx, tx, certificates.SettingsFile, recovered.TLS); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// LatestReplica returns the latest available cluster replica.
func LatestReplica(ctx context.Context, db *sql.DB) (Replica, error) {
	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return Replica{}, err
	}

	latest, err := readReplicaRevision(ctx, db, node.Cluster)
	if err != nil {
		return Replica{}, err
	}

	if latest.newer(node.Replica.revision()) {
		var replica Replica

		replica.Cluster = node.Cluster
		replica.Epoch, replica.Version, replica.Ciphertext, err = store.Replica(ctx, db, node.Cluster)

		return replica, err
	}

	if node.Replica == nil {
		return Replica{}, errNoRecoveryReplica
	}

	return *node.Replica, nil
}

func exportInitialKey(ctx context.Context, db *sql.DB, password func() (string, error), export func([]byte) error, local bool) error {
	role, err := Role(ctx, db)
	if err != nil {
		return err
	}

	if (role == "" || role == RoleRouter) && password != nil {
		value, err := password()
		if err != nil {
			return err
		}

		if _, err := initMaster(ctx, db, value, true, local, nil); err != nil {
			return err
		}
	} else if role != RoleMaster {
		return fmt.Errorf("cannot export an initial recovery key in role %q", role)
	}

	pending, err := store.Read[bool](ctx, db, recoveryExportDocument)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !pending {
		if password != nil {
			return errors.New("master already initialized")
		}

		return nil
	}

	if err != nil {
		return err
	}

	key, err := KeyForRecovery(ctx, db)
	if err != nil {
		return err
	}

	if err := export(key); err != nil {
		return err
	}

	err = store.Delete(ctx, db, recoveryExportDocument)

	return err
}

func recoveryCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != recoveryKeySize {
		return nil, errors.New("invalid recovery key length")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}

// Fence stops the master from accepting changes and produces its final recovery copy.
func (m *Master) Fence(ctx context.Context) (*Replica, error) {
	if err := m.fence(ctx); err != nil {
		return nil, err
	}

	c, err := readControl(ctx, m.db)
	if err != nil {
		return nil, err
	}

	return m.replica(ctx, c)
}

func (m *Master) fence(ctx context.Context) error {
	c, err := readControl(ctx, m.db)
	if err != nil || c.Fenced {
		return err
	}

	err = m.changeControl(ctx, func(c *control) error { c.Fenced = true; return nil })
	if errors.Is(err, ErrFenced) {
		return nil
	}

	return err
}

func (m *Master) replica(ctx context.Context, requested control) (*Replica, error) {
	m.backupMu.Lock()
	defer m.backupMu.Unlock()

	if cached := m.cached; cached != nil && cached.Epoch == requested.Epoch && cached.Version == requested.Version {
		return cached, nil
	}

	tx, err := m.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer store.Rollback(tx)

	c, err := readControl(ctx, tx)
	if err != nil {
		return nil, err
	}

	if c.ID != requested.ID || c.Epoch != requested.Epoch || c.Version < requested.Version {
		return nil, ErrFenced
	}

	password, err := store.Read[json.RawMessage](ctx, tx, auth.PasswordDocument)
	if err != nil {
		return nil, err
	}

	totp, err := store.Read[json.RawMessage](ctx, tx, auth.TOTPDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	passkeys, err := store.Read[json.RawMessage](ctx, tx, auth.PasskeysDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	limits, err := store.Read[json.RawMessage](ctx, tx, auth.LimitsDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Preserve accepted one-off commands for monitoring without replaying them after promotion.
	for node, operations := range c.Operations {
		durable := operations[:0]
		for _, op := range operations {
			if op.Version != 0 {
				durable = append(durable, op)
			} else if op.Command {
				if op.Result == nil && (!op.Action.telegramBackup() || op.Dispatched) {
					op.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(interruptedOperationBody)}
				}

				durable = append(durable, op)
			}
		}

		c.Operations[node] = durable
	}

	var tlsSettings json.RawMessage

	tlsSettings, err = store.ReadRuntime(ctx, tx, certificates.SettingsFile)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	archive, err := replicaArchive(ctx, tx, c.Version)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	raw, err := json.Marshal(recoveryState{Control: c, Password: password, TOTP: totp, Passkeys: passkeys, Limits: limits, TLS: tlsSettings, Archive: archive})
	if err != nil {
		return nil, err
	}

	aead, err := recoveryCipher(m.key)
	if err != nil {
		return nil, err
	}

	replica := &Replica{Cluster: c.ID, Epoch: c.Epoch, Version: c.Version}
	replica.Ciphertext = aead.Seal(nil, nil, raw, replica.associatedData(securityReplicaVersion)) //nolint:gosec // NewGCMWithRandomNonce requires an empty nonce.
	m.cached = replica

	return replica, nil
}

func (r Replica) associatedData(version int) []byte {
	return fmt.Appendf(nil, "netaro-recovery-v%d:%s:%d:%d", version, r.Cluster, r.Epoch, r.Version)
}

func (replica Replica) decrypt(key []byte) ([]byte, int, error) {
	aead, err := recoveryCipher(key)
	if err != nil {
		return nil, 0, err
	}

	version := securityReplicaVersion

	raw, err := aead.Open(nil, nil, replica.Ciphertext, replica.associatedData(version))
	for err != nil && version > 1 {
		version--
		raw, err = aead.Open(nil, nil, replica.Ciphertext, replica.associatedData(version))
	}

	if err != nil {
		return nil, 0, errors.New("recovery key or replica is invalid")
	}

	return raw, version, nil
}

func (c *control) resetForEmergencyPromotion() {
	c.RetryGeneration = data.Token(16)
	for _, operations := range c.Operations {
		for i := range operations {
			op := &operations[i]
			if op.Action.telegramBackup() && op.Result == nil {
				op.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(interruptedOperationBody)}
			}
		}
	}

	clear(c.Invites)

	for id, member := range c.Nodes {
		if !member.Revoked {
			member.NeedsEnrollment = true
			c.Nodes[id] = member
		}
	}
}

func (c *control) verifyPromotion(ctx context.Context, tx *sql.Tx, node nodeState, replica Replica) error {
	signer, err := nodeSigner(node.Key)
	if err != nil || node.Cluster != c.ID || node.Epoch > c.Epoch {
		return errors.New("replica is incompatible with the local slave identity")
	}

	detached, err := readReplicaRevision(ctx, tx, node.Cluster)
	if err != nil {
		return err
	}

	if detached.newer(replica.revision()) || node.Replica.revision().newer(replica.revision()) {
		return errors.New("the node already has a newer replica")
	}

	c.MasterNode = nodeKeyID(signer.Public())

	return nil
}

func (recovered *recoveryState) restoreOperations(ctx context.Context, tx *sql.Tx, c *control, version uint64, node nodeState) error {
	for _, entry := range recovered.Archive {
		if entry.Revision > version {
			return errors.New("archived operation is newer than its replica")
		}

		if err := writeArchivedOperation(ctx, tx, entry); err != nil {
			return err
		}
	}

	for _, jobs := range c.Operations {
		for i := range jobs {
			op := &jobs[i]
			if op.Result != nil || !op.hasStatus() {
				continue
			}

			if _, err := actionMode(op.Action); err != nil {
				op.Result = operationProblem(http.StatusGone, opstate.TrackingLostCode)
			}
		}
	}

	if err := restorePromotedNodeResult(ctx, tx, c, node); err != nil {
		return err
	}
	// This node will no longer poll for commands. Its local VPN manager only
	// completes the pending profile revocations associated with issued profiles.
	removals := profileRemovals(*c)
	for i := range c.Operations[c.MasterNode] {
		op := &c.Operations[c.MasterNode][i]
		if op.Result == nil && op.hasStatus() && removals[op.ID] == "" {
			op.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(interruptedOperationBody)}
		}
	}

	return archiveCompleted(ctx, tx, c)
}

func restorePromotedNodeResult(ctx context.Context, tx *sql.Tx, c *control, node nodeState) error {
	result := node.Result
	if node.ResultID == "" || result == nil || result.Code < 200 || result.Code > maxResultStatusCode || !json.Valid(result.Body) {
		return nil
	}

	for i := range c.Operations[c.MasterNode] {
		op := &c.Operations[c.MasterNode][i]
		if op.ID != node.ResultID || !op.hasStatus() {
			continue
		}

		if op.Result != nil {
			interrupted := op.Version == 0 && op.Command && !op.Local &&
				op.Result.Code == http.StatusConflict && string(op.Result.Body) == interruptedOperationBody
			if !interrupted {
				return nil
			}
		}

		return c.applyOperationResult(ctx, tx, c.MasterNode, op, result)
	}

	return nil
}
