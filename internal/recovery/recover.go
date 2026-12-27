// Package recovery restores a consistent set of master and gateway archives.
package recovery

import (
	"bytes"
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Gateway validates agent-specific state in an unpacked archive.
type Gateway interface {
	Target() (domain.Snapshot, int, error)
	VerifySecrets() error
	RecoveryDiagnostics(*strings.Builder, domain.Snapshot) error
}

// Attach binds the offline checks to an unpacked gateway database.
type Attach func(*nodestore.Store) Gateway

// Report separates archive completeness from snapshot compatibility.
// A full set can still contain isolated gateways that cannot be confirmed.
type Report struct {
	Text          string
	Complete      bool
	Conflict      bool
	AdminPassword string `json:"-"`
}

func (attach Attach) Recover(target, key, master string, agents []string) (report Report, err error) {
	box, e := nodestore.Vault(key)
	if e != nil {
		return Report{}, e
	}

	for len(target) > 1 && os.IsPathSeparator(target[len(target)-1]) {
		target = target[:len(target)-1]
	}

	if _, e = os.Lstat(target); e == nil {
		return Report{}, &os.PathError{Op: "recover", Path: target, Err: os.ErrExist}
	} else if !os.IsNotExist(e) {
		return Report{}, e
	}

	// Stage all databases and confirmation files on the destination filesystem.
	// A fatal failure must not expose a master with the old epoch or credentials.
	out, e := os.MkdirTemp(filepath.Dir(target), ".netaro-recovery-")
	if e != nil {
		return Report{}, e
	}
	defer func() {
		if out != "" {
			if cleanupErr := os.RemoveAll(out); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()

	m, b, e := nodestore.Unpack(box, master, nodestore.RoleMaster, filepath.Join(out, nodestore.RoleMaster))
	if e != nil {
		return Report{}, e
	}
	defer func() {
		if m.DB != nil {
			_ = m.Close()
		}
	}()
	// Disable every old invitation and pin, including nodes with missing backups.
	tx, e := m.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return Report{}, e
	}
	defer func() { _ = tx.Rollback() }()

	// Recovery generates a new administrator identity and storage key.
	password := nodestore.NewAdminPassword()

	wanted, e := nodestore.PrepareRecovery(tx, domain.Digest([]byte(password)), syncwire.JobPending, syncwire.JobUnknown)
	if e != nil {
		return Report{}, e
	}

	batch := recoveryBatch{attach: attach, tx: tx, box: box, out: out, wanted: wanted, originalCert: b.Cert, newCert: m.Cert}
	fmt.Fprintf(&batch.info, "master %s release=%s %s\n", b.Format, b.Release, b.At.Format(time.RFC3339))
	fmt.Fprintln(&batch.info, "new administrator identity; enroll TOTP again")

	for j, path := range agents {
		dir := filepath.Join(out, fmt.Sprintf("node-%d", j))
		if err := batch.recoverAgent(path, dir); err != nil {
			return Report{}, err
		}
	}

	for id := range wanted {
		// Even without a gateway archive, the master must be able to
		// deliver its published snapshot after recovery.
		if _, e = batch.publishedSnapshot(id); e != nil {
			return Report{}, e
		}

		fmt.Fprintf(&batch.info, "%s missing\n", id)
	}

	complete := len(wanted) == 0 && batch.issues == nil
	fmt.Fprintf(&batch.info, "complete=%t\n", complete)

	if e = tx.Commit(); e != nil {
		return Report{}, e
	}

	if e = m.Close(); e != nil {
		return Report{}, e
	}

	m.DB = nil

	// Individual bad agent files are reported without withholding healthy nodes.
	if e = os.Rename(out, target); e != nil {
		return Report{}, e
	}

	out = ""

	return Report{Text: batch.info.String(), Complete: complete, Conflict: batch.conflict, AdminPassword: password}, batch.issues
}

type recoveryBatch struct {
	attach       Attach
	tx           *sql.Tx
	box          cipher.AEAD
	out          string
	wanted       map[uuid.UUID]nodestore.RecoveryNode
	originalCert []byte
	newCert      []byte
	info         strings.Builder
	issues       error
	conflict     bool
}

// Route sections are referenced by hash in resource configs. Neither the
// SQLite integrity checks nor a comparison of snapshot bodies covers them.
func (batch *recoveryBatch) publishedSnapshot(id uuid.UUID) (domain.Snapshot, error) {
	s, err := nodestore.ReadPublishedResources(batch.tx, id)
	if err != nil {
		return domain.Snapshot{}, err
	}

	// Check the transfer budget before decoding the master's own sections.
	// The agent's copy may be intact even when the master cannot serve it.
	if err = nodestore.CheckSections(batch.tx, s); err == nil {
		err = s.AttachIndexes(func(hash string) (string, error) {
			return nodestore.ReadSection(batch.tx, hash)
		})
	}

	if err != nil {
		return domain.Snapshot{}, fmt.Errorf("master route sections for %s: %w", id, err)
	}

	return s, nil
}

// Close each agent database before unpacking the next archive, including
// when validation fails and recovery continues with the remaining files.
func (batch *recoveryBatch) recoverAgent(path, dir string) (err error) {
	store, archiveData, e := nodestore.Unpack(batch.box, path, nodestore.RoleAgent, dir)
	if e != nil {
		// Unpack can fail after writing the database but before the
		// pending marker exists. Never publish that partial installation.
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			return errors.Join(e, cleanupErr)
		}

		err := fmt.Errorf("agent file %s: %w", filepath.Base(path), e)
		fmt.Fprintln(&batch.info, err)
		batch.issues = errors.Join(batch.issues, err)

		return nil
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close agent file %s: %w", filepath.Base(path), closeErr))
		}
	}()

	if e = privatefile.Create(filepath.Join(dir, "pending"), nil); e != nil {
		return e
	}

	id := archiveData.Link.ID

	v, ok := batch.wanted[id]
	if !ok || !matches(v, archiveData, batch.originalCert) {
		err := fmt.Errorf("agent file %s: unexpected identity", filepath.Base(path))
		fmt.Fprintln(&batch.info, err)
		batch.issues = errors.Join(batch.issues, err)

		return nil
	}

	a := batch.attach(store)

	s, applied, e := a.Target()
	if e != nil || s.ID != id || s.Epoch != v.Epoch || s.Validate() != nil {
		err := fmt.Errorf("%s invalid snapshot", id)
		fmt.Fprintln(&batch.info, err)
		batch.issues = errors.Join(batch.issues, err)

		return nil
	}

	fmt.Fprintf(&batch.info, "%s release=%s %s master=%d received=%d applied=%d\n", id, archiveData.Release, archiveData.At.Format(time.RFC3339), v.Revision, s.Revision, applied)

	store.Storage = archiveData.Storage

	if e = a.VerifySecrets(); e != nil {
		err := fmt.Errorf("%s incomplete credentials: %w", id, e)
		fmt.Fprintln(&batch.info, err)
		batch.issues = errors.Join(batch.issues, err)

		return nil
	}

	if err := a.RecoveryDiagnostics(&batch.info, s); err != nil {
		batch.issues = errors.Join(batch.issues, fmt.Errorf("%s diagnostics: %w", id, err))
		return nil
	}

	delete(batch.wanted, id)

	expected, e := batch.publishedSnapshot(id)
	if e != nil {
		return e
	}

	if s.Revision != v.Revision || !bytes.Equal(domain.Pack(domain.Snapshot{ID: id, Epoch: v.Epoch, Revision: s.Revision, Items: expected.Items}).Body, domain.Pack(s).Body) {
		batch.conflict = true

		fmt.Fprintf(&batch.info, "%s conflict - isolated\n", id)

		return nil
	}

	if err := RestoreReports(batch.tx, store); err != nil {
		err = fmt.Errorf("%s invalid accounting: %w", id, err)
		fmt.Fprintln(&batch.info, err)
		batch.issues = errors.Join(batch.issues, err)

		return nil
	}

	return restoreIdentity(batch.tx, store, batch.newCert, s, dir, batch.out)
}

// Confirm releases a restored gateway only for the exact pending ID/revision.
func Confirm(dir, revision string) error {
	root, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer root.Close()

	raw, e := root.ReadFile("pending")
	if e != nil || len(raw) == 0 || string(raw) != revision {
		return domain.ErrInvalid
	}

	return root.Remove("pending")
}

func matches(v nodestore.RecoveryNode, a nodestore.Archive, server []byte) bool {
	return domain.IsID(a.Link.ID) && bytes.Equal(a.Link.Server, server) && bytes.Equal(domain.Digest(a.Cert), v.Pin) && a.Link.Epoch == v.Epoch && len(a.Storage) == 32
}
