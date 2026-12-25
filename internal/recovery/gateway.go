package recovery

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// RestoreReports replays totals missing from an older master and
// advances each sender past any sequence already seen by a newer master.
func RestoreReports(master *sql.Tx, a *nodestore.Store) error {
	return nodestore.RestoreReports(master, a)
}

func restoreIdentity(tx *sql.Tx, a *nodestore.Store, server []byte, s domain.Snapshot, dir, out string) error {
	id := s.ID
	a.Link.Server = server
	a.Link.Epoch++
	s.Epoch++

	raw, e := json.Marshal(a.Identity)
	if e != nil {
		return e
	}

	defer clear(raw)

	root, e := os.OpenRoot(out)
	if e != nil {
		return e
	}
	defer root.Close()

	if e = root.WriteFile(filepath.Join(filepath.Base(dir), "identity"), raw, 0o600); e != nil {
		return e
	}

	if e = a.RestorePeer(tx, s); e != nil {
		return e
	}

	if e = root.WriteFile(filepath.Join(filepath.Base(dir), "pending"), []byte(fmt.Sprintf("%s/%d", id, s.Revision)), 0o600); e != nil {
		return e
	}

	if e = root.Rename(filepath.Base(dir), id.String()); e != nil {
		return e
	}

	return nil
}
