package master

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

const (
	restorePath         = "/console/recover"
	maxArchivePartBytes = 64 << 20
)

// Restore to a new private directory. The running master and its open
// SQLite database are never overwritten, even if an archive is invalid.
func (n *Master) restore(w http.ResponseWriter, r *http.Request) {
	var pass string

	if r.Method != http.MethodPost || n.Recover == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	reader, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "multipart required", http.StatusBadRequest)
		return
	}

	if !n.backup.TryLock() {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	defer n.backup.Unlock()

	work, err := os.MkdirTemp(n.Dir, "restore-")
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(work)
		}
	}()

	var (
		files  []string
		bundle bool
	)

	for {
		part, e := reader.NextPart()
		if errors.Is(e, io.EOF) {
			break
		}

		if e == nil && part.FormName() == archivePassword && len(files) == 0 && pass == "" {
			pass, e = readArchivePassword(part)
			if e != nil {
				http.Error(w, "invalid password", http.StatusBadRequest)
				return
			}

			continue
		}

		if e != nil || !validBackupPart(part.FormName(), len(files), bundle) {
			http.Error(w, "unexpected archive", http.StatusBadRequest)
			return
		}

		bundle = part.FormName() == "bundle"
		path := filepath.Join(work, strconv.Itoa(len(files)))

		file, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if e != nil {
			http.Error(w, "storage", http.StatusServiceUnavailable)
			return
		}

		size, e := io.Copy(file, io.LimitReader(part, maxArchivePartBytes+1))
		if closeErr := file.Close(); closeErr != nil || e != nil || size == 0 || size > maxArchivePartBytes {
			http.Error(w, "archive size", http.StatusRequestEntityTooLarge)
			return
		}

		files = append(files, path)
	}

	if len(files) == 0 {
		http.Error(w, "master required", http.StatusBadRequest)
		return
	}

	if bundle {
		path := files[0]

		files, err = unpackCluster(work, path)
		if err != nil || os.Remove(path) != nil {
			http.Error(w, "invalid bundle", http.StatusConflict)
			return
		}
	}

	target := filepath.Join(work, "cluster")

	info, err := n.recoverFiles(target, pass, files)
	// An explicit master-only restore returns administrative data and a
	// missing-node report. Bundles and supplied gateway sets must be complete.
	if err != nil || !validRecoverySet(info.Complete, bundle, len(files)) {
		http.Error(w, "incomplete recovery", http.StatusConflict)
		return
	}

	for _, path := range files {
		if os.Remove(path) != nil {
			http.Error(w, "storage", http.StatusServiceUnavailable)
			return
		}
	}

	var password string

	if r.URL.Query().Get("preview") == "1" {
		target = ""
	} else {
		keep = true
		password = info.AdminPassword
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(struct { // #nosec G117 -- This confirmed, non-cacheable response delivers the new admin password once.
		Directory string
		Report    string
		Password  string `json:",omitempty"`
	}{target, info.Text, password})
}

func validRecoverySet(complete, bundle bool, files int) bool {
	return complete || !bundle && files == 1
}

func validBackupPart(name string, count int, bundle bool) bool {
	if count == 0 {
		return name == "master" || name == "bundle"
	}

	return !bundle && count <= maxGatewayArchives && name == "agent"
}
