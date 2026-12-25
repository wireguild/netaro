package master

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
)

const (
	bundleLimit            = 48 << 20
	maxGatewayArchives     = 64
	gatewayArchiveLifetime = 10 * time.Minute
	masterArchiveName      = "master.bin"
)

type gatewayArchive struct {
	raw      []byte
	at       time.Time
	epoch    int
	revision int
}
type archiveCache struct {
	sync.Mutex
	upload sync.Mutex
	items  map[uuid.UUID]gatewayArchive
}

// Only accept encrypted snapshots from the currently pinned peer. The cache
// never stores decrypted databases or writes client-controlled paths.
func (n *Master) receiveArchive(w http.ResponseWriter, r *http.Request) {
	id, valid := domain.ParseID(r.PathValue("gateway"))

	key := os.Getenv(nodestore.BackupKeyEnv)
	if key == "" || !valid || !agentTLS(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	pin := domain.Digest(r.TLS.PeerCertificates[0].Raw)

	record, readErr := n.BackupRevision(r.Context(), id, pin)
	if readErr != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	epoch, revision := record.Epoch, record.Revision

	if !n.archives.upload.TryLock() {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer n.archives.upload.Unlock()

	box, err := nodestore.Vault(key)
	if err != nil {
		http.Error(w, "backup unavailable", http.StatusServiceUnavailable)
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bundleLimit))
	if err != nil {
		http.Error(w, "invalid archive", http.StatusBadRequest)
		return
	}

	a, err := nodestore.DecodeArchive(box, raw, nodestore.RoleAgent)
	defer clear(a.Storage)
	defer clear(a.Database)

	if err != nil || !bytes.Equal(a.Cert, r.TLS.PeerCertificates[0].Raw) || !bytes.Equal(a.Link.Server, n.Cert) || a.Link.ID != id || a.Link.Epoch != epoch || len(a.Storage) != 32 || a.Revision != revision || time.Since(a.At) > gatewayArchiveLifetime || time.Until(a.At) > time.Minute {
		http.Error(w, "invalid snapshot", http.StatusConflict)
		return
	}

	n.archives.Lock()
	defer n.archives.Unlock()

	if n.archives.items == nil {
		n.archives.items = map[uuid.UUID]gatewayArchive{}
	}

	// Usage and receipts can advance without a configuration change.
	// A delayed upload must not replace a newer snapshot of the same revision.
	if prev, ok := n.archives.items[id]; ok && prev.epoch == epoch && prev.revision == revision && a.At.Before(prev.at) {
		http.Error(w, "stale snapshot", http.StatusConflict)
		return
	}

	total := len(raw)

	for k, v := range n.archives.items {
		if time.Since(v.at) > gatewayArchiveLifetime {
			delete(n.archives.items, k)
		} else if k != id {
			total += len(v.raw)
		}
	}

	if total > bundleLimit {
		http.Error(w, "cluster too large", http.StatusRequestEntityTooLarge)
		return
	}

	n.archives.items[id] = gatewayArchive{raw, a.At, epoch, revision}

	w.WriteHeader(http.StatusNoContent)
}

func (n *Master) members(ctx context.Context) (map[string][]byte, error) {
	n.archives.Lock()
	defer n.archives.Unlock()

	rows, err := n.BackupGateways(ctx)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	files := map[string][]byte{}

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return nil, readErr
		}

		id, epoch, revision := row.ID, row.Epoch, row.Revision

		a, ok := n.archives.items[id]
		if !ok || epoch != a.epoch || revision != a.revision || time.Since(a.at) > gatewayArchiveLifetime || !domain.IsID(id) || len(files) >= maxGatewayArchives {
			return nil, errors.New("incomplete gateway backups")
		}

		files["gateway-"+id.String()+".bin"] = a.raw
	}

	return files, rows.Err()
}

// Exercise the same offline restore as the console before releasing a bundle.
// This also detects changes to membership while the master was being copied.
func (n *Master) packCluster(ctx context.Context, primary, key string, header []byte) (string, error) {
	dir := filepath.Dir(primary)

	files, err := n.members(ctx)
	if err != nil {
		return "", err
	}

	if header != nil {
		if err = rekeyGateways(files, key); err != nil {
			return "", err
		}
	}

	paths := make([]string, 0, len(files))
	for name, raw := range files {
		path := filepath.Join(dir, name)
		if err = privatefile.Create(path, raw); err != nil {
			return "", err
		}

		paths = append(paths, path)
	}

	if n.Recover == nil {
		return "", errors.New("recovery unavailable")
	}

	info, err := n.Recover(filepath.Join(dir, "check"), key, primary, paths)
	if err != nil || !info.Complete || info.Conflict {
		return "", errors.New("incomplete cluster")
	}

	files[masterArchiveName], err = os.ReadFile(primary)
	if err != nil {
		return "", err
	}

	if header != nil {
		files[masterArchiveName] = append(header, files[masterArchiveName]...)
	}

	path := filepath.Join(dir, "netaro.zip")

	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}

	z := zip.NewWriter(file)

	for name, raw := range files {
		var dst io.Writer

		dst, err = z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err == nil {
			_, err = dst.Write(raw)
		}

		if err != nil {
			break
		}
	}

	err = errors.Join(err, z.Close(), file.Close())
	if err != nil {
		return "", err
	}

	stat, err := os.Stat(path)
	if err != nil || stat.Size() > bundleLimit {
		return "", errors.New("bundle size")
	}

	return path, nil
}

// Never use ZIP entry names as filesystem paths. Only accept stored entries,
// with a single shared byte budget even when ZIP metadata is inconsistent.
func unpackCluster(work, path string) ([]string, error) {
	z, err := zip.OpenReader(path)
	// ErrInsecurePath can return an open reader alongside the error.
	if z != nil {
		defer z.Close()
	}

	if err != nil {
		return nil, err
	}

	if len(z.File) == 0 || len(z.File) > 1+maxGatewayArchives {
		return nil, domain.ErrInvalid
	}

	files := []string{""}
	remaining := int64(bundleLimit)

	seen := map[string]bool{}
	for j, f := range z.File {
		if seen[f.Name] || f.Method != zip.Store || !f.Mode().IsRegular() {
			return nil, domain.ErrInvalid
		}

		seen[f.Name] = true

		dest := filepath.Join(work, "archive-"+strconv.Itoa(j))
		if f.Name == masterArchiveName {
			files[0] = dest
		} else {
			id := strings.TrimSuffix(strings.TrimPrefix(f.Name, "gateway-"), ".bin")
			if !domain.ValidID(id) || f.Name != "gateway-"+id+".bin" {
				return nil, domain.ErrInvalid
			}

			files = append(files, dest)
		}

		r, e := f.Open()
		if e != nil {
			return nil, e
		}

		raw, e := io.ReadAll(io.LimitReader(r, remaining+1))
		closeErr := r.Close()

		remaining -= int64(len(raw))
		if e != nil || closeErr != nil || remaining < 0 || len(raw) == 0 {
			return nil, domain.ErrInvalid
		}

		if e = privatefile.Create(dest, raw); e != nil {
			return nil, e
		}
	}

	if files[0] == "" {
		return nil, domain.ErrInvalid
	}

	return files, nil
}
