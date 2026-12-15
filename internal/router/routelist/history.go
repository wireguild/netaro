package routelist

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

// SubscriptionHistoryLimit excludes the current version.
const SubscriptionHistoryLimit = 3

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Use the on-disk line encoding for both hashing and persistence.
func (u Update) writeLines(dst io.Writer) error {
	w := bufio.NewWriter(dst)
	for _, entry := range u.entries {
		if _, err := w.WriteString(entry); err != nil {
			return err
		}

		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}

	if len(u.entries) == 0 {
		_ = w.WriteByte('\n')
	}

	return w.Flush()
}

// Version returns the SHA-256 digest of the entries in their on-disk encoding.
func (u Update) Version() string {
	h := sha256.New()
	_ = u.writeLines(h) // hash.Hash writes never fail.

	return hex.EncodeToString(h.Sum(nil))
}

func (u Update) writeCache(storage store.Runtime, path string) error {
	if storage.DB == nil {
		return atomicfile.WriteStream(filepath.Join(storage.Dir, path), 0o600, u.writeLines)
	}
	// SQLite binds the whole BLOB. Allocate its final size once.
	var raw bytes.Buffer

	size := len(u.entries)
	for _, entry := range u.entries {
		size += len(entry)
	}

	raw.Grow(size)

	if err := u.writeLines(&raw); err != nil {
		return err
	}

	return storage.Write(path, raw.Bytes())
}

func (s Source) historicalPath(version string) string {
	return cachePath("", s) + "." + version + domainCacheExt
}

func (s Source) validVersion(version string) bool {
	if s.Kind != KindSubscription || len(version) != sha256.Size*2 || cachePath("", s) == "" {
		return false
	}

	_, err := hex.DecodeString(version)

	return err == nil
}

// Forget removes the specified historical version from storage.
func (s Source) Forget(storage store.Runtime, version string) {
	if s.validVersion(version) {
		_ = storage.Remove(s.historicalPath(version))
	}
}

// A panel revision selects its cache by digest. Older installations kept
// the active list under an unversioned name. Never use that file for a
// different revision, even if a previous process stopped mid-refresh.
func (s Source) readVersion(storage store.Runtime, version string) ([]byte, error) {
	if !s.validVersion(version) {
		return nil, errFormat
	}

	b, err := storage.Read(s.historicalPath(version))
	if errors.Is(err, os.ErrNotExist) {
		b, err = storage.Read(cachePath("", s))
		if err == nil && digest(b) != version {
			return nil, os.ErrNotExist
		}
	}

	return b, err
}

// Restore verifies a saved version against its digest and returns it as a pending update.
func (s Source) Restore(storage store.Runtime, version string) (Update, error) {
	b, err := s.readVersion(storage, version)
	if err != nil || len(b) < 2 || digest(b) != version {
		return Update{}, errFormat
	}

	return Update{source: s, entries: strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")}, nil
}

// StageSubscription writes only the content-addressed object. The panel
// publishes it by committing version together with the other list fields.
// No undo is required if the process exits between these two operations.
func (u Update) StageSubscription(storage store.Runtime) (string, int, error) {
	if u.source.Kind != KindSubscription || cachePath("", u.source) == "" || u.partial != nil || len(u.entries) == 0 {
		return "", 0, errFormat
	}

	version := u.Version()
	path := u.source.historicalPath(version)
	// Reuse committed history and complete writes left by an interrupted
	// refresh. Verify existing data before making it active again.
	if matchesVersion(storage, path, version) {
		return version, len(u.entries), nil
	}

	if err := u.writeCache(storage, path); err != nil {
		return "", 0, err
	}

	return version, len(u.entries), nil
}

func matchesVersion(storage store.Runtime, path, version string) bool {
	if storage.DB != nil {
		b, err := storage.Read(path)
		return err == nil && digest(b) == version
	}

	f, err := os.Open(filepath.Join(storage.Dir, path))
	if err != nil {
		return false
	}

	h := sha256.New()
	_, err = io.Copy(h, f)
	cleanup.Close(f)

	return err == nil && hex.EncodeToString(h.Sum(nil)) == version
}

// PruneSubscription runs under the list writer lock after a successful
// metadata commit. This also collects objects abandoned by earlier crashes.
func PruneSubscription(storage store.Runtime, row data.Object) error {
	s := ReadSource(row)

	current := data.String(row["version"])
	if !s.validVersion(current) {
		return errFormat
	}

	keep := [1 + SubscriptionHistoryLimit]string{s.historicalPath(current)}

	history := data.Rows(row["history"])
	if len(history) > len(keep)-1 {
		return errFormat
	}

	for i, h := range history {
		version := data.String(h["version"])
		if !s.validVersion(version) {
			return errFormat
		}

		keep[i+1] = s.historicalPath(version)
	}

	prefix := cachePath("", s) + "."
	if storage.DB != nil {
		return storage.Prune(prefix+strings.Repeat("?", sha256.Size*2)+domainCacheExt, keep[:])
	}

	dir := filepath.Dir(prefix)

	f, err := os.Open(filepath.Join(storage.Dir, dir))
	if err != nil {
		return err
	}
	defer cleanup.Close(f)

	for {
		names, err := f.Readdirnames(64)
		for _, name := range names {
			path := filepath.Join(dir, name)
			if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, domainCacheExt) || slices.Contains(keep[:], path) {
				continue
			}

			if s.validVersion(strings.TrimSuffix(strings.TrimPrefix(path, prefix), domainCacheExt)) {
				if e := storage.Remove(path); e != nil {
					return e
				}
			}
		}

		if err == io.EOF {
			return nil
		}

		if err != nil {
			return err
		}
	}
}

// SaveSubscription stores the new version and returns an undo operation for
// metadata write failures. The caller must serialize updates until commit.
func (u Update) SaveSubscription(storage store.Runtime) (int, func() error, error) {
	path := cachePath("", u.source)
	if path == "" || u.source.Kind != KindSubscription || u.partial != nil || len(u.entries) == 0 {
		return 0, nil, errFormat
	}

	archive, err := u.archivePrevious(storage, path)

	missing := archive == "" && errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return 0, nil, err
	}

	if archive == path {
		return len(u.entries), nil, nil
	}

	if err := u.writeCache(storage, path); err != nil {
		return 0, nil, err
	}

	undo := func() error {
		if missing {
			return storage.Remove(path)
		}

		if archive == "" {
			return storage.Write(path, []byte{}) // Empty BLOB, not SQL NULL.
		}

		return copyCache(storage, archive, path)
	}

	return len(u.entries), undo, nil
}

// archivePrevious returns the active path if unchanged, or an empty name
// for an empty cache. The caller serializes access through the entire update.
func (u Update) archivePrevious(storage store.Runtime, path string) (string, error) {
	if storage.DB == nil {
		f, err := os.Open(filepath.Join(storage.Dir, path))
		if err != nil {
			return "", err
		}
		defer cleanup.Close(f)

		h := sha256.New()

		n, err := io.Copy(h, f)
		if err != nil || n == 0 {
			return "", err
		}

		previous := hex.EncodeToString(h.Sum(nil))
		if previous == u.Version() {
			return path, nil
		}

		archive := u.source.historicalPath(previous)

		return archive, writeArchive(storage, archive, io.NewSectionReader(f, 0, n))
	}

	raw, err := storage.Read(path)
	if err != nil || len(raw) == 0 {
		return "", err
	}

	previous := digest(raw)
	if previous == u.Version() {
		return path, nil
	}

	archive := u.source.historicalPath(previous)

	return archive, storage.Write(archive, raw)
}

func copyCache(storage store.Runtime, src, dst string) error {
	if storage.DB != nil {
		raw, err := storage.Read(src)
		if err != nil {
			return err
		}

		return storage.Write(dst, raw)
	}

	f, err := os.Open(filepath.Join(storage.Dir, src))
	if err != nil {
		return err
	}
	defer cleanup.Close(f)

	return writeArchive(storage, dst, f)
}

func writeArchive(storage store.Runtime, dst string, f io.Reader) error {
	return atomicfile.WriteStream(filepath.Join(storage.Dir, dst), 0o600, func(w io.Writer) error {
		_, err := io.Copy(w, f)
		return err
	})
}
