// Package privatefile creates and reads owner-only files.
package privatefile

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
)

// Read reads a bounded, owner-only regular file inside root.
// Check both the directory entry and the opened file before reading secrets.
func Read(root *os.Root, name string, limit int) ([]byte, error) {
	if limit < 0 || int64(limit) == math.MaxInt64 {
		return nil, errors.New("invalid private file size limit")
	}

	entry, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}

	private := func(f os.FileInfo) bool {
		return f.Mode().IsRegular() && f.Mode().Perm()&0o077 == 0 && f.Size() <= int64(limit)
	}
	if !private(entry) {
		return nil, errors.New("expected a private regular file within the size limit")
	}

	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	if !private(info) || !os.SameFile(entry, info) {
		return nil, errors.New("private file changed while opening")
	}

	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)

		if err != nil {
			return nil, err
		}

		return nil, errors.New("private file exceeds size limit")
	}

	return raw, nil
}

// Create writes and syncs a new file without replacing an existing entry.
func Create(path string, raw []byte) error {
	root, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer root.Close()

	name := filepath.Base(path)

	f, e := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if e != nil {
		return e
	}

	_, e = f.Write(raw)
	info, _ := f.Stat()

	if e = errors.Join(e, f.Sync(), f.Close()); e != nil && info != nil {
		// Leave a replacement alone if the destination changed during the write.
		if entry, err := root.Lstat(name); err == nil && os.SameFile(info, entry) {
			return errors.Join(e, root.Remove(name))
		}
	}

	return e
}
