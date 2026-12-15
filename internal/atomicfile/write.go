// Package atomicfile publishes complete files atomically.
package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Write publishes contents at path with an atomic rename.
func Write(path string, contents []byte, mode os.FileMode) error {
	return atomicFile(path, contents, mode, os.Rename, false)
}

// Create publishes a complete file only if the destination is absent.
// If syncing the directory fails, it reports the error even after publication.
func Create(path string, contents []byte, mode os.FileMode) error {
	return atomicFile(path, contents, mode, os.Link, true)
}

// SyncParent persists changes to the directory entry for path.
func SyncParent(path string) error {
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}

	return errors.Join(parent.Sync(), parent.Close())
}

func atomicFile(path string, contents []byte, mode os.FileMode, publish func(string, string) error, requireDirSync bool) error {
	return publishStream(path, mode, publish, requireDirSync, func(w io.Writer) error {
		_, err := w.Write(contents)
		return err
	})
}

// WriteStream publishes a file only after write has completed successfully.
func WriteStream(path string, mode os.FileMode, write func(io.Writer) error) error {
	return publishStream(path, mode, os.Rename, false, write)
}

func publishStream(path string, mode os.FileMode, publish func(string, string) error, requireDirSync bool, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	file, err := os.CreateTemp(dir, ".netaro-*")
	if err != nil {
		return err
	}
	defer cleanup.Remove(file.Name())
	defer cleanup.Close(file)

	if err := file.Chmod(mode); err != nil {
		return err
	}

	if err := write(file); err != nil {
		return err
	}

	if err := file.Sync(); err != nil {
		return err
	}

	if err := file.Close(); err != nil {
		return err
	}

	if err := publish(file.Name(), path); err != nil {
		return err
	}

	if err := SyncParent(path); err != nil && requireDirSync {
		return err
	}

	return nil
}
