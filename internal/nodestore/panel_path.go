package nodestore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/wireguild/netaro/internal/privatefile"
)

const PanelPathFile = "panel.path"

func validPanelPath(path []byte) bool {
	return (len(path) == 10 || len(path) == 48) && !slices.ContainsFunc(path, func(c byte) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'f')
	})
}

// EnsurePanelPath upgrades old masters before opening the HTTPS listener.
func EnsurePanelPath(dir string) ([]byte, error) {
	path, err := ReadPanelPath(dir)
	if err != nil || len(path) == 10 {
		return path, err
	}

	var raw [5]byte

	_, _ = rand.Read(raw[:])
	next := []byte(hex.EncodeToString(raw[:]))

	temp, err := os.CreateTemp(dir, ".panel-path-*")
	if err != nil {
		return nil, err
	}

	defer func() { _ = os.Remove(temp.Name()) }()

	_, err = temp.Write(next)
	if err = errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return nil, err
	}

	target := filepath.Join(dir, PanelPathFile)
	if len(path) == 0 {
		err = os.Link(temp.Name(), target)
		if errors.Is(err, os.ErrExist) {
			return ReadPanelPath(dir)
		}
	} else {
		err = os.Rename(temp.Name(), target)
	}

	return next, err
}

// ReadPanelPath also accepts pre-upgrade archives for migration.
func ReadPanelPath(dir string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	path, err := privatefile.Read(root, PanelPathFile, 48)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if !validPanelPath(path) {
		return nil, errors.New("invalid panel.path")
	}

	return path, nil
}
