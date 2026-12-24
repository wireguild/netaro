// Package rollout selects a locally approved binary. Only the privileged
// installer can promote it, and only after checking its digest again.
package rollout

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const Action = "activate-release"

var (
	ErrRestart = errors.New("restarting to activate a staged release")
	errStage   = errors.New("invalid or stale release")
)

func Valid(digest string) bool {
	b, err := hex.DecodeString(digest)
	return err == nil && len(b) == sha256.Size && digest == strings.ToLower(digest)
}

func Candidate() string { return digestFile("sha256") }
func Installed() string { return digestFile("installed") }
func digestFile(name string) string {
	dir := os.Getenv("NETARO_STAGE")
	if dir == "" {
		return ""
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return ""
	}
	defer root.Close()

	b, err := root.ReadFile(name)

	digest := strings.TrimSpace(string(b))
	if err != nil || !Valid(digest) {
		return ""
	}

	return digest
}

func Request(dir, digest string) error {
	if !Valid(digest) || Candidate() != digest {
		return errStage
	}

	root, err := os.OpenRoot(os.Getenv("NETARO_STAGE"))
	if err != nil {
		return err
	}
	defer root.Close()

	f, err := root.Open("netaro")
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != digest {
		return errStage
	}

	return os.Mkdir(filepath.Join(dir, "activate-"+digest), 0o700)
}
