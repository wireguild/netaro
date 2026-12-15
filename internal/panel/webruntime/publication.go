package webruntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
)

// Publication holds staged web runtime files.
type Publication struct {
	files        []publicationFile
	certificates *Certificates
}

type publicationFile struct{ prepared, live string }

// StageReload prepares the runtime files without exposing them to the web process.
func StageReload(dir string, cfg *Config, pairs *Certificates) (*Publication, error) {
	p := &Publication{certificates: pairs}
	if pairs != nil {
		raw, err := pairs.bundle()
		if err != nil {
			return nil, err
		}

		if err := p.stage(dir, CertificateName, raw); err != nil {
			return nil, err
		}
	}

	if cfg != nil {
		raw, err := json.Marshal(cfg)
		if err == nil {
			err = p.stage(dir, configName, raw)
		}

		if err != nil {
			p.Discard()
			return nil, err
		}
	}

	if len(p.files) == 0 {
		return nil, nil
	}

	return p, nil
}

// DiscardStaleCertificates removes a staged publication superseded by issuance.
func (p *Publication) DiscardStaleCertificates(current Certificates) bool {
	if p.certificates == nil || *p.certificates == current {
		return false
	}

	for i, f := range p.files {
		if filepath.Base(f.live) == CertificateName {
			_ = os.Remove(f.prepared)

			p.files = append(p.files[:i], p.files[i+1:]...)

			break
		}
	}

	p.certificates = nil

	return true
}

// Commit publishes the staged files.
func (p *Publication) Commit() error {
	for len(p.files) != 0 {
		f := p.files[0]
		if err := os.Rename(f.prepared, f.live); err != nil {
			return err
		}

		p.files = p.files[1:]
	}

	return nil
}

// Discard releases unpublished files.
func (p *Publication) Discard() {
	if p == nil {
		return
	}

	for _, f := range p.files {
		_ = os.Remove(f.prepared)
	}

	p.files = nil
}

func (p *Publication) stage(dir, name string, raw []byte) error {
	live := filepath.Join(dir, name)

	info, err := os.Lstat(live)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("web runtime path %s is not a regular file", name)
	}

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	prepared := filepath.Join(dir, ".staged-"+data.Token(12))
	if err := atomicfile.Write(prepared, raw, 0o640); err != nil {
		return err
	}

	p.files = append(p.files, publicationFile{prepared, live})

	return nil
}
