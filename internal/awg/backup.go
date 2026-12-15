package awg

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

// ServerFiles contains the configuration and the optional files present at capture.
type ServerFiles struct {
	Kind, ConfigName string
	Files            data.Object
}

// AuxiliaryFiles lists the files captured for both backup and restore rollback.
func AuxiliaryFiles() [3]string {
	return [...]string{ClientsTableFile, PresharedKeyFile, ServerPublicKeyFile}
}

// BackupFiles reads the managed configuration even when its container is stopped.
// If a configuration was previously loaded, report unexpected discovery failures.
func (d Discovery) BackupFiles(ctx context.Context, previous *Target, configured bool) (*ServerFiles, error) {
	if d.Managed && d.Database != nil {
		// Read all files from the same revision of the managed document.
		v, err := store.Read[managedVPN](ctx, d.Database, managedDocument)
		if err != nil {
			return nil, fmt.Errorf("read AWG backup configuration: %w", err)
		}

		const conf = DefaultInterface + configExtension

		files := data.Object{conf: v.Config}
		for _, name := range AuxiliaryFiles() {
			if value, ok := v.Files[name]; ok {
				files[name] = value
			}
		}

		return &ServerFiles{Kind: TargetContainer, ConfigName: conf, Files: files}, nil
	}

	target, err := d.FindAfter(ctx, previous)
	if target == nil {
		if configured && err != nil && !errors.Is(err, ErrNoContainer) {
			return nil, fmt.Errorf("find AWG server for backup: %w", err)
		}

		return nil, nil
	}

	return target.backupFiles(ctx)
}

func (target *Target) backupFiles(ctx context.Context) (*ServerFiles, error) {
	raw, err := target.ReadServerFile(ctx, target.ConfigName())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		if !target.Managed {
			if _, statErr := os.Lstat(target.File(target.ConfigName())); errors.Is(statErr, os.ErrNotExist) {
				return nil, nil
			}
		}

		return nil, fmt.Errorf("read AWG backup configuration: %w", err)
	}

	files := data.Object{target.ConfigName(): string(raw)}
	for _, name := range AuxiliaryFiles() {
		raw, err := target.ReadServerFile(ctx, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, fmt.Errorf("read AWG backup file %s: %w", name, err)
		}

		files[name] = string(raw)
	}

	return &ServerFiles{Kind: target.Kind, ConfigName: target.ConfigName(), Files: files}, nil
}
