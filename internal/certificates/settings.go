package certificates

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/store"
)

// Certificate settings and lock files shared by panel processes.
const (
	SettingsFile = "tls.json"
	SettingsLock = "tls.json.lock"
	WebLock      = "tls-web.lock"
)

// Settings returns the current certificate settings.
func (c *Manager) Settings() data.Object {
	if active := c.activeSettings.Load(); active != nil {
		return *active
	}

	value, err := c.settingsStorage().Object(SettingsFile)
	if err == nil {
		return value
	}

	return nil
}

// EditableSettings returns the settings available for editing.
func (c *Manager) EditableSettings() (data.Object, error) {
	return c.readSettings()
}

// LockSettings serializes changes to certificate settings.
func (c *Manager) LockSettings(ctx context.Context) (*os.File, error) {
	return filelock.Acquire(ctx, filepath.Join(c.options.DataDir, SettingsLock))
}

// UpdateSettings applies changes to certificate settings.
func (c *Manager) UpdateSettings(ctx context.Context, edit func(data.Object) error) error {
	return c.UpdateCertificateSettings(ctx, func(settings data.Object) (*tls.Certificate, error) {
		return nil, edit(settings)
	})
}

// UpdateCertificateSettings reads the committed revision under the lock and publishes it
// by atomic rename. Callers keep network and web-server operations outside it.
func (c *Manager) UpdateCertificateSettings(ctx context.Context, edit func(data.Object) (*tls.Certificate, error)) error {
	lock, err := c.LockSettings(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	c.mu.Lock()
	defer c.mu.Unlock()

	settings, err := c.EditableSettings()
	if err != nil {
		return err
	}

	pair, err := edit(settings)
	if err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := c.settingsStorage().WriteJSON(SettingsFile, settings); err != nil {
		return err
	}

	c.activeSettings.Store(&settings)

	if pair != nil {
		c.pair, c.active, c.issue = pair, Custom, ""
	}

	return nil
}

func (c *Manager) readSettings() (data.Object, error) {
	settings, err := c.settingsStorage().Object(SettingsFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		settings = nil
	case err != nil:
		return nil, fmt.Errorf("read TLS settings: %w", err)
	}

	if settings == nil {
		settings = data.Object{}
	}

	return settings, nil
}

func (c *Manager) settingsStorage() store.Runtime {
	if c.options.Storage.DB == nil {
		return store.Runtime{Dir: c.options.DataDir}
	}

	return c.options.Storage
}
