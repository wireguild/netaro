package awg

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/store"
)

// Docker label and runtime directory for the managed server.
const (
	ManagedLabel    = "io.netaro.awg.sqlite"
	ManagedRunDir   = "/run/netaro"
	managedDocument = "managed-vpn"
)

type managedVPN struct {
	Config       string
	Engine       string
	Files        map[string]string
	Rules        string
	ImportDigest string `json:",omitempty"`
}

// InitManagedVPN initializes the managed VPN in node storage.
func InitManagedVPN(ctx context.Context, db *sql.DB, port int, imported, rules string) error {
	unchanged := errors.New("managed VPN configuration is unchanged")

	err := store.Update(ctx, db, managedDocument, func(v *managedVPN) error {
		var raw, pub string

		if imported != "" {
			c, err := parseManagedConfig(managedHostConfig([]byte(imported)))
			if err != nil {
				return err
			}

			raw = c.Render(false)

			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
			if v.Config != "" {
				// The current configuration can have changed since a successful import.
				if v.ImportDigest == digest || v.ImportDigest == "" && config.Parse(v.Config).Render(false) == raw {
					return unchanged
				}

				return errors.New("cannot import profile because Netaro already owns the VPN configuration")
			}

			pub, err = config.PublicKey(c.Get(config.FieldPrivateKey))
			if err != nil {
				return err
			}

			v.ImportDigest = digest
		} else {
			if v.Config != "" {
				return unchanged
			}

			network, err := initialNetwork(port, DefaultSubnet)
			if err != nil {
				return err
			}

			c, key := generateConfig(port, network, false)
			raw, pub = c.Render(false), key
		}

		v.Config, v.Engine, v.Rules = raw, EngineGo, rules
		v.Files = map[string]string{ServerPublicKeyFile: pub + "\n", PresharedKeyFile: config.PSK() + "\n", ClientsTableFile: "[]\n"}

		return nil
	})
	if errors.Is(err, unchanged) {
		return nil
	}

	return err
}

// ManagedVPNPort reads the configured port for Docker's initial publication.
func ManagedVPNPort(ctx context.Context, db *sql.DB) (int, error) {
	v, err := store.Read[managedVPN](ctx, db, managedDocument)
	if err != nil {
		return 0, err
	}

	c, err := parseManagedConfig([]byte(v.Config))
	if err != nil {
		return 0, err
	}

	return c.Port(), nil
}

// GuardManagedVPN blocks the published listener until the slave has restored
// the local policy. Docker can start independently of the remote master.
func GuardManagedVPN(ctx context.Context, db *sql.DB) error {
	port, err := ManagedVPNPort(ctx, db)
	if errors.Is(err, sql.ErrNoRows) {
		return (Discovery{Database: db}).RestoreBootIngress(ctx)
	}

	if err != nil {
		return err
	}

	return installIngress(ingressRules([]udpPublication{{HostPort: strconv.Itoa(port)}}), ctx)
}

// PrepareManagedVPN runs in the VPN network namespace. The file is exposed to
// awg-quick only after the firewall transaction has succeeded.
func PrepareManagedVPN(ctx context.Context, db *sql.DB) error {
	v, err := store.Read[managedVPN](ctx, db, managedDocument)
	if err != nil {
		return err
	}

	if _, err := parseManagedConfig([]byte(v.Config)); err != nil {
		return err
	}

	if v.Rules == "" {
		return errors.New("managed VPN has no startup firewall rules")
	}

	if v.Engine != EngineGo && v.Engine != EngineKernel {
		return errors.New("invalid managed AmneziaWG engine")
	}

	local := Target{HostLocal: true}
	if _, err := local.Net(ctx, v.Rules, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply managed VPN startup firewall: %w", err)
	}

	if err := os.MkdirAll(ManagedRunDir, 0o700); err != nil {
		return err
	}

	if err := writeEngineMarker(filepath.Join(ManagedRunDir, DefaultInterface+engineMarkerSuffix), v.Engine); err != nil {
		return err
	}

	return atomicfile.Write(filepath.Join(ManagedRunDir, DefaultInterface+configExtension), []byte(v.Config), 0o600)
}

// SaveStartupRules persists the network rules to apply at startup.
func (t *Target) SaveStartupRules(ctx context.Context, rules string) error {
	return store.Update(ctx, t.Database, managedDocument, func(v *managedVPN) error {
		if v.Config == "" {
			return errors.New("managed VPN configuration is missing")
		}

		v.Rules = rules

		return nil
	})
}

// EngineChoice reads the selected server engine.
func (t *Target) EngineChoice(ctx context.Context) (string, error) {
	if t.Managed {
		v, err := store.Read[managedVPN](ctx, t.Database, managedDocument)
		return v.Engine, err
	}

	path, err := t.EngineMarkerPath(ctx)
	if err != nil {
		return "", err
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EngineKernel, nil
		}

		return "", err
	}

	if !info.Mode().IsRegular() {
		return "", errors.New("AWG engine marker is not a regular file")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EngineKernel, nil
		}

		return "", err
	}

	// Match the Bash command substitution in awg-quick. It drops NULs
	// and trailing line feeds while preserving other whitespace.
	choice := strings.ReplaceAll(string(raw), "\x00", "")
	if strings.TrimRight(choice, "\n") == EngineGo {
		return EngineGo, nil
	}

	return EngineKernel, nil
}

// SetEngineChoice saves the selected server engine.
func (t *Target) SetEngineChoice(ctx context.Context, dst string) error {
	if t.Managed {
		return store.Update(ctx, t.Database, managedDocument, func(v *managedVPN) error {
			v.Engine = dst
			return nil
		})
	}

	path, err := t.EngineMarkerPath(ctx)
	if err != nil {
		return err
	}

	return writeEngineMarker(path, dst)
}

// ReadServerFile reads a file from the server configuration.
func (t *Target) ReadServerFile(ctx context.Context, name string) ([]byte, error) {
	if !t.Managed {
		if name == t.ConfigName() {
			path, err := t.ConfigPath(ctx)
			if err != nil {
				return nil, err
			}

			return os.ReadFile(path)
		}

		return os.ReadFile(t.File(name))
	}

	v, err := store.Read[managedVPN](ctx, t.Database, managedDocument)
	if err != nil {
		return nil, err
	}

	if name == t.ConfigName() {
		return []byte(v.Config), nil
	}

	value, ok := v.Files[name]
	if !ok {
		return nil, os.ErrNotExist
	}

	return []byte(value), nil
}

// WriteServerFile writes a file to the server configuration.
func (t *Target) WriteServerFile(ctx context.Context, name string, raw []byte) error {
	if !t.Managed {
		return atomicfile.Write(t.File(name), raw, 0o600)
	}

	return store.Update(ctx, t.Database, managedDocument, func(v *managedVPN) error {
		if v.Files == nil {
			return errors.New("managed VPN configuration is missing")
		}

		if raw == nil {
			delete(v.Files, name)
		} else {
			v.Files[name] = string(raw)
		}

		return nil
	})
}

func (t *Target) saveManagedConfig(ctx context.Context, next *config.Config, restart bool) error {
	previous, err := t.ReadServerFile(ctx, t.ConfigName())
	if err != nil {
		return err
	}

	if err := writeManagedConfig(ctx, t.Database, []byte(next.Render(false))); err != nil {
		return err
	}

	apply := func(ctx context.Context, c *config.Config) error {
		if restart {
			id := t.ContainerID
			if err := t.Restart(ctx); err != nil {
				return err
			}

			return t.waitForPort(ctx, id, c.Port())
		}

		path, err := t.ConfigPath(ctx)
		if err != nil {
			return err
		}

		return t.syncConfig(ctx, path, c)
	}
	if err := apply(ctx, next); err != nil {
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
		defer cancel()

		if restoreErr := writeManagedConfig(recoveryCtx, t.Database, previous); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}

		return errors.Join(err, apply(recoveryCtx, config.Parse(string(previous))))
	}

	return nil
}

func parseManagedConfig(raw []byte) (*config.Config, error) {
	c := config.Parse(string(raw))
	if !c.HasInterface || !config.ValidKey(c.Get(config.FieldPrivateKey)) || !config.ValidPort(c.Port()) || !c.Network().IsValid() {
		return nil, errors.New("invalid managed AmneziaWG configuration")
	}

	return c, nil
}

func writeEngineMarker(path, engine string) error {
	if engine == EngineGo {
		return atomicfile.Write(path, []byte(EngineGo+"\n"), 0o600)
	}

	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return nil
}

func writeManagedConfig(ctx context.Context, db *sql.DB, raw []byte) error {
	raw = managedHostConfig(raw)
	if _, err := parseManagedConfig(raw); err != nil {
		return err
	}

	return store.Update(ctx, db, managedDocument, func(v *managedVPN) error {
		if v.Config == "" {
			return errors.New("managed VPN configuration is missing")
		}

		v.Config = string(raw)

		return nil
	})
}
