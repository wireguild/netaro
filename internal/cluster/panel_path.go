package cluster

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

const panelPathDocument = "cluster/panel-path"

// PanelPath returns the configured base path or creates a persistent random one.
func PanelPath(ctx context.Context, db *sql.DB, configured string) (string, error) {
	if configured != "" {
		if !validPanelPath(configured) {
			return "", errors.New("PANEL_BASE_PATH must be a single URL segment and cannot use a reserved route")
		}

		return configured, nil
	}

	base, err := store.Read[string](ctx, db, panelPathDocument)
	if errors.Is(err, sql.ErrNoRows) {
		candidate := randomPanelPath()

		raw := []byte(strconv.Quote(candidate))
		if _, err := db.ExecContext(ctx, "INSERT INTO documents (name, value) VALUES (?, ?) ON CONFLICT(name) DO NOTHING", panelPathDocument, raw); err != nil {
			return "", err
		}

		base, err = store.Read[string](ctx, db, panelPathDocument)
	}

	if err != nil {
		return "", err
	}

	if !validPanelPath(base) {
		return "", errors.New("invalid saved panel path")
	}

	return base, nil
}

// UsePanelPath sets the browser routes before starting the installed panel.
func (m *Master) UsePanelPath(ctx context.Context, configured string) error {
	base, err := PanelPath(ctx, m.db, configured)
	if err != nil {
		return err
	}

	m.panelBase = base

	return nil
}

// PanelBase returns the base path used by the browser routes.
func (m *Master) PanelBase() string { return m.panelBase }

func (m *Master) nodeBase(id string) string {
	return m.panelBase + "/nodes/" + id
}

func randomPanelPath() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

	const length = 15
	// Discard the incomplete final group of byte values to keep the alphabet uniform.
	const limit = 256 / len(alphabet) * len(alphabet)

	var path [1 + length]byte

	path[0] = '/'
	for i := 1; i < len(path); {
		for _, randomByte := range data.Random(len(path) - i) {
			value := int(randomByte)
			if value < limit {
				path[i] = alphabet[value%len(alphabet)]
				i++
			}
		}
	}

	return string(path[:])
}

func validPanelPath(base string) bool {
	segment, ok := strings.CutPrefix(base, "/")
	switch segment {
	case "", "api", "cluster", "healthz", "nodes", "profiles", "s", "static", "users":
		return false
	}

	return ok && ascii.All(segment, func(c byte) bool { return ascii.Word(c) || c == '-' })
}
