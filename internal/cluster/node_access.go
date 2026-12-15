package cluster

import (
	"context"
	"database/sql"
	"errors"

	"github.com/wireguild/netaro/internal/store"
)

const nodeAccessDocument = "cluster/node-access"

func (m *Master) checkNodeAccess(ctx context.Context, id string) error {
	allowed, err := store.Read[map[string]bool](ctx, m.db, nodeAccessDocument)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !allowed[id] {
		return ErrUnknownNode
	}

	return err
}

func (m *Master) admitSyncBody(id string) (func(), bool) {
	m.syncBodyMu.Lock()
	defer m.syncBodyMu.Unlock()

	if m.syncBodyNodes[id] {
		return nil, false
	}

	select {
	case m.syncBodies <- struct{}{}:
	default:
		return nil, false
	}

	if m.syncBodyNodes == nil {
		m.syncBodyNodes = make(map[string]bool)
	}

	m.syncBodyNodes[id] = true

	return func() {
		m.syncBodyMu.Lock()
		delete(m.syncBodyNodes, id)
		<-m.syncBodies
		m.syncBodyMu.Unlock()
	}, true
}

func initNodeAccess(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	c, err := readControl(ctx, tx)
	if err != nil {
		return err
	}

	if err := writeNodeAccess(ctx, tx, c); err != nil {
		return err
	}

	return tx.Commit()
}

func writeNodeAccess(ctx context.Context, tx *sql.Tx, c control) error {
	allowed := make(map[string]bool)

	for id := range c.Nodes {
		if c.permitsNode(id) {
			allowed[id] = true
		}
	}

	return store.Write(ctx, tx, nodeAccessDocument, allowed)
}
