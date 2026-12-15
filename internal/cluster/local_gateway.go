package cluster

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"database/sql"
	"errors"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/store"
)

// This binding belongs to the installation, never to its recovery replicas.
const localGatewayDocument = "cluster/local-gateway"

// UpgradePanel preserves the administrator and local VPN during a router upgrade.
// The installer stops the old manager before reading its settings.
func UpgradePanel(ctx context.Context, db, node *sql.DB, export func([]byte) error) error {
	if _, err := initMaster(ctx, db, "", true, true, node); err != nil {
		return err
	}

	return InitPanel(ctx, db, nil, export)
}

// HasLocalGateway distinguishes a combined installation from older controllers.
func HasLocalGateway(ctx context.Context, db store.Queryer) (bool, error) {
	id, err := localGatewayID(ctx, db)
	return id != "", err
}

// LocalAgent uses the normal operation queue without a second panel, an
// enrollment token, a network round trip, or a replica of the same database.
func (m *Master) LocalAgent(ctx context.Context) (*Agent, error) {
	n, err := store.Read[nodeState](ctx, m.db, nodeDocument)
	if err != nil {
		return nil, err
	}

	c, err := m.readSyncControl(ctx)
	if err != nil {
		return nil, err
	}

	key, err := nodeSigner(n.Key)
	if err != nil || n.Cluster != c.ID || nodeKeyID(key.Public()) != m.localID || !c.permitsNode(m.localID) {
		return nil, ErrUnknownNode
	}

	return &Agent{db: m.db, local: m, shareBase: m.installURL + "/s/" + m.localID + "."}, nil
}

// UsePanelTLS shares the panel's certificate lifecycle with remote gateways.
func (m *Master) UsePanelTLS(manager *certificates.Manager, renew chan struct{}, cfg *tls.Config) {
	m.certificates, m.renewTLS = manager, renew

	if cfg != nil {
		cfg.MinVersion = tls.VersionTLS13
		cfg.ClientAuth = tls.RequestClientCert
		cfg.CurvePreferences = masterKeyExchanges()
	}
}

func initLocalGateway(ctx context.Context, tx *sql.Tx, c *control) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}

	id := nodeKeyID(key.Public())
	c.Nodes[id] = Node{ID: id, Name: "Netaro", Joined: time.Now().UTC()}

	if err := store.Write(ctx, tx, nodeDocument, nodeState{Key: key.Bytes(), Cluster: c.ID, Epoch: c.Epoch}); err != nil {
		return err
	}

	return store.Write(ctx, tx, localGatewayDocument, id)
}

func localGatewayID(ctx context.Context, db store.Queryer) (string, error) {
	id, err := store.Read[string](ctx, db, localGatewayDocument)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}

	return id, err
}
