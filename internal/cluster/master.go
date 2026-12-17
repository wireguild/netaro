package cluster

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cluster/mapfeed"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection/templates"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

const (
	maxNodeLiveOperations = 128
	maxNodeShareReads     = 8
	localResultGrace      = 15 * time.Second
	localResultRetryDelay = 250 * time.Millisecond
)

const invitationLifetime = 10 * time.Minute

const clusterField = "cluster"

// Master manages node enrollment, reports and operations.
type Master struct {
	rollout             protectionQueue
	localID             string
	localExecutor       atomic.Pointer[localExecutor]
	installURL          string
	panelBase           string
	syncBodies          chan struct{}
	syncBodyMu          sync.Mutex
	syncBodyNodes       map[string]bool
	trustedProxies      []netip.Prefix
	certificates        *certificates.Manager
	fallbackCertificate *x509.Certificate
	webroot             string
	renewTLS            chan struct{}
	db                  *sql.DB
	auth                *auth.Service
	templates           *templates.Store
	key                 []byte
	backupMu            sync.Mutex
	cached              *Replica
	liveMu              sync.Mutex
	live                map[string]map[string]Operation
	pollMu              sync.Mutex
	polls               map[string]*pendingPoll
	syncControl         atomic.Pointer[controlSnapshot]
	nodeViews           web.ViewCache[*nodeView]
	viewSaves           sync.Map // recovery documents being written or saved within the last minute
	resourceViews       web.ViewCache[*web.ViewFrame]
	finiteReads         web.ViewCache[*Result]
	shareReads          web.ViewCache[*Result]
	workspaceOffset     atomic.Uint64
	workspaceMaps       web.ViewCache[*web.MapSnapshot]
	workspaceMapHistory web.MapFeed
	mapFeed             mapfeed.Registry
	viewStreams         web.ViewStreams
	shareStreams        web.ViewStreams
}

// InitMaster initializes master state and returns the recovery key.
func InitMaster(ctx context.Context, db *sql.DB, password string) ([]byte, error) {
	return initMaster(ctx, db, password, false, false, nil)
}

// OpenMaster loads the master from its database.
func OpenMaster(ctx context.Context, db *sql.DB) (*Master, error) {
	if err := requireRole(ctx, db, RoleMaster); err != nil {
		return nil, err
	}

	if err := initNodeAccess(ctx, db); err != nil {
		return nil, fmt.Errorf("open master configuration: %w", err)
	}

	key, err := store.Read[[]byte](ctx, db, recoveryDocument)
	if err != nil {
		return nil, fmt.Errorf("open recovery key: %w", err)
	}

	service, err := auth.OpenSQLite(ctx, db, "")
	if err != nil {
		return nil, err
	}

	service.SetCredentialGuard(updateMasterAuth)

	id, err := localGatewayID(ctx, db)
	if err != nil {
		return nil, err
	}

	return &Master{
		localID: id, db: db, auth: service, key: key,
		templates: templates.New(store.Runtime{DB: db}),
		live:      map[string]map[string]Operation{}, syncBodies: make(chan struct{}, 4),
	}, nil
}

// MasterStatus reads the saved master status.
func MasterStatus(ctx context.Context, db *sql.DB) (any, error) {
	if err := requireRole(ctx, db, RoleMaster); err != nil {
		return nil, err
	}

	c, err := readControl(ctx, db)
	if err != nil {
		return nil, err
	}

	return map[string]any{clusterField: c.ID, "epoch": c.Epoch, "version": c.Version, "fenced": c.Fenced}, nil
}

// KeyForRecovery returns the key used for cluster recovery.
func KeyForRecovery(ctx context.Context, db *sql.DB) ([]byte, error) {
	return store.Read[[]byte](ctx, db, recoveryDocument)
}

// ResetPasskeys resets administrator authentication from the installation console.
func (m *Master) ResetPasskeys(ctx context.Context, password string) error {
	return m.auth.ResetPasskeys(ctx, password)
}

// Result looks up the result of a node operation.
func (m *Master) Result(ctx context.Context, node, id string) (*Result, error) {
	if op, ok := m.liveResult(node, id); ok {
		return op.Result, nil
	}

	c, err := readControl(ctx, m.db)
	if err != nil {
		return nil, err
	}

	return operationResult(ctx, m.db, c, node, id)
}

func initMaster(ctx context.Context, db *sql.DB, password string, exportPending, local bool, prior *sql.DB) ([]byte, error) {
	role, err := Role(ctx, db)
	if err != nil {
		return nil, err
	}

	if role != "" && role != RoleRouter {
		return nil, errors.New("already configured")
	}

	if local && role == RoleRouter && prior == nil {
		return nil, errors.New("upgrading a router requires its node database")
	}

	if prior != nil {
		if !local || role != RoleRouter {
			return nil, errors.New("can only upgrade an existing router")
		}
	} else if _, err := auth.OpenSQLite(ctx, db, password); err != nil {
		return nil, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer store.Rollback(tx)

	if _, err := readControl(ctx, tx); !errors.Is(err, sql.ErrNoRows) {
		if err == nil {
			return nil, errors.New("master already initialized")
		}

		return nil, err
	}

	key := data.Random(recoveryKeySize)
	if err := store.Write(ctx, tx, recoveryDocument, key); err != nil {
		return nil, err
	}

	if exportPending {
		if err := store.Write(ctx, tx, recoveryExportDocument, true); err != nil {
			return nil, err
		}
	}

	c := newControl()

	if local {
		if prior != nil {
			if err := migratePanelSettings(ctx, prior, tx); err != nil {
				return nil, err
			}
		}

		if err := initLocalGateway(ctx, tx, &c); err != nil {
			return nil, err
		}
	}

	if err := store.Write(ctx, tx, masterDocument, c); err != nil {
		return nil, err
	}

	if err := requireRole(ctx, tx, role); err != nil {
		return nil, err
	}

	if err := store.Write(ctx, tx, localPanelDocument, local || role == RoleRouter); err != nil {
		return nil, err
	}

	if err := store.Write(ctx, tx, roleDocument, RoleMaster); err != nil {
		return nil, err
	}

	return key, tx.Commit()
}

func updateMasterAuth(ctx context.Context, tx *sql.Tx, changed bool) error {
	if err := requireRole(ctx, tx, RoleMaster); err != nil {
		return err
	}

	c, err := readControl(ctx, tx)
	if err != nil {
		return err
	}

	if c.Fenced {
		return ErrFenced
	}

	if changed {
		c.Version++
		return store.Write(ctx, tx, masterDocument, c)
	}

	return nil
}
