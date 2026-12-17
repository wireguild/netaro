// Package panel runs the VPN manager, its administrative API and background tasks.
package panel

import (
	"context"
	"database/sql"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/panel/exithistory"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/panel/sysmetrics"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/protection/templates"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

const statusFile = "status.json"

// Panel coordinates the API, stored settings and VPN manager.
type Panel struct {
	protection             gatewayProtection
	mapSamples             web.ViewCache[*web.MapSnapshot]
	mapFeed                web.MapFeed
	cfg                    Config
	activeConfig           atomic.Pointer[Config]
	webRuntimeDir          string
	webMu                  sync.Mutex
	webPending             *webruntime.Publication
	store                  *state.Store
	db                     *sql.DB
	clusterShareBase       atomic.Pointer[func() string]
	auth                   *auth.Service
	templates              *templates.Store
	routes                 *router.Engine
	tls                    *certificates.Manager
	tlsJob                 sync.Mutex
	network                atomicNetwork
	trafficView            atomic.Pointer[trafficSnapshot]
	liveTraffic            atomic.Pointer[liveTrafficSample]
	exitCapture            *exitTrafficCapture // protected by targetMu
	exitHistory            atomic.Pointer[exithistory.Store]
	exitHistoryMu          sync.Mutex
	exitHistoryChange      time.Time // protected by exitHistoryMu
	exitHistoryProbe       map[string]exitProbeLatency
	lastExitProbes         map[string]exitProbeObservation
	targetMu               sync.Mutex
	dnsHistoryTrimmedLimit int64 // protected by targetMu
	serverWatch            serverWatch
	serverActivity         atomic.Pointer[serverActivity]
	metrics                sysmetrics.Collector
	viewSamples            web.ViewCache[*web.ViewFrame]
	viewStreams            web.ViewStreams
	shareStreams           web.ViewStreams
	catalogOrders          catalogOrderCache
	trigger                chan struct{}
	reload                 chan struct{}
	renew                  chan struct{}
	updateCheck            chan struct{}
	listMu                 sync.Mutex
	listDownload           chan struct{}
	listJobs               sync.Map
	feeds                  routelist.FeedCache
	engineMu               sync.Mutex
	updateMu               sync.Mutex
	nextUpdateLookup       time.Time // guarded by updateMu
	updateRunMu            sync.Mutex
	eventMu                sync.Mutex
	journal                *operations.Journal
	openedAt               time.Time
	chatLinks              chatlink.Registry
}

// Open initializes a local panel with the supplied configuration.
func Open(cfg Config) (*Panel, error) {
	st, err := state.Open(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	a, err := auth.Open(cfg.DataDir, cfg.Password)
	if err != nil {
		return nil, err
	}

	if err := initTelegramBackupRevision(st); err != nil {
		return nil, err
	}

	return newPanel(cfg, nil, st, a), nil
}

// OpenCluster opens a panel backed by the node database.
func OpenCluster(ctx context.Context, cfg Config, db *sql.DB) (*Panel, error) {
	cfg.Discovery.Database = db

	st, err := state.OpenSQLite(db)
	if err != nil {
		return nil, err
	}

	a, err := auth.OpenSQLite(ctx, db, data.Token(24))
	if err != nil {
		return nil, err
	}

	if err := initTelegramBackupRevision(st); err != nil {
		return nil, err
	}

	return newPanel(cfg, db, st, a), nil
}

func newPanel(cfg Config, db *sql.DB, st *state.Store, a *auth.Service) *Panel {
	runtime := store.Runtime{Dir: cfg.DataDir, DB: db}
	p := &Panel{
		cfg: cfg, store: st, db: db, auth: a, templates: templates.New(runtime), routes: router.NewStored(runtime, cfg.Routing),
		journal: operations.New(cfg.DataDir, db, cluster.OperationKeyTTL), openedAt: time.Now(),
		trigger: make(chan struct{}, 1), reload: make(chan struct{}, 1), listDownload: make(chan struct{}, 1),
		renew: make(chan struct{}, 1), updateCheck: make(chan struct{}, 1),
	}
	a.OnSecurityEvent = p.notifySecurityEvent
	p.tls = p.openCertificates()

	return p
}

func (p *Panel) shareBase(state data.Object) string {
	if base := p.clusterShareBase.Load(); base != nil {
		return (*base)()
	}

	return p.address(state) + "/s/"
}

func (p *Panel) publicHost(state data.Object) string {
	return data.Or(data.String(data.Map(state[keySettings])[keyPublicHost]), p.config().TLSDomain, p.config().PublicHost)
}

func (p *Panel) address(state data.Object) string {
	host := p.publicHost(state)
	if p.cfg.TLSMode != webruntime.TLSOff {
		host = p.tls.Host()
	}

	return p.addressForHost(host)
}

func (p *Panel) addressForHost(host string) string {
	protocol := schemeHTTP
	if p.cfg.TLSMode != webruntime.TLSOff {
		protocol = schemeHTTPS
	}

	if strings.HasPrefix(p.cfg.Host, "127.") || p.cfg.Host == ipv6LoopbackAddress {
		host = p.cfg.Host
	}

	return protocol + "://" + net.JoinHostPort(data.Or(host, ipv4LoopbackAddress), p.cfg.Port)
}

func (p *Panel) publishStatus() error {
	return p.runtimeStorage().WriteJSON(statusFile, data.Object{
		keyURL: p.address(p.store.Snapshot()) + p.config().Base + "/", keyTLS: p.tls.Status(),
	})
}

func (p *Panel) config() Config {
	if current := p.activeConfig.Load(); current != nil {
		return *current
	}

	return p.cfg
}
