// Package master serves the control API, administration panel and gateway sync endpoint.
package master

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
)

// Master holds the active web sessions and outstanding profile requests.
type Master struct {
	*nodestore.Store
	imports      atomic.Int32
	restarting   atomic.Bool
	inputs       sync.Map
	traces       sync.Map
	botDials     sync.Map
	web          webSettings
	auth         adminAuth
	releaseCheck sync.Mutex
	validator    nodestore.ResourceValidator
	apiQueue     consoleQueue
	consoleFull  consoleQueue
	sharedQueue  consoleQueue
	compactQueue consoleQueue
	consoleOnce  sync.Once
	consoleRead  chan struct{}
	backup       sync.Mutex
	archives     archiveCache
	detection    chatDetection
	invitation   chatDetection
	launches     sync.Map
	links        sync.Map
	requests     sync.Map
	panelBase    string
	trustedProxy netip.Addr
	PanelPort    int
	panelListen  string
	panelPublic  []string
	Recover      func(out, key, primary string, agents []string) (recovery.Report, error)
}
