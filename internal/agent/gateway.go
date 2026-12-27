package agent

import (
	"context"
	"os"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Engine adapters depend only on local tools and the agent store. The router
// reads protocol counters and link state without owning engine lifecycles.
type wgEngine struct {
	*hostRuntime
	peers      map[uuid.UUID]map[string]string
	publicKeys map[uuid.UUID]peerPublicKey
}

type vpnEngine struct {
	*hostRuntime
	configs map[uuid.UUID]daemonState
}

type xrayEngine struct {
	*hostRuntime
	configs  map[uuid.UUID]daemonState
	measured map[uuid.UUID]bool
}

type router struct {
	panel               string
	remotePanel         panelForward
	forwardPorts        string
	forwardCheck        time.Time
	live                map[uuid.UUID]*liveDNS
	dnsCoverage         map[domain.LearnedScope]bool
	installedLive       map[int]*dnsSet
	hookSchema          string
	learnedCounts       map[uuid.UUID]int
	learnedUntil        int64
	spareConfirmed      map[domain.DNSAnswerKey]domain.DNSAnswer
	dockerRetry         time.Time
	dynamicLists        map[uuid.UUID]dynamicList
	installedGeneration uint32
	installedAt         time.Time
	dnsCache            map[uuid.UUID]dnsDecisions
	trafficDigest       string
	writers             map[uuid.UUID]cachedWriter
	accountingDigest    []byte
	sources             meterSources
	ruleUsage           map[domain.RuleUsageKey]int64
	ruleQuotasCleared   bool
	dns                 dnsListeners
	destinations        []domain.DestinationTraffic
	traffic             []domain.RuleTraffic
	trafficAt           time.Time
	trafficHash         string
	learned             map[domain.DNSAnswerKey]domain.DNSAnswer
	checks              map[uuid.UUID]exitCheck
	inspection          inspection
	*hostRuntime
	measureRules     int
	rulesHash        string
	lastLeases       string
	structureHash    string
	policyTemplate   string
	policyToken      string
	installedTargets []string
	hookLayout       string
	refresh          time.Time
	mapped           map[uuid.UUID]checkedMapping
	proxyMeasured    map[uuid.UUID]bool
	readProxy        func(domain.Resource) (map[string]reading, error)
	linkCommand      func(uuid.UUID, ...string) (string, error)
}

type gateway struct {
	awgExits map[uuid.UUID]verifiedExit
	wg       wgEngine
	vpn      vpnEngine
	xray     xrayEngine
	router
}

const (
	envYes = "yes"
	envNo  = "no"
)

func newGateway(env hostRuntime) *gateway {
	g := &gateway{wg: wgEngine{hostRuntime: &env, peers: map[uuid.UUID]map[string]string{}, publicKeys: map[uuid.UUID]peerPublicKey{}}, vpn: vpnEngine{&env, map[uuid.UUID]daemonState{}}, xray: xrayEngine{&env, map[uuid.UUID]daemonState{}, map[uuid.UUID]bool{}}}
	g.router = router{inspection: inspection{wake: make(chan struct{}, 1)}, hostRuntime: &env, proxyMeasured: g.xray.measured, readProxy: func(v domain.Resource) (map[string]reading, error) {
		return g.xray.proxyStats(context.Background(), v.XraySettings())
	}, linkCommand: g.wg.control}

	// Keep explicit settings from older installations. With neither set,
	// discover the budget lazily only on gateways that need inspection.
	parallel, split := os.Getenv("NETARO_PARALLEL_INSPECTION"), os.Getenv("NETARO_SEPARATE_DNS_QUEUE")
	switch {
	case parallel == envYes:
		g.inspection.queueCount = maxInspectionQueues
	case split == envYes:
		g.inspection.queueCount = 2
	case parallel == envNo || split == envNo:
		g.inspection.queueCount = 1
	default:
		g.inspection.adaptive = true
	}

	return g
}

func (w *gateway) remove(v domain.Resource) error {
	delete(w.awgExits, v.ID)
	delete(w.checks, v.ID)
	delete(w.vpn.configs, v.ID)
	delete(w.xray.configs, v.ID)
	delete(w.xray.measured, v.ID)
	delete(w.wg.peers, v.ID)

	if v.IsOpenVPN() || v.IsProxy() {
		return w.stopContainer(v.ID)
	}

	if v.Kind == domain.KindProfile {
		family, err := w.n.localFamily(v.Instance)
		if err != nil {
			return err
		}

		if family == domain.FamilyIKE || family == domain.FamilyOpenVPN {
			return w.vpn.removeClient(v.Peer(), family, v.Suspended)
		}

		if v.Address == "" {
			return nil
		}

		return w.wg.removePeer(v.Peer())
	}

	if v.Kind == domain.KindPolicy {
		return nil
	}

	id := v.ID

	ok, e := w.owned(id)
	if e != nil {
		return e
	}

	if v.IsExit() {
		return w.deleteExit(v, ok)
	}

	if v.IsAWG() && !v.KernelAWG {
		return w.stopContainer(v.ID)
	}

	if v.IsIKE() {
		if e = w.stopContainer(v.ID); e != nil {
			return e
		}
	}

	if !ok {
		return nil
	}

	if v.Kind == domain.KindWireGuard || v.IsIKE() || v.KernelAWG {
		_, e = w.local("", "ip", "link", "del", iface(id))
		return e
	}

	return domain.ErrInvalid
}

func (w *gateway) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (st domain.Status, err error) {
	// AWG must inspect its failed process before its own startup cleanup.
	if v.ImageVar() != "" && !v.IsAWG() {
		defer func() {
			if err != nil {
				err = w.containerFailure(v.ID, err)
			}
		}()
	}

	if v.IsIKE() || v.IsOpenVPN() {
		return st, w.vpn.ensureDaemon(v.Link(), v.Clients(index))
	}

	if v.IsProxy() {
		return st, w.xray.proxyEnsure(v.XraySettings(), v.Clients(index))
	}

	if v.Kind == domain.KindProfile {
		server := index[v.Instance]
		if server.IsProxy() || server.IsIKE() || server.IsOpenVPN() {
			return w.usage[v.ID], nil
		}

		return w.wg.ensurePeer(v.Peer(), v.Enabled(index))
	}

	if v.Kind == domain.KindPolicy {
		return st, nil
	}

	if v.Kind == domain.ExitWARP || v.Kind == domain.ExitSOCKS {
		return st, w.boxExit(domain.EgressSpec{LinkSpec: v.Link(), ExitConfig: v.ExitConfig})
	}

	if v.IsExit() {
		exit := domain.EgressSpec{LinkSpec: v.Link(), ExitConfig: v.ExitConfig}

		check := func() (domain.Status, error) {
			status, e := w.wg.ensureLink(exit.LinkSpec)
			if e == nil {
				e = w.wg.ensureExitPeer(exit)
			}

			return status, e
		}
		if v.IsAWG() && !v.KernelAWG {
			st, err = w.checkAWGExit(v, time.Now(), check)
		} else {
			delete(w.awgExits, v.ID)

			st, err = check()
		}

		if err == nil && v.Address != "" {
			err = w.reversePath(v.ID)
		}

		if err == nil {
			err = w.bindExit(exit)
		}

		if err != nil {
			delete(w.awgExits, v.ID)
		}

		return st, err
	}

	if v.IsTunnel() {
		return w.wg.ensureLink(v.Link())
	}

	return st, domain.ErrInvalid
}
