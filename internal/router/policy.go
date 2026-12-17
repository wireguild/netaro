package router

import (
	"net/netip"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/dockerpolicy"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

// MaxExits is the number of exit identifiers available in saved settings.
const MaxExits = 200

// Slots above MaxExits are reserved for a replacement configured beside a live exit.
const maxExitSlots = proxyworker.MaxExitSlots

const (
	blockMark        = proxyworker.BlockMark
	markBase         = proxyworker.MarkBase
	exitTableBase    = 2000
	exitPriorityBase = 20000
	routingMarkMask  = proxyworker.RoutingMarkMask
	directMark       = proxyworker.DirectMark
	firstExitMark    = markBase + 1
	stickyFlag       = 0x20000000
	quicQueue        = proxyworker.QUICQueue
	quicQueue6       = proxyworker.QUICQueue6
)

const (
	dnsPort   = proxyworker.DNSPort
	httpPort  = proxyworker.HTTPPort
	httpsPort = proxyworker.HTTPSPort
)

const (
	routingNFTTable   = proxyworker.RoutingNFTTable
	ipv6GuardNFTTable = proxyworker.RoutingNFTTable6
	routeClientsChain = "route_clients"
	learnedDomainsSet = proxyworker.LearnedDomainsSet
)

// Runtime states reported in Exit.State.
const (
	ExitDisabled   = "off"
	ExitConnecting = "connecting"
	exitStale      = "stale"
	exitUp         = "up"
	exitError      = "error"
)

// Exit describes a configured traffic exit.
type Exit struct {
	ID, Kind, Interface, Endpoint, State, Error string
	Address                                     string
	Address6                                    netip.Addr
	SOCKSAddress                                string
	Latency                                     float64
	LatencyAt                                   int64
	ProbeAt                                     int64
	ProbeOK                                     *bool
	Number                                      int
	Handshake                                   int64
	Up                                          bool
	UDPAvailable                                *bool
	sourceMark                                  int
	healthProbe                                 bool
}

type routingPolicy struct {
	policy.Table
	Exits                   map[string]Exit
	Options                 map[string]data.Object
	Hold                    bool
	Sources                 map[string]SourceRoute
	MainSource, MainSource6 string
	RulesEnabled            bool
}

// Plan combines the routes and rules for a network configuration.
type Plan struct {
	rulesetSize int
	routingPolicy
	proxySettings
	connectionDefaults map[string]string
	selectedExits      map[string]bool
	Interface          string
	VPNIPv6            string
	IPv6Clients        map[string]string
	DetectDomain       bool
	NeedsDNS           bool
	DNSStats           data.Object `json:"-"`
	SNIStats           data.Object `json:"-"`
	proxyListenerMark  uint32
	QUIC               bool
	quic6Revision      uint32
	Sticky             map[int]bool
	drainingExits      map[int]Exit
	drainingSources    map[int]SourceRoute
	sourceReplacements map[string]SourceRoute
	sampledExitIDs     map[string]string
	Counters6          accounting.Counters          `json:"-"`
	Counters           accounting.Counters          `json:"-"`
	Shaping            data.Object                  `json:"-"`
	RuleCaps           map[int]speeds               `json:"-"`
	RuleCounts         RuleCounters                 `json:"-"`
	RuleGroups         map[string]map[string]int    `json:"-"`
	RuleSample         map[string]map[int][2]string `json:"-"`
	RuleAssignments    map[string]map[string]string `json:"-"`
	KnownDomains       map[netip.Addr]time.Time     `json:"-"`
	KernelFallback     *KernelFallback              `json:"-"`
	Incoming           map[string]SourceRoute       `json:"-"`
	SystemAddress      SourceRoute                  `json:"-"`
	docker             dockerpolicy.Policy
}

// RulesetSize reports the base rules without learned addresses or revision markers.
// Demo and manually constructed plans bypass applyNFT.
func (p *Plan) RulesetSize() int {
	if p.rulesetSize == 0 {
		return len(Render(*p))
	}

	return p.rulesetSize
}

// Render translates the plan into network rules.
func Render(p Plan) string {
	if p.Interface == "" {
		return ""
	}

	return ruleset(p) + ipv6Rules(p) + rateRules(p)
}

// Resolve maps an outbound selection to its routing slot.
func (p routingPolicy) Resolve(out string) int {
	seen := map[string]bool{}

	for {
		switch out {
		case "", policy.SystemSource:
			return directMark
		case policy.OutboundDirect:
			if p.MainSource == "" || p.MainSource == policy.SystemSource {
				return directMark
			}

			out = p.MainSource
		case policy.OutboundBlock:
			return blockMark
		}

		if source := policy.SourceIP(out); source.IsValid() {
			if s := p.Sources[source.String()]; s.Up && s.Number >= 1 && s.Number <= maxSources {
				return sourceMarkBase + s.Number
			}

			return blockMark
		}

		e, exists := p.Exits[out]
		if !exists || p.Hold || seen[out] {
			return blockMark
		}

		seen[out] = true

		u := p.Options[out]
		if data.Bool(u["over_quota"]) {
			action := data.String(u["quota_action"])
			if action != "" && action != policy.QuotaNotify {
				out = action
				continue
			}
		}

		if e.State == ExitConnecting {
			return blockMark
		}

		if e.Up && e.Number >= 1 && e.Number <= maxExitSlots {
			return markBase + e.Number
		}

		out = data.Or(data.String(u["fallback"]), policy.OutboundBlock)
	}
}

// Effective identifies the resolved direct or blocked path, or the numbered tunnel.
func (p Plan) Effective(out string) (path string, tunnel int) {
	mark := p.Resolve(out)
	switch mark {
	case blockMark:
		return policy.OutboundBlock, 0
	case directMark:
		return policy.SystemSource, 0
	default:
		for ip, route := range p.Sources {
			if route.Up && mark == sourceMarkBase+route.Number {
				return ip, 0
			}
		}

		return "", mark - markBase
	}
}

// AllowsDirectInternet reports whether a client policy can use a direct route.
func (p Plan) AllowsDirectInternet(peers []config.Peer) bool {
	if p.Hold {
		return false
	}

	direct := func(out string) bool {
		path, _ := p.Effective(out)
		return policy.IsDirect(path)
	}

	return p.anyDirectPolicy(peers, direct, false)
}

// HasConfiguredDirectInternet includes potential failover routes, independently
// of the current health of an exit or source address.
func (p Plan) HasConfiguredDirectInternet(peers []config.Peer) bool {
	direct := func(out string) bool {
		seen := map[string]bool{}

		// Both quota actions and failure fallbacks can select another exit.
		pending := []string{out}
		for len(pending) > 0 {
			out = pending[len(pending)-1]
			pending = pending[:len(pending)-1]

			if policy.IsDirect(out) {
				return true
			}

			options := p.Options[out]
			if seen[out] || options == nil {
				continue
			}

			seen[out] = true

			if data.Number(options["quota"]) > 0 {
				pending = append(pending, data.String(options["quota_action"]))
			}

			pending = append(pending, data.String(options["fallback"]))
		}

		return false
	}

	return p.anyDirectPolicy(peers, direct, true)
}

func (p Plan) anyDirectPolicy(peers []config.Peer, direct func(string) bool, configured bool) bool {
	allows := func(pol policy.Policy) bool {
		if direct(pol.Default) {
			return true
		}

		for i, rule := range pol.Rules {
			if rule.Disabled {
				continue
			}

			var viaDirect bool
			if configured {
				viaDirect = direct(rule.Outbound) ||
					rule.Quota > 0 && direct(rule.QuotaAction) ||
					len(rule.Balance) > 0 && (direct(rule.BalanceFallback) || slices.ContainsFunc(rule.Balance, direct))
			} else {
				viaDirect = direct(pol.Choice(i).Outbound)
			}

			if !viaDirect {
				continue
			}

			for _, id := range rule.Lists {
				if len(p.Lists.Networks[id]) > 0 || len(p.Lists.Domains[id]) > 0 {
					return true
				}
			}
		}

		return false
	}
	if allows(p.Global) {
		return true
	}

	for _, peer := range peers {
		pol, ok := p.Clients[peer.IP().String()]
		if (configured || peer.Enabled) && ok && allows(pol) {
			return true
		}
	}

	return false
}
