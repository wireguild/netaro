package router

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
	"github.com/wireguild/netaro/internal/router/sourcehealth"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

const (
	sourceMarkBase      = routemark.SourceBase
	sourceProbeMarkBase = routemark.ProbeBase
	// The panel permits 16 outgoing IPs. Extra slots let all of them
	// change path while their previous TCP connections are still draining.
	maxOutgoingSources      = routemark.MaxOutgoingSources
	maxSources              = routemark.MaxSources
	sourceTableBase         = 2300
	sourcePriorityBase      = 20300
	sourceProbePriorityBase = 20400
)

const sourceSlotsFile = "source-slots.json"

const sourceAddrLabel = ":awgr"

// SourceRoute describes an outbound route through a source address.
type SourceRoute struct {
	Error                  data.Object
	IP, LocalIP, Interface string
	State, Seen, Country   string
	gateway                string
	scope                  string
	Number                 int
	ifIndex                int
	Up                     bool
	Owned                  bool
	FirstFailure           bool
	prepared               bool
}

type sourceSetup struct {
	host, t                                               *awg.Target
	plan                                                  *Plan
	stage, ipv6                                           bool
	slots, indices, prefixes, active                      map[string]int
	configured, owned, needed, addressesObserved, waiting map[string]bool
	unavailable                                           map[int]bool
	devices                                               map[string]string
	hostDev, hostGateway, hostIP, hostScope, scope        string
	result, incoming, wantedRoutes                        map[string]SourceRoute
}

func (e *Engine) sources(ctx context.Context, t *awg.Target, settings NetworkSettings, plan *Plan, stage bool) (map[string]SourceRoute, error) {
	result := map[string]SourceRoute{}
	ipv6 := slices.ContainsFunc(settings.Outgoing, func(ip string) bool { return policy.SourceIP(ip).Is6() })

	var unavailable map[int]bool

	if t.Kind != awg.TargetDemo && len(settings.Outgoing) != 0 {
		var err error

		unavailable, err = occupiedSourceSlots(ctx, t, stage, ipv6)
		if err != nil {
			return nil, err
		}
	}

	slots, err := e.sourceSlots(settings.Outgoing, unavailable, stage)
	if err != nil {
		return nil, err
	}

	incoming := map[string]SourceRoute{}
	for _, host := range IncomingAddresses(settings.Outgoing, settings.ExtraHosts) {
		incoming[host] = SourceRoute{IP: host, State: SourceChecking}
	}

	plan.Incoming = incoming
	if t.Kind == awg.TargetDemo {
		plan.SystemAddress = SourceRoute{LocalIP: "203.0.113.5", Seen: "203.0.113.5", Country: "DE"}
		for ip, n := range slots {
			result[ip] = SourceRoute{Number: n, IP: ip, Interface: "eth0", Up: true, State: SourceOK, Seen: ip, Country: "DE"}
		}

		for ip := range incoming {
			incoming[ip] = SourceRoute{IP: ip, Up: true, State: SourceOK, Seen: ip, Country: "DE"}
		}

		return result, nil
	}

	host := t
	if t.Kind == awg.TargetContainer {
		host = &awg.Target{Kind: awg.TargetHost, PID: 1}
	}

	setup := sourceSetup{host: host, t: t, plan: plan, stage: stage, ipv6: ipv6, slots: slots, unavailable: unavailable, result: result, incoming: incoming}
	setup.discoverHost(ctx, e)
	setup.observeAddresses(ctx)
	setup.planIncoming(ctx, e)

	if err := setup.configureHost(ctx, e); err != nil {
		return nil, err
	}

	if err := setup.selectOutgoing(ctx, e); err != nil {
		return nil, err
	}

	setup.prepareOutgoing(ctx, e)
	setup.checkOutgoing(ctx, e)
	setup.checkIncoming(ctx, e)
	setup.prune(ctx, e)

	return result, nil
}

func (e *Engine) unusedSourceSlot(candidate map[string]int, unavailable map[int]bool, preparing map[string]SourceRoute) int {
	used := map[int]bool{}
	for _, n := range candidate {
		used[n] = true
	}

	for _, source := range e.last.Sources {
		used[source.Number] = true
	}

	for n := range e.last.drainingSources {
		used[n] = true
	}

	for _, source := range e.last.sourceReplacements {
		used[source.Number] = true
	}

	for _, source := range preparing {
		used[source.Number] = true
	}

	for n := 1; n <= maxSources; n++ {
		if !used[n] && !unavailable[n] {
			return n
		}
	}

	return 0
}

// sourceScope changes when a physical host reboots or the AWG network namespace is replaced.
func sourceScope(t *awg.Target) string {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}

	proc := strconv.Itoa(t.PID)
	if t.HostLocal {
		proc = "self"
	}

	namespace, err := os.Readlink("/proc/" + proc + "/ns/net")
	if err != nil || len(boot) == 0 || namespace == "" {
		return ""
	}

	return strings.TrimSpace(string(boot)) + "/" + namespace + "/" + t.Kind + "/" + t.Name
}

func (e *Engine) sourceSlots(list []string, unavailable map[int]bool, stage bool) (map[string]int, error) {
	addresses := make([]string, 0, min(len(list), maxOutgoingSources))
	for _, value := range list {
		ip := policy.CanonicalOutbound(value)
		if !sourceprobe.Usable(ip) || slices.Contains(addresses, ip) {
			continue
		}

		if len(addresses) == maxOutgoingSources {
			if stage {
				return nil, fmt.Errorf("at most %d outgoing addresses can be prepared", maxOutgoingSources)
			}

			break
		}

		addresses = append(addresses, ip)
	}

	old, _ := e.storage.Object(sourceSlotsFile)
	slots := map[string]int{}

	used := map[int]bool{}
	for n := range e.last.drainingSources {
		used[n] = true
	}

	for _, source := range e.last.sourceReplacements {
		used[source.Number] = true
	}

	for ip, source := range e.last.Sources {
		if source.Number != 0 {
			used[source.Number] = true
			if slices.Contains(addresses, ip) {
				slots[ip] = source.Number
			}
		}
	}

	for _, ip := range addresses {
		if n := int(data.Number(old[ip])); slots[ip] == 0 && n >= 1 && n <= maxSources && !used[n] && !unavailable[n] {
			slots[ip] = n
			used[n] = true
		}
	}

	for _, ip := range addresses {
		if slots[ip] != 0 {
			continue
		}

		for n := 1; n <= maxSources; n++ {
			if !used[n] && !unavailable[n] {
				slots[ip], used[n] = n, true
				break
			}
		}

		if stage && slots[ip] == 0 {
			return nil, fmt.Errorf("no free routing slot to prepare source address %s", ip)
		}
	}

	return slots, nil
}

// A candidate cannot add a default route to a table that already serves
// another rule. Normal startup may reuse the tables Netaro itself owns.
func occupiedSourceSlots(ctx context.Context, target *awg.Target, staged, ipv6 bool) (map[int]bool, error) {
	owns := func(n int, rule data.Object) bool {
		table := strconv.Itoa(sourceTableBase + n)

		return isRoutingRule(rule, strconv.Itoa(sourcePriorityBase+n), fmt.Sprintf("0x%x", sourceMarkBase+n), table) ||
			isRoutingRule(rule, strconv.Itoa(sourceProbePriorityBase+n), fmt.Sprintf("0x%x", sourceProbeMarkBase+n), table) ||
			isRoutingRule(rule, strconv.Itoa(stagedSourcePriorityBase+n), fmt.Sprintf("0x%x", stagedSourceMarkBase+n), table)
	}

	slots, err := occupiedRoutingSlotsFor(ctx, target, "-4", sourceTableBase, maxSources, staged, owns)
	if err != nil || !ipv6 {
		return slots, err
	}

	slots6, err := occupiedRoutingSlotsFor(ctx, target, "-6", sourceTableBase, maxSources, staged, owns)
	maps.Copy(slots, slots6)

	return slots, err
}

func (e *Engine) saveSourceSlots(sources map[string]SourceRoute) {
	old, _ := e.storage.Object(sourceSlotsFile)

	slots := make(map[string]int, len(sources))
	for ip, source := range sources {
		slots[ip] = source.Number
	}

	e.writeSourceSlots(old, slots)
}

func (e *Engine) writeSourceSlots(previous data.Object, slots map[string]int) {
	changed := len(slots) != len(previous)
	for ip, n := range slots {
		changed = changed || n != int(data.Number(previous[ip]))
	}

	if changed {
		_ = e.storage.WriteJSON(sourceSlotsFile, slots)
	}
}

func sourceFamily(ip string) string { return "-" + policy.IPVersion(policy.SourceIP(ip)) }

func sourceRouteMetric(family string) string {
	if family == "-6" {
		return "1"
	}

	return "0"
}

func prepareSource(ctx context.Context, t *awg.Target, s SourceRoute, gateway string, staged bool) (err error) {
	table := strconv.Itoa(sourceTableBase + s.Number)
	family := sourceFamily(s.IP)
	verb := "replace"

	var undo [][]string

	if staged {
		verb = "add"

		defer func() {
			if err == nil {
				return
			}

			job, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()

			for _, u := range slices.Backward(undo) {
				_, _ = t.Net(job, "", u...)
			}
		}()
	}

	addRoute := func(route ...string) error {
		route = append(route, "proto", netaroRouteProtocol)

		_, err := t.Net(ctx, "", append([]string{"ip", family, tokenRoute, verb}, route...)...)
		if staged && err == nil {
			undo = append(undo, append([]string{"ip", family, tokenRoute, "del"}, route...))
		}

		return err
	}
	if err := addRoute("unreachable", "default", "metric", unreachableRouteMetric, tokenTable, table); err != nil {
		return err
	}

	args := []string{"default"}
	if g, err := netip.ParseAddr(gateway); err == nil && sourceFamily(g.String()) == family {
		args = append(args, "via", g.String())
	}

	src := data.Or(s.LocalIP, s.IP)

	args = append(args, "dev", s.Interface, "src", src, tokenTable, table)
	if family == "-6" {
		args = append(args, "metric", sourceRouteMetric(family))
	}

	if err := addRoute(args...); err != nil {
		return err
	}

	for _, spec := range [][2]int{{sourcePriorityBase, sourceMarkBase}, {sourceProbePriorityBase, sourceProbeMarkBase}} {
		priority, mark := strconv.Itoa(spec[0]+s.Number), fmt.Sprintf("0x%x", spec[1]+s.Number)

		added, err := ensurePolicyRuleFor(ctx, t, family, priority, mark, table)
		if err != nil {
			return err
		}

		if staged && added {
			undo = append(undo, policyRuleArgsFor(family, "del", priority, mark, table, policyRuleMask(mark)))
		}
	}

	return nil
}

func (setup *sourceSetup) discoverHost(ctx context.Context, e *Engine) {
	wan := defaultIPv4Route(ctx, setup.host)
	setup.hostDev, setup.hostGateway = data.String(wan["dev"]), data.String(wan["gateway"])

	setup.hostIP = data.String(wan["prefsrc"])
	if setup.hostIP == "" && setup.hostDev != "" {
		for _, route := range netRows(ctx, setup.host, tokenRoute, "get", cloudflarePrimaryDNS) {
			setup.hostIP = data.String(route["prefsrc"])
			if sourceprobe.UsableIPv4(setup.hostIP) {
				break
			}
		}
	}

	setup.configured = map[string]bool{}
	setup.indices = map[string]int{}
	setup.devices = map[string]string{}
	setup.prefixes = map[string]int{}
	setup.owned, setup.needed = map[string]bool{}, map[string]bool{}

	e.sourceTracker.Load(e.storage)

	for ip := range setup.slots {
		if !e.sourceTracker.Held(ip) {
			setup.needed[ip] = true
		}
	}
}

func (setup *sourceSetup) observeAddresses(ctx context.Context) {
	families := []string{"-4"}
	if setup.ipv6 {
		families = append(families, "-6")
	}

	setup.addressesObserved = make(map[string]bool, len(families))
	for _, family := range families {
		rows, err := readNetRowsFor(ctx, setup.host, family, "addr", tokenShow)
		if err != nil {
			continue
		}

		setup.addressesObserved[family] = true

		for _, row := range rows {
			dev := data.String(row["ifname"])
			if !config.ValidInterface(dev) {
				continue
			}

			setup.indices[dev] = int(data.Number(row["ifindex"]))
			for _, addr := range data.Rows(row["addr_info"]) {
				ip := data.String(addr["local"])
				if !sourceprobe.Usable(ip) || data.Bool(addr["tentative"]) || data.Bool(addr["dadfailed"]) {
					continue
				}

				setup.configured[ip] = true

				setup.devices[ip] = dev
				if family == "-4" {
					setup.owned[ip] = addr["label"] == dev+sourceAddrLabel
					setup.prefixes[ip] = int(data.Number(addr["prefixlen"]))
				}
			}
		}
	}
}

func (setup *sourceSetup) planIncoming(ctx context.Context, e *Engine) {
	if len(setup.incoming) != 0 {
		setup.hostScope = sourceScope(setup.host)
	}

	if setup.stage {
		setup.plan.SystemAddress = e.last.SystemAddress
	} else {
		path := sourcehealth.Path{Scope: setup.hostScope, Interface: setup.hostDev, LocalIP: setup.hostIP, Gateway: setup.hostGateway, Index: setup.indices[setup.hostDev]}
		status := e.sourceTracker.System(ctx, path, len(setup.incoming) != 0)
		setup.plan.SystemAddress = SourceRoute{LocalIP: path.LocalIP, Interface: path.Interface, State: status.State, Up: status.Up, Seen: status.Seen, Country: status.Country, Error: status.Error}
	}

	faces, pending := e.incomingFaces(setup.plan.SystemAddress, setup.slots)
	setup.waiting = map[string]bool{}

	for ip, route := range setup.incoming {
		switch {
		case !setup.configured[ip] && faces[ip].Up:
			face := faces[ip]
			route.State, route.Up, route.Seen, route.Country = SourceOK, true, ip, face.Country
			setup.incoming[ip] = route
		case !setup.configured[ip] && pending && !e.sourceTracker.Held(ip):
			setup.waiting[ip] = true
		case !e.sourceTracker.Held(ip):
			setup.needed[ip] = true
		}
	}
}

func (setup *sourceSetup) configureHost(ctx context.Context, e *Engine) error {
	for ip, ours := range setup.owned {
		if !setup.stage && ours && !setup.needed[ip] && !e.keepsSourceAddress(ip) {
			if _, err := setup.host.Net(ctx, "", "ip", "-4", "address", "del", ip+"/"+strconv.Itoa(setup.prefixes[ip]), "dev", setup.devices[ip]); err == nil {
				setup.configured[ip], setup.owned[ip] = false, false
			}
		}
	}

	if setup.hostDev != "" && len(setup.hostDev) <= 10 {
		for ip := range setup.needed {
			if !setup.configured[ip] && policy.SourceIP(ip).Is4() {
				if setup.stage {
					if setup.slots[ip] != 0 {
						return fmt.Errorf("verify outgoing address %s before activation: address must already be configured on the host", ip)
					}

					continue
				}

				_, err := setup.host.Net(ctx, "", "ip", "-4", "address", "add", ip+"/32", "dev", setup.hostDev, "label", setup.hostDev+sourceAddrLabel)
				setup.configured[ip] = err == nil
				setup.owned[ip] = err == nil
				setup.devices[ip] = setup.hostDev
			}
		}
	}

	return nil
}

func (setup *sourceSetup) selectOutgoing(ctx context.Context, e *Engine) error {
	setup.scope = ""
	if len(setup.slots) != 0 {
		setup.scope = sourceScope(setup.t)
	}

	setup.active = make(map[string]int, len(setup.slots))
	strictSlots := sync.OnceValue(func() map[int]bool {
		occupied, err := occupiedSourceSlots(ctx, setup.t, true, setup.ipv6)
		if err != nil {
			return nil
		}

		return occupied
	})
	setup.wantedRoutes = make(map[string]SourceRoute, len(setup.slots))
	gateways := make(map[string]data.Object)

	for _, ip := range slices.Sorted(maps.Keys(setup.slots)) {
		n := setup.slots[ip]
		previous := e.last.Sources[ip]

		wanted := setup.wantedRoute(ctx, ip, gateways)
		setup.wantedRoutes[ip] = wanted
		// Containers with their own source bridge route through its
		// gateway. A change to the host default leaves that next hop intact.
		changedPath := previous.LocalIP == "" && wanted.Interface != "" && wanted.ifIndex > 0 &&
			!previous.sameSourcePath(wanted)
		if setup.stage && previous.Number == n && (!previous.prepared ||
			changedPath) {
			alternate := e.unusedSourceSlot(setup.slots, setup.unavailable, nil)
			if alternate == 0 {
				return fmt.Errorf("no free routing slot to verify outgoing address %s before activation", ip)
			}

			setup.slots[ip], setup.active[ip] = alternate, alternate

			continue
		}

		if previous.prepared && previous.Number == n {
			// A live mark must keep its routing table. The main table can
			// change independently while connections use this route.
			setup.result[ip] = previous
			if !setup.stage && changedPath && setup.configured[ip] {
				if candidate := e.prepareSourceReplacement(ctx, setup.t, setup.plan, wanted, func() int {
					occupied := strictSlots()
					if occupied == nil {
						return 0
					}

					return e.unusedSourceSlot(setup.slots, occupied, setup.plan.sourceReplacements)
				}); candidate.Up {
					setup.slots[ip], setup.result[ip] = candidate.Number, candidate
				}
			}
		} else if !e.sourceTracker.Held(ip) {
			setup.active[ip] = n
		}
	}

	return nil
}

func (setup *sourceSetup) prepareOutgoing(ctx context.Context, e *Engine) {
	if setup.t.Kind == awg.TargetContainer && len(setup.active) != 0 {
		maps.Copy(setup.result, e.dockerSources(ctx, setup.t, setup.active, setup.configured, setup.wantedRoutes, setup.stage))
	} else {
		for ip, n := range setup.active {
			if s := setup.wantedRoutes[ip]; s.Interface != "" && setup.configured[ip] {
				s.Number = n
				s.prepared = prepareSource(ctx, setup.t, s, s.gateway, setup.stage) == nil
				setup.result[ip] = s
			}
		}
	}
}

func (setup *sourceSetup) checkOutgoing(ctx context.Context, e *Engine) {
	for ip, n := range setup.slots {
		s := setup.result[ip]
		s.IP, s.Number, s.Owned = ip, n, setup.owned[ip]
		s.scope = setup.scope
		family := sourceFamily(ip)

		missingAddress := setup.addressesObserved[family] && !setup.configured[ip]
		if setup.stage && s.prepared && missingAddress {
			// A staged reload must recheck the selected address without changing
			// the published observation or dismantling its existing route.
			s.Up, s.prepared = false, false
			s.State, s.Error = SourceFailed, sourcehealth.Issue("addr.gone", "")
		}

		if setup.stage || s.Up && e.last.sourceReplacements[ip].Number == n {
			setup.result[ip] = s
			continue
		}

		if s.prepared && missingAddress {
			// A prepared table may still be needed by pinned connections even
			// though the host no longer has the source address for new flows.
			s.prepared = false
			s = e.sourceStatus(ctx, s)
			s.prepared = true
			setup.result[ip] = s

			continue
		}

		if !s.prepared {
			tbl := strconv.Itoa(sourceTableBase + n)
			_, _ = setup.t.Net(ctx, "", "ip", family, tokenRoute, "del", "default", "metric", sourceRouteMetric(family), tokenTable, tbl, "proto", netaroRouteProtocol)
			_, _ = setup.t.Net(ctx, "", "ip", family, tokenRoute, "replace", "unreachable", "default", "metric", unreachableRouteMetric, tokenTable, tbl, "proto", netaroRouteProtocol)
		}

		setup.result[ip] = e.sourceStatus(ctx, s)
	}
}

func (setup *sourceSetup) checkIncoming(ctx context.Context, e *Engine) {
	for ip, route := range setup.incoming {
		if setup.stage {
			if previous := e.last.Incoming[ip]; previous.IP != "" {
				setup.incoming[ip] = previous
			}

			continue
		}

		if route.Up || setup.waiting[ip] {
			e.sourceTracker.Forget(ip)
			continue
		}

		dev := setup.devices[ip]
		route.Interface, route.Owned, route.scope, route.gateway = dev, setup.owned[ip], setup.hostScope, setup.hostGateway
		route.ifIndex, route.prepared = setup.indices[dev], setup.configured[ip] && !e.sourceTracker.Held(ip)
		setup.incoming[ip] = e.sourceStatus(ctx, route)
	}
}

func (setup *sourceSetup) prune(ctx context.Context, e *Engine) {
	if !setup.stage {
		e.sourceTracker.Prune(func(ip string) (bool, bool) {
			if setup.slots[ip] != 0 {
				return true, true
			}

			route := setup.incoming[ip]
			present := route.IP != ""

			return present, present && !setup.waiting[ip] && (!route.Up || route.prepared)
		})
	}

	if setup.t.Kind == awg.TargetContainer && !setup.stage {
		for n, source := range e.last.drainingSources {
			setup.slots["draining-"+strconv.Itoa(n)] = source.Number
		}

		for ip, source := range e.last.Sources {
			if setup.slots[ip] == 0 && source.prepared {
				setup.slots[ip] = source.Number
			}
		}

		if err := tidySourceNetworks(ctx, setup.t, setup.slots); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "clean up source networks", slog.Any("error", err))
		}
	}
}

func (setup *sourceSetup) wantedRoute(ctx context.Context, ip string, gateways map[string]data.Object) SourceRoute {
	wanted := SourceRoute{IP: ip, Interface: setup.hostDev, gateway: setup.hostGateway, scope: setup.scope, ifIndex: setup.indices[setup.hostDev]}
	if policy.SourceIP(ip).Is6() {
		dev := setup.devices[ip]
		wanted.Interface, wanted.ifIndex, wanted.gateway = "", 0, ""

		if dev != "" {
			wan, checked := gateways[dev]
			if !checked {
				wan = defaultRouteFor(ctx, setup.host, "-6", dev)
				gateways[dev] = wan
			}

			if wan != nil {
				wanted.Interface, wanted.ifIndex, wanted.gateway = dev, setup.indices[dev], data.String(wan["gateway"])
			}
		}
	}

	return wanted
}
