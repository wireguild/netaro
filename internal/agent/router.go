package agent

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	rulesRefreshInterval = 30 * time.Second
	maxRulesReuseAge     = 5 * time.Minute
)

const directIPv6Set = "direct6"

// Endpoints can change independently of the snapshot revision.
func (w *router) setPanelEndpoints(endpoint, peer string) bool {
	next := panelRule(endpoint)

	remote := forwardPanel(peer)
	if next == w.panel && remote == w.remotePanel {
		return false
	}

	w.panel = next
	w.remotePanel = remote

	return true
}

// Match only local destinations and the same live profile leases as forwarding.
// The default [::] listener serves both IPv4 and IPv6 on dual-stack hosts.
func panelRule(endpoint string) string {
	if strings.HasPrefix(endpoint, ":") {
		endpoint = "[::]" + endpoint
	}

	a, err := netip.ParseAddrPort(endpoint)
	if err != nil || !domain.ValidIP(a.Addr()) || a.Port() == 0 {
		return ""
	}

	ip := a.Addr()

	rule := func(family, set, dest string) string {
		// A grant never outlives the profile's ordinary forwarding lease.
		return fmt.Sprintf("%sfib daddr type local tcp dport %d iifname . %s saddr @%s iifname . %s saddr @panel_%s counter accept\n", dest, a.Port(), family, set, family, family)
	}
	if ip.IsUnspecified() {
		both := rule("ip", "direct", "")
		if ip.Is6() {
			both += rule("ip6", directIPv6Set, "")
		}

		return both
	}

	if !ip.IsGlobalUnicast() {
		return ""
	}

	if ip.Is6() {
		return rule("ip6", directIPv6Set, "ip6 daddr "+ip.String()+" ")
	}

	return rule("ip", "direct", "ip daddr "+ip.String()+" ")
}

// Only opted-in tunnel profiles enter the panel sets. Keep these separate
// from the expiring direct sets used for normal VPN traffic.
func (w *router) writePanelSets(b *strings.Builder, index map[uuid.UUID]domain.Resource) {
	if w.panel == "" && w.remotePanel.outbound == "" {
		return
	}

	var v4, v6 []string

	for _, id := range sortedIDs(index) {
		p := index[id]
		if !p.PanelAccess || !p.Enabled(index) || !index[p.Instance].IsTunnel() {
			continue
		}

		v4 = append(v4, fmt.Sprintf("%q . %s", iface(p.Instance), p.Address))
		if p.Address6 != "" {
			v6 = append(v6, fmt.Sprintf("%q . %s", iface(p.Instance), p.Address6))
		}
	}

	write := func(family, addr string, peers []string) {
		fmt.Fprintf(b, "set panel_%s { type ifname . %s;", family, addr)

		if len(peers) > 0 {
			fmt.Fprintf(b, " elements = { %s };", strings.Join(peers, ", "))
		}

		fmt.Fprintln(b, " }")
	}
	write("ip", "ipv4_addr", v4)
	write("ip6", "ipv6_addr", v6)
}

func sortedIDs(index map[uuid.UUID]domain.Resource) []uuid.UUID {
	return slices.SortedFunc(maps.Keys(index), uuid.UUID.Compare)
}

// Replace only this gateway's table in one transaction. The first matching
// ingress rule must authorize the inner source before NAT can occur.
func (w *router) route(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	batch := w.collectLearned(index, failed)
	prepared, down := w.prepare(index, failed, time.Now())

	routeErr := w.applyRouting(prepared, down, failed, len(batch) > 0)
	if routeErr != nil {
		w.inspection.invalidateDNS()
	} else {
		w.publishLive()
	}

	for _, wait := range batch {
		wait.deliver(routeErr == nil && !w.inspection.offline.Load() && w.dnsAllowed(wait, prepared, down, time.Now()))
	}

	if routeErr == nil {
		w.confirmDNS(prepared, down)
		w.adjustQueues(iface(w.n.Link.ID), time.Now())
	}

	return routeErr
}

func (w *router) prepareTunnelProfiles(prepared map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, ownedPorts map[uuid.UUID]bool) {
	// Routes are installed before tunnel creation. Withhold profiles that use the DNS listener
	// until the next pass can bind the resolver to the owned interface.
	var used map[string]int

	for id, v := range prepared {
		// Retain a disabled slot only while its addresses are unambiguous.
		// Reassigning an IP must not transfer its old profile's guard.
		if v.Kind != domain.KindProfile || !prepared[v.Instance].IsTunnel() {
			continue
		}

		if v.Disabled {
			if w.keepPolicySlot(v, prepared) && !down[id] && (!prepared[v.Policy].ForwardDNS() || ownedPorts[v.Instance]) {
				if used == nil {
					used = profileAddresses(prepared)
				}

				if used[v.Address] == 1 && (v.Address6 == "" || used[v.Address6] == 1) {
					continue
				}
			}

			delete(prepared, id)

			continue
		}

		if prepared[v.Policy].ForwardDNS() && !ownedPorts[v.Instance] {
			down[id] = true
		}
	}
}

func prependChainRules(chain, rules string) string {
	if rules == "" {
		return chain
	}

	return strings.Replace(chain, "\n", "\n"+rules, 1)
}

func (w *router) applyRouting(prepared map[uuid.UUID]domain.Resource, down, failed map[uuid.UUID]bool, waiting bool) error {
	var index map[uuid.UUID]domain.Resource

	ownedPorts := map[uuid.UUID]bool{}
	if err := w.checkInterfaces(prepared, down, ownedPorts); err != nil {
		return err
	}

	w.prepareTunnelProfiles(prepared, down, ownedPorts)

	for id, v := range prepared {
		if v.Outbound != "" && w.checkListen(v.Outbound) != nil {
			down[id] = true
		}
	}

	for id, p := range prepared {
		if p.Kind == domain.KindPolicy && p.UnavailableWithStagedDNS(prepared, down, w.live[id]) {
			down[id] = true
		}
	}

	for id, blocked := range down {
		if blocked && failed != nil {
			failed[id] = true
		}
	}
	// Keep failed interfaces for guards. The final reading was taken during retirement.
	for id, v := range prepared {
		if v.Kind == domain.KindProfile && (down[id] || prepared[v.Instance].ID == uuid.Nil()) {
			delete(prepared, id)
		}
	}

	index, failed = prepared, down
	now := time.Now()

	meter, err := w.meterPass(index, now, waiting)
	if err != nil {
		return err
	}

	// Interface checks and accounting can revoke permission during preparation.
	i := &w.inspection
	i.mu.Lock()
	w.pruneDNS(index, failed, time.Now())

	for k, a := range i.confirmed {
		if !slices.Equal(index[k.Scope.Policy].Domains[k.Name], a.Addresses) {
			delete(i.confirmed, k)
		}
	}
	i.mu.Unlock()

	table := iface(w.n.Link.ID)

	var names, ports []string

	for _, v := range index {
		if v.IsTunnel() {
			names = append(names, fmt.Sprintf("%q", iface(v.ID)))
			if ownedPorts[v.ID] && !v.Disabled && !failed[v.ID] {
				ports = append(ports, iface(v.ID))
			}
		}
	}

	sort.Strings(names)

	var rules strings.Builder
	fmt.Fprintf(&rules, "add table inet %s\ndelete table inet %s\ntable inet %s {\n", table, table, table)
	fmt.Fprintln(&rules, "set gateways { type ifname; }")
	fmt.Fprintln(&rules, "set policy_commit { type ipv6_addr; }")
	fmt.Fprintln(&rules, "set direct6 { type ifname . ipv6_addr; flags timeout; }")
	fmt.Fprintln(&rules, "set direct { type ifname . ipv4_addr; flags timeout; }")

	w.writePanelSets(&rules, index)

	writeDestinationSets(&rules, index)

	timers := writeSourceFilters(&rules, index)

	timers, err = w.ruleLimits(&rules, index, table, now, timers)
	if err != nil {
		return err
	}

	writeListenerRules(&rules, index, failed, ownedPorts)
	writeDNSRedirects(&rules, index, failed)

	if err := w.inspectClients(&rules, index, failed); err != nil {
		return err
	}

	secure, err := w.secureClients(&rules, index, failed, now, listenDNS)
	if err != nil {
		return err
	}

	// Keep the compiled selector layout stable for an administratively
	// disabled tunnel peer. Admission, inspection and accounting always
	// use the actual snapshot, including the disabled flag.
	layout := w.policyLayout(index)
	targets := newPolicyTargets(table, layout)
	targets.live = w.live
	targets.bindWriters(w.prepareWriters(layout))

	ingress, guard := compileRules(layout, failed, &rules, targets)
	ingress = prependChainRules(ingress, secure+w.panel+w.remotePanel.outbound)

	var replies strings.Builder
	replyRules(&replies, layout, failed, &rules, targets)
	rules.WriteString(targets.declarations.String())
	rules.WriteString(w.proxyRules(index, failed, guard))

	// Keep the NFQUEUE hooks registered while a DNS answer awaits its verdict.
	offset := rules.Len()

	chains := ingress + prependChainRules(replies.String(), w.remotePanel.inbound)
	rules.WriteString(chains)
	dockerAccess := w.dockerAccess(&rules, index, failed)
	fmt.Fprintln(&rules, `chain host {
 type filter hook input priority -5;
 `+secure+w.panel+`
 iifname @gateways ct direction reply ct state established icmp type echo-reply accept
 iifname @gateways counter drop
}
chain transit {
 type filter hook forward priority -5;
 iifname @gateways oifname @gateways drop`)
	rules.WriteString("\n" + w.remotePanel.outbound + w.remotePanel.inbound)
	rules.WriteString(dockerAccess)
	fmt.Fprintln(&rules, ` iifname @gateways ip6 daddr { `+domain.BlockedIPv6+` } drop
 iifname @gateways ip daddr { `+domain.BlockedIPv4+` } drop
 `+guard+` iifname . ip saddr @direct accept
 iifname . ip6 saddr @direct6 accept
 iifname @gateways counter drop
 oifname . ip daddr @direct ct state established,related accept
 oifname . ip6 daddr @direct6 ct state established,related accept
 oifname @gateways counter drop
}
chain egress {
 type nat hook postrouting priority srcnat;`)
	writeAssignments(&rules, index, failed)
	fmt.Fprintln(&rules, ` ct mark & 0xf0000000 == 0x40000000 meta mark & 0xf0000000 != 0x40000000 masquerade
 iifname . ip saddr @direct masquerade
 iifname . ip6 saddr @direct6 masquerade
}
}`)

	if len(names) > 0 {
		fmt.Fprintf(&rules, "add element inet %s gateways { %s }\n", table, strings.Join(names, ", "))
	}

	structure := string(domain.Digest([]byte(meter.rules + rules.String()[:offset] + rules.String()[offset+len(chains):])))

	if err := w.commitRules(index, failed, now, waiting, table, meter.create, meter.rules+rules.String(), chains, structure, targets.updates, timers); err != nil {
		return err
	}

	w.ruleQuotasCleared = len(w.ruleUsage) == 0

	sort.Strings(ports)

	if err := w.syncForward(table, ports, now); err != nil {
		// nft committed the staged DNS sets, but route will skip publishLive.
		// Rebuild them on retry even if the staged changes have since expired.
		w.installedLive = nil

		return err
	}

	w.measureRules = strings.Count(meter.rules, "add rule inet ")

	return nil
}

func (w *router) commitRules(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, now time.Time, waiting bool, table, create, base, chains, structure string, sets setUpdates, timers []string) error {
	// Creation is a one-shot command, not part of the installed rules.
	// Missing counters must still force an actual installation.
	if create != "" {
		w.rulesHash = ""
	}

	template := string(domain.Digest([]byte(base)))

	sameSlots := maps.Equal(w.installedLive, sets.live)

	same := sameSlots && template == w.policyTemplate && sets.unchanged(w.installedTargets)
	key := template
	// Element-only updates preserve the chains and their traffic counters.

	reuse := sameSlots && w.rulesHash != "" && w.structureHash == structure && w.canReuseRules(time.Now(), waiting)
	if !same && reuse {
		leases := w.permissions(table, index, failed, now)
		updates, changes := sets.plan(w.installedTargets)

		err := w.trackedUpdate(func() error {
			if template == w.policyTemplate && updates != "" {
				return w.updateTargets(table, updates, leases, changes)
			}

			return w.replacePolicyChains(table, chains, updates+leases, policyGroupCount(index, false), policyGroupCount(index, true))
		})
		if err == nil {
			w.installedLive = sets.live
			w.installedTargets = sets.values
			w.policyTemplate = template
			w.rulesHash, w.lastLeases = key, leases

			return nil
		}
	}

	if same && key == w.rulesHash && reuse && w.refreshPermissions(table, index, failed, now) {
		return nil
	}

	repair := w.rulesHash != "" && w.structureHash == structure && w.hookLayout != ""
	w.rulesHash = ""
	// Compute the hash from absolute deadlines. Expanding relative timeouts
	// earlier would replace the whole table and reset counters every second.
	if len(timers) > 0 {
		base = strings.NewReplacer(timers...).Replace(base)
	}

	leases := w.permissions(table, index, failed, now)
	i := &w.inspection

	inspecting := i.adaptive && i.stop != nil && len(i.clients) > 0
	if inspecting {
		base += i.currentDispatch().rules(table, false)
	}

	schema := inspectionSchema(base)
	if w.execute == nil {
		base += w.seedPolicyCommit(table)
	}

	if !w.canRefreshProfile(inspecting, sameSlots, schema, structure, timers) || !w.refreshProfile(table, create, base, leases, sets) {
		updates := sets.String()

		track := (len(updates) > 65536 || len(sets.live) > 0) && len(timers) == 0 && w.execute == nil
		if err := w.installRules(table, create+base+updates, leases, inspecting, repair, track, now); err != nil {
			return err
		}
	}

	// Reinstalling identical rules can reset counters without changing the hash.
	w.trafficHash = ""
	w.hookSchema = schema
	w.installedLive = sets.live
	w.installedTargets = sets.values
	w.policyTemplate = template
	w.structureHash = structure
	w.rulesHash, w.refresh, w.lastLeases = key, now.Add(rulesRefreshInterval), leases

	return nil
}

// A successful atomic update advances the nftables generation exactly once.
// Never adopt an unrelated writer's changes or reset the full repair deadline.
func (w *router) trackedUpdate(apply func() error) error {
	installed, measured := w.installedGeneration, w.sources.generation

	var before uint32
	if installed != 0 || measured != 0 {
		before = nftGeneration()
	}

	w.installedGeneration = 0

	err := apply()
	if err == nil && before != 0 && nftGeneration() == before+1 {
		if installed == before {
			w.installedGeneration = before + 1
		}
		// Incremental transactions only modify the forwarding table.
		if measured == before {
			w.sources.generation = before + 1
		}
	}

	return err
}

func (w *router) updateRules(script string) error {
	return w.trackedUpdate(func() error {
		_, err := w.local(script, "nft", "-f", "-")
		return err
	})
}

// Keep large interval sets when the kernel confirms no intervening transaction.
// The caller still verifies the transit chain and renews timed permissions.
func (w *router) canReuseRules(now time.Time, waiting bool) bool {
	if !now.Before(w.refresh) && !w.refresh.IsZero() && w.installedGeneration != 0 &&
		now.Sub(w.installedAt) < maxRulesReuseAge && nftGeneration() == w.installedGeneration {
		w.refresh = now.Add(rulesRefreshInterval)
	}

	// Use the same timestamp for the generation check and the decision.
	// Crossing refresh in between must not force a full table rebuild.
	return waiting || now.Before(w.refresh)
}

func (w *router) installRules(table, base, leases string, inspecting, repair, track bool, now time.Time) error {
	kept := false
	w.installedGeneration = 0

	var before uint32
	if track || (w.execute == nil && len(w.sources.tunnels) != 0) {
		before = nftGeneration()
	}

	if inspecting && repair {
		if layout, reset := w.inspectionLayout(table); layout == w.hookLayout {
			drop := "delete table inet " + table + "\n"
			updated := strings.Replace(base, drop, reset, 1)
			_, err := w.local(updated+leases, "nft", "-f", "-")
			kept = err == nil
		}
	}

	if !kept {
		w.hookLayout = ""
		if _, err := w.local(base+leases, "nft", "-f", "-"); err != nil {
			return err
		}

		if inspecting {
			w.hookLayout, _ = w.inspectionLayout(table)
		}
	}

	// Only trust a single atomic installation with no concurrent writer.
	if before != 0 && nftGeneration() == before+1 {
		// This transaction also rebuilt the measure chain. Trust its layout
		// only for this generation and always fetch fresh counter values.
		w.sources.generation = before + 1
		if track {
			w.installedGeneration = before + 1
			w.installedAt = now
		}
	}

	return nil
}

// A missing chain or a failed lease update requires full installation.
func (w *router) refreshPermissions(table string, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, now time.Time) bool {
	if _, err := w.local("", "nft", "list", "chain", "inet", table, "transit"); err != nil {
		return false
	}

	leases := w.permissions(table, index, failed, now)
	if leases == w.lastLeases && !strings.Contains(leases, " timeout ") {
		return true
	}

	if err := w.updateRules(flushPermissions(table) + leases); err != nil {
		return false
	}

	w.lastLeases = leases

	return true
}

func (w *router) updateTargets(table, updates, leases string, changes []elementChange) error {
	if leases != w.lastLeases || strings.Contains(leases, " timeout ") {
		updates += flushPermissions(table) + leases
	} else if w.execute == nil && applyElements(table, changes) {
		return nil
	}

	_, err := w.local(updates, "nft", "-f", "-")

	return err
}

func flushPermissions(table string) string {
	return fmt.Sprintf("flush set inet %s direct\nflush set inet %s direct6\nflush set inet %s active_proxies\n", table, table, table)
}

func (w *router) replacePolicyChains(table, chains, leases string, groups, proxies int) error {
	var b strings.Builder
	for _, chain := range []string{"policy_in", "reply_forward", "reply_input"} {
		fmt.Fprintf(&b, "flush chain inet %s %s\n", table, chain)
	}

	for j := range groups {
		fmt.Fprintf(&b, "flush chain inet %s up_%d\nflush chain inet %s down_%d\n", table, j, table, j)
	}

	for j := range proxies {
		fmt.Fprintf(&b, "flush chain inet %s proxy_down_%d\n", table, j)
	}

	b.WriteString(flushPermissions(table))

	fmt.Fprintf(&b, "table inet %s {\n%s}\n%s", table, chains, leases)

	if w.execute == nil && w.policyToken != "" {
		return w.applyPolicyChains(table, b.String())
	}

	_, err := w.local(b.String(), "nft", "-f", "-")

	return err
}

func (w *router) permissions(table string, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, measured time.Time) string {
	var (
		marks, allowed, allowed6 []string
		transit, out, in         strings.Builder
	)

	ids := sortedIDs(index)
	now := time.Now()

	for _, id := range ids {
		p := index[id]
		if w.keepPolicySlot(p, index) {
			writeTunnelFence(&transit, &out, &in, p)
		}

		if !p.Enabled(index) || failed[id] || failed[p.Instance] || failed[p.Policy] || w.usage[id].Blocked != "" {
			continue
		}

		suffix, valid := w.n.permission(p, measured, now)
		if !valid {
			st := w.usage[id]
			st.Blocked = domain.BlockedPermissionExpired
			w.usage[id] = st

			continue
		}

		if index[p.Instance].IsProxy() {
			marks = append(marks, strconv.FormatUint(uint64(p.Mark()), 10)+suffix)
		} else {
			allowed = append(allowed, fmt.Sprintf("%q . %s", iface(p.Instance), p.Address)+suffix)
			if p.Address6 != "" {
				allowed6 = append(allowed6, fmt.Sprintf("%q . %s", iface(p.Instance), p.Address6)+suffix)
			}
		}
	}

	var leases strings.Builder
	if len(marks) > 0 {
		fmt.Fprintf(&leases, "add element inet %s active_proxies { %s }\n", table, strings.Join(marks, ", "))
	}

	if len(allowed) > 0 {
		fmt.Fprintf(&leases, "add element inet %s direct { %s }\n", table, strings.Join(allowed, ", "))
	}

	if len(allowed6) > 0 {
		fmt.Fprintf(&leases, "add element inet %s direct6 { %s }\n", table, strings.Join(allowed6, ", "))
	}

	leases.WriteString(holdRules(table+"hold", transit.String(), out.String(), in.String()))

	return leases.String()
}

func (w *router) proxyRules(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, guard string) string {
	var rules, declarations strings.Builder

	groups := policyGroups{prefix: "proxy_up_", proxy: true, groups: make([]strings.Builder, policyGroupCount(index, true))}

	fmt.Fprintln(&rules, `chain proxy_out {
 type route hook output priority mangle;
 meta mark & 0xf0000000 != 0x40000000 return
 ip6 daddr { `+domain.BlockedIPv6+` } drop
 fib daddr type local drop
 ip daddr { `+domain.BlockedIPv4+` } drop
 ct mark set meta mark`)

	for _, id := range sortedIDs(index) {
		p := index[id]
		if !p.Enabled(index) || !index[p.Instance].IsProxy() || failed[p.ID] || failed[p.Instance] || failed[p.Policy] || w.usage[p.ID].Blocked != "" {
			continue
		}

		policy := index[p.Policy]
		match := fmt.Sprintf("meta mark %d", p.Mark())
		out := groups.target(&rules, p)
		countDestination(out, match, id, true, false, false)
		policy.WriteRules(out, match, p.ID, index, failed, true, nil)
	}

	groups.dispatchMarks(&rules, "meta")
	fmt.Fprintln(&rules, " counter drop")
	groups.finish(&rules, &declarations)
	fmt.Fprintln(&rules, "set active_proxies { type mark; flags timeout; }")
	fmt.Fprint(&rules, `chain check_proxy {
 `+guard+`
 ct mark @active_proxies counter accept
 drop
}
chain proxy_guard {
 type filter hook postrouting priority -5;
 ct mark & 0xf0000000 == 0x40000000 jump check_proxy
}
chain proxy_response {
 type filter hook input priority -5;
 ct mark @active_proxies counter accept
 ct mark & 0xf0000000 == 0x40000000 drop
}
`)

	return declarations.String() + rules.String()
}

// An accept here still passes through the lease checks at priority -5.
func replyRules(b *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, limits *strings.Builder, targets *policyTargets) {
	ids := sortedIDs(index)

	for _, id := range ids {
		v := index[id]
		if rate := index[v.Policy].DownloadKB; v.Enabled(index) && rate > 0 {
			fmt.Fprintf(limits, "limit down%s { rate over %d kbytes/second; }\n", iface(id), rate)
		}
	}

	for _, hook := range []string{"forward", "input"} {
		proxy := hook == "input"
		fmt.Fprintf(b, "chain reply_%s { type filter hook %s priority -6;\n", hook, hook)

		groups := policyGroups{prefix: "down_", proxy: proxy, groups: make([]strings.Builder, policyGroupCount(index, proxy))}
		if proxy {
			groups.prefix = "proxy_down_"
		}

		for _, id := range ids {
			v := index[id]
			if !v.Enabled(index) || index[v.Instance].IsProxy() != proxy {
				continue
			}

			out := groups.target(b, v)

			match := fmt.Sprintf("oifname %q ip daddr %s", iface(v.Instance), v.Address)
			if proxy {
				match = fmt.Sprintf("ct mark %d", v.Mark())
			}

			if index[v.Policy].DownloadKB > 0 {
				fmt.Fprintf(out, "%s limit name down%s counter drop\n", match, iface(id))

				if !proxy && v.Address6 != "" {
					fmt.Fprintf(out, "oifname %q ip6 daddr %s limit name down%s counter drop\n", iface(v.Instance), v.Address6, iface(id))
				}
			}

			countDestination(out, match, id, proxy, false, true)

			var bind domain.DestinationBinder
			if !proxy {
				bind = targets.binder(v.Policy)
			}

			targets.writer(index[v.Policy]).WritePolicy(out, match, id, index, failed, proxy, true, bind)

			if !proxy && v.Address6 != "" {
				match6 := fmt.Sprintf("oifname %q ip6 daddr %s", iface(v.Instance), v.Address6)
				countDestination(out, match6, id, false, true, true)
				targets.writer(index[v.Policy]).WritePolicy(out, match6, id, index, failed, false, true, bind)
			}
		}

		if proxy {
			groups.dispatchMarks(b, "ct")
		} else {
			groups.dispatchAddresses(b, "oifname", "daddr")
		}

		groups.finish(b, limits)
	}
}

func (w *router) checkInterfaces(prepared map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, ownedPorts map[uuid.UUID]bool) error {
	for id := range w.mapped {
		if v := prepared[id]; !v.MappedUDP() || v.Disabled {
			delete(w.mapped, id)
		}
	}

	for id, v := range prepared {
		if !v.IsTunnel() && !v.IsExit() {
			continue
		}

		owned, err := w.owned(id)

		ownedPorts[id] = owned && err == nil
		if v.MappedUDP() && err == nil {
			if !v.Disabled && !down[id] && w.checkMapping(v, owned) != nil {
				down[id] = true
			}
		}

		if errors.Is(err, errForeignInterface) {
			down[id] = true
			delete(prepared, id)
		} else if err != nil {
			return err
		}
	}

	return nil
}

func (w *router) canRefreshProfile(inspecting, sameSlots bool, schema, structure string, timers []string) bool {
	return inspecting && sameSlots && w.hookLayout != "" && schema == w.hookSchema && w.structureHash != structure && len(timers) == 0
}

// Retain the layout of an incremental DNS policy. A disabled
// profile never enters the client map or the lease sets. A separate
// bidirectional drop also covers established flows and local services.
func (w *router) keepPolicySlot(p domain.Resource, index map[uuid.UUID]domain.Resource) bool {
	if !p.Disabled || p.Kind != domain.KindProfile || w.live[p.Policy] == nil || !index[p.Instance].IsTunnel() {
		return false
	}

	p.Disabled = false

	return p.Enabled(index)
}

func (w *router) policyLayout(index map[uuid.UUID]domain.Resource) map[uuid.UUID]domain.Resource {
	var layout map[uuid.UUID]domain.Resource

	for id, p := range index {
		if !w.keepPolicySlot(p, index) {
			continue
		}

		if layout == nil {
			layout = maps.Clone(index)
		}

		p.Disabled = false
		layout[id] = p
	}

	if layout == nil {
		return index
	}

	return layout
}

func profileAddresses(index map[uuid.UUID]domain.Resource) map[string]int {
	used := map[string]int{}

	for _, p := range index {
		if p.Kind == domain.KindProfile {
			used[p.Address]++
			used[p.Address6]++
		}
	}

	return used
}
