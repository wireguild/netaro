package agent

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

const directIPv6Set = "direct6"

func sortedIDs(index map[string]domain.Resource) []string { return slices.Sorted(maps.Keys(index)) }

// Replace only this gateway's table in one transaction. The first matching
// ingress rule must authorize the inner source before NAT can occur.
func (w *router) route(index map[string]domain.Resource, failed map[string]bool) error {
	batch := w.collectLearned(index)
	prepared, down := w.prepare(index, failed, time.Now())

	routeErr := w.applyRouting(prepared, down, failed, len(batch) > 0)

	for _, wait := range batch {
		wait.send(routeErr == nil && w.dnsAllowed(wait, prepared, down, time.Now()))
	}

	if routeErr == nil {
		w.adjustQueues(iface(w.n.Link.ID), time.Now())
	}

	return routeErr
}

func prepareTunnelProfiles(prepared map[string]domain.Resource, down, ownedPorts map[string]bool) {
	// Routes are installed before tunnel creation. Withhold encrypted profiles
	// until the next pass can bind the resolver to the owned interface.
	for id, v := range prepared {
		// Retirement already fenced the peer and recorded its final counters.
		// Drop its address bindings even when the DNS listener is offline.
		if v.Kind != domain.KindProfile || !prepared[v.Instance].IsTunnel() {
			continue
		}

		if v.Disabled {
			delete(prepared, id)
			continue
		}

		if prepared[v.Policy].EncryptedDNS() && !ownedPorts[v.Instance] {
			down[id] = true
		}
	}
}

func (w *router) applyRouting(prepared map[string]domain.Resource, down, failed map[string]bool, waiting bool) error {
	var index map[string]domain.Resource

	ownedPorts := map[string]bool{}
	if err := w.checkInterfaces(prepared, down, ownedPorts); err != nil {
		return err
	}

	prepareTunnelProfiles(prepared, down, ownedPorts)

	for id, v := range prepared {
		if v.Outbound != "" && w.checkListen(v.Outbound) != nil {
			down[id] = true
		}
	}

	for id, p := range prepared {
		if p.Kind == domain.KindPolicy && p.Unavailable(prepared, down) {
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
		if v.Kind == domain.KindProfile && (down[id] || prepared[v.Instance].ID == "") {
			delete(prepared, id)
		}
	}

	index, failed = prepared, down
	now := time.Now()

	meter, err := w.meter(index, now)
	if err != nil {
		return err
	}

	table := iface(w.n.Link.ID)

	var names []string

	for _, v := range index {
		if v.IsTunnel() {
			names = append(names, fmt.Sprintf("%q", iface(v.ID)))
		}
	}

	sort.Strings(names)

	var rules strings.Builder
	fmt.Fprintf(&rules, "add table inet %s\ndelete table inet %s\ntable inet %s {\n", table, table, table)
	fmt.Fprintln(&rules, "set gateways { type ifname; }")
	fmt.Fprintln(&rules, "set direct6 { type ifname . ipv6_addr; flags timeout; }")
	fmt.Fprintln(&rules, "set direct { type ifname . ipv4_addr; flags timeout; }")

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

	targets := newPolicyTargets(table, index)
	targets.writers = w.prepareWriters(index)

	ingress, guard := compileRules(index, failed, &rules, targets)
	if secure != "" {
		ingress = strings.Replace(ingress, "\n", "\n"+secure, 1)
	}

	var replies strings.Builder
	replyRules(&replies, index, failed, &rules, targets)
	rules.WriteString(targets.declarations.String())
	rules.WriteString(w.proxyRules(index, failed, guard))

	// Keep the NFQUEUE hooks registered while a DNS answer awaits its verdict.
	offset := rules.Len()
	chains := ingress + replies.String()
	rules.WriteString(chains)
	dockerAccess := w.dockerAccess(&rules, index, failed)
	fmt.Fprintln(&rules, `chain host {
 type filter hook input priority -5;
 `+secure+`
 iifname @gateways ct direction reply ct state established icmp type echo-reply accept
 iifname @gateways counter drop
}
chain transit {
 type filter hook forward priority -5;
 iifname @gateways oifname @gateways drop`)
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

	fmt.Fprintf(&rules, "add table inet %shold\ndelete table inet %shold\n", table, table)
	structure := string(domain.Digest([]byte(meter.rules + rules.String()[:offset] + rules.String()[offset+len(chains):])))

	if err := w.commitRules(index, failed, now, waiting, table, meter.create, meter.rules+rules.String(), chains, structure, targets.updates.String(), timers); err != nil {
		return err
	}

	w.measureRules = strings.Count(meter.rules, "add rule inet ")

	return nil
}

func (w *router) commitRules(index map[string]domain.Resource, failed map[string]bool, now time.Time, waiting bool, table, create, base, chains, structure, updates string, timers []string) error {
	// Creation is a one-shot command, not part of the installed rules.
	// Missing counters must still force an actual installation.
	if create != "" {
		w.rulesHash = ""
	}

	template := string(domain.Digest([]byte(base)))

	key := template
	if updates != "" {
		key = string(domain.Digest([]byte(template + updates)))
	}

	if key != w.rulesHash && w.rulesHash != "" && w.structureHash == structure && (waiting || time.Now().Before(w.refresh)) {
		leases := w.permissions(table, index, failed, now)
		// Skip recompiling chains only when the entire rendered table
		// (including set declarations and all verdicts) is byte-identical.
		var err error

		if template == w.policyTemplate && updates != "" {
			err = w.updateTargets(table, updates, leases)
		} else {
			err = w.replacePolicyChains(table, chains, updates+leases, policyGroupCount(index, false), policyGroupCount(index, true))
		}

		if err == nil {
			w.policyTemplate = template
			w.rulesHash, w.lastLeases = key, leases

			return nil
		}
	}

	if key == w.rulesHash && w.canReuseRules(now, waiting) && w.refreshPermissions(table, index, failed, now) {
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

	base = create + base + updates

	track := len(updates) > 65536 && len(timers) == 0 && w.execute == nil
	if err := w.installRules(table, base, leases, inspecting, repair, track, now); err != nil {
		return err
	}

	w.policyTemplate = template
	w.structureHash = structure
	w.rulesHash, w.refresh, w.lastLeases = key, now.Add(30*time.Second), leases

	return nil
}

// Keep large interval sets when the kernel confirms no intervening transaction.
// The caller still verifies the transit chain and renews timed permissions.
func (w *router) canReuseRules(now time.Time, waiting bool) bool {
	if !now.Before(w.refresh) && !w.refresh.IsZero() && w.installedGeneration != 0 &&
		now.Sub(w.installedAt) < 5*time.Minute && nftGeneration() == w.installedGeneration {
		w.refresh = now.Add(30 * time.Second)
	}

	return waiting || time.Now().Before(w.refresh)
}

func (w *router) installRules(table, base, leases string, inspecting, repair, track bool, now time.Time) error {
	kept := false
	w.installedGeneration = 0

	var before uint32
	if track {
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
		w.installedGeneration = before + 1
		w.installedAt = now
	}

	return nil
}

// A missing chain or a failed lease update requires full installation.
func (w *router) refreshPermissions(table string, index map[string]domain.Resource, failed map[string]bool, now time.Time) bool {
	if _, err := w.local("", "nft", "list", "chain", "inet", table, "transit"); err != nil {
		return false
	}

	leases := w.permissions(table, index, failed, now)
	if leases == w.lastLeases && !strings.Contains(leases, " timeout ") {
		return true
	}

	if _, err := w.local(flushPermissions(table)+leases, "nft", "-f", "-"); err != nil {
		return false
	}

	w.lastLeases = leases

	return true
}

func (w *router) updateTargets(table, updates, leases string) error {
	if leases != w.lastLeases || strings.Contains(leases, " timeout ") {
		updates += flushPermissions(table) + leases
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
	_, err := w.local(b.String(), "nft", "-f", "-")

	return err
}

func (w *router) permissions(table string, index map[string]domain.Resource, failed map[string]bool, measured time.Time) string {
	var marks, allowed, allowed6 []string

	ids := sortedIDs(index)
	now := time.Now()

	for _, id := range ids {
		p := index[id]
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

	return leases.String()
}

func (w *router) proxyRules(index map[string]domain.Resource, failed map[string]bool, guard string) string {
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
func replyRules(b *strings.Builder, index map[string]domain.Resource, failed map[string]bool, limits *strings.Builder, targets *policyTargets) {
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

func (w *router) checkInterfaces(prepared map[string]domain.Resource, down, ownedPorts map[string]bool) error {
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
