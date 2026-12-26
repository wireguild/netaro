package agent

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/syncwire"

	"github.com/wireguild/netaro/internal/domain"
)

// Fence old identities before stopping engines. Only a successful atomic
// replacement of the forwarding rules may release the temporary guard.
func (w *gateway) fence(index map[uuid.UUID]domain.Resource, pending []domain.Resource) error {
	old := make(map[uuid.UUID]domain.Resource, len(index))
	changed := map[uuid.UUID]bool{}
	trials := map[uuid.UUID]bool{}

	maps.Copy(old, index)

	for _, v := range pending {
		changed[v.ID] = true
		if v.PreviousExit != nil || index[v.ID].PreviousExit != nil {
			trials[v.ID] = true
		}

		old[v.ID] = v
	}

	// An exit may be referenced directly or through a policy group. Hold
	// its clients until routing releases the guard after the probe.
	if len(trials) > 0 {
		for _, p := range old {
			if p.Kind == domain.KindPolicy && dependsOnTrial(p, trials) {
				changed[p.ID] = true
			}
		}
	}

	w.inspection.fenceDNS(index, changed)

	var transit, out, in strings.Builder

	affected := map[uuid.UUID]domain.Resource{}
	foreign := map[uuid.UUID]bool{}

	for _, p := range old {
		if p.Kind != domain.KindProfile || (!changed[p.ID] && !changed[p.Instance] && !changed[p.Policy]) {
			continue
		}

		server := old[p.Instance]

		if _, checked := foreign[p.Instance]; !checked && server.IsTunnel() {
			_, err := w.owned(p.Instance)
			foreign[p.Instance] = errors.Is(err, errForeignInterface)
		}

		if foreign[p.Instance] {
			continue
		}

		affected[p.Instance] = server
		if server.IsProxy() {
			fmt.Fprintf(&out, "meta mark %d drop\n", p.Mark())
			fmt.Fprintf(&in, "ct mark %d drop\n", p.Mark())
		} else {
			// A redirected DNS query terminates on the gateway, so it
			// never traverses the forwarding hook.
			writeTunnelFence(&transit, &out, &in, p)
		}
	}

	if len(affected) == 0 {
		return nil
	}

	// A key rotation may leave the rendered rules byte-for-byte identical.
	if len(pending) == 1 && pending[0].Kind == domain.KindProfile && w.live[pending[0].Policy] != nil {
		// A successful guard invalidates the permission script. Even if no
		// other element changes, commit the new leases and guard together.
		w.lastLeases = ""
	} else {
		w.rulesHash, w.structureHash = "", ""
	}

	table := iface(w.n.Link.ID) + "hold"

	rules := holdRules(table, transit.String(), out.String(), in.String())
	if _, err := w.local(rules, "nft", "-f", "-"); err != nil {
		w.rulesHash, w.structureHash = "", ""
		w.inspection.fenceDNS(nil, nil)

		for _, v := range affected {
			if v.IsTunnel() || v.IsProxy() {
				err = errors.Join(err, w.remove(v))
			}
		}

		return err
	}

	return nil
}

func dependsOnTrial(policy domain.Resource, trials map[uuid.UUID]bool) bool {
	for _, r := range policy.Rules {
		if trials[r.Exit.ID] || trials[policy.BalanceFallbacks[r.Exit.Name].ID] {
			return true
		}

		for _, id := range policy.Groups[r.Exit.Name] {
			if trials[id] {
				return true
			}
		}
	}

	return false
}

// The role identity remains readable when the database is unavailable.
// Remove both kinds of admission from the last installed ruleset.
func (w *gateway) suspend() error {
	w.inspection.fenceDNS(nil, nil)
	table := iface(w.n.Link.ID)

	var result error

	for _, set := range []string{domain.RouteDirect, directIPv6Set, "active_proxies"} {
		_, err := w.local("", "nft", "flush", "set", "inet", table, set)
		result = errors.Join(result, err)
	}

	w.rulesHash = ""

	// A newly enrolled gateway can be waiting for its first snapshot.
	// Only disregard flush errors if nft confirms the whole table is absent.
	if result != nil {
		tables, err := w.local("", "nft", "list", "tables", "inet")
		if err == nil && !slices.Contains(strings.Fields(tables), table) {
			return nil
		}
	}

	return result
}

func (n *Agent) restoreOnStop() bool {
	mode, _, err := n.HostState("shutdown")
	return err == nil && string(mode) == syncwire.ActionRestore
}

// Keep credentials and the desired snapshot for the next start. Do not
// change any interface whose ownership cannot be established.
func (n *Agent) shutdown(host engine) error {
	return errors.Join(n.suspend(host), n.removeInstances(host))
}

func (n *Agent) removeInstances(host engine) error {
	var err error

	items, e := n.localResources(false)
	if e != nil {
		return errors.Join(err, e)
	}

	for _, exit := range []bool{false, true} {
		for _, v := range items {
			if (v.IsInstance() || v.IsExit()) && v.IsExit() == exit {
				err = errors.Join(err, host.remove(v))
			}
		}
	}

	return err
}

// Keep base hooks registered even while the fence is empty. NFQUEUE resumes by hook index.
func holdRules(table, transit, out, in string) string {
	return fmt.Sprintf("add table inet %s\nflush table inet %s\ntable inet %s {\nchain transit { type filter hook forward priority -10;\n%s}\nchain outgoing { type filter hook output priority -155;\n%s}\nchain incoming { type filter hook input priority -10;\n%s}\n}\n", table, table, table, transit, out, in)
}

func writeTunnelFence(transit, out, in *strings.Builder, p domain.Resource) {
	for _, addr := range domain.AddressPair(p.Address, p.Address6) {
		family := domain.NftIPv4
		if domain.IsIPv6(addr) {
			family = domain.NftIPv6
		}

		source := fmt.Sprintf("iifname %q %s saddr %s drop\n", iface(p.Instance), family, addr)
		dest := fmt.Sprintf("oifname %q %s daddr %s drop\n", iface(p.Instance), family, addr)

		transit.WriteString(source)
		transit.WriteString(dest)
		in.WriteString(source)
		out.WriteString(dest)
	}
}
