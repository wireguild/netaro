package agent

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/wireguild/netaro/internal/syncwire"

	"github.com/wireguild/netaro/internal/domain"
)

// Fence old identities before stopping engines. Only a successful atomic
// replacement of the forwarding rules may release the temporary guard.
func (w *gateway) fence(index map[string]domain.Resource, pending []domain.Resource) error {
	old := make(map[string]domain.Resource, len(index))
	changed := map[string]bool{}
	trials := map[string]bool{}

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

	var transit, out, in strings.Builder

	affected := map[string]domain.Resource{}
	foreign := map[string]bool{}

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
			for _, addr := range domain.AddressPair(p.Address, p.Address6) {
				family := "ip"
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
	}

	if len(affected) == 0 {
		return nil
	}

	w.rulesHash = ""
	table := iface(w.n.Link.ID) + "hold"

	rules := fmt.Sprintf("add table inet %s\ndelete table inet %s\ntable inet %s {\nchain transit { type filter hook forward priority -10;\n%s}\nchain outgoing { type filter hook output priority -155;\n%s}\nchain incoming { type filter hook input priority -10;\n%s}\n}\n", table, table, table, transit.String(), out.String(), in.String())
	if _, err := w.local(rules, "nft", "-f", "-"); err != nil {
		for _, v := range affected {
			if v.IsTunnel() || v.IsProxy() {
				err = errors.Join(err, w.remove(v))
			}
		}

		return err
	}

	return nil
}

func dependsOnTrial(policy domain.Resource, trials map[string]bool) bool {
	for _, r := range policy.Rules {
		if trials[r.Exit] || trials[policy.BalanceFallbacks[r.Exit]] {
			return true
		}

		for _, id := range policy.Groups[r.Exit] {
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
	table := iface(w.n.Link.ID)

	var result error

	for _, set := range []string{domain.RouteDirect, directIPv6Set, "active_proxies"} {
		_, err := w.local("", "nft", "flush", "set", "inet", table, set)
		result = errors.Join(result, err)
	}

	w.rulesHash = ""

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
