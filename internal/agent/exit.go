package agent

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	exitRouteProtocol   = "246"
	exitRuleProtocolArg = "protocol"
	exitRulePriority    = "10500"
)

func field(line, key string) string {
	fields := strings.Fields(line)
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == key {
			return fields[i]
		}
	}

	return ""
}

func (w *router) exitReservation(id uuid.UUID, family string) (bool, bool, error) {
	table := domain.TableID(id)
	mark, _ := strconv.ParseUint(table, 10, 32)

	rules, e := w.local("", "ip", family, "-N", "-d", "rule", "show")
	if e != nil {
		return false, false, e
	}

	var bound, routed bool

	for line := range strings.SplitSeq(rules, "\n") {
		value, mask, masked := strings.Cut(field(line, "fwmark"), "/")
		number, _ := strconv.ParseUint(value, 0, 32)

		bits := uint64(math.MaxUint32)
		if masked {
			bits, _ = strconv.ParseUint(mask, 0, 32)
		}

		if field(line, "lookup") != table && (value == "" || number&bits != mark&bits) {
			continue
		}

		expected := fmt.Sprintf("%s: from all fwmark 0x%x lookup %s proto %s", exitRulePriority, mark, table, exitRouteProtocol)
		if bound || strings.Join(strings.Fields(line), " ") != expected {
			return false, false, errors.New("mark conflict")
		}

		bound = true
	}

	routes, e := w.local("", "ip", family, "-N", "route", "show", "table", "all")
	if e != nil {
		return false, false, e
	}

	for line := range strings.SplitSeq(routes, "\n") {
		if field(line, "table") != table {
			continue
		}

		if routed || !strings.HasPrefix(line, "default ") || field(line, "dev") != iface(id) || field(line, "proto") != exitRouteProtocol || field(line, "via") != "" {
			return false, false, errors.New("routing table conflict")
		}

		routed = true
	}

	return bound, routed, nil
}

// Policy-routed replies arrive on a different link than the main default.
// Linux uses max(all, interface), so loose mode on this owned exit also
// handles a strict host default without changing unrelated interfaces.
func (w *router) reversePath(id uuid.UUID) error {
	key := "net.ipv4.conf." + iface(id) + ".rp_filter"

	current, err := w.local("", "sysctl", "-n", key)
	if err != nil || current == "2" {
		return err
	}

	if current == "0" {
		all, err := w.local("", "sysctl", "-n", "net.ipv4.conf.all.rp_filter")
		if err != nil || all != "1" {
			return err
		}
	}

	_, err = w.local("", "sysctl", "-w", key+"=2")

	return err
}

func (w *router) bindExit(v domain.EgressSpec) error {
	for _, address := range domain.AddressPair(v.Address, v.Address6) {
		if err := w.bindFamily(v, domain.IPFlag(address)); err != nil {
			return err
		}
	}

	return nil
}

func (w *router) bindFamily(v domain.EgressSpec, family string) error {
	dev, table := iface(v.ID), domain.TableID(v.ID)

	bound, routed, e := w.exitReservation(v.ID, family)
	if e != nil {
		return e
	}

	if !routed {
		if _, e = w.local("", "ip", family, "route", "add", "default", "dev", dev, "table", table, "proto", exitRouteProtocol); e != nil {
			return e
		}
	}

	if bound {
		return nil
	}

	_, e = w.local("", "ip", family, "rule", "add", "priority", exitRulePriority, "fwmark", table, "lookup", table, exitRuleProtocolArg, exitRouteProtocol)
	if e != nil && !routed {
		_, undo := w.local("", "ip", family, "route", "del", "default", "dev", dev, "table", table, "proto", exitRouteProtocol)
		return errors.Join(e, undo)
	}

	return e
}

func (w *router) deleteExit(v domain.Resource, exists bool) error {
	table := domain.TableID(v.ID)

	for _, address := range domain.AddressPair(v.Address, v.Address6) {
		family := domain.IPFlag(address)

		rules, e := w.local("", "ip", family, "rule", "show", "fwmark", table, exitRuleProtocolArg, exitRouteProtocol)
		if e != nil {
			return e
		}

		if rules != "" {
			if _, e = w.local("", "ip", family, "rule", "del", "priority", exitRulePriority, "fwmark", table, "lookup", table, exitRuleProtocolArg, exitRouteProtocol); e != nil {
				return e
			}
		}
	}

	if v.IsAWG() || v.Kind == domain.ExitWARP || v.Kind == domain.ExitSOCKS {
		return w.stopContainer(v.ID)
	}

	if !exists {
		return nil
	}

	_, e := w.local("", "ip", "link", "del", iface(v.ID))

	return e
}

func compileRules(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, limits *strings.Builder, targets *policyTargets) (string, string) {
	var pre, guard strings.Builder
	// Evaluate the translated resolver even when Docker registered the NAT hook first.
	fmt.Fprintln(&pre, "chain policy_in { type filter hook prerouting priority -90;")

	groups := policyGroups{prefix: "up_", groups: make([]strings.Builder, policyGroupCount(index, false))}

	fmt.Fprintln(&pre, "iifname @gateways fib daddr type local ct direction reply ct state established icmp type echo-reply accept")

	for _, id := range sortedIDs(index) {
		v := index[id]
		if v.IsExit() {
			fmt.Fprintf(&guard, " meta mark %s oifname != %q counter drop\n", domain.TableID(v.ID), iface(v.ID))
			fmt.Fprintf(&guard, " oifname %q meta mark != %s counter drop\n", iface(v.ID), domain.TableID(v.ID))
		}

		if v.Kind != domain.KindProfile || index[v.Instance].IsProxy() {
			continue
		}

		out := groups.target(&pre, v)
		p := targets.writer(index[v.Policy])

		match := fmt.Sprintf("iifname %q ip saddr %s", iface(v.Instance), v.Address)
		countDestination(out, match, id, false, false, false)

		if v.Address6 == "" {
			p.WriteRules(out, match, v.ID, index, failed, false, targets.binder(v.Policy))
			continue
		}

		match6 := fmt.Sprintf("iifname %q ip6 saddr %s", iface(v.Instance), v.Address6)
		if p.RateKB > 0 {
			// Both families must spend the same token bucket.
			name := iface(v.ID)
			fmt.Fprintf(limits, "limit %s { rate over %d kbytes/second; }\n", name, p.RateKB)
			fmt.Fprintf(out, "%s limit name %s counter drop\n%s limit name %s counter drop\n", match, name, match6, name)
		}

		countDestination(out, match6, id, false, true, false)
		p.WritePolicy(out, match, v.ID, index, failed, false, false, targets.binder(v.Policy))
		p.WritePolicy(out, match6, v.ID, index, failed, false, false, targets.binder(v.Policy))
	}

	groups.dispatchAddresses(&pre, "iifname", "saddr")
	groups.finish(&pre, limits)

	return pre.String(), guard.String()
}
