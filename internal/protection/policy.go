// Package protection compiles declarative gateway policies into private nftables tables.
package protection

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	protocolTCP   = "tcp"
	protocolUDP   = "udp"
	protocolBoth  = "both"
	familyIPv4    = "ip"
	familyIPv6    = "ip6"
	trustedSource = "trusted"
	HostTable     = "netaro_host"
)

// Rule describes one inbound firewall match and action.
type Rule struct {
	Family      string `json:",omitempty"`
	Destination string `json:",omitempty"`
	Protocol    string
	Port        int
	Source      string
	Deny        bool
	Until       int64
}

// Policy holds host firewall, VPN isolation, and SSH login protection settings.
type Policy struct {
	DenyVPN     []string `json:",omitempty"`
	DenyPanel   []string `json:",omitempty"`
	Notify      map[string]bool
	Trusted     []string
	Rules       []Rule
	PanelPort   int
	SSHPort     int
	Threshold   int
	Window      int
	Duration    int
	Escalate    bool
	LogDrops    bool
	VPNOnly     bool
	Enabled     bool
	DefaultDeny bool
	Isolate     bool
	AutoBan     bool
}

// Ban holds an SSH source address and its ban deadline.
type Ban struct {
	IP    netip.Addr
	Until int64
}

// Plan combines a confirmed policy with a possible trial policy and active bans.
type Plan struct {
	Current  Policy
	Trial    *Policy
	Deadline int64
	Bans     []Ban
	// SavedBans belongs to the kernel fallback during a trial. Keep it
	// locally across restarts without changing the synchronization format.
	SavedBans []Ban `json:"-" cbor:",omitempty"`
}

type writer struct {
	strings.Builder
	now    int64
	serial int
}

// Default returns the initial protection settings.
func Default() Policy {
	return Policy{
		PanelPort: 8443,
		SSHPort:   22,
		Threshold: 5,
		Window:    600,
		Duration:  3600,
		Rules:     []Rule{},
		Trusted:   []string{},
	}
}

// Validate checks that the policy can be compiled with supported settings.
func (p Policy) Validate() error {
	const (
		minBanThreshold       = 2
		maxBanThreshold       = 100
		minScanWindowSeconds  = 60
		maxScanWindowSeconds  = 24 * 60 * 60
		minBanDurationSeconds = 60
		maxRules              = 128
		maxTrustedNetworks    = 128
	)

	if p.SSHPort < 1 || p.SSHPort > math.MaxUint16 || p.Threshold < minBanThreshold || p.Threshold > maxBanThreshold ||
		p.Window < minScanWindowSeconds || p.Window > maxScanWindowSeconds || p.Duration < minBanDurationSeconds || p.Duration > maxBanDurationSeconds ||
		len(p.Rules) > maxRules || len(p.Trusted) > maxTrustedNetworks {
		return errors.New("invalid policy limits")
	}

	for _, s := range p.Trusted {
		if _, err := prefix(s); err != nil {
			return err
		}
	}

	if err := p.validateRules(); err != nil {
		return err
	}

	if p.PanelPort < 0 || p.PanelPort > math.MaxUint16 || p.PanelPort == p.SSHPort || p.VPNOnly || p.Isolate {
		return errors.New("invalid host controls")
	}

	return nil
}

// ShadowedRule reports the first active rule hidden for its entire lifetime.
// Check new submissions only so existing policies remain loadable.
func (p Policy) ShadowedRule(now int64) (int, bool) {
	sources := make([][]netip.Prefix, len(p.Rules))
	for i, r := range p.Rules {
		if r.Until != 0 && r.Until <= now {
			continue
		}

		sources[i] = r.sourceNetworks(p.Trusted)
		tcp, udp := domain.Coverage{}, domain.Coverage{}

		for j, prev := range p.Rules[:i] {
			if prev.Port != r.Port || prev.Destination != "" && prev.Destination != r.Destination {
				continue
			}

			if prev.Until != 0 && (r.Until == 0 || prev.Until < r.Until) {
				continue
			}

			for _, network := range sources[j] {
				if prev.Protocol != protocolUDP {
					tcp.Add(network)
				}

				if prev.Protocol != protocolTCP {
					udp.Add(network)
				}
			}
		}

		if r.hidden(sources[i], tcp, udp) {
			return i, true
		}
	}

	return 0, false
}

// Mirror the family and trusted-list expansion in appendHostRule.
func (r Rule) sourceNetworks(trusted []string) []netip.Prefix {
	sources := []string{r.Source}
	switch r.Source {
	case "":
		sources = []string{domain.DefaultIPv4, domain.DefaultIPv6}
	case trustedSource:
		sources = trusted
	}

	f := r.addressFamily()
	networks := make([]netip.Prefix, 0, len(sources))

	for _, source := range sources {
		if network, err := prefix(source); err == nil && (f == "" || family(network.Addr()) == f) {
			networks = append(networks, network)
		}
	}

	return networks
}

// A rule is hidden only if no source extends coverage for either requested protocol.
func (r Rule) hidden(networks []netip.Prefix, tcp, udp domain.Coverage) bool {
	for _, network := range networks {
		if r.Protocol != protocolUDP && tcp.Add(network) || r.Protocol != protocolTCP && udp.Add(network) {
			return false
		}
	}

	return len(networks) != 0
}

func (p Policy) validateRules() error {
	const maxDeniedNetworksPerList = 128

	for _, list := range [][]string{p.DenyVPN, p.DenyPanel} {
		if len(list) > maxDeniedNetworksPerList {
			return errors.New("too many destination addresses")
		}

		for _, ip := range list {
			if !validDestination(ip) {
				return errors.New("invalid destination address")
			}
		}
	}

	if len(p.DenyPanel) > 0 && p.PanelPort == 0 {
		return errors.New("panel port required")
	}

	const maxRuleExpiryUnix = 4_102_444_800 // 2100-01-01 UTC.

	for _, r := range p.Rules {
		if (r.Protocol != protocolTCP && r.Protocol != protocolUDP && r.Protocol != protocolBoth) || r.Port < 1 || r.Port > math.MaxUint16 || r.Until < 0 || r.Until > maxRuleExpiryUnix {
			return errors.New("invalid port, protocol or expiration")
		}

		if r.Family != "" && r.Family != familyIPv4 && r.Family != familyIPv6 {
			return errors.New("invalid address family")
		}

		if dst, _ := netip.ParseAddr(r.Destination); r.Destination != "" && (!validDestination(r.Destination) || family(dst) != r.addressFamily()) {
			return errors.New("invalid destination or address family")
		}

		if err := r.validateSource(p.Trusted); err != nil {
			return err
		}
	}

	return nil
}

type trustedNetworks []netip.Prefix

func (p Policy) trustedNetworks() trustedNetworks {
	networks := make(trustedNetworks, len(p.Trusted))
	for i, s := range p.Trusted {
		networks[i], _ = prefix(s)
	}

	return networks
}

func (networks trustedNetworks) contains(ip netip.Addr) bool {
	for _, v := range networks {
		if v.Contains(ip) {
			return true
		}
	}

	return false
}

func (r Rule) addressFamily() string {
	if r.Family != "" {
		return r.Family
	}

	if r.Destination != "" {
		ip, _ := netip.ParseAddr(r.Destination)
		return family(ip)
	}

	if src, err := prefix(r.Source); err == nil {
		return family(src.Addr())
	}

	return ""
}

func (r Rule) validateSource(trusted []string) error {
	switch r.Source {
	case "":
		return nil
	case trustedSource:
		f := r.addressFamily()

		for _, address := range trusted {
			src, err := prefix(address)
			if err == nil && (f == "" || family(src.Addr()) == f) {
				return nil
			}
		}

		if f != "" {
			return errors.New("no trusted source in address family")
		}

		return errors.New("no trusted addresses")
	}

	src, err := prefix(r.Source)
	if err != nil {
		return err
	}

	if family(src.Addr()) != r.addressFamily() {
		return errors.New("source and destination families differ")
	}

	return nil
}

func validDestination(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && ip.String() == value
}

// Compile emits only the host table. VPN peer isolation belongs to the router.
func (a Plan) Compile(s domain.Snapshot, now int64) (string, error) {
	if err := a.Current.Validate(); err != nil {
		return "", err
	}

	w := writer{now: now}
	w.line("add table inet %s\ndelete table inet %s\ntable inet %s {", HostTable, HostTable, HostTable)

	saved := a.Bans
	if a.Trial != nil {
		saved = a.SavedBans
	}

	w.host(a.Current, s, saved, "saved")
	trial := a.Trial != nil && a.Deadline > now
	lease := ""

	if trial {
		if err := a.Trial.Validate(); err != nil {
			return "", err
		}

		w.host(*a.Trial, s, a.Bans, "candidate")
		lease = w.timer(a.Deadline)
	}

	w.line("chain ingress { type filter hook prerouting priority -190; policy accept;")
	w.line("iifname \"lo\" return")
	w.line("fib daddr type != local return")
	w.line("ct state established,related return")
	// Minimal hosts may lack /etc/protocols. Match ICMP and ICMPv6 by number.
	w.line("meta l4proto { 1, 58 } return")

	if trial {
		w.line("%sgoto candidate", lease)
	}

	w.line("jump saved\n}\n}")

	return w.String(), nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return familyIPv4
	}

	return familyIPv6
}

func match(s, dir string) string {
	p, _ := prefix(s)
	return fmt.Sprintf("%s %saddr %s ", family(p.Addr()), dir, p)
}

func (w *writer) line(s string, args ...any) { fmt.Fprintf(&w.Builder, s+"\n", args...) }

// A kernel timeout makes the old chain authoritative even if the manager dies.
func (w *writer) timer(until int64) string {
	if until == 0 {
		return ""
	}

	w.serial++
	name := fmt.Sprintf("lease%d", w.serial)
	w.line("set %s { type nf_proto; flags timeout; elements = { ipv4 timeout %ds, ipv6 timeout %ds } }", name, until-w.now, until-w.now)

	return "meta nfproto @" + name + " "
}

func (w *writer) host(p Policy, n domain.Snapshot, bans []Ban, name string) {
	var rules []string

	if p.Enabled {
		for _, ip := range p.DenyPanel {
			rules = append(rules, fmt.Sprintf("%stcp dport %d counter drop", match(ip, "d"), p.PanelPort))
		}

		rules = append(rules, p.listeners(n)...)

		if p.AutoBan && len(bans) > 0 {
			trusted := p.trustedNetworks()
			for _, b := range bans {
				if b.Until <= w.now || !b.IP.IsValid() || b.IP.Zone() != "" || trusted.contains(b.IP) {
					continue
				}

				rules = append(rules, fmt.Sprintf("%s saddr %s tcp dport %d %scounter drop", family(b.IP), b.IP, p.SSHPort, w.timer(b.Until)))
			}
		}

		for index, r := range p.Rules {
			if r.Until != 0 && r.Until <= w.now {
				continue
			}

			rules = w.appendHostRule(rules, index, r, p.Trusted)
		}

		if p.DefaultDeny {
			rules = append(rules, "counter drop")
		}
	}

	w.line("chain %s {", name)

	w.emitRules(p, rules)
	w.line("}")
}

func (w *writer) appendHostRule(rules []string, index int, r Rule, trusted []string) []string {
	action := "counter accept"
	if r.Deny {
		action = "counter drop"
	}

	sources := []string{r.Source}
	if r.Source == trustedSource {
		sources = trusted
	}

	lease := w.timer(r.Until)
	protocol := r.Protocol

	if protocol == protocolBoth {
		protocol = "meta l4proto { tcp, udp } th"
	}

	for _, src := range sources {
		m := ""

		if src != "" {
			network, _ := prefix(src)
			if f := r.addressFamily(); f != "" && family(network.Addr()) != f {
				continue
			}

			m = match(src, "s")
		}

		if r.Destination != "" {
			m += match(r.Destination, "d")
		} else if src == "" && r.Family != "" {
			if r.Family == familyIPv6 {
				m = "meta nfproto ipv6 "
			} else {
				m = "meta nfproto ipv4 "
			}
		}

		rules = append(rules, fmt.Sprintf("%s%s dport %d %s%s comment \"rule-%d\"", m, protocol, r.Port, lease, action, index))
	}

	return rules
}

func (w *writer) emitRules(p Policy, rules []string) {
	for _, r := range rules {
		if p.LogDrops && strings.Contains(r, "counter drop") {
			condition, _, _ := strings.Cut(r, "counter drop")
			label := "default"

			switch {
			case strings.Contains(r, " comment "):
				_, label, _ = strings.Cut(r, " comment ")
				label = strings.Trim(label, "\"")
			case strings.Contains(r, "saddr"):
				label = "ssh"
			case strings.Contains(r, "dport"):
				label = "management"
			}

			w.line("%slimit rate 2/minute burst 2 packets log prefix %q", condition, "netaro:"+label+" ")
		}

		w.line("%s", r)
	}
}

func prefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, e := netip.ParseAddr(s)
		if e != nil || a.Zone() != "" {
			return p, fmt.Errorf("invalid IP/CIDR %q", s)
		}

		p = netip.PrefixFrom(a, a.BitLen())
	}

	if p.Addr().Is4In6() || p != p.Masked() {
		return p, fmt.Errorf("invalid network %q", s)
	}

	return p, nil
}

// VPNListener is an automatic host exception for a configured server.
type VPNListener struct {
	ID   uuid.UUID
	Kind string
	domain.Binding
}

// VPNListeners is shared by the console preview and both firewall chains.
// Internal tunnel and control ports must never become public exceptions.
func VPNListeners(items []domain.Resource) []VPNListener {
	var result []VPNListener

	for _, v := range items {
		if !v.IsInstance() || v.Disabled {
			continue
		}

		for _, b := range v.Link().Bindings() {
			if b.Port == v.LocalPort {
				continue
			}

			if b.Address != "*" {
				addr, err := netip.ParseAddr(b.Address)
				if err != nil || addr.Zone() != "" || addr.IsLoopback() {
					continue
				}

				if addr.IsUnspecified() {
					b.Address = "*"
				}
			}

			result = append(result, VPNListener{ID: v.ID, Kind: v.Kind, Binding: b})
		}
	}

	return result
}

func (p Policy) listeners(n domain.Snapshot) []string {
	var rules []string

	for _, binding := range VPNListeners(n.Items) {
		dst := ""
		if binding.Address != "*" {
			dst = match(binding.Address, "d")
		}

		for _, ip := range p.DenyVPN {
			if dst != "" && binding.Address != ip {
				continue
			}

			rules = append(rules, fmt.Sprintf("%s%s dport %d counter drop", match(ip, "d"), binding.Transport, binding.Port))
		}

		rules = append(rules, fmt.Sprintf("%s%s dport %d accept", dst, binding.Transport, binding.Port))
	}

	return rules
}
