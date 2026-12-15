// Package protection compiles declarative gateway policies into private nftables tables.
package protection

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strings"
)

const (
	customProfile   = "custom"
	adminProfile    = "admin"
	internetProfile = "internet"
	trustedSource   = "trusted"
	maxPeerIDBytes  = 100
)

// HostTable and ClientTable identify the nftables tables owned by a protection plan.
const (
	HostTable   = "netaro_host"
	ClientTable = "netaro_clients"
)

var iface = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,15}$")

// Rule describes one inbound firewall match and action.
type Rule struct {
	Protocol string
	Port     int
	Source   string
	Deny     bool
	Until    int64
}

// Policy holds host firewall, VPN isolation, and SSH login protection settings.
type Policy struct {
	Notify               map[string]bool
	Access               map[string]Access
	Profiles             map[string]string
	Trusted              []string
	Rules                []Rule
	PanelPort            int
	SSHPort, Threshold   int
	Window, Duration     int
	Escalate, LogDrops   bool
	VPNOnly              bool
	Enabled, DefaultDeny bool
	Isolate, AutoBan     bool
}

// Network describes the interfaces, addresses, and ports used when compiling protection
// rules.
type Network struct {
	Docker              []netip.Prefix
	Gateway             []netip.Addr
	Subnets             []netip.Prefix
	Port, PID           int
	Interface, Identity string
	Peers               map[string][]netip.Addr
	Local               []netip.Addr
	DNS                 bool
}

// Table holds an nftables script and the namespace where it applies.
type Table struct {
	Name   string
	PID    int
	Script string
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
		Profiles:  map[string]string{},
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
		maxPeerProfiles       = 2048
	)

	if p.SSHPort < 1 || p.SSHPort > math.MaxUint16 || p.Threshold < minBanThreshold || p.Threshold > maxBanThreshold ||
		p.Window < minScanWindowSeconds || p.Window > maxScanWindowSeconds || p.Duration < minBanDurationSeconds || p.Duration > maxBanDurationSeconds ||
		len(p.Rules) > maxRules || len(p.Trusted) > maxTrustedNetworks || len(p.Profiles) > maxPeerProfiles {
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

	for id, v := range p.Profiles {
		if id == "" || len(id) > maxPeerIDBytes {
			return errors.New("invalid peer")
		}

		if v == adminProfile || v == internetProfile || v == customProfile {
			continue
		}

		if _, err := prefix(v); err != nil {
			return err
		}
	}

	return p.validateAccess()
}

func (p Policy) validateRules() error {
	const maxRuleExpiryUnix = 4_102_444_800 // 2100-01-01 UTC.

	for _, r := range p.Rules {
		if (r.Protocol != "tcp" && r.Protocol != "udp") || r.Port < 1 || r.Port > math.MaxUint16 || r.Until < 0 || r.Until > maxRuleExpiryUnix {
			return errors.New("invalid port, protocol or expiration")
		}

		if r.Source == trustedSource && len(p.Trusted) == 0 {
			return errors.New("no trusted addresses")
		}

		if r.Source != "" && r.Source != trustedSource {
			if _, err := prefix(r.Source); err != nil {
				return err
			}
		}
	}

	return nil
}

func (p Policy) trusted(ip netip.Addr) bool {
	for _, s := range p.Trusted {
		v, _ := prefix(s)
		if v.Contains(ip) {
			return true
		}
	}

	return false
}

// Compile renders the host and VPN nftables tables for n at the given Unix time.
func (a Plan) Compile(n Network, now int64) ([]Table, error) {
	if err := a.Current.Validate(); err != nil {
		return nil, err
	}

	if n.Port < 1 || n.Port > math.MaxUint16 || !iface.MatchString(n.Interface) || n.PID < 0 {
		return nil, errors.New("invalid VPN network")
	}

	trial := a.Trial != nil && a.Deadline > now
	if trial {
		if err := a.Trial.Validate(); err != nil {
			return nil, err
		}
	}

	var tables []Table

	for _, vpn := range []bool{false, true} {
		name, pid := HostTable, 0
		if vpn {
			name, pid = ClientTable, n.PID
		}

		w := writer{now: now}
		w.line("add table inet %s\ndelete table inet %s\ntable inet %s {", name, name, name)

		chain := func(p Policy, label string) {
			if vpn {
				w.clients(p, n, label)
			} else {
				w.host(p, n, a.Bans, label)
			}
		}
		chain(a.Current, "saved")

		lease := ""

		if trial {
			chain(*a.Trial, "candidate")
			lease = w.timer(a.Deadline)
		}

		w.line("chain ingress { type filter hook prerouting priority -190; policy accept;")

		if vpn {
			w.line("iifname != %q return", n.Interface)
		} else {
			w.line("iifname \"lo\" return")

			if n.PID == 0 {
				w.line("iifname %q return", n.Interface)
			}

			w.line("fib daddr type != local return")
			w.line("ct state established,related return")
			w.line("meta l4proto { icmp, ipv6-icmp } return")
		}

		if trial {
			w.line("%sgoto candidate", lease)
		}

		w.line("jump saved\n}\n}")
		tables = append(tables, Table{name, pid, w.String()})
	}

	return tables, nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}

	return "ip6"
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

func (w *writer) host(p Policy, n Network, bans []Ban, name string) {
	var rules []string
	if p.Enabled {
		rules = append(rules, fmt.Sprintf("udp dport %d accept", n.Port))

		if p.AutoBan {
			for _, b := range bans {
				if b.Until <= w.now || !b.IP.IsValid() || b.IP.Zone() != "" || p.trusted(b.IP) {
					continue
				}

				rules = append(rules, fmt.Sprintf("%s saddr %s tcp dport %d %scounter drop", family(b.IP), b.IP, p.SSHPort, w.timer(b.Until)))
			}
		}

		rules = append(rules, p.managementRules(n)...)

		for index, r := range p.Rules {
			if r.Until != 0 && r.Until <= w.now {
				continue
			}

			action := "counter accept"
			if r.Deny {
				action = "counter drop"
			}

			sources := []string{r.Source}
			if r.Source == trustedSource {
				sources = p.Trusted
			}

			lease := w.timer(r.Until)

			for _, src := range sources {
				m := ""
				if src != "" {
					m = match(src, "s")
				}

				rules = append(rules, fmt.Sprintf("%s%s dport %d %s%s comment \"rule-%d\"", m, r.Protocol, r.Port, lease, action, index))
			}
		}

		if p.DefaultDeny {
			rules = append(rules, "counter drop")
		}
	}

	w.line("chain %s {", name)

	w.emitRules(p, rules)
	w.line("}")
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
