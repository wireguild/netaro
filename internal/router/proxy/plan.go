package proxy

import (
	"net/netip"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
)

// PlanVersion identifies the proxy plan format.
const PlanVersion = 1

// Settings holds proxy configuration values.
type Settings struct {
	ProxyPort, DNSPort               int
	ListenHost, ListenHost6, DNSMode string
	DNSFilter                        bool
	DNSHistory                       bool  `json:",omitempty"`
	DNSHistoryLimit                  int64 `json:",omitempty"`
	DNSFilterPath                    string
	DNSServers, FallbackDNS          []string
	FallbackDNSHints                 map[string]netip.Addr `json:",omitempty"`
	ClientACL                        map[string]bool
}

// Plan is the on-disk contract. The reconciler resolves live exits, source
// routes, quotas and balance assignments before writing the worker's decisions.
type Plan struct {
	Settings
	Version     int
	Global      Policy
	Clients     map[string]Policy
	Lists       policy.Lists
	SOCKS       map[int]SOCKS
	IPv6Marks   map[int]bool      `json:",omitempty"`
	IPv6Clients map[string]string `json:",omitempty"`
}

// Policy describes the rules for a client.
type Policy struct {
	Default     Route
	DefaultPath string
	Rules       []Rule
}

// Rule maps destination lists to a route.
type Rule struct {
	ListIDs []string
	Route   Route
	Path    string
}

// Route describes a proxy forwarding path.
type Route struct {
	Mark, Label int
	Mark6       int `json:",omitempty"`
	DNS         []string
}

// SOCKS holds SOCKS proxy settings.
type SOCKS struct {
	URL  string
	Mark int
	QUIC bool
}

// Decision records the route selected for a request.
type Decision struct {
	Route
	DomainList string
}

// Decide selects a route for the client and destination.
func (p *Plan) Decide(client, domain string, dst netip.Addr) Decision {
	policy, ok := p.Clients[data.Or(p.IPv6Clients[client], client)]
	if !ok {
		policy = p.Global
	}

	route := policy.Default

	slot, list := p.match(policy, domain, dst)
	if slot >= 0 {
		route = policy.Rules[slot].Route
	}

	if dst.Is6() && route.Mark6 != 0 {
		route.Mark = route.Mark6
	}

	route.Mark6 = 0

	return Decision{Route: route, DomainList: list}
}

func (p *Plan) match(routes Policy, domain string, dst netip.Addr) (int, string) {
	return policy.Match(p.Lists, len(routes.Rules), func(slot int) []string {
		return routes.Rules[slot].ListIDs
	}, domain, dst)
}
