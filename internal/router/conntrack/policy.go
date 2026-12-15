// Package conntrack identifies tracked connections affected by routing changes.
package conntrack

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"syscall"
)

// FlushCommand names the connection cleanup command.
const FlushCommand = "flush-connections"

// QUICClassifiedMark identifies connections that have a cached QUIC routing decision.
const QUICClassifiedMark = 0x40000000

// TCPPinnedMark means the low bits contain the route chosen for an existing TCP flow.
const TCPPinnedMark = 0x10000000

// PinnedTCPTimeout is the rolling conntrack lifetime for an open pinned TCP flow.
const PinnedTCPTimeout = 7 * 24 * 60 * 60

// QUICPort is the destination UDP port monitored by the routing classifier.
const QUICPort = 443

// Rule describes a rule used to select connections for cleanup.
type Rule struct {
	Lists []string
	Exit  string
}

// Route identifies a route in the connection tracking policy.
type Route struct {
	Rules   []Rule `json:"rules"`
	Default string `json:"default"`
}

// Change describes a policy transition that can invalidate connections.
type Change struct {
	Old Route `json:"old"`
	New Route `json:"new"`
}

// Request is the JSON sent to the conntrack worker inside the AWG network namespace.
type Request struct {
	Clients  map[string]Change   `json:"clients"`
	Lists    map[string][]string `json:"lists"`
	Skip     []string            `json:"skip"`
	QUIC     []string            `json:"quic"`
	TCPMarks bool                `json:"tcp_marks,omitempty"`
	KeepTCP  bool                `json:"keep_tcp,omitempty"`
}

type flow struct {
	source      uint32
	destination uint32
	protocol    byte
	port        uint16
	mark        uint32
}

type policy struct {
	clients map[uint32]Change
	lists   map[string]networks
	skip    networks
	quic    map[uint32]bool
}

type (
	interval struct{ first, last uint32 }
	networks []interval
)

// MarshalJSON encodes the rule as a two-element array of lists and exit.
func (r Rule) MarshalJSON() ([]byte, error) {
	return json.Marshal([2]any{r.Lists, r.Exit})
}

// UnmarshalJSON requires a two-element array of lists and exit.
func (r *Rule) UnmarshalJSON(data []byte) error {
	var fields []json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}

	if len(fields) != 2 {
		return errors.New("expected [lists, exit] in routing rule")
	}

	next := Rule{Exit: r.Exit}
	if err := json.Unmarshal(fields[0], &next.Lists); err != nil {
		return err
	}

	if err := json.Unmarshal(fields[1], &next.Exit); err != nil {
		return err
	}

	*r = next

	return nil
}

func compile(input Request) policy {
	p := policy{
		clients: make(map[uint32]Change, len(input.Clients)),
		lists:   make(map[string]networks, len(input.Lists)),
		skip:    compileNetworks(input.Skip),
		quic:    make(map[uint32]bool, len(input.QUIC)),
	}
	for name, list := range input.Lists {
		p.lists[name] = compileNetworks(list)
	}

	for source, routes := range input.Clients {
		if addr, err := netip.ParseAddr(source); err == nil && addr.Is4() {
			p.clients[ipv4Number(addr)] = routes
		}
	}

	for _, source := range input.QUIC {
		if addr, err := netip.ParseAddr(source); err == nil && addr.Is4() {
			p.quic[ipv4Number(addr)] = true
		}
	}

	return p
}

func (p policy) selects(f flow) bool {
	if f.protocol == syscall.IPPROTO_TCP {
		return false
	}

	if p.skip.contains(f.destination) {
		return false
	}

	if p.quic[f.source] && f.protocol == syscall.IPPROTO_UDP && f.port == QUICPort && f.mark&QUICClassifiedMark != 0 {
		return true
	}

	routes, exists := p.clients[f.source]

	return exists && p.exit(routes.Old, f.destination) != p.exit(routes.New, f.destination)
}

func (p policy) exit(r Route, address uint32) string {
	for _, rule := range r.Rules {
		for _, name := range rule.Lists {
			if p.lists[name].contains(address) {
				return rule.Exit
			}
		}
	}

	return r.Default
}

func compileNetworks(cidrs []string) networks {
	spans := make(networks, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			addr, addrErr := netip.ParseAddr(cidr)
			if addrErr != nil || !addr.Is4() {
				continue
			}

			prefix = netip.PrefixFrom(addr, 32)
		}

		if !prefix.Addr().Is4() {
			continue
		}

		first := ipv4Number(prefix.Masked().Addr())
		spans = append(spans, interval{first, first | (^uint32(0) >> prefix.Bits())})
	}

	sort.Slice(spans, func(i, j int) bool { return spans[i].first < spans[j].first })

	merged := spans[:0]
	for _, span := range spans {
		if n := len(merged); n > 0 && uint64(span.first) <= uint64(merged[n-1].last)+1 {
			merged[n-1].last = max(merged[n-1].last, span.last)
			continue
		}

		merged = append(merged, span)
	}

	return merged
}

func (n networks) contains(address uint32) bool {
	i := sort.Search(len(n), func(i int) bool { return n[i].last >= address })
	return i < len(n) && n[i].first <= address
}

func ipv4Number(addr netip.Addr) uint32 {
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}
