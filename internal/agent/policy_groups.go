package agent

import (
	"fmt"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// On large gateways a verdict map selects a short chain. The target still
// checks the interface/address pair or proxy mark before counting or authorizing.
const profilesPerChain = 16

func policyGroupCount(index map[uuid.UUID]domain.Resource, proxy bool) int {
	if len(index) <= profilesPerChain {
		return 0
	}

	n := 0

	for id := range index {
		p := index[id]
		if p.Kind == domain.KindProfile && index[p.Instance].IsProxy() == proxy {
			n++
		}
	}

	if n <= profilesPerChain {
		return 0
	}

	return (n + profilesPerChain - 1) / profilesPerChain
}

type policyGroups struct {
	prefix string
	groups []strings.Builder
	v4, v6 []string
	proxy  bool
	marks  []string
	next   int
}

func (g *policyGroups) target(main *strings.Builder, p domain.Resource) *strings.Builder {
	if len(g.groups) == 0 {
		return main
	}

	group := g.next / profilesPerChain
	g.next++

	if g.proxy {
		// Return to the caller on fallthrough so proxy_out still drops
		// unmatched traffic. Never skip the per-profile mark comparison.
		g.marks = append(g.marks, fmt.Sprintf("%d : jump %s%d", p.Mark(), g.prefix, group))
		return &g.groups[group]
	}

	dev := iface(p.Instance)
	g.v4 = append(g.v4, fmt.Sprintf("%q . %s : goto %s%d", dev, p.Address, g.prefix, group))

	if p.Address6 != "" {
		g.v6 = append(g.v6, fmt.Sprintf("%q . %s : goto %s%d", dev, p.Address6, g.prefix, group))
	}

	return &g.groups[group]
}

func (g *policyGroups) dispatchMarks(main *strings.Builder, source string) {
	if len(g.marks) > 0 {
		fmt.Fprintf(main, "%s mark vmap { %s }\n", source, strings.Join(g.marks, ", "))
	}
}

func (g *policyGroups) dispatchAddresses(main *strings.Builder, dev, field string) {
	if len(g.v4) > 0 {
		fmt.Fprintf(main, "%s . ip %s vmap { %s }\n", dev, field, strings.Join(g.v4, ", "))
	}

	if len(g.v6) > 0 {
		fmt.Fprintf(main, "%s . ip6 %s vmap { %s }\n", dev, field, strings.Join(g.v6, ", "))
	}
}

func (g *policyGroups) finish(main, declarations *strings.Builder) {
	fmt.Fprintln(main, "}")
	// Declare jump targets before their first use. A change to this list
	// changes structureHash and forces a complete table replacement.
	for j := range g.groups {
		fmt.Fprintf(declarations, "chain %s%d { }\n", g.prefix, j)
		fmt.Fprintf(main, "chain %s%d {\n%s}\n", g.prefix, j, g.groups[j].String())
	}
}
