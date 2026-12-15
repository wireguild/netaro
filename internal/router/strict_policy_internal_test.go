package router

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/router/policy"
)

func TestStrictDomainRoutingBlocksBothAddressFamilies(t *testing.T) {
	const client = "10.8.1.2"
	for _, tc := range []struct {
		name                                  string
		strict, domains, processor, wantBlock bool
	}{
		{name: "strict without processor", strict: true, domains: true, wantBlock: true},
		{name: "standard without processor", domains: true},
		{name: "strict with processor", strict: true, domains: true, processor: true},
		{name: "strict without domain rules", strict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := policy.Policy{Strict: tc.strict, Default: policy.OutboundDirect}
			lists := policy.Lists{}
			if tc.domains {
				entry.Rules = []policy.Rule{{Outbound: policy.OutboundDirect, Lists: []string{"domains"}}}
				lists.Domains = map[string][]string{"domains": {"example.test"}}
			}
			p := Plan{Interface: "awg0", VPNIPv6: "fd34::1", DetectDomain: true, IPv6Clients: map[string]string{"fd34::2": client},
				Global: entry, Clients: map[string]policy.Policy{client: entry}, Lists: lists}
			if tc.processor {
				p.ProxyPort = 10443
			}
			for _, rules := range []struct{ name, text string }{{"global_policy", ruleset(p)}, {"v6p0", ipv6Rules(p)}} {
				_, body, found := strings.Cut(rules.text, "chain "+rules.name+" {\n")
				if !found {
					t.Fatalf("missing chain %s", rules.name)
				}
				body, _, _ = strings.Cut(body, "\n}")
				fullBlock := fmt.Sprintf("meta mark set 0x%x return", blockMark)
				if (body == fullBlock) != tc.wantBlock {
					t.Fatalf("chain %s full block = %t, want %t: %s", rules.name, body == fullBlock, tc.wantBlock, body)
				}
				if !tc.wantBlock && !strings.HasSuffix(body, fmt.Sprintf("meta mark set 0x%x", directMark)) {
					t.Fatalf("chain %s lost the default route: %s", rules.name, body)
				}
			}
		})
	}
}
