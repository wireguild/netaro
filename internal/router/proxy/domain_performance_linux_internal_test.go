//go:build linux

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/wireguild/netaro/internal/router/policy"
)

func prepareDomainTestPlan(t testing.TB, plan Plan) *workerConfig {
	t.Helper()
	plan.Version = PlanVersion
	path := filepath.Join(t.TempDir(), "proxy.json")
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w := proxyWorker{ctx: t.Context()}
	if err := w.prepare(path); err != nil {
		t.Fatal(err)
	}
	return w.staged.config
}

func BenchmarkDNSLearnUnlistedDomain(b *testing.B) {
	domains := make([]string, 20_000)
	for i := range domains {
		domains[i] = fmt.Sprintf("srv%05d.example", i)
	}
	const client = "10.8.0.2"
	clientPolicy := Policy{Default: Route{Mark: DirectMark}, Rules: []Rule{{ListIDs: []string{"shared"}, Route: Route{Mark: DirectMark}}}}
	for _, peers := range []int{20, 1000} {
		b.Run(strconv.Itoa(peers), func(b *testing.B) {
			plan := Plan{
				Global: clientPolicy, Clients: make(map[string]Policy, peers),
				Settings: Settings{DNSServers: []string{"192.0.2.53"}, DNSFilterPath: filepath.Join(b.TempDir(), "domains.json")},
				Lists:    policy.Lists{Domains: map[string][]string{"shared": domains}},
			}
			for i := range peers {
				plan.Clients[fmt.Sprintf("10.8.%d.%d", (i+2)/256, (i+2)%256)] = clientPolicy
			}
			p := prepareDomainTestPlan(b, plan)
			d := dnsResolver{domains: &domainLearner{}, exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
				return testDNSAnswer(packet)
			}}
			packet := testDNSRequest(b, 11, false)
			if len(d.query(p, client, packet)) == 0 {
				b.Fatal("failed to populate the DNS cache")
			}
			b.ReportAllocs()
			for b.Loop() {
				if len(d.query(p, client, packet)) == 0 {
					b.Fatal("cache hit returned no DNS response")
				}
			}
			if d.domains.path != "" {
				b.Fatal("an unlisted name entered domain learning")
			}
		})
	}
}

func TestDNSLearningMatchesOnlyDomainsReferencedByPolicy(t *testing.T) {
	plan := Plan{
		Settings: Settings{DNSFilterPath: "domains.json"},
		Global:   Policy{Rules: []Rule{{ListIDs: []string{"global", "missing"}}}},
		Clients:  map[string]Policy{"10.8.0.2": {Rules: []Rule{{ListIDs: []string{"private", "global"}}}}},
		Lists: policy.Lists{Domains: map[string][]string{
			"global": {"example.test"}, "private": {"private.test"}, "unused": {"unused.test"},
		}},
	}
	p := prepareDomainTestPlan(t, plan)
	for name, want := range map[string]bool{
		"example.test": true, "Sub.Private.TEST.": true, "notprivate.test": false,
		"unused.test": false, "other.test": false, ".": false,
	} {
		if got := p.domainMatched(name); got != want {
			t.Errorf("domainMatched(%q)=%t, want %t", name, got, want)
		}
	}
}
