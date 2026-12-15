package router

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/wireguild/netaro/internal/router/policy"
)

func BenchmarkConnectionChanges(b *testing.B) {
	for _, size := range []struct{ clients, prefixes int }{{20, 100}, {300, 6000}} {
		b.Run(fmt.Sprintf("clients-%d/prefixes-%d", size.clients, size.prefixes), func(b *testing.B) {
			old, next := connectionChangePlans(size.clients, size.prefixes)
			b.ReportAllocs()
			for b.Loop() {
				request := connectionChanges(old, next)
				if len(request.Clients) != size.clients || len(request.Lists["old_shared"]) != size.prefixes ||
					len(request.Lists["new_shared"]) != size.prefixes {
					b.Fatal("flush request did not retain both list revisions")
				}
				if _, err := json.Marshal(request); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestConnectionChangesReusesListsWithoutMixingRevisions(t *testing.T) {
	old, next := connectionChangePlans(2, 1)
	req := connectionChanges(old, next)
	if !slices.Equal(req.Lists["old_shared"], []string{"198.0.0.0/24"}) ||
		!slices.Equal(req.Lists["new_shared"], []string{"203.0.0.0/24"}) {
		t.Fatalf("list revisions = %v", req.Lists)
	}
	for _, address := range []string{"10.8.0.0", "10.8.0.1"} {
		client := req.Clients[address]
		if len(client.Old.Rules) != 1 || len(client.New.Rules) != 1 ||
			!slices.Equal(client.Old.Rules[0].Lists, []string{"old_shared"}) ||
			!slices.Equal(client.New.Rules[0].Lists, []string{"new_shared"}) ||
			client.Old.Rules[0].Exit != "east" || client.New.Rules[0].Exit != "west" {
			t.Errorf("unexpected transition for %s: %+v", address, client)
		}
	}
}

func connectionChangePlans(clients, prefixes int) (old, next Plan) {
	makePlan := func(secondOctet byte, outbound string) Plan {
		networks := make([]netip.Prefix, prefixes)
		for i := range networks {
			networks[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{secondOctet, byte(i >> 8), byte(i), 0}), 24)
		}
		plan := Plan{Interface: "awg0",
			Lists:   policy.Lists{Networks: map[string][]netip.Prefix{"shared": networks}},
			Clients: make(map[string]policy.Policy, clients)}
		rules := []policy.Rule{{Lists: []string{"shared"}, Outbound: outbound}}
		for i := range clients {
			address := netip.AddrFrom4([4]byte{10, 8, byte(i >> 8), byte(i)}).String()
			plan.Clients[address] = policy.Policy{Rules: rules, Default: "direct"}
		}
		return plan
	}
	return makePlan(198, "east"), makePlan(203, "west")
}
