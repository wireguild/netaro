package proxy

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestLoadDualStackPlanV1(t *testing.T) {
	// Use the persisted format so a rename of either side cannot silently
	// change the worker contract.
	const raw = `{
        "Version": 1,
        "Global": {"Default":{"Mark":1}},
        "IPv6Clients": {"fd34::2":"10.8.1.2"},
        "Clients": {"10.8.1.2":{
            "Default":{"Mark":2,"Mark6":3},
            "Rules":[{"ListIDs":["sites"],"Route":{"Mark":4,"Mark6":5}}]
        }},
        "Lists":{"Domains":{"sites":["example.test","exclude:skip.example.test"]}}
    }`
	var p Plan
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if p.Version != PlanVersion {
		t.Fatalf("plan version %d, worker version %d", p.Version, PlanVersion)
	}
	p.Lists.PrepareIndex()
	for _, tt := range []struct {
		client, dst, name, list string
		mark                    int
	}{
		{"10.8.1.2", "192.0.2.3", "www.example.test", "sites", 4},
		{"fd34::2", "2001:db8::3", "www.example.test", "sites", 5},
		{"fd34::2", "2001:db8::3", "skip.example.test", "", 3},
		{"fd34::9", "2001:db8::3", "www.example.test", "", 1},
	} {
		got := p.Decide(tt.client, tt.name, netip.MustParseAddr(tt.dst))
		if got.Mark != tt.mark || got.Mark6 != 0 || got.DomainList != tt.list {
			t.Errorf("Decide(%s, %s, %s) = %+v, want mark %d list %q", tt.client, tt.name, tt.dst, got, tt.mark, tt.list)
		}
	}
}
