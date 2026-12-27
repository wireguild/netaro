package agent

import (
	"fmt"
	"math"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestTrafficInterfaces(t *testing.T) {
	gw, exit, server, proxy, peer := testResourceID("gateway"), testResourceID("exit"), testResourceID("server"), testResourceID("proxy"), testResourceID("peer")
	idx := map[uuid.UUID]domain.Resource{exit: {Kind: domain.ExitAWG}, server: {Kind: domain.KindWireGuard}, proxy: {Kind: domain.KindVLESS}, peer: {Kind: domain.KindProfile, Instance: proxy}}
	states := []domain.Status{{ID: exit, State: domain.StateRunning}, {ID: server, State: domain.StateRunning}, {ID: proxy, State: domain.StateRunning}, {ID: peer, Measured: 99, RX: 13, TX: 27}}
	measureInterfaces(gw, idx, states, 100, func(_ string, c *linkCounters) (string, bool, bool) {
		*c = linkCounters{4321, 1234, true}
		return "netaro:" + gw.String() + ":" + exit.String(), true, true
	})
	if states[0].Measured != 100 || states[0].RX != 4321 || states[0].TX != 1234 || states[1].Measured != 0 || states[2].RX != 13 || states[2].TX != 27 || states[3].Measured != 99 {
		t.Fatal(states)
	}
}

func TestTrafficRankingBeyondUint64(t *testing.T) {
	index := example().ByID()
	p := index[fixtureAllowID]
	p.Rules = []domain.Rule{{Destination: domain.DefaultIPv4, Exit: domain.Route(domain.RouteDirect)}}
	index[p.ID] = p
	dump := fmt.Sprintf(`set dstup4%[1]s { elements = { 192.0.2.1 counter packets 1 bytes 18446744073709551615, 192.0.2.2 counter packets 1 bytes 10 } }
set dstdown4%[1]s { elements = { 192.0.2.1 counter packets 1 bytes 1 } }
counter packets 1 bytes 18446744073709551615 accept comment "netaro:%[2]s:1:false"
counter packets 1 bytes 1 accept comment "netaro:%[2]s:1:true"
counter packets 1 bytes 10 accept comment "netaro:%[2]s:0:false"
`, iface(fixtureClientID), fixtureClientID)
	if got := parseDestinations(dump, index); len(got) != 2 || got[0].Address != "192.0.2.1" {
		t.Errorf("destination totals out of order: %+v", got)
	}
	if got := parseRuleTraffic(dump, index); len(got) != 2 || got[0].Rule != 1 {
		t.Errorf("rule totals out of order: %+v", got)
	}
	dump += fmt.Sprintf(`counter packets 1 bytes 2 accept comment "netaro:%s:1:false"`, fixtureClientID)
	if got := parseRuleTraffic(dump, index); len(got) != 2 || got[0].Rule != 1 || got[0].Up != math.MaxUint64 || got[0].Down != 1 {
		t.Errorf("directional counters wrapped: %+v", got)
	}
}

func TestProxyAggregatePreservesFullCounters(t *testing.T) {
	proxy, first, second := fixtureSsID, fixtureClientID, fixtureTabletID
	index := map[uuid.UUID]domain.Resource{
		proxy:  {Kind: "shadowsocks"},
		first:  {Kind: domain.KindProfile, Instance: proxy},
		second: {Kind: domain.KindProfile, Instance: proxy},
	}
	states := []domain.Status{
		{ID: proxy, State: domain.StateRunning},
		{ID: first, Measured: 100, RX: 1 << 63, TX: 9},
		{ID: second, Measured: 100, RX: 1 << 63, TX: 10},
	}
	measureInterfaces(fixtureGwID, index, states, 101, nil)
	if got := states[0]; got.RX != math.MaxUint64 || got.TX != 19 || got.Measured != 101 {
		t.Fatalf("proxy counters = %+v", got)
	}
}
