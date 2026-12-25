package agent

import (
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
