package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestFenceLocalResolver(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Address6 = "fd00::1/64"
	s.Items[2].Address6 = "fd00::2"
	var script string
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return "[]", nil
		}
		if tool == "nft" {
			script = input
		}
		return "", nil
	}})
	check(t, w.fence(s.ByID(), s.Items[1:2]))
	// DNS redirected to an agent socket traverses input and output, not forward.
	for _, dir := range []struct {
		chain string
		dev   string
		addr  string
	}{{"incoming", "iifname", "saddr"}, {"outgoing", "oifname", "daddr"}} {
		_, chain, ok := strings.Cut(script, "chain "+dir.chain+" {")
		chain, _, _ = strings.Cut(chain, "}")
		for family, addr := range map[string]string{"ip": s.Items[2].Address, "ip6": s.Items[2].Address6} {
			want := fmt.Sprintf("%s %q %s %s %s drop", dir.dev, iface(fixtureWgID), family, dir.addr, addr)
			if !ok || !strings.Contains(chain, want) {
				t.Errorf("%s missing %s", dir.chain, want)
			}
		}
	}
}
