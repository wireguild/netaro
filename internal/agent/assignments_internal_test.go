package agent

import (
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestStopPolicyAndAssignments(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[1].Outbound = "198.18.1.1"
	s.Items[2].Inbound = "vpn.example.org"
	check(t, a.accept(domain.Pack(s)))
	host := recorded{}
	_, err := a.reconcile(host)
	check(t, err)
	j := syncwire.Job{ID: domain.NewID(), Kind: syncwire.ActionRestore, Target: fixtureGwID, Generation: 1, Input: []byte(syncwire.ActionRestore)}
	result, err := a.perform(j, host)
	check(t, err)
	if result.Result != syncwire.JobDone || !a.restoreOnStop() {
		t.Fatal(result)
	}
	check(t, a.shutdown(host))
	if _, ok := host[fixtureWgID]; ok {
		t.Fatal("running after shutdown")
	}
	var b strings.Builder
	writeAssignments(&b, s.ByID(), nil)
	if !strings.Contains(b.String(), "meta mark 0 snat ip to 198.18.1.1") {
		t.Fatal(b.String())
	}
	s.Items[2].Inbound = "vpn.invalid\\nPostUp = x"
	if s.Validate() == nil {
		t.Fatal("invalid endpoint")
	}
}
func TestOpenVPNInbound(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	for _, tc := range []struct{ kind, endpoint, inbound, proto string }{
		{"openvpn-tcp", "2001:db8::1", "custom.test", "tcp-client"},
		{"openvpn-udp", "192.0.2.1", "2001:db8::1", "udp6"},
	} {
		s := example()
		s.Items[0].Kind, s.Items[0].Endpoint = tc.kind, tc.endpoint
		s.Items[2].Inbound = tc.inbound
		check(t, s.Validate())
		file := a.renderProfile(&syncwire.Ticket{}, s.Items[2], s.Items[0], domain.PolicyConfig{}, &syncwire.Transfer{}).File
		for _, line := range []string{"proto " + tc.proto, "remote " + tc.inbound + " 51111", "verify-x509-name " + tc.endpoint + " name"} {
			if !strings.Contains(file, "\n"+line+"\n") {
				t.Errorf("%s missing %s", tc.kind, line)
			}
		}
	}
}

func TestHeaders(t *testing.T) {
	v := example().Items[0]
	v.Kind = domain.KindAWG20
	v.H1 = "20-30"
	if !v.ValidShape() {
		t.Fatal("valid headers")
	}
	for _, bad := range []string{"21", "20-43", "1\\nS1=0", "-1", "4294967296"} {
		v.H2 = bad
		if v.ValidShape() {
			t.Fatal(bad)
		}
	}
}
