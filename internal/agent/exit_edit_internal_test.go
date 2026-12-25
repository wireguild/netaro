package agent

import (
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"testing"
	"time"
	"uuid"
)

func TestEditAndReplaceExit(t *testing.T) {
	m, a := pair(t, 100)
	g := a[0].Link.ID
	first := domain.Resource{Kind: "socks5-exit", ID: fixtureOutID, Address: "10.88.0.1/24", Endpoint: "198.18.6.1:1234"}
	other := domain.Resource{Kind: "socks5-exit", ID: fixtureOtherID, Address: "10.89.0.1/24", Endpoint: "198.18.6.2:1234"}
	policy := domain.Resource{Kind: "policy", ID: fixtureRouteID, Groups: map[string][]uuid.UUID{"group": {fixtureOutID, fixtureOtherID}}, Rules: []domain.Rule{{Destination: "192.0.2.0/24", Exit: domain.RouteTarget{ID: fixtureOutID}}, {Destination: "198.51.100.0/24", Exit: domain.Route("group")}}}
	check(t, m.Change(master.Change{Gateway: g, Revision: 2, Action: "create", Resource: first, Batch: []master.Change{{Action: "create", Resource: other}, {Action: "create", Resource: policy}}}))
	change := func(rev int, op string, r domain.Resource) error {
		return m.Change(master.Change{Gateway: g, Revision: rev, Action: op, Resource: r})
	}
	first.Endpoint = "198.18.6.3:1234"
	check(t, change(3, "edit-exit", first))
	check(t, change(4, "stop", other))
	replace := domain.Resource{ID: first.ID, Target: other.ID.String()}
	if change(5, "replace-exit", replace) == nil {
		t.Fatal("accepted disabled replacement")
	}
	check(t, change(5, "start", other))
	check(t, change(6, "replace-exit", replace))
	views, err := m.Views()
	check(t, err)
	var count int
	for _, v := range views {
		if v.ID != g {
			continue
		}
		for _, r := range v.Items {
			switch r.ID {
			case fixtureRouteID:
				if r.Rules[0].Exit.ID != fixtureOtherID || len(r.Groups["group"]) != 1 || r.Groups["group"][0] != fixtureOtherID {
					t.Fatal("partial replacement")
				}
				count++
			case fixtureOutID:
				if r.Endpoint != first.Endpoint {
					t.Fatal("lost edit")
				}
				count++
			}
		}
	}
	if count != 2 {
		t.Fatal(count)
	}
	check(t, change(7, "delete", first))
}

func TestExitCheckWindow(t *testing.T) {
	raw := "peer 1000"
	calls := 0
	w := router{linkCommand: func(uuid.UUID, ...string) (string, error) { calls++; return raw, nil }}
	v := domain.Resource{Kind: "wg-exit", ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), Generation: 1, CheckSeconds: 10, FailureThreshold: 2, PublicKey: "peer"}
	at := func(seconds int64) bool { return w.exitReady(v, time.Unix(seconds, 0)) }
	if !at(1000) {
		t.Fatal("healthy peer")
	}
	raw = "peer 0"
	if !at(1009) || calls != 1 || !at(1010) || at(1020) {
		t.Fatal("interval or threshold", calls)
	}
	raw = "peer 1029"
	if !at(1030) {
		t.Fatal("not recovered")
	}
	v.Generation++
	raw = "other 1031"
	if at(1031) {
		t.Fatal("wrong peer or stale generation")
	}
}
