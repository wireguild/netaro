package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestLivePolicyTargets(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	defer cleanupGuest(a)
	var last string
	reject := false
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "nft" && input != "" {
			last = input
			if reject {
				return "", errors.New("injected failure")
			}
		}
		return runTool(input, tool, args...)
	}})
	idx := groupedProfiles(64)
	table := iface("gw")
	update := func(dest, exit string) error {
		last = ""
		p := idx["allow"]
		p.Domains = map[string][]string{"test.example": {"198.18.2.1", "2001:db8::1"}}
		p.Rules = []domain.Rule{{Destination: "test.example", Exit: "deny"}, {Destination: dest, Exit: exit}}
		idx[p.ID] = p
		return w.route(idx, map[string]bool{})
	}
	check(t, update("198.18.1.0/24", "deny"))
	if !strings.Contains(last, "add counter") || !strings.Contains(last, "ip6 saddr @policy_addr_") {
		t.Fatal("missing initial declarations")
	}
	check(t, update("198.18.3.0/24", "deny"))
	if !strings.HasPrefix(last, "flush set inet "+table+" policy_addr_") || strings.Contains(last, "chain ") {
		t.Fatal("rebuilt chains for address change")
	}
	current := func() string {
		out, err := runTool("", "nft", "-nn", "list", "table", "inet", table)
		check(t, err)
		return out
	}
	if s := current(); strings.Contains(s, "198.18.1.0") || !strings.Contains(s, "198.18.3.0") || !strings.Contains(s, "2001:db8::1") {
		t.Fatal("stale or missing members")
	}
	check(t, update("198.18.3.0/24", "direct"))
	if !strings.Contains(last, "flush chain inet "+table+" policy_in") {
		t.Fatal("skipped action change")
	}
	reject = true
	if update("198.18.4.0/24", "direct") == nil || w.rulesHash != "" || strings.Contains(current(), "198.18.4.0") {
		t.Fatal("published failed transaction")
	}
	reject = false
	check(t, update("198.18.4.0/24", "direct"))
	w.refresh = time.Time{}
	check(t, update("198.18.5.0/24", "deny"))
	if s := current(); strings.Contains(s, "198.18.4.0") || !strings.Contains(s, "198.18.5.0") {
		t.Fatal("refresh missed replacement")
	}
}

func TestLargeTargetsSharedByTwoProfiles(t *testing.T) {
	idx := example().ByID()
	p := idx["allow"]
	p.Rules = []domain.Rule{{Destination: "@list", Exit: domain.RouteDeny}}
	list := make([]string, 0, 512)
	for i := range 512 {
		list = append(list, fmt.Sprintf("198.18.%d.%d/32", i/128, 2*(i%128)))
	}
	p.RuleSets = map[string]domain.RuleSet{"@list": {Targets: list}}
	idx[p.ID] = p
	second := idx["client"]
	second.ID = "other"
	second.Address = "10.77.0.3"
	idx[second.ID] = second
	w := new(router)
	render := func() string {
		targets := newPolicyTargets("test", idx)
		targets.writers = w.prepareWriters(idx)
		pre, _ := compileRules(idx, nil, &strings.Builder{}, targets)
		var replies, limits strings.Builder
		replyRules(&replies, idx, nil, &limits, targets)
		if strings.Count(pre+replies.String(), "@policy_addr_0") != 4 || len(targets.names) != 1 {
			t.Fatal("expected one set for both profiles and directions")
		}
		return targets.updates.String()
	}
	first := render()
	if !strings.Contains(first, "198.18.0.0/32") || render() != first {
		t.Fatal("unstable set")
	}
	list[0] = "198.19.0.1/32"
	if next := render(); strings.Contains(next, "198.18.0.0/32") || !strings.Contains(next, list[0]) {
		t.Fatal("stale policy")
	}
}
