package agent

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func groupedProfiles(count int) map[uuid.UUID]domain.Resource {
	index := example().ByID()
	template := index[fixtureClientID]
	delete(index, fixtureClientID)
	for j := range count {
		p := template
		p.ID = groupPeerID(j)
		p.Device = p.ID
		p.Address = fmt.Sprintf("10.77.0.%d", j+2)
		p.Address6 = fmt.Sprintf("fd00::%x", j+2)
		index[p.ID] = p
	}
	return index
}

func TestPolicyGroups(t *testing.T) {
	for _, count := range []int{1, profilesPerChain, profilesPerChain + 1, 2*profilesPerChain + 1} {
		index := groupedProfiles(count)
		policy := index[fixtureAllowID]
		policy.RateKB, policy.DownloadKB = 10, 20
		index[fixtureAllowID] = policy
		var limits, replies strings.Builder
		ingress, _ := compileRules(index, nil, &limits, nil)
		replyRules(&replies, index, nil, &limits, nil)
		if strings.Contains(ingress, "vmap") != (count > profilesPerChain) {
			t.Fatal(count, "unexpected lookup")
		}
		for j := range count {
			p := index[groupPeerID(j)]
			for _, addr := range []string{p.Address, p.Address6} {
				key := fmt.Sprintf("%q . %s : goto ", iface(fixtureWgID), addr)
				if count > profilesPerChain && (!strings.Contains(ingress, key+fmt.Sprintf("up_%d", j/profilesPerChain)) || !strings.Contains(replies.String(), key+fmt.Sprintf("down_%d", j/profilesPerChain))) {
					t.Fatal("missing dispatch", addr)
				}
				if !strings.Contains(ingress, "saddr "+addr+" limit name "+iface(groupPeerID(j))+" counter drop") || !strings.Contains(replies.String(), "daddr "+addr+" limit name down"+iface(groupPeerID(j))+" counter drop") {
					t.Fatal("lost rate limit", addr)
				}
			}
		}
	}
}

const inspectionDNSQueue = 31754

func TestInspectionSets(t *testing.T) {
	t.Setenv("NETARO_PARALLEL_INSPECTION", "no")
	for _, split := range []string{"no", "yes"} {
		t.Run(split, func(t *testing.T) {
			t.Setenv("NETARO_SEPARATE_DNS_QUEUE", split)
			checkInspectionSets(t, split == "yes")
		})
	}
}

func checkInspectionSets(t *testing.T, split bool) {
	t.Helper()
	index := groupedProfiles(3)
	for j := range 3 {
		p := index[groupPeerID(j)]
		policy := index[fixtureAllowID]
		policy.ID = testResourceID(fmt.Sprintf("rule%d", j))
		policy.DNSHistory = true
		if j == 1 {
			policy.Domains = map[string][]string{"subdomain:example": {}}
			policy.DNS = "1.1.1.1"
		}
		if j == 2 {
			policy.Strict = true
			policy.Domains = map[string][]string{"good.example": {"192.0.2.1"}}
		}
		p.Policy = policy.ID
		index[p.ID], index[policy.ID] = p, policy
	}
	w := newGateway(hostRuntime{})
	w.inspection.stop = func() {}
	var b strings.Builder
	check(t, w.inspectClients(&b, index, nil))
	rules := b.String()
	if strings.Count(rules, "queue num") != 10 || strings.Count(rules, "bypass") != 2 {
		t.Fatal(rules)
	}
	if os.Getenv(isolatedTestEnv) == "yes" {
		_, err := runTool("table inet test_inspection {\n"+rules+"}\n", "nft", "-c", "-f", "-")
		check(t, err)
	}
	for line := range strings.SplitSeq(rules, "\n") {
		if !strings.Contains(line, "queue num") {
			continue
		}
		want := inspectionQueue
		if split && (strings.Contains(line, "sport 53") || strings.Contains(line, "dport 53")) {
			want = inspectionDNSQueue
		}
		if !strings.Contains(line, fmt.Sprintf("queue num %d", want)) {
			t.Fatal(line)
		}
		dynamic := strings.Contains(line, "10.77.0.3") || strings.Contains(line, "fd00::3")
		if !strings.Contains(line, fmt.Sprintf("%q . ", iface(fixtureWgID))) || dynamic && (strings.Contains(line, "bypass") || strings.Contains(line, "443")) {
			t.Fatal(line)
		}
		if strings.Contains(line, "sport 53") && (!dynamic || !strings.Contains(line, "ct direction reply") || !strings.Contains(line, "oifname . ")) {
			t.Fatal(line)
		}
	}
}

// Run only in a disposable Linux network namespace with nftables.
func TestLivePolicyGroups(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	defer cleanupGuest(a)
	full, partial := 0, 0
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if strings.Contains(input, "delete table inet "+iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"))+"\n") {
			full++
		}
		if strings.Contains(input, "flush chain inet "+iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"))+" policy_in") {
			partial++
		}
		return runTool(input, tool, args...)
	}})
	idx := groupedProfiles(profilesPerChain + 1)
	for j := range 4 {
		p := idx[fixtureAllowID]
		p.Rules = []domain.Rule{{Destination: fmt.Sprintf("198.18.1.%d/32", j+1), Exit: domain.Route("deny")}}
		idx[p.ID] = p
		check(t, w.route(idx, map[uuid.UUID]bool{}))
	}
	if partial == 0 || full+partial != 4 {
		t.Fatal("expected atomic policy replacement without retries", full, partial)
	}
	script, err := runTool("", "nft", "list", "table", "inet", iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916")))
	check(t, err)
	if strings.Contains(script, "198.18.1.3") || !strings.Contains(script, "198.18.1.4") {
		t.Fatal("stale policy")
	}
	if w.measureRules != 4 {
		t.Fatal("unexpected dual-stack meter count", w.measureRules)
	}
	check(t, w.route(groupedProfiles(1), map[uuid.UUID]bool{}))
	script, err = runTool("", "nft", "list", "table", "inet", iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916")))
	check(t, err)
	if strings.Contains(script, "chain up_") || strings.Contains(script, "chain down_") {
		t.Fatal("old group survived shrink")
	}
}

func TestInspectionQueueLifecycle(t *testing.T) {
	busy := errors.New("busy")
	for _, scenario := range []string{"single", "split", "secondary busy", "primary busy"} {
		t.Run(scenario, func(t *testing.T) {
			i := inspection{queueCount: 1}
			if scenario != "single" {
				i.queueCount = 2
			}
			live := map[uint16]bool{}
			open := func(q uint16, _ func([]byte, verdict), _ func()) (func(), error) {
				if scenario == "primary busy" || scenario == "secondary busy" && q == inspectionDNSQueue {
					return nil, busy
				}
				live[q] = true
				return func() { delete(live, q) }, nil
			}
			stop, err := i.startQueues(open)
			if strings.Contains(scenario, "busy") {
				if !errors.Is(err, busy) || stop != nil || len(live) != 0 {
					t.Fatal("partial registration", err, live)
				}
				return
			}
			check(t, err)
			if !live[inspectionQueue] || live[inspectionDNSQueue] != (scenario != "single") {
				t.Fatal(live)
			}
			stop()
			if len(live) != 0 {
				t.Fatal("queue still registered", live)
			}
		})
	}
}

func TestProxyPolicyGroups(t *testing.T) {
	for _, count := range []int{profilesPerChain, profilesPerChain + 1, 2*profilesPerChain + 1} {
		index := groupedProfiles(count)
		server := index[fixtureWgID]
		server.Kind = "shadowsocks"
		index[fixtureWgID] = server
		policy := index[fixtureAllowID]
		policy.RateKB, policy.DownloadKB = 10, 20
		policy.Rules = []domain.Rule{{Destination: "192.0.2.1/32", Exit: domain.Route("deny")}}
		index[fixtureAllowID] = policy
		w := newGateway(hostRuntime{})
		up := w.proxyRules(index, nil, "")
		var down, limits strings.Builder
		replyRules(&down, index, nil, &limits, nil)
		grouped := count > profilesPerChain
		if strings.Contains(up, "meta mark vmap") != grouped || strings.Contains(down.String(), "ct mark vmap") != grouped || !strings.Contains(up, " counter drop\n}\n") {
			t.Fatal("unexpected proxy dispatch or missing default deny", count)
		}
		for j := range count {
			p := index[groupPeerID(j)]
			if grouped {
				for dir, text := range map[string]string{"up": up, "down": down.String()} {
					key := fmt.Sprintf("%d : jump proxy_%s_%d", p.Mark(), dir, j/profilesPerChain)
					if strings.Count(text, key) != 1 {
						t.Fatal("bad lookup", key)
					}
				}
			}
			for _, rule := range []struct{ source, addr, text string }{
				{"meta", "daddr", up}, {"ct", "saddr", down.String()},
			} {
				match := fmt.Sprintf("%s mark %d", rule.source, p.Mark())
				for _, suffix := range []string{" limit ", " ip " + rule.addr + " 192.0.2.1/32 counter drop", " update @dst"} {
					if !strings.Contains(rule.text, match+suffix) {
						t.Fatal("missing rule", match+suffix)
					}
				}
			}
		}
		blocked := index[groupPeerID(count-1)]
		if !strings.Contains(up, fmt.Sprintf("meta mark %d ", blocked.Mark())) {
			t.Fatal("profile missing before failure")
		}
		excluded := w.proxyRules(index, map[uuid.UUID]bool{blocked.ID: true}, "")
		if strings.Contains(excluded, fmt.Sprintf("meta mark %d ", blocked.Mark())) || strings.Contains(excluded, fmt.Sprintf("%d : jump", blocked.Mark())) {
			t.Fatal("failed profile still dispatched")
		}
	}
}
func groupPeerID(j int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("018f0000-0000-7000-8000-%012x", j+1))
}
