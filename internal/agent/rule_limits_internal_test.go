package agent

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestSharedRuleLimit(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	key := "@" + domain.NewID().String()
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), Kind: domain.KindPolicy,
		Rules:    []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDirect)}},
		RuleSets: map[string]domain.RuleSet{key: {Targets: []string{"198.18.6.1/32", "198.18.6.2/32"}, Upload: 125000, Download: 250000, MonthlyBytes: 300, Block: true}}}
	index := map[uuid.UUID]domain.Resource{p.ID: p, uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): {ID: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), Policy: p.ID}, uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"): {ID: uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"), Policy: p.ID}}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid rule set")
	}
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	live := os.Getenv(isolatedTestEnv) == "yes"
	if !live {
		w.execute = func(string, string, ...string) (string, error) { return `{"nftables":[]}`, nil }
	} else {
		_, err := runTool("", "ip", "address", "add", "198.18.6.1/32", "dev", "lo")
		check(t, err)
		defer runTool("", "ip", "address", "del", "198.18.6.1/32", "dev", "lo")
		defer runTool("", "nft", "delete", "table", "inet", "rule_test")
	}
	clients := make([]*net.UDPConn, 0, 2)
	for range 2 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		check(t, err)
		defer conn.Close()
		clients = append(clients, conn)
	}
	install := func() {
		var b strings.Builder
		b.WriteString("add table inet rule_test\ndelete table inet rule_test\ntable inet rule_test {\n")
		timers, err := w.ruleLimits(&b, index, "rule_test", now, nil)
		check(t, err)
		b.WriteString("chain verify { type filter hook output priority -4;\n")
		for i, id := range []string{"018f0000-0000-7000-8000-ac8d8342bbb2", "018f0000-0000-7000-8000-c100f95c1913"} {
			addr, ok := clients[i].LocalAddr().(*net.UDPAddr)
			if !ok {
				t.Fatal("UDP address expected")
			}
			index[p.ID].WritePolicy(&b, fmt.Sprintf("udp sport %d", addr.Port), uuid.MustParse(id), index, nil, false, false, nil)
		}
		b.WriteString("}\n}\n")
		rules := strings.NewReplacer(timers...).Replace(b.String())
		if strings.Count(rules, "quota qr") != 1 || strings.Count(rules, "quota name qr") != 2 || strings.Count(rules, "limit up") != 1 || !strings.Contains(rules, "rate over 250000 bytes/second") {
			t.Fatal(rules)
		}
		if live {
			_, err = runTool(rules, "nft", "-f", "-")
			if err != nil {
				t.Fatal(err, rules)
			}
		}
	}
	install()
	if !live {
		return
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(198, 18, 6, 1)})
	check(t, err)
	defer listener.Close()
	send := func(i int, allow bool) {
		_, err := clients[i].WriteTo(make([]byte, 100), listener.LocalAddr())
		if allow {
			check(t, err)
		}
		check(t, listener.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		_, _, err = listener.ReadFromUDP(make([]byte, 128))
		if (err == nil) != allow {
			t.Fatal("unexpected delivery", i, allow, err)
		}
	}
	send(0, true)
	install()
	if w.ruleUsage[domain.RuleUsageKey{Policy: p.ID, Rule: key}] != 128 {
		t.Fatal(w.ruleUsage)
	}
	send(1, true)
	send(0, false)
	install()
	send(1, false)
	now = now.Add(time.Minute)
	install()
	send(1, true)
	// Notify mode must keep forwarding traffic once the threshold is crossed.
	policy := index[p.ID]
	set := policy.RuleSets[key]
	set.Block = false
	policy.RuleSets[key] = set
	install()
	send(0, true)
	send(1, true)
	install()
	if w.ruleUsage[domain.RuleUsageKey{Policy: p.ID, Rule: key}] != 384 {
		t.Fatal("notify-only usage", w.ruleUsage)
	}
}

func TestLastRuleQuotaReenabled(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	now := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	key := "@" + domain.NewID().String()
	name := "q" + domain.RuleMeter(uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), key) + "202612"
	response := `{"nftables":[]}`
	w.execute = func(string, string, ...string) (string, error) { return response, nil }
	apply := func(disabled bool) string {
		index := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"): {ID: uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), Kind: domain.KindPolicy, RuleSets: map[string]domain.RuleSet{key: {MonthlyBytes: 500, Disabled: disabled, Block: true}}}}
		var rules strings.Builder
		timers, err := w.ruleLimits(&rules, index, "rule_test", now, nil)
		check(t, err)
		return strings.NewReplacer(timers...).Replace(rules.String())
	}
	apply(false)
	response = fmt.Sprintf(`{"nftables":[{"quota":{"family":"inet","table":"rule_test","name":%q,"used":345}}]}`, name)
	if rules := apply(true); rules != "" {
		t.Fatal(rules)
	}
	response = `{"nftables":[]}`
	if rules := apply(false); !strings.Contains(rules, "used 345 bytes") {
		t.Fatal(rules)
	}
}

func TestRuleQuotaRemovalRecovery(t *testing.T) {
	for _, scenario := range []string{"restart", "failed install"} {
		t.Run(scenario, func(t *testing.T) {
			a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
			table := iface(a.Link.ID)
			key := "@" + domain.NewID().String()
			var polls, live int
			var installed string
			var fail bool
			host := hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
				if tool == "nft" && strings.Join(args, " ") == "-j list quotas" {
					polls++
					if live > 0 {
						name := "q" + domain.RuleMeter(fixtureAllowID, key) + time.Now().UTC().Format("200601")
						return fmt.Sprintf(`{"nftables":[{"quota":{"family":"inet","table":%q,"name":%q,"used":%d}}]}`, table, name, live), nil
					}
				}
				if tool == "nft" && strings.Contains(input, "delete table inet "+table+"\n") {
					if fail {
						return "", domain.ErrInvalid
					}
					installed = input
					live = 0
				}
				return `{"nftables":[]}`, nil
			}}
			w := newGateway(host)
			apply := func(disabled bool) error {
				p := domain.Resource{ID: fixtureAllowID, Kind: domain.KindPolicy,
					Rules:    []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDirect)}},
					RuleSets: map[string]domain.RuleSet{key: {MonthlyBytes: 500, Disabled: disabled, Block: true, Targets: []string{"198.18.6.1/32"}}}}
				return w.route(map[uuid.UUID]domain.Resource{p.ID: p}, nil)
			}
			check(t, apply(true))
			if polls != 0 {
				t.Fatal("queried nft quotas on a clean gateway")
			}
			check(t, apply(false))
			if !strings.Contains(installed, "used 0 bytes") {
				t.Fatal("quota not installed")
			}
			if scenario == "restart" {
				w = newGateway(host)
			} else {
				live, fail = 200, true
				if apply(true) == nil {
					t.Fatal("expected install error")
				}
				fail = false
			}
			live = 345
			check(t, apply(true))
			if live != 0 {
				t.Fatal("table not replaced")
			}
			before := polls
			check(t, apply(true))
			if polls != before {
				t.Fatal("polled after successful quota removal")
			}
			check(t, apply(false))
			if !strings.Contains(installed, "used 345 bytes") {
				t.Fatal("lost final quota reading", w.ruleUsage)
			}
		})
	}
}
