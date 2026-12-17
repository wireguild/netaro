package panel

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
)

func TestSampleExitsAccumulatesMultipleClientsForSharedCounters(t *testing.T) {
	p := openDemoPanel(t)
	conf := &config.Config{Peers: []config.Peer{
		{Key: "client1", Allowed: "192.0.2.1/32"},
		{Key: "client2", Allowed: "192.0.2.2/32"},
	}}
	currentMonth := month()
	before := data.Object{
		"acct":  data.Object{"192.0.2.1|egress": []int{32, 13}, "192.0.2.2|egress": []int{10, 4}},
		"racct": data.Object{"192.0.2.1|1": []int{5, 6}, "192.0.2.2|1": []int{11, 12}},
		"outs":  data.Object{"shared": data.Object{"total": []int{100, 200}, "months": data.Object{currentMonth: []int{20, 40}}}},
		"rules": data.Object{"global": data.Object{"months": data.Object{currentMonth: []int{50, 60}}}},
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, trafficFile), before); err != nil {
		t.Fatal(err)
	}
	plan := router.Plan{
		Exits: map[string]router.Exit{"shared": {Interface: "egress"}},
		Counters: accounting.Counters{
			"192.0.2.1": {"egress": {33, 15}}, "192.0.2.2": {"egress": {13, 8}},
		},
		RuleCounts: router.RuleCounters{"192.0.2.1": {1: {6, 8}}, "192.0.2.2": {1: {14, 16}}},
		RuleSample: map[string]map[int][2]string{"192.0.2.1": {1: {"local", "global"}}, "192.0.2.2": {1: {"local", "global"}}},
	}
	if err := p.sampleExits(plan, conf); err != nil {
		t.Fatal(err)
	}
	traffic := p.readTraffic()
	exit := data.Map(data.Map(traffic["outs"])["shared"])
	rule := data.Map(data.Map(traffic["rules"])["global"])
	for _, check := range []struct {
		name     string
		pair     any
		up, down float64
	}{
		{"exit lifetime", exit["total"], 104, 206},
		{"exit month", data.Map(exit["months"])[currentMonth], 24, 46},
		{"global rule month", data.Map(rule["months"])[currentMonth], 54, 66},
	} {
		up, down := sumPair(check.pair)
		if up != check.up || down != check.down {
			t.Errorf("%s = [%v, %v], want [%v, %v]", check.name, up, down, check.up, check.down)
		}
	}
}

func TestExitMonthBytesIncludesDirectAndRetiredExits(t *testing.T) {
	const current = "2026-12"
	traffic := data.Object{"outs": data.Object{
		policy.OutboundDirect: data.Object{"months": data.Object{current: []float64{20, 40}}},
		"retired": data.Object{
			"total":  []float64{300, 400},
			"months": data.Object{current: []float64{70, 130}, "2026-11": []float64{100, 200}},
			"ipv4":   data.Object{"months": data.Object{current: []float64{70, 130}}},
		},
	}}
	if got := exitMonthBytes(traffic, current); got != 260 {
		t.Errorf("monthly exit volume = %v, want 260", got)
	}
}

func TestLiveExitTrafficPreservesReconciliationBaseline(t *testing.T) {
	p := openDemoPanel(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "awg"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	const nft = `#!/bin/sh
case "$*" in
  '-j list table ip awgr_acct') ip=192.0.2.1; up=140; down=270 ;;
  '-j list table ip6 awgr_acct') ip=2001:db8::1; up=1010; down=2020 ;;
  *) exit 1 ;;
esac
printf '{"nftables":[
  {"rule":{"comment":"awgr-acct 1 awg0"}},
  {"set":{"table":"awgr_acct","name":"up","elem":[{"elem":{"val":{"concat":["%s","egress"]},"counter":{"bytes":%s}}}]}},
  {"set":{"table":"awgr_acct","name":"down","elem":[{"elem":{"val":{"concat":["%s","egress"]},"counter":{"bytes":%s}}}]}}
]}\n' "$ip" "$up" "$ip" "$down"
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0700); err != nil {
		t.Fatal(err)
	}
	n := network{
		target: &awg.Target{Kind: awg.TargetHost, HostLocal: true, Interface: "awg0"},
		config: &config.Config{Peers: []config.Peer{{Key: "client", Allowed: "192.0.2.1/32, 2001:db8::1/128"}}},
		at:     data.Now(),
		plan: router.Plan{
			Exits:       map[string]router.Exit{"selected": {Interface: "egress"}, "other": {Interface: "unused"}},
			IPv6Clients: map[string]string{"2001:db8::1": "192.0.2.1"},
		},
	}
	p.network.value = n
	currentMonth := month()
	before := data.Object{
		"acct":  data.Object{"192.0.2.1|egress": []int{100, 200}},
		"acct6": data.Object{"2001:db8::1|egress": []int{1000, 2000}},
		"outs": data.Object{
			"selected": data.Object{
				"total": []int{300, 400}, "months": data.Object{currentMonth: []int{20, 40}},
				"ipv4": data.Object{"total": []int{200, 300}, "months": data.Object{currentMonth: []int{10, 25}}},
				"ipv6": data.Object{"total": []int{100, 100}, "months": data.Object{currentMonth: []int{10, 15}}},
			},
			"other": data.Object{"total": []int{7, 11}},
		},
	}
	if err := p.documents().Write(trafficFile, before); err != nil {
		t.Fatal(err)
	}
	checkPair := func(name string, pair any, up, down float64) {
		t.Helper()
		x, y := sumPair(pair)
		if x != up || y != down {
			t.Errorf("%s = [%v, %v], want [%v, %v]", name, x, y, up, down)
		}
	}
	for _, read := range []string{"initial projection", "repeated projection"} {
		start := time.Now()
		sample := p.readLiveTraffic(t.Context(), n)
		if sample == nil || sample.exits == nil {
			t.Fatalf("%s: no live exit sample after %s", read, time.Since(start))
		}
		if sample.exits.ipv4.counters == nil || sample.exits.ipv6.counters == nil {
			t.Fatalf("%s: missing nft counters after %s (IPv4 read=%t, IPv6 read=%t)",
				read, time.Since(start), sample.exits.ipv4.counters != nil, sample.exits.ipv6.counters != nil)
		}
		view := sample.traffic
		exits := data.Map(view["outs"])
		selected := data.Map(exits["selected"])
		checkPair("selected lifetime", selected["total"], 350, 490)
		checkPair("selected month", data.Map(selected["months"])[currentMonth], 70, 130)
		split := exitTrafficView(selected)
		for _, want := range []struct {
			family             string
			totalUp, totalDown float64
			monthUp, monthDown float64
		}{
			{"ipv4", 240, 370, 50, 95},
			{"ipv6", 110, 120, 20, 35},
		} {
			value := data.Map(split[want.family])
			checkPair(want.family+" lifetime", []any{value["total_rx"], value["total_tx"]}, want.totalUp, want.totalDown)
			checkPair(want.family+" month", []any{value["month_rx"], value["month_tx"]}, want.monthUp, want.monthDown)
		}
		checkPair("other exit", data.Map(exits["other"])["total"], 7, 11)
		client := data.Map(data.Map(view["clients"])["client"])
		checkPair("client per exit", data.Map(data.Map(client["by_out"])[currentMonth])["selected"], 50, 90)
	}
	saved := p.readTraffic()
	checkPair("durable baseline", data.Map(saved["acct"])["192.0.2.1|egress"], 100, 200)
	n.plan.Counters = accounting.Counters{"192.0.2.1": {"egress": {140, 270}}}
	if err := p.sampleExits(n.plan, n.config); err != nil {
		t.Fatal(err)
	}
	saved = p.readTraffic()
	checkPair("IPv4-only total", data.Map(data.Map(saved["outs"])["selected"])["total"], 340, 470)
	checkPair("preserved IPv6 baseline", data.Map(saved["acct6"])["2001:db8::1|egress"], 1000, 2000)
	n.plan.Counters6 = accounting.Counters{"2001:db8::1": {"egress": {1010, 2020}}}
	if err := p.sampleExits(n.plan, n.config); err != nil {
		t.Fatal(err)
	}
	saved = p.readTraffic()
	checkPair("durable dual-stack total", data.Map(data.Map(saved["outs"])["selected"])["total"], 350, 490)
}

func TestTrafficSamplingPreservesUnreadableHistory(t *testing.T) {
	p := openDemoPanel(t)
	path := filepath.Join(p.cfg.DataDir, trafficFile)
	for _, sample := range []struct {
		name  string
		write func() error
	}{
		{"client", func() error {
			return p.sampleTraffic(map[string]data.Object{"client": {"rx": 42, "tx": 43}})
		}},
		{"exit", func() error {
			return p.sampleExits(router.Plan{Counters: accounting.Counters{}}, &config.Config{})
		}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			const original = `{"clients":`
			if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := sample.write(); err == nil {
				t.Error("expected sampling to report unreadable traffic history")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != original {
				t.Errorf("traffic history after a read error = %q, %v", got, err)
			}
		})
	}
}

func TestRoutingQuotaUsageDoesNotCarryIntoTheNextMonth(t *testing.T) {
	usage := routingUsage{}.refresh(data.Object{
		"rules": data.Object{"rule": data.Object{"months": data.Object{"2026-10": []any{5, 5}}}},
		"outs":  data.Object{"exit": data.Object{"months": data.Object{"2026-10": []any{4, 6}}}},
	}, "2026-10")
	if got := usage.refresh(nil, "2026-10"); got.rules["rule"] != 10 || got.exits["exit"] != 10 {
		t.Fatal("usage in the current month was lost")
	}
	if got := usage.refresh(nil, "2026-11"); len(got.rules) != 0 || len(got.exits) != 0 {
		t.Fatal("usage from the previous month leaked into the next month")
	}
}

func TestTrafficViewTracksFileContentAndReadFailures(t *testing.T) {
	p := openDemoPanel(t)
	path := filepath.Join(p.cfg.DataDir, trafficFile)
	stamp := time.Unix(1_730_000_000, 0)
	write := func(raw string) {
		t.Helper()
		if err := atomicfile.Write(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"counter":11}`)
	first := p.trafficForView()
	if got := data.Number(first["counter"]); got != 11 {
		t.Fatalf("first counter = %v, want 11", got)
	}
	write(`{"counter":22}`)
	if got := data.Number(p.trafficForView()["counter"]); got != 22 {
		t.Errorf("replacement with the same size and timestamp gave %v, want 22", got)
	}
	if got := data.Number(first["counter"]); got != 11 {
		t.Errorf("previous snapshot changed to %v", got)
	}
	writable, err := p.trafficForUpdate()
	if err != nil {
		t.Fatal(err)
	}
	writable["counter"] = 33
	if got := data.Number(p.trafficForView()["counter"]); got != 22 {
		t.Errorf("mutating the write snapshot changed the read view to %v", got)
	}
	write(`{"counter":`)
	if got := p.trafficForView(); got != nil {
		t.Errorf("corrupt file returned stale data: %v", got)
	}
	write(`{"counter":44}`)
	if got := data.Number(p.trafficForView()["counter"]); got != 44 {
		t.Errorf("read after repair = %v, want 44", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := p.trafficForView(); got != nil {
		t.Errorf("deleted file returned stale data: %v", got)
	}
}

func TestRuleSamplePeriod(t *testing.T) {
	plan := router.Plan{
		RuleCounts: router.RuleCounters{"192.0.2.1": {1: {6, 8}}},
		RuleSample: map[string]map[int][2]string{"192.0.2.1": {1: {"local", "global"}}},
	}
	tr := data.Object{"racct": data.Object{}}
	const period = "2000-01"
	sampleRules(tr, plan, map[string]string{"192.0.2.1": "client"}, period)
	_, usage := ruleUsage(tr, period)
	if usage["client|local"] != 14 || usage["global"] != 14 {
		t.Errorf("usage in sampled period %s = %v", period, usage)
	}
}

func BenchmarkRuleTop(b *testing.B) {
	for _, peers := range []int{20, 1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 100)
			accounts := make(data.Object, peers)
			period := month()
			for i, peer := range p.current().config.Peers {
				accounts[peer.Key] = data.Object{"by_rule": data.Object{period: data.Object{"fixture": []int{i % 17, i * 37 % 1000}}}}
			}
			if err := p.documents().Write(trafficFile, data.Object{keyClients: accounts}); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if got := p.ruleTop("fixture"); len(got) != 5 {
					b.Fatalf("got %d rows", len(got))
				}
			}
		})
	}
}

func TestRuleTopOrdersTiesAndRefreshesTraffic(t *testing.T) {
	p := benchmarkPanel(t, 9, 1)
	peers := p.current().config.Peers
	if err := p.store.Update(func(st data.Object) error {
		data.Map(data.Map(st[keyClients])[peers[0].Key])[keyRulesMode] = policy.RulesCustom
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	accounts := data.Object{}
	write := func(last int) {
		t.Helper()
		for i, rx := range []int{100, 0, 5, 6, 8, 8, 8, 8, last} {
			tx := 0
			if i == 2 {
				tx = 4
			}
			accounts[peers[i].Key] = data.Object{"by_rule": data.Object{month(): data.Object{"fixture": []int{rx, tx}}}}
		}
		if err := p.documents().Write(trafficFile, data.Object{keyClients: accounts}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want ...int) {
		t.Helper()
		rows := p.ruleTop("fixture")
		if len(rows) != len(want) {
			t.Fatalf("got %d rows, want %d", len(rows), len(want))
		}
		for i, index := range want {
			if rows[i]["pk"] != peers[index].Key {
				t.Fatalf("rank %d: got %v, want peer %d", i+1, rows[i], index)
			}
		}
	}
	write(10)
	check(8, 2, 4, 5, 6)
	write(1)
	check(2, 4, 5, 6, 7)
	if got := p.ruleTop("missing"); got == nil || len(got) != 0 {
		t.Fatalf("missing rule: %v", got)
	}
}

func BenchmarkSQLiteTrafficView(b *testing.B) {
	for _, peers := range []int{20, 1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			db, err := store.Open(filepath.Join(b.TempDir(), "node.sqlite"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { cleanup.Close(db) })
			p := &Panel{db: db}
			accounts := make(data.Object, peers)
			for i := range peers {
				accounts[fmt.Sprintf("peer-%d", i)] = data.Object{"months": data.Object{"2026-12": []int{i, 2 * i}}}
			}
			if err := p.documents().Write(trafficFile, data.Object{keyClients: accounts}); err != nil {
				b.Fatal(err)
			}
			p.trafficForView()
			b.ReportAllocs()
			for b.Loop() {
				if got := len(data.Map(p.trafficForView()[keyClients])); got != peers {
					b.Fatalf("read %d accounts", got)
				}
			}
		})
	}
}

func TestSQLiteTrafficViewTracksReplacement(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	write := func(value string) {
		t.Helper()
		if _, err := p.db.ExecContext(t.Context(), "INSERT OR REPLACE INTO documents(name, value) VALUES (?, ?)", store.PanelDocumentName(trafficFile), []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"counter":11}`)
	before := p.trafficForView()
	write(`{"counter":22}`)
	if data.Number(p.trafficForView()["counter"]) != 22 || data.Number(before["counter"]) != 11 {
		t.Fatal("replacement lost or previous snapshot mutated")
	}
	write(`{"counter":33} {}`)
	if p.trafficForView() != nil {
		t.Fatal("trailing data accepted or stale traffic returned")
	}
	write(`{"counter":44}`)
	if data.Number(p.trafficForView()["counter"]) != 44 {
		t.Fatal("traffic did not recover")
	}
	if err := p.documents().Remove(trafficFile); err != nil || p.trafficForView() != nil {
		t.Fatalf("traffic after deletion: %v", err)
	}
}

func (p *Panel) sampleTraffic(live map[string]data.Object) error {
	_, err := p.checkpointClients(live)
	return err
}
func (p *Panel) sampleExits(plan router.Plan, conf *config.Config) error {
	tr, err := p.trafficForUpdate()
	if err != nil {
		return err
	}
	return p.checkpointExits(tr, plan, conf)
}
func TestTrafficCheckpointSkipsUnchangedCounters(t *testing.T) {
	p, _ := openSparseSQLitePanel(t, false)
	live := map[string]data.Object{"client": {"rx": 42, "tx": 43}}
	plan := router.Plan{RuleCounts: router.RuleCounters{}, Counters: accounting.Counters{"10.0.0.1": {"out": {10, 20}}}}
	sample := func() {
		t.Helper()
		tr, err := p.checkpointClients(live)
		if err != nil {
			t.Fatal(err)
		}
		if err = p.checkpointExits(tr, plan, &config.Config{}); err != nil {
			t.Fatal(err)
		}
	}
	sample()
	sample()
	if _, err := p.db.ExecContext(t.Context(), "CREATE TRIGGER reject_write BEFORE UPDATE ON documents BEGIN SELECT RAISE(FAIL,'unexpected write'); END"); err != nil {
		t.Fatal(err)
	}
	sample()
	live["client"]["rx"] = 0
	if _, err := p.checkpointClients(live); err == nil {
		t.Fatal("counter reset did not persist")
	}
}
