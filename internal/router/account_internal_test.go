package router

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router/accounting"
)

func TestRuleAccountingDoesNotPublishPartialDualStackSample(t *testing.T) {
	const command = `#!/bin/sh
case "$*" in
    '-f -') cat >/dev/null ;;
    '-j list table ip awgr_acct')
        echo '{"nftables":[{"rule":{"comment":"awgr-acct 1 awg0"}}]}' ;;
    '-j list table ip awgr_racct')
        echo '{"nftables":[{"set":{"name":"up","elem":[{"elem":{"val":{"concat":["192.0.2.3",63]},"counter":{"bytes":100}}}]}}]}' ;;
    '-j list table ip6 awgr_racct')
        [ "$NETARO_TEST_IPV6_COUNTERS" = available ] || exit 1
        echo '{"nftables":[{"set":{"name":"up","elem":[{"elem":{"val":{"concat":["2001:db8::3",63]},"counter":{"bytes":200}}}]}}]}' ;;
    *) exit 1 ;;
esac
`
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(command), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true, Interface: "awg0"}
	engine := New(dir, Options{})
	engine.last.Interface = target.Interface
	sample := func(availability string) Plan {
		t.Helper()
		t.Setenv("NETARO_TEST_IPV6_COUNTERS", availability)
		plan := Plan{IPv6Clients: map[string]string{"2001:db8::3": "192.0.2.3"}}
		engine.sampleRouting(t.Context(), target, &plan, nil)
		return plan
	}
	first := sample("available")
	if got := first.RuleCounts["192.0.2.3"][DefaultRuleSlot][0]; got != 300 || !first.RulesEnabled {
		t.Fatalf("complete sample = %v, enabled=%v, want 300 bytes", got, first.RulesEnabled)
	}
	engine.selectRules(&first, nil, nil)
	partial := sample("unavailable")
	if partial.RulesEnabled || partial.RuleCounts != nil {
		t.Errorf("incomplete sample would replace the billing checkpoint: enabled=%v counters=%v", partial.RulesEnabled, partial.RuleCounts)
	}
	engine.selectRules(&partial, nil, nil)
	if got := engine.ruleCounters["192.0.2.3"][DefaultRuleSlot][0]; got != 300 {
		t.Errorf("last complete balancing checkpoint = %v, want 300 bytes", got)
	}
	recovered := sample("available")
	if got := recovered.RuleCounts["192.0.2.3"][DefaultRuleSlot][0]; got != 300 || !recovered.RulesEnabled {
		t.Errorf("recovered sample = %v, enabled=%v, want 300 bytes", got, recovered.RulesEnabled)
	}
}

func TestForwardCountersKeepTheExitThatServedTrafficBeforeCommit(t *testing.T) {
	const nft = `#!/bin/sh
case "$*" in
  '-j list table ip awgr_acct')
    echo '{"nftables":[{"rule":{"comment":"awgr-acct 1 awg0"}},{"set":{"table":"awgr_acct","name":"up","elem":[{"elem":{"val":{"concat":["192.0.2.3","awgr3"]},"counter":{"bytes":120}}}]}}]}' ;;
  '-j list table ip6 awgr_acct')
    echo '{"nftables":[{"rule":{"comment":"awgr-acct 1 awg0"}},{"set":{"table":"awgr_acct","name":"down","elem":[{"elem":{"val":{"concat":["2001:db8::3","awgr3"]},"counter":{"bytes":90}}}]}}]}' ;;
  *) exit 1 ;;
esac
`
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true, Interface: "awg0"}
	engine := New(dir, Options{})
	engine.last = Plan{Interface: "awg0", drainingExits: map[int]Exit{3: {ID: "old-exit", Interface: "awgr3"}}}
	engine.counters = accounting.Counters{"192.0.2.3": {"awgr3": [2]float64{100, 0}}}
	next := Plan{Interface: "awg0", Exits: map[string]Exit{"new-exit": {Interface: "awgr3"}}}
	next.IPv6Clients = map[string]string{"2001:db8::3": "192.0.2.3"}
	engine.counters6 = accounting.Counters{"2001:db8::3": {"awgr3": {0, 40}}}
	checkSample := func(wantUp, wantDown float64) {
		t.Helper()
		samples := engine.sampleRouting(t.Context(), target, &next, map[string]string{"192.0.2.3": "client"})
		var up, down float64
		for _, sample := range samples {
			if sample.Exit != "old-exit" || sample.Client != "client" {
				t.Errorf("unexpected attribution %+v", sample)
			}
			up += sample.Upload
			down += sample.Download
		}
		if up != wantUp || down != wantDown {
			t.Errorf("balance samples = %+v, want %v bytes up and %v down", samples, wantUp, wantDown)
		}
	}
	checkSample(20, 50)
	if got := next.Counters["192.0.2.3"]["awgr3"][0]; got != 120 {
		t.Fatalf("counters after the last packets on the old exit = %v, want 120", got)
	}
	if got := engine.last.ExitIDsByInterface()["awgr3"]; got != "old-exit" {
		t.Errorf("live read mapped the draining interface to %q, want old-exit", got)
	}
	if got := next.SampledExitIDsByInterface()["awgr3"]; got != "old-exit" {
		t.Errorf("accounted traffic on %q, want old-exit", got)
	}
	// A reset in one family must not swallow growth in the other.
	engine.counters6["2001:db8::3"]["awgr3"] = [2]float64{0, 1000}
	engine.counters["192.0.2.3"]["awgr3"] = [2]float64{115, 0}
	checkSample(5, 0)
	if got := engine.counters6["2001:db8::3"]["awgr3"][1]; got != 90 {
		t.Errorf("IPv6 checkpoint after reset = %v, want 90", got)
	}
}
