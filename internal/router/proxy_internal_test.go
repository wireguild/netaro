package router

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

func TestProxyUsesEngineOptionsForSNIListenPort(t *testing.T) {
	t.Setenv("SNI_PROXY_PORT", "20443")
	config := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
	for _, tt := range []struct{ configured, want int }{{18443, 18443}, {0, 10443}, {65536, 10443}, {10553, 10443}} {
		plan := Plan{
			Global: policy.Policy{Rules: []policy.Rule{{Lists: []string{"example"}}}},
			Lists:  policy.Lists{Domains: map[string][]string{"example": {"example.test"}}}}
		engine := New(t.TempDir(), Options{SNIProxyPort: tt.configured})
		engine.configureProxy(&plan, NetworkSettings{DNS: true}, config)
		if plan.ProxyPort != tt.want {
			t.Errorf("engine port %d, listener = %d, want %d", tt.configured, plan.ProxyPort, tt.want)
		}
		if plan.DNSPort == 0 || plan.DNSPort == plan.ProxyPort {
			t.Errorf("DNS listener %d conflicts with SNI listener %d", plan.DNSPort, plan.ProxyPort)
		}
	}
}

func TestConnectingExitBlocksBeforeFallbackInBothPlans(t *testing.T) {
	plan := Plan{
		Global:  policy.Policy{Default: "test"},
		Exits:   map[string]Exit{"test": {ID: "test", Number: 1, State: ExitConnecting}},
		Options: map[string]data.Object{"test": {"fallback": policy.OutboundDirect}},
	}
	for _, tc := range []struct {
		state string
		want  int
	}{{ExitConnecting, blockMark}, {"stale", directMark}} {
		plan.Exits["test"] = Exit{ID: "test", Number: 1, State: tc.state}
		config := plan.proxyPlan()
		if manager, worker := plan.Resolve("test"), config.Decide("", "", netip.Addr{}).Mark; manager != tc.want || worker != tc.want {
			t.Errorf("%s exit: reconciler mark=%x worker mark=%x, want %x", tc.state, manager, worker, tc.want)
		}
	}
}

func TestExitReferencesRequireAKnownBareXID(t *testing.T) {
	const known = "9m4e2mr0ui3e8a215n4g"
	const unknown = "9m4e2mr0ui3e8a215n50"
	plan := Plan{
		Exits: map[string]Exit{known: {ID: known, Number: 1, Up: true}},
		// An options entry alone does not identify a configured exit.
		Options: map[string]data.Object{unknown: {"fallback": policy.OutboundDirect}},
	}
	for _, tc := range []struct {
		out  string
		mark int
	}{
		{known, markBase + 1},
		{unknown, blockMark},
		{"up:" + known, blockMark},
	} {
		plan.Global.Default = tc.out
		worker := plan.proxyPlan()
		if managerMark, workerMark := plan.Resolve(tc.out), worker.Decide("", "", netip.Addr{}).Mark; managerMark != tc.mark || workerMark != tc.mark {
			t.Errorf("route %q: manager mark=0x%x, worker mark=0x%x, want 0x%x", tc.out, managerMark, workerMark, tc.mark)
		}
	}
}

func TestProxyConfigPreservesDecisionsWithoutAWGCredentials(t *testing.T) {
	const awgPrivate = "test-awg-private-key"
	const socksConfig = "socks5://user:pass@proxy.example.test:1080"
	full := Plan{
		Interface:  "awg0",
		ListenHost: "10.8.1.1", DNSPort: 10553, ClientACL: map[string]bool{"10.8.1.2": true},
		Global: policy.Policy{
			Default: "awg",
			Chosen:  map[int]policy.RuleChoice{2: {Outbound: "socks", Bucket: 4}},
			Rules: policy.ReadRules([]any{
				data.Object{"lists": []string{"video"}, "outbound": "socks", "dns": []string{"1.1.1.1"}, "comment": "private rule description"},
				data.Object{"enabled": false, "lists": []string{"video", "networks"}, "outbound": "block"},
				data.Object{"lists": []string{"networks"}, "balance": []string{"socks"}},
			}),
		},
		Lists: policy.Lists{
			Domains:  map[string][]string{"video": {"example.test"}},
			Networks: map[string][]netip.Prefix{"networks": {netip.MustParsePrefix("203.0.113.0/28")}},
		},
		Exits: map[string]Exit{
			"awg":   {ID: "awg", Kind: "awg", Number: 1, Up: true, Endpoint: "private.example.test:52180"},
			"socks": {ID: "socks", Kind: "socks5", Number: 2, Up: true, SOCKSAddress: "192.0.2.3"},
		},
		Options: map[string]data.Object{
			"awg":   {"config": awgPrivate, "over_quota": true, "quota_action": "192.0.2.2"},
			"socks": {"config": socksConfig, "bind": "192.0.2.2", "quic": true, "fallback": "block"},
		},
		Sources:      map[string]SourceRoute{"192.0.2.2": {Up: true, Number: 1, Interface: "eth0"}},
		RulesEnabled: true,
	}
	raw, err := json.Marshal(full.proxyPlan())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(awgPrivate)) || bytes.Contains(raw, []byte("private.example.test")) || bytes.Contains(raw, []byte("private rule description")) {
		t.Fatal("proxy config contains data from the reconciliation plan")
	}
	var worker proxyworker.Plan
	if err := json.Unmarshal(raw, &worker); err != nil {
		t.Fatal(err)
	}
	if worker.Version != proxyworker.PlanVersion || worker.DNSPort != 10553 || !worker.ClientACL["10.8.1.2"] {
		t.Fatal("worker lost listener settings")
	}
	wantSOCKS := proxyworker.SOCKS{URL: "socks5://user:pass@192.0.2.3:1080", Mark: sourceMarkBase + 1, QUIC: true}
	if len(worker.SOCKS) != 1 || worker.SOCKS[markBase+2] != wantSOCKS {
		t.Fatal("worker lost the resolved SOCKS5 path")
	}
	for _, tc := range []struct {
		name, host, ip string
		want           RuleDecision
		wantLabel      int
	}{
		{"domain_over_ip", "Stream.Example.Test.", "203.0.113.8", RuleDecision{Outbound: "socks", DomainList: "video", Mark: 0x2002, Slot: 0, Bucket: -1, DNS: []string{"1.1.1.1"}}, 0x1000000},
		{"balanced_ip_rule", "other.test", "203.0.113.8", RuleDecision{Outbound: "socks", Mark: 0x2002, Slot: 2, Bucket: 4}, 0x3050000},
		{"quota_fallback", "other.test", "203.0.113.20", RuleDecision{Outbound: "awg", Mark: 0x2101, Slot: 63, Bucket: -1}, 0x3f000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := netip.MustParseAddr(tc.ip)
			manager := full.Decide("10.8.1.2", tc.host, dst)
			if !reflect.DeepEqual(manager, tc.want) || full.labelMark(manager) != tc.wantLabel {
				t.Fatalf("reconciler decision = %+v, label=%#x, want %+v, label=%#x", manager, full.labelMark(manager), tc.want, tc.wantLabel)
			}
			got := worker.Decide("10.8.1.2", tc.host, dst)
			want := proxyworker.Decision{Mark: tc.want.Mark, Label: tc.wantLabel, DNS: tc.want.DNS, DomainList: tc.want.DomainList}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("worker decision = %+v, want %+v", got, want)
			}
		})
	}
}
