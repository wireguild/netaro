package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
)

func TestReconcileUsesExistingIPv4Forwarding(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const sysctl = `#!/bin/sh
case "$*" in
  '-n net.ipv4.ip_forward') printf '%s\n' "$NETARO_TEST_FORWARDING" ;;
  '-q -w net.ipv4.ip_forward=1') echo '/proc/sys is read-only' >&2; exit 1 ;;
  *) exit 1 ;;
esac
`
	const nft = `#!/bin/sh
case "$1" in
  -f) cat >/dev/null ;;
  -j) echo '{"nftables":[]}' ;;
esac
`
	for bin, content := range map[string]string{
		"sysctl": sysctl, "nft": nft, "ip": "#!/bin/sh\necho '[]'\n", "tc": "#!/bin/sh\necho '[]'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"1", "0"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("NETARO_TEST_FORWARDING", value)
			target := &awg.Target{Kind: awg.TargetHost, Interface: awg.DefaultInterface, HostLocal: true, Dir: dir}
			config := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
			settings := Settings{Network: NetworkSettings{RestoreOnStop: true}}
			_, err := New(dir, Options{}).Reconcile(t.Context(), target, config, settings, Runtime{})
			if value == "1" && err != nil {
				t.Fatalf("reconcile with forwarding already enabled: %v", err)
			}
			if value == "0" && (err == nil || !strings.Contains(err.Error(), "/proc/sys is read-only")) {
				t.Fatalf("reconcile with forwarding disabled: %v, want sysctl write error", err)
			}
		})
	}
}

func BenchmarkReconcileRoutingLists(b *testing.B) {
	for _, entries := range []int{500, 35_000} {
		b.Run(strconv.Itoa(entries), func(b *testing.B) {
			dir := b.TempDir()
			var networks, domains strings.Builder
			for i := range entries {
				fmt.Fprintf(&networks, "198.%d.%d.0/25\n", i>>8, i&255)
				fmt.Fprintf(&domains, "cache%05d.example\n", i)
			}
			settings := Settings{Lists: []any{
				data.Object{"id": "networks", "kind": "manual", "source": networks.String()},
				data.Object{"id": "services", "kind": "domains", "source": domains.String()},
			}}
			target := &awg.Target{Kind: awg.TargetDemo, Interface: awg.DefaultInterface}
			config := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
			engine := New(dir, Options{})
			b.ReportAllocs()
			for b.Loop() {
				result, err := engine.Reconcile(b.Context(), target, config, settings, Runtime{})
				if err != nil || len(result.Lists.Networks["networks"]) != entries || len(result.Lists.Domains["services"]) != entries {
					b.Fatalf("reconcile lost entries: %v", err)
				}
			}
		})
	}
}

func TestReconcileFlushesConnectionsOnlyWhenListContentsChange(t *testing.T) {
	fixture := newGatewayFixture(t)
	engine := New(fixture.dir, Options{})
	flushLog := filepath.Join(fixture.dir, "flush")
	t.Setenv("NETARO_GATEWAY_TEST_FLUSH_LOG", flushLog)

	const listID = "9m4e2mr0ui3e8a215n4g"
	const clientIP = "10.8.1.2"
	const first, second = "192.0.2.0/24", "203.0.113.0/24"
	row := data.Object{"id": listID, "kind": routelist.KindURL, "source": "https://192.0.2.1/networks"}
	source := routelist.ReadSource(row)
	save := func(prefix string) {
		t.Helper()
		update, err := routelist.Prepare(t.Context(), source, unavailableListRoute(), func(context.Context, string) (string, error) {
			return prefix, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := update.SaveStored(store.Runtime{Dir: fixture.dir}); err != nil {
			t.Fatal(err)
		}
	}
	settings := Settings{
		Routing: RoutingSettings{Policy: policy.Policy{Default: policy.OutboundDirect, Rules: []policy.Rule{
			{Outbound: policy.OutboundBlock, Lists: []string{listID}},
		}}},
		Lists:   []any{row},
		Network: NetworkSettings{RestoreOnStop: true},
	}
	_, key := config.Keys()
	conf := config.Parse(fmt.Sprintf("[Interface]\nAddress = 10.8.1.1/24\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", key, clientIP))
	reconcile := func() {
		t.Helper()
		if _, err := engine.Reconcile(t.Context(), fixture.target, conf, settings, Runtime{}); err != nil {
			t.Fatal(err)
		}
	}
	save(first)
	reconcile()
	row["checked"] = 1
	reconcile()
	if _, err := os.Stat(flushLog); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("refresh metadata prompted a flush: stat error %v", err)
		if err := os.Remove(flushLog); err != nil {
			t.Fatal(err)
		}
	}
	save(second)
	reconcile()
	payload, err := os.ReadFile(flushLog)
	if err != nil {
		t.Fatalf("changed list content did not prompt a flush: %v", err)
	}
	var request conntrack.Request
	if err := json.Unmarshal(payload, &request); err != nil {
		t.Fatal(err)
	}
	if _, tracked := request.Clients[clientIP]; !tracked || !slices.Equal(request.Lists["old_"+listID], []string{first}) ||
		!slices.Equal(request.Lists["new_"+listID], []string{second}) {
		t.Fatalf("flush request did not retain both list revisions for %s: %+v", clientIP, request)
	}
}

func TestExitReplacementSlotsDoNotOverlapConfiguredSlots(t *testing.T) {
	e := New(t.TempDir(), Options{})
	for slot := MaxExits + 1; slot <= maxExitSlots; slot++ {
		got := e.freeExitSlot(nil, nil)
		if got != slot {
			t.Fatalf("replacement slot = %d, want %d", got, slot)
		}
		e.running[got] = &tunnel{}
	}
	if got := e.freeExitSlot(nil, nil); got != 0 {
		t.Fatalf("exhausted replacement range allocated configured slot %d", got)
	}
}

func TestExitSlotSkipsOccupiedTablesAndReservedSlots(t *testing.T) {
	e := New(t.TempDir(), Options{})
	occupied := map[int]bool{MaxExits + 1: true}
	used := map[int]bool{MaxExits + 2: true}
	e.running[MaxExits+3] = &tunnel{}
	if got, want := e.freeExitSlot(occupied, used), MaxExits+4; got != want {
		t.Fatalf("exit slot = %d, want %d", got, want)
	}
}

func TestBalanceKeepsConfiguredFallbackWhileItsExitConnects(t *testing.T) {
	for _, fallback := range []string{policy.OutboundDirect, policy.OutboundBlock} {
		t.Run(fallback, func(t *testing.T) {
			plan := Plan{
				Global: policy.Policy{Default: fallback, Rules: []policy.Rule{
					{ID: "match", Balance: []string{"edge"}, BalanceFallback: fallback},
				}},
				Exits: map[string]Exit{"edge": {ID: "edge", Number: 1, State: ExitConnecting}},
			}
			members, _ := balanceCandidates(&plan, RoutingSettings{Balance: true}, []data.Object{{"id": "edge"}})
			if len(members) != 0 || plan.Global.Default != fallback {
				t.Fatalf("global balance returned %d members and fallback %q", len(members), plan.Global.Default)
			}
			e := New(t.TempDir(), Options{})
			e.selectRules(&plan, nil, nil)
			if got := plan.Global.Choice(0).Outbound; got != fallback {
				t.Errorf("rule fallback = %q, want %q", got, fallback)
			}
		})
	}
}

func TestBalanceIgnoresLegacyExitRatesOutsideShapingRange(t *testing.T) {
	const exitID = "legacy"
	plan := Plan{Exits: map[string]Exit{exitID: {Number: 1, Up: true}}}
	upstreams := []data.Object{{"id": exitID, "rate_up": 150_000.0, "rate_down": 12.5}}
	members, _ := balanceCandidates(&plan, RoutingSettings{Balance: true}, upstreams)
	if len(members) != 1 || members[0].ID != exitID || members[0].Upload != 0 || members[0].Download != 12.5 {
		t.Fatalf("balance candidates = %+v, want the supported download rate and unspecified upload rate", members)
	}
}

func TestReloadCannotResetAnActiveAWGTarget(t *testing.T) {
	e := New(t.TempDir(), Options{})
	e.target = "host:1:awg0"
	tunnel := &tunnel{}
	e.running[1] = tunnel
	e.last.Interface = "awg0"
	next := &awg.Target{Kind: awg.TargetContainer, Name: "amnezia-awg2", PID: 120, Interface: "awg0"}
	if err := e.prepareTarget(t.Context(), next, true); err == nil {
		t.Fatal("reload accepted a change of AWG target")
	}
	if e.target != "host:1:awg0" || e.last.Interface != "awg0" || e.running[1] != tunnel {
		t.Fatal("rejected target changed the active routing runtime")
	}
}

func TestReloadDistinguishesUnknownAndUnavailableDefaultExits(t *testing.T) {
	const exitID = "9m4e2mr0ui3e8a215n4g"
	for _, tc := range []struct {
		name      string
		upstreams []any
		wantError bool
		wantMark  int
	}{
		{"unknown", nil, false, blockMark},
		{"unavailable", []any{data.Object{"id": exitID, "num": 1, "enabled": false}}, true, directMark},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New(t.TempDir(), Options{})
			target := &awg.Target{Kind: awg.TargetDemo, Interface: awg.DefaultInterface}
			config := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
			if _, err := e.Reconcile(t.Context(), target, config, Settings{}, Runtime{}); err != nil {
				t.Fatal(err)
			}
			next := Settings{Routing: RoutingSettings{Policy: policy.Policy{Default: exitID}}, Upstreams: tc.upstreams}
			if _, err := e.Reconfigure(t.Context(), t.Context(), target, config, next, Runtime{}, Options{}); (err != nil) != tc.wantError {
				t.Fatalf("reload error = %v, want error %t", err, tc.wantError)
			}
			if mark := e.last.Resolve(e.last.Global.Default); mark != tc.wantMark {
				t.Errorf("active route mark = 0x%x, want 0x%x", mark, tc.wantMark)
			}
		})
	}
}

func TestSourceSlotsDoNotReuseForeignRoutingTables(t *testing.T) {
	const oldIP, newIP = "192.0.2.10", "192.0.2.11"
	dir := t.TempDir()
	e := New(dir, Options{})
	e.last.Sources = map[string]SourceRoute{oldIP: {Number: 1}}
	if err := datafile.Write(filepath.Join(dir, "source-slots.json"), map[string]int{newIP: 2}); err != nil {
		t.Fatal(err)
	}
	slots, err := e.sourceSlots([]string{oldIP, newIP}, map[int]bool{1: true, 2: true}, true)
	if err != nil || slots[oldIP] != 1 || slots[newIP] != 3 {
		t.Fatalf("staged slots = %v, error %v, want the active slot and the first free slot", slots, err)
	}
}
