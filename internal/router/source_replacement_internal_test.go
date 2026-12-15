package router

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

const gatewaySourceIP = "192.0.2.10"

func TestReconcileMovesOnlyNewTCPToVerifiedGateway(t *testing.T) {
	const old, next = 1, 3
	fixture := newGatewayFixture(t)
	probe := fixture.queueProbe(next)
	first, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(first, old)
	candidate := first.sourceReplacements[gatewaySourceIP]
	if candidate.Number != next || candidate.gateway != "192.0.2.2" || candidate.Up || !first.CheckingSourceReplacement() ||
		!strings.Contains(Render(first), `meta mark 0x2203 tcp dport 443 return`) ||
		strings.Contains(Render(first), `meta mark 0x2103 return`) {
		t.Fatalf("new route was not published for probes only: %+v", candidate)
	}
	fixture.checkSavedSlot(old)

	probe <- sourceprobe.Observation{Bound: "198.51.100.10", Marked: "198.51.100.11"}
	failed, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(failed, old)
	if failed.sourceReplacements[gatewaySourceIP].Number != next || failed.CheckingSourceReplacement() {
		t.Fatal("unsuccessful verification lost its retry slot")
	}

	fixture.queueProbe(next) <- sourceprobe.Observation{Bound: "198.51.100.10", Marked: "198.51.100.10"}
	second, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(second, next)
	if second.drainingSources[old].gateway != "192.0.2.1" ||
		!strings.Contains(Render(second), `meta mark 0x2101 oifname "wan0" return`) {
		t.Fatal("new gateway did not preserve the old TCP path")
	}
	fixture.checkSavedSlot(next)
	fixture.assertNoOldTableWrites()

	t.Setenv("NETARO_GATEWAY_TEST_MARKS", `{"tcp_marks":{"8449":true}}`)
	live, err := fixture.reconcile()
	if err != nil || live.drainingSources[old].Number != old {
		t.Fatalf("a live TCP mark lost its path: %v, %v", live.drainingSources, err)
	}
	fixture.assertNoOldTableWrites()

	t.Setenv("NETARO_GATEWAY_TEST_MARKS", `{"tcp_marks":{}}`)
	closed, err := fixture.reconcile()
	if err != nil || len(closed.drainingSources) != 0 {
		t.Fatalf("the old route did not finish draining: %v, %v", closed.drainingSources, err)
	}
	fixture.checkMark(closed, next)
	if log := fixture.routeLog(); !strings.Contains(log, "route flush table 2301 proto 244") ||
		strings.Contains(log, "route flush table 2303") {
		t.Fatalf("wrong route retired after the TCP connection closed: %s", log)
	}
}

func TestGatewayReplacementRollsBackRejectedNFTTransaction(t *testing.T) {
	fixture := newGatewayFixture(t)
	t.Setenv("NETARO_GATEWAY_TEST_REJECT", "1")
	if _, err := fixture.reconcile(); err == nil || !strings.Contains(err.Error(), "rejected revision") {
		t.Fatalf("reconcile error = %v, want the nft rejection", err)
	}
	fixture.checkMark(fixture.engine.last, 1)
	fixture.checkSavedSlot(1)
	fixture.assertNoOldTableWrites()
	if len(fixture.engine.last.sourceReplacements) != 0 ||
		!strings.Contains(fixture.routeLog(), "route flush table 2303 proto 244") {
		t.Fatal("rejected probe revision left the temporary route installed")
	}
}

func TestGatewayReplacementDiscardsProbeForSupersededGateway(t *testing.T) {
	fixture := newGatewayFixture(t)
	probe := fixture.queueProbe(3)
	if _, err := fixture.reconcile(); err != nil {
		t.Fatal(err)
	}
	probe <- sourceprobe.Observation{Bound: "198.51.100.10", Marked: "198.51.100.10"}
	fixture.queueProbe(4)
	t.Setenv("NETARO_GATEWAY_TEST_NEXTHOP", "192.0.2.3")
	plan, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(plan, 1)
	if route := plan.sourceReplacements[gatewaySourceIP]; route.Number != 4 || route.gateway != "192.0.2.3" {
		t.Fatalf("stale probe was not discarded: %+v", route)
	}
	if !strings.Contains(fixture.routeLog(), "route flush table 2303 proto 244") {
		t.Fatal("superseded probe table was not removed")
	}
	fixture.assertNoOldTableWrites()
}

func TestGatewayReplacementRechecksExpiredVerification(t *testing.T) {
	fixture := newGatewayFixture(t)
	probe := fixture.queueProbe(3)
	if _, err := fixture.reconcile(); err != nil {
		t.Fatal(err)
	}

	probe <- sourceprobe.Observation{Bound: "198.51.100.10", Marked: "198.51.100.10", CompletedAt: time.Now().Add(-time.Hour)}
	plan, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(plan, 1)
	// Reading the tracker again can consume the next probe's result.
	candidate := plan.sourceReplacements[gatewaySourceIP]
	if len(plan.sourceReplacements) != 1 || candidate.Number != 3 || candidate.Up || candidate.State != SourceChecking {
		t.Fatalf("after expired verification: replacements=%+v, want only slot 3 checking and down", plan.sourceReplacements)
	}
}

func TestShutdownRetiresUnpublishedAndDrainingGatewaySlots(t *testing.T) {
	fixture := newGatewayFixture(t)
	fixture.queueProbe(3)
	if _, err := fixture.reconcile(); err != nil {
		t.Fatal(err)
	}
	fixture.engine.last.drainingSources[4] = SourceRoute{Number: 4, IP: gatewaySourceIP}
	fixture.engine.Shutdown(t.Context(), fixture.target, false)
	log := fixture.routeLog()
	if !strings.Contains(log, "route flush table 2303 proto 244") ||
		!strings.Contains(log, "route flush table 2304 proto 244") {
		t.Fatal("shutdown left a temporary or retired table in the kernel")
	}
	fixture.assertNoOldTableWrites()
	fixture.checkSavedSlot(1)
}

func TestGatewayReplacementKeepsRouteWhenSlotsAreExhausted(t *testing.T) {
	fixture := newGatewayFixture(t)
	for slot := 2; slot <= maxSources; slot++ {
		if fixture.engine.last.drainingSources == nil {
			fixture.engine.last.drainingSources = make(map[int]SourceRoute)
		}
		fixture.engine.last.drainingSources[slot] = SourceRoute{Number: slot, Interface: "wan0", IP: gatewaySourceIP}
	}
	plan, err := fixture.reconcile()
	if err != nil {
		t.Fatal(err)
	}
	fixture.checkMark(plan, 1)
	fixture.assertNoOldTableWrites()
	if len(plan.sourceReplacements) != 0 || !strings.Contains(fixture.routeLog(), "route flush table 2303 proto 244") {
		t.Fatal("reconciliation did not free the inactive slots")
	}
	fixture.queueProbe(3)
	retry, err := fixture.reconcile()
	if err != nil || retry.sourceReplacements[gatewaySourceIP].Number != 3 {
		t.Fatalf("did not retry after slots became available: %v, %v", retry.sourceReplacements, err)
	}
}

func TestGatewayReplacementKeepsTransportForActiveExit(t *testing.T) {
	fixture := newGatewayFixture(t)
	old := Exit{ID: "test", Kind: exitconf.WireGuard, Number: 1, Up: true, sourceMark: sourceMarkBase + 1}
	config := &exitconf.Config{Kind: old.Kind}
	rt := &tunnel{signature: tunnelSignature(config, old.sourceMark, fixture.engine.tunnelBackend(config, awg.EngineGo))}
	if !fixture.engine.keepsExitTransport(old, 1, gatewaySourceIP, rt, config, awg.EngineGo) ||
		fixture.engine.keepsExitTransport(old, 1, "192.0.2.99", rt, config, awg.EngineGo) {
		t.Fatal("the previous source must be retained for an unchanged exit only")
	}
	fixture.engine.last.drainingSources = map[int]SourceRoute{1: fixture.engine.last.Sources[gatewaySourceIP]}
	fixture.engine.last.Sources[gatewaySourceIP] = SourceRoute{IP: gatewaySourceIP, Interface: "wan0", Number: 3, Up: true}
	next := Plan{Interface: "awg0", Sources: fixture.engine.last.Sources, Exits: map[string]Exit{old.ID: old}}
	fixture.engine.prepareTCPDrain(t.Context(), fixture.target, &next)
	if route := next.drainingSources[1]; route.Number != 1 ||
		!strings.Contains(Render(next), `meta l4proto { tcp, udp } meta mark 0x2101 oifname "wan0" return`) {
		t.Fatal("the previous source was not retained for an active tunnel's transport")
	}
}

func TestGatewayReplacementDoesNotStartSameKeysWhileExitDrains(t *testing.T) {
	fixture := newGatewayFixture(t)
	private, _ := config.Keys()
	_, public := config.Keys()
	config := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n", private, public)
	parsed, err := exitconf.Parse(config, exitconf.WireGuard)
	if err != nil {
		t.Fatal(err)
	}
	fixture.engine.running[1] = &tunnel{identity: tunnelIdentity(parsed)}
	fixture.engine.last.drainingExits = map[int]Exit{1: {Number: 1, ID: "edge", Kind: exitconf.WireGuard}}
	next := Plan{Sources: map[string]SourceRoute{gatewaySourceIP: {Number: 3, Up: true}},
		Exits: map[string]Exit{}, Options: map[string]data.Object{}}
	options := []data.Object{{"id": "edge", "num": 1, "kind": exitconf.WireGuard, "config": config, "bind": gatewaySourceIP}}
	used, err := fixture.engine.reconcileExits(t.Context(), fixture.target, &next, options, nil, awg.EngineGo, false)
	if err != nil || len(used) != 0 || next.Exits["edge"].State != ExitConnecting || len(fixture.engine.running) != 1 {
		t.Fatalf("exit should wait for the old instance to drain: used=%v exit=%+v err=%v", used, next.Exits["edge"], err)
	}
}

func TestReconcileChecksMissingSourceAfterIPv4AliasRecovery(t *testing.T) {
	for _, tt := range []struct {
		name, inventory, wantState string
	}{
		{"alias_restored", "missing", SourceOK},
		{"alias_denied", "missing-denied", SourceFailed},
		{"inventory_unavailable", "unavailable", SourceOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newGatewayFixture(t)

			t.Setenv("NETARO_GATEWAY_TEST_NEXTHOP", "192.0.2.1")
			t.Setenv("NETARO_GATEWAY_TEST_ADDRESSES", tt.inventory)
			t.Setenv("NETARO_GATEWAY_TEST_MARKS", `{"tcp_marks":{"8449":true}}`)
			for range 2 {
				plan, err := fixture.reconcile()
				if err != nil {
					t.Fatal(err)
				}
				source := plan.Sources[gatewaySourceIP]
				if source.State != tt.wantState || source.Up != (tt.wantState == SourceOK) {
					t.Fatalf("outgoing source = %+v, want state %q", source, tt.wantState)
				}
				if tt.wantState == SourceOK {
					fixture.checkMark(plan, 1)
				} else if plan.Resolve(gatewaySourceIP) != blockMark || source.Error["$t"] != "addr.gone" ||
					plan.drainingSources[1].IP != gatewaySourceIP ||
					!strings.Contains(Render(plan), `meta l4proto tcp meta mark 0x2101 oifname "wan0" return`) {
					t.Fatalf("failed source did not block new traffic and preserve its pinned TCP route: source=%+v drain=%v",
						source, plan.drainingSources)
				}
			}
			fixture.assertNoOldTableWrites()
			if strings.HasPrefix(tt.inventory, "missing") && !strings.Contains(fixture.routeLog(), "address add "+gatewaySourceIP+"/32") {
				t.Fatal("configured IPv4 alias was not restored")
			}
		})
	}
}

func TestReloadRejectsMissingIPv6SourceWithoutChangingActiveRoute(t *testing.T) {
	fixture := newGatewayFixture(t)
	const sourceIP = "2001:db8:20::2"
	source := fixture.engine.last.Sources[gatewaySourceIP]
	source.IP, source.gateway, source.Seen = sourceIP, "2001:db8:20::1", sourceIP
	fixture.engine.last.Sources = map[string]SourceRoute{sourceIP: source}
	fixture.engine.last.Global.Default = sourceIP
	previousHash := fixture.engine.hash

	cfg := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
	settings := Settings{Network: NetworkSettings{
		MainSource: sourceIP, Outgoing: []string{sourceIP}, RestoreOnStop: true,
	}}
	// The fixture returns an empty IPv6 address inventory, as it would
	// after the host lost a previously verified address.
	_, err := fixture.engine.Reconfigure(t.Context(), t.Context(), fixture.target, cfg, settings, Runtime{}, Options{})
	if err == nil || !strings.Contains(err.Error(), "verify outgoing address "+sourceIP+" before activation: route is unavailable") {
		t.Fatalf("reload error = %v, want the missing IPv6 source rejected before activation", err)
	}
	active := fixture.engine.last.Sources[sourceIP]
	if !active.Up || !active.prepared || active.Number != source.Number || fixture.engine.hash != previousHash ||
		fixture.engine.last.Resolve(fixture.engine.last.Global.Default) != sourceMarkBase+source.Number {
		t.Fatalf("rejected reload changed the active IPv6 policy: %+v", active)
	}
	fixture.assertNoOldTableWrites()
}

type gatewayFixture struct {
	t      *testing.T
	dir    string
	engine *Engine
	target *awg.Target
}

func newGatewayFixture(t *testing.T) gatewayFixture {
	t.Helper()
	const script = `#!/bin/sh
shift 4
case "$1" in
    ip)
        case "$*" in
            'ip -N -j -4 route show table all') echo '[{"table":"2302","protocol":"244"}]' ;;
            'ip -j -4 route show') printf '[{"dst":"default","dev":"wan0","gateway":"%s","prefsrc":"192.0.2.10"}]\n' "$NETARO_GATEWAY_TEST_NEXTHOP" ;;
            'ip -j -4 addr show')
                case "$NETARO_GATEWAY_TEST_ADDRESSES" in
                    missing*) echo '[{"ifname":"wan0","ifindex":8,"addr_info":[]}]' ;;
                    unavailable) exit 1 ;;
                    *) echo '[{"ifname":"wan0","ifindex":8,"addr_info":[{"local":"192.0.2.10","prefixlen":24}]}]' ;;
                esac ;;
            'ip -4 address add '*)
                printf '%s\n' "$*" >>"$NETARO_GATEWAY_TEST_LOG"
                case "$NETARO_GATEWAY_TEST_ADDRESSES" in
                    missing-denied|unavailable) exit 1 ;;
                esac ;;
            'ip -N -j -4 rule show'*) echo '[]' ;;
            *) printf '%s\n' "$*" >>"$NETARO_GATEWAY_TEST_LOG"; echo '[]' ;;
        esac ;;
    tc) echo '[]' ;;
    sysctl) echo '1' ;;
    nft)
        case "$2" in
            -f)
                input=$(cat)
                case "$input" in
                    *apply_revision*) if [ "${NETARO_GATEWAY_TEST_REJECT:-0}" = 1 ]; then echo 'rejected revision' >&2; exit 1; fi ;;
                esac ;;
            -j) echo '{"nftables":[]}' ;;
            *) echo 'previous revision' ;;
        esac ;;
    *)
        if [ "$2" != flush-connections ]; then exit 1; fi
        if [ -n "$NETARO_GATEWAY_TEST_FLUSH_LOG" ]; then
            cat >"$NETARO_GATEWAY_TEST_FLUSH_LOG"
        else
            cat >/dev/null
        fi
        echo "$NETARO_GATEWAY_TEST_MARKS" ;;
esac
`
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_GATEWAY_TEST_LOG", filepath.Join(dir, "calls"))
	t.Setenv("NETARO_GATEWAY_TEST_NEXTHOP", "192.0.2.2")
	t.Setenv("NETARO_GATEWAY_TEST_MARKS", `{"tcp_marks":{}}`)
	if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, Name: "host", PID: 1, Interface: "awg0", Dir: dir}
	source := SourceRoute{IP: gatewaySourceIP, Interface: "wan0", gateway: "192.0.2.1", scope: sourceScope(target),
		ifIndex: 8, Number: 1, prepared: true, Up: true, State: SourceOK, Seen: "198.51.100.10"}
	engine := New(dir, Options{})
	engine.target = "host:1:awg0"
	engine.last = Plan{Interface: "awg0", Sources: map[string]SourceRoute{source.IP: source}}
	engine.sourceTracker.Load(engine.storage)
	engine.sourceTracker.Confirm(source.IP, source.healthPath(), source.Seen, source.Country)
	engine.saveSourceSlots(engine.last.Sources)
	t.Cleanup(engine.sourceTracker.Stop)
	return gatewayFixture{t: t, dir: dir, engine: engine, target: target}
}

func (f gatewayFixture) queueProbe(slot int) chan<- sourceprobe.Observation {
	ch := make(chan sourceprobe.Observation, 1)
	f.engine.sourceTracker.TrackReplacement(slot, func() {}, ch)
	return ch
}

func (f gatewayFixture) reconcile() (Plan, error) {
	config := config.Parse("[Interface]\nAddress = 10.8.1.1/24\n")
	settings := Settings{Network: NetworkSettings{Outgoing: []string{gatewaySourceIP}, RestoreOnStop: true}}
	return f.engine.Reconcile(f.t.Context(), f.target, config, settings, Runtime{})
}

func (f gatewayFixture) checkMark(plan Plan, slot int) {
	f.t.Helper()
	if got := plan.Resolve(gatewaySourceIP); got != sourceMarkBase+slot {
		f.t.Fatalf("new traffic mark = %#x, want %#x", got, sourceMarkBase+slot)
	}
}

func (f gatewayFixture) checkSavedSlot(slot int) {
	f.t.Helper()
	saved, err := datafile.Read(filepath.Join(f.dir, "source-slots.json"))
	if err != nil || int(data.Number(saved[gatewaySourceIP])) != slot {
		f.t.Fatalf("persisted slot = %v, %v, want %d", saved, err, slot)
	}
}

func (f gatewayFixture) routeLog() string {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.dir, "calls"))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f gatewayFixture) assertNoOldTableWrites() {
	f.t.Helper()
	if log := f.routeLog(); strings.Contains(log, fmt.Sprintf("table %d", sourceTableBase+1)) {
		f.t.Fatalf("active route table was modified: %s", log)
	}
}
