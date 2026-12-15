package router

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router/conntrack"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

const (
	tcpTimeoutTable = "awgr_tcp"
	tcpTimeoutChain = "pin_timeout"
)

// KeepPinnedTCP refreshes open conntrack entries even when their sockets are idle.
func KeepPinnedTCP(ctx context.Context, target *awg.Target) error {
	if target == nil || target.Kind == awg.TargetDemo {
		return nil
	}

	bin, err := os.Executable()
	if err != nil {
		return err
	}

	_, err = target.Net(ctx, `{"keep_tcp":true}`, bin, conntrack.FlushCommand)

	return err
}

func (e *Engine) prepareTCPDrain(ctx context.Context, target *awg.Target, next *Plan) {
	activeExits, activeSources := map[int]bool{}, map[int]bool{}

	for _, exit := range next.Exits {
		if exit.Up {
			activeExits[exit.Number] = true
		}
	}

	for _, source := range next.Sources {
		if source.Up {
			activeSources[source.Number] = true
		}
	}

	var live map[int]bool
	if len(e.last.drainingSources)+len(e.last.drainingExits) != 0 {
		live = e.liveTCPMarks(ctx, target)
	}

	next.drainingExits = map[int]Exit{}
	next.drainingSources = map[int]SourceRoute{}

	for n, exit := range e.last.drainingExits {
		if !activeExits[n] && (live == nil || live[markBase+n]) {
			next.drainingExits[n] = exit
		}
	}
	// A path removed by this revision still receives traffic until commit.
	// Keep it for at least one reconciliation after it stops taking new flows.
	for _, exit := range e.last.Exits {
		if exit.Up && !activeExits[exit.Number] {
			next.drainingExits[exit.Number] = exit
		}
	}
	// A retained exit still sends its transport traffic through the source
	// mark set on the tunnel, independently of the inner TCP mark.
	tunnelSources := map[int]bool{}

	for _, exit := range next.Exits {
		if exit.Up {
			tunnelSources[exit.sourceMark] = true
		}
	}

	for _, exit := range next.drainingExits {
		tunnelSources[exit.sourceMark] = true
	}

	for n, source := range e.last.drainingSources {
		mark := sourceMarkBase + n
		if !activeSources[n] && (live == nil || live[mark] || tunnelSources[mark]) {
			next.drainingSources[n] = source
		}
	}

	for _, source := range e.last.Sources {
		if source.Up && !activeSources[source.Number] {
			next.drainingSources[source.Number] = source
		}
	}
}

func (e *Engine) liveTCPMarks(ctx context.Context, target *awg.Target) map[int]bool {
	proxyMarks := []int(nil)

	if e.proxy != nil && !e.proxy.exited() {
		reply, err := proxyworker.Call(ctx, (proxyUpdate{dir: e.proxyDir}).path(), proxyworker.Command{Action: proxyworker.ActionTCPMarks})
		if err != nil {
			return nil
		}

		proxyMarks = reply.TCPMarks
	}

	bin, err := os.Executable()
	if err != nil {
		return nil
	}

	raw, err := target.Net(ctx, `{"tcp_marks":true}`, bin, conntrack.FlushCommand)
	if err != nil {
		return nil
	}

	var result struct {
		Marks map[int]bool `json:"tcp_marks"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return nil
	}

	if result.Marks == nil {
		result.Marks = map[int]bool{}
	}

	for _, mark := range proxyMarks {
		result.Marks[mark] = true
	}

	return result.Marks
}

func (e *Engine) keepsSourceAddress(ip string) bool {
	if e.last.Sources[ip].prepared {
		return true
	}

	for _, source := range e.last.drainingSources {
		if source.IP == ip {
			return true
		}
	}

	return false
}

func removeSourceRoute(ctx context.Context, target *awg.Target, source SourceRoute) {
	n, family := source.Number, sourceFamily(source.IP)

	table := strconv.Itoa(sourceTableBase + n)
	for prio, mark := range map[int]int{sourcePriorityBase: sourceMarkBase, sourceProbePriorityBase: sourceProbeMarkBase} {
		value := fmt.Sprintf("0x%x", mark+n)
		_, _ = target.Net(ctx, "", policyRuleArgsFor(family, "del", strconv.Itoa(prio+n), value, table, policyRuleMask(value))...)
	}

	_, _ = target.Net(ctx, "", "ip", family, tokenRoute, "flush", tokenTable, table, "proto", netaroRouteProtocol)
}

func retireSources(ctx context.Context, target *awg.Target, old, next Plan) {
	retained := map[int]bool{}
	for _, source := range next.Sources {
		retained[source.Number] = true
	}

	for n := range next.drainingSources {
		retained[n] = true
	}

	for _, source := range next.sourceReplacements {
		retained[source.Number] = true
	}

	for _, routes := range []map[string]SourceRoute{old.Sources, old.sourceReplacements} {
		for _, source := range routes {
			if source.prepared && !retained[source.Number] {
				removeSourceRoute(ctx, target, source)
			}
		}
	}

	for n, source := range old.drainingSources {
		if !retained[n] {
			removeSourceRoute(ctx, target, source)
		}
	}
}

// Keep this object independent of the replaced routing table. The kernel
// attaches it to TCP entries before conntrack confirms their first packets.
func tcpTimeoutRules() string {
	return fmt.Sprintf(`table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
 ct timeout pinned_tcp {
  protocol tcp;
  policy = { established: %[4]d, fin_wait: %[4]d, close_wait: %[4]d };
 }
 chain %[2]s {
  type filter hook prerouting priority mangle + 2; policy accept;
  meta l4proto tcp ct mark & 0x%[3]x != 0 ct timeout set "pinned_tcp"
 }
}
`, tcpTimeoutTable, tcpTimeoutChain, conntrack.TCPPinnedMark, conntrack.PinnedTCPTimeout)
}
