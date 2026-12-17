package router

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

type cleanupErrors []error

// Shutdown shuts down routing for the target.
func (e *Engine) Shutdown(ctx context.Context, t *awg.Target, restore bool) {
	if t != nil && t.Kind != awg.TargetDemo {
		if restore {
			if err := cleanup(ctx, t); err != nil {
				slog.ErrorContext(ctx, "restore network on shutdown", slog.Any("error", err))
			}
		} else {
			e.mu.Lock()
			p := e.last
			e.mu.Unlock()

			if p.Interface == t.Interface && p.Interface != "" {
				if _, err := t.Net(ctx, ruleset(holdPlan(p))+ipv6Guard(t.Interface), tokenNft, "-f", "-"); err != nil {
					slog.ErrorContext(ctx, "retain routing policy on shutdown", slog.Any("error", err))
				} else {
					retireSources(ctx, t,
						Plan{sourceReplacements: p.sourceReplacements, drainingSources: p.drainingSources},
						Plan{Sources: p.Sources})
				}
			}
		}
	}

	e.stop()
}

// Cleanup removes managed network resources and reports cleanup failures.
func Cleanup(ctx context.Context, t *awg.Target) error {
	if t == nil || t.Kind == awg.TargetDemo {
		return nil
	}

	return errors.Join(cleanup(ctx, t), cleanupSourceResources(ctx, t))
}

// CleanupStoppedContainerSources removes the VPN's host-side source resources after its namespace is gone.
func CleanupStoppedContainerSources(ctx context.Context, name, socket string) error {
	return cleanupSourceResources(ctx, &awg.Target{Kind: awg.TargetContainer, Name: name, DockerSocket: socket})
}

// InitialVPNRules guards a new VPN until the local router applies its policy.
func InitialVPNRules(iface string) string { return closedRules(iface) + ipv6Guard(iface) }

func (e *Engine) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, rt := range e.running {
		rt.stop()
	}

	e.sourceTracker.Stop()
	e.dnsFallbackHints.Snapshot(context.Background(), nil)
	e.proxy.stop()

	if e.pendingProxy.started {
		e.pendingProxy.process.stop()
		_ = os.RemoveAll(e.pendingProxy.dir)
	}

	if e.proxyDir != "" {
		_ = os.RemoveAll(e.proxyDir)
	}
}

func (e *Engine) saveHold(t *awg.Target, p Plan, restore bool) {
	if t.Managed {
		raw := ruleset(holdPlan(p)) + ipv6Guard(t.Interface)
		if restore {
			raw = InitialVPNRules(t.Interface)
		}

		h := sha256.Sum256([]byte(raw))
		if h != e.holdDigest {
			if err := t.SaveStartupRules(context.Background(), raw); err != nil {
				slog.Error("save managed VPN startup rules", slog.Any("error", err))
			} else {
				e.holdDigest = h
			}
		}

		return
	}

	files := holdFiles(t)
	if restore {
		for _, file := range files {
			_ = os.Remove(file)
		}

		e.holdDigest = [sha256.Size]byte{}

		return
	}

	raw := []byte(ruleset(holdPlan(p)))

	h := sha256.Sum256(raw)
	if h == e.holdDigest {
		_, ipv4Err := os.Stat(files[0])

		_, ipv6Err := os.Stat(files[1])
		if ipv4Err == nil && ipv6Err == nil {
			return
		}
	}

	if atomicfile.Write(files[0], raw, 0o600) == nil && atomicfile.Write(files[1], []byte(ipv6Guard(t.Interface)), 0o600) == nil {
		e.holdDigest = h
	}
}

func holdPlan(p Plan) Plan {
	p.ProxyPort, p.DNSPort = 0, 0
	p.QUIC, p.DNSFilter, p.RulesEnabled = false, false, false
	p.DNSFilterPath = ""
	p.Exits, p.Sources, p.Sticky = nil, nil, nil
	p.drainingExits, p.drainingSources = nil, nil
	p.sourceReplacements = nil
	p.Hold = true
	p.VPNIPv6, p.IPv6Clients, p.quic6Revision = "", nil, 0

	return p
}

func holdFiles(t *awg.Target) [2]string {
	return [2]string{t.File("awgr-hold-" + t.Interface + ".nft"), t.File("awgr-hold6-" + t.Interface + ".nft")}
}

func closedRules(iface string) string {
	return fmt.Sprintf("table ip %[1]s\nflush table ip %[1]s\ntable ip %[1]s {\n chain closed {\n  type filter hook forward priority -5; policy accept;\n  iifname %[2]q reject\n }\n}\n", routingNFTTable, iface)
}

func cleanupNFTables(ctx context.Context, t *awg.Target) error {
	var changes strings.Builder
	for _, table := range [][2]string{{"ip", routingNFTTable}, {tokenIP6, ipv6GuardNFTTable}, {"ip", accounting.Table}, {tokenIP6, accounting.Table}, {"ip", ruleTrafficNFTTable}, {tokenIP6, ruleTrafficNFTTable}, {"inet", ruleRateNFTTable}, {"ip", stagedSourceTable}, {tokenIP6, stagedSourceTable}, {"inet", proxyworker.GateTable}, {"ip", tcpTimeoutTable}} {
		// The declaration is idempotent. Pair it with deletion in the
		// same transaction so absent tables never become visible.
		fmt.Fprintf(&changes, "table %[1]s %[2]s\ndelete table %[1]s %[2]s\n", table[0], table[1])
	}

	if _, err := t.Net(ctx, changes.String(), tokenNft, "-f", "-"); err != nil {
		return fmt.Errorf("remove Netaro nft tables: %w", err)
	}

	return nil
}

func (problems *cleanupErrors) report(err error, operation string, absent ...string) bool {
	if err == nil {
		return true
	}

	for _, message := range absent {
		if strings.Contains(err.Error(), message) {
			return true
		}
	}

	*problems = append(*problems, fmt.Errorf("%s: %w", operation, err))

	return false
}

func cleanup(ctx context.Context, t *awg.Target) error {
	shapingErr := shapingExitLayout().Cleanup(ctx, shapingTarget(t))
	if shapingErr != nil {
		shapingErr = fmt.Errorf("remove traffic shaping: %w", shapingErr)
	}

	problems := cleanupErrors{shapingErr, cleanupNFTables(ctx, t)}
	for _, family := range []string{"-4", "-6"} {
		rules, err := readIPRouting(ctx, t, family, tokenRule, tokenShow)
		if err != nil && family == "-6" && strings.Contains(err.Error(), "Address family not supported") {
			continue
		}

		ipFamily := "IPv" + family[1:]
		problems.report(err, "inspect "+ipFamily+" policy rules")

		flush := func(table string) bool {
			_, err := t.Net(ctx, "", "ip", family, tokenRoute, "flush", tokenTable, table, "proto", netaroRouteProtocol)
			return problems.report(err, "flush "+ipFamily+" routes in table "+table, "FIB table does not exist", "RTNETLINK answers: No such file or directory")
		}

		for _, row := range rules {
			prio := int(data.Number(row["priority"]))
			low, number, table := 0, 0, 0

			switch {
			case prio > exitPriorityBase && prio <= exitPriorityBase+maxExitSlots:
				number = prio - exitPriorityBase
				low, table = markBase+number, exitTableBase+number
			case prio > sourcePriorityBase && prio <= sourcePriorityBase+maxSources:
				number = prio - sourcePriorityBase
				low, table = sourceMarkBase+number, sourceTableBase+number
			case prio > sourceProbePriorityBase && prio <= sourceProbePriorityBase+maxSources:
				number = prio - sourceProbePriorityBase
				low, table = sourceProbeMarkBase+number, sourceTableBase+number
			case prio > stagedSourcePriorityBase && prio <= stagedSourcePriorityBase+maxSources:
				number = prio - stagedSourcePriorityBase
				low, table = stagedSourceMarkBase+number, sourceTableBase+number
			default:
				continue
			}

			priority, mark, tbl := strconv.Itoa(prio), fmt.Sprintf("0x%x", low), strconv.Itoa(table)
			if !isRoutingRule(row, priority, mark, tbl) {
				continue
			}
			// Keep the rule discoverable on retry until its exit table is clean.
			if prio <= exitPriorityBase+maxExitSlots && !flush(tbl) {
				continue
			}

			mask := data.Or(data.String(row["fwmask"]), "0xffffffff")
			_, err := t.Net(ctx, "", policyRuleArgsFor(family, "del", priority, mark, tbl, mask)...)
			problems.report(err, "remove "+ipFamily+" policy rule "+priority, "RTNETLINK answers: No such file or directory", "RTNETLINK answers: No such process")
		}

		for n := 1; n <= maxSources; n++ {
			flush(strconv.Itoa(sourceTableBase + n))
		}
	}

	links, err := readExitLinks(ctx, t)
	problems.report(err, "inspect exit interfaces")

	for _, link := range links {
		if exitLinkSlot(link.Name) != 0 && link.Alias == exitLinkAlias {
			problems.report(removeExitLink(ctx, t, link.Name), "remove exit interface "+link.Name,
				"Cannot find device", fmt.Sprintf("Device %q does not exist", link.Name), "RTNETLINK answers: No such device")
		}
	}

	for _, file := range holdFiles(t) {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems.report(err, "remove startup routing rules")
		}
	}

	return errors.Join(problems...)
}

func cleanupSourceResources(ctx context.Context, t *awg.Target) error {
	var problems cleanupErrors

	host := t
	if t.Kind == awg.TargetContainer {
		problems.report(tidySourceNetworks(ctx, t, nil), "remove Docker source networks")

		host = &awg.Target{Kind: awg.TargetHost, PID: 1}
	}

	raw, err := host.Net(ctx, "", "ip", "-4", "-o", "address", tokenShow, "label", "*"+sourceAddrLabel)
	problems.report(err, "inspect host source addresses")

	for row := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(row)
		if len(f) > 4 && config.ValidInterface(f[1]) {
			if _, e := netip.ParsePrefix(f[3]); e == nil {
				_, err := host.Net(ctx, "", "ip", "-4", "address", "del", f[3], "dev", f[1])
				problems.report(err, "remove host source address "+f[3], "RTNETLINK answers: Cannot assign requested address",
					"Cannot find device", "RTNETLINK answers: No such device")
			}
		}
	}

	return errors.Join(problems...)
}
