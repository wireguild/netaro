package router

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

const (
	stagedSourceMarkBase     = routemark.StagedProbeBase
	stagedSourcePriorityBase = 20500
	stagedSourceTable        = "awgr_stage_probe"
)

func (e *Engine) verifySelectedSources(ctx context.Context, t *awg.Target, plan *Plan, config Settings) error {
	required := map[string]bool{}
	add := func(out string) {
		if source := policy.SourceIP(out); source.IsValid() {
			if _, configured := plan.Sources[source.String()]; configured {
				required[source.String()] = true
			}
		}
	}
	add(plan.MainSource)
	add(plan.MainSource6)
	add(config.Routing.Default)

	for _, rule := range config.Routing.Rules {
		if !rule.Disabled {
			add(rule.Outbound)
			add(rule.BalanceFallback)
			add(rule.QuotaAction)
		}
	}

	for _, client := range config.Clients {
		add(client.Outbound)

		if client.RulesMode == policy.RulesCustom {
			for _, rule := range client.Rules {
				if !rule.Disabled {
					add(rule.Outbound)
					add(rule.BalanceFallback)
					add(rule.QuotaAction)
				}
			}
		}
	}

	for _, exit := range data.Rows(config.Upstreams) {
		if exit["enabled"] != false {
			add(data.String(exit["bind"]))
			add(data.String(exit["fallback"]))
			add(data.String(exit["quota_action"]))
		}
	}

	for _, ip := range slices.Sorted(maps.Keys(required)) {
		route := plan.Sources[ip]
		if route.Up {
			continue
		}

		if !route.prepared {
			return fmt.Errorf("verify outgoing address %s before activation: route is unavailable", ip)
		}

		observation, err := probeStagedSource(ctx, t, route)
		if err != nil {
			return fmt.Errorf("verify outgoing address %s before activation: %w", ip, err)
		}

		route.Up, route.State, route.Seen, route.Country = true, SourceOK, observation.Marked, observation.Country
		plan.Sources[ip] = route
	}

	return nil
}

func (e *Engine) commitSourceChecks(ctx context.Context, routes map[string]SourceRoute) {
	for ip, route := range routes {
		previous := e.last.Sources[ip]
		if !route.Up || !route.prepared || previous.Up && previous.Number == route.Number {
			continue
		}

		e.sourceTracker.Confirm(ip, route.healthPath(), route.Seen, route.Country)
		e.sourceStatus(ctx, route)
	}
}

func probeStagedSource(ctx context.Context, target *awg.Target, route SourceRoute) (sourceprobe.Observation, error) {
	var observation sourceprobe.Observation

	err := withStagedSourcePath(ctx, target, route, "tcp dport 443", func(int) error {
		observation = sourceprobe.Check(ctx, target.NetNS(), route.IP, route.Number, true)
		return observation.Err
	})
	if err != nil {
		return observation, err
	}

	if !sourceprobe.Usable(observation.Marked) || observation.Bound != observation.Marked {
		return observation, fmt.Errorf("external address %s does not match the requested address", observation.Marked)
	}

	return observation, nil
}

// Probes and new tunnel handshakes share a temporary mark. The active source
// marks continue serving the previous revision while this path exists.
func withStagedSourcePath(ctx context.Context, target *awg.Target, route SourceRoute, traffic string, check func(int) error) error {
	number := stagedSourceMarkBase + route.Number
	mark := fmt.Sprintf("0x%x", number)
	priority := strconv.Itoa(stagedSourcePriorityBase + route.Number)
	table := strconv.Itoa(sourceTableBase + route.Number)
	family := sourceFamily(route.IP)

	nftFamily := "ip"
	if family == "-6" {
		nftFamily = tokenIP6
	}

	added, err := ensurePolicyRuleFor(ctx, target, family, priority, mark, table)
	if err != nil {
		return err
	}

	defer func() {
		job, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()

		_, _ = target.Net(job, "", tokenNft, "delete", tokenTable, nftFamily, stagedSourceTable)
		if added {
			_, _ = target.Net(job, "", policyRuleArgsFor(family, "del", priority, mark, table, policyRuleMask(mark))...)
		}
	}()

	src := data.Or(route.LocalIP, route.IP)

	rules := fmt.Sprintf(`table %[6]s %[1]s
delete table %[6]s %[1]s
table %[6]s %[1]s {
 chain output {
  type filter hook output priority -5; policy accept;
  meta mark %[2]s oifname %[3]q %[5]s return
  meta mark %[2]s drop
 }
 chain source_nat {
  type nat hook postrouting priority srcnat - 2; policy accept;
  meta mark %[2]s oifname %[3]q snat to %[4]s
 }
 chain check {
  type filter hook postrouting priority srcnat + 1; policy accept;
  meta mark %[2]s %[6]s saddr %[4]s return
  meta mark %[2]s drop
 }
}
`, stagedSourceTable, mark, route.Interface, src, traffic, nftFamily)
	if _, err := target.Net(ctx, rules, tokenNft, "-f", "-"); err != nil {
		return err
	}

	return check(number)
}
