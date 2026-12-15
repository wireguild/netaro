package router

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
)

const (
	netaroRouteProtocol    = "244"
	unreachableRouteMetric = "32767"
)

// A proxy socket can carry rule accounting labels before its first route
// lookup. Ignore those bits when selecting an exit or source route.
const accountedRoutingMask = ^uint32(slotMask | bucketMask)

func occupiedRoutingSlots(ctx context.Context, target *awg.Target, base, size int, staged bool, ownsRule func(int, data.Object) bool) (map[int]bool, error) {
	return occupiedRoutingSlotsFor(ctx, target, "-4", base, size, staged, ownsRule)
}

func occupiedRoutingSlotsFor(ctx context.Context, target *awg.Target, family string, base, size int, staged bool, ownsRule func(int, data.Object) bool) (map[int]bool, error) {
	occupied := map[int]bool{}

	for _, spec := range [][]string{{tokenRoute, tokenShow, tokenTable, "all"}, {tokenRule, tokenShow}} {
		rows, err := readIPRouting(ctx, target, family, spec...)
		if err != nil {
			return nil, fmt.Errorf("inspect IP%s %s entries: %w", family[1:], spec[0], err)
		}

		for _, row := range rows {
			table, _ := strconv.Atoi(data.String(row[tokenTable]))

			n := table - base
			if n < 1 || n > size {
				continue
			}

			owned := data.String(row["protocol"]) == netaroRouteProtocol
			if spec[0] == tokenRule {
				owned = ownsRule(n, row)
			}

			if staged || !owned {
				occupied[n] = true
			}
		}
	}

	return occupied, nil
}

func readIPRouting(ctx context.Context, target *awg.Target, family string, args ...string) ([]data.Object, error) {
	raw, err := target.Net(ctx, "", append([]string{"ip", "-N", "-j", family}, args...)...)
	if err != nil {
		return nil, err
	}

	var rows []data.Object

	err = json.Unmarshal([]byte(raw), &rows)

	return rows, err
}

func isRoutingRule(rule data.Object, priority, mark, table string) bool {
	mask := data.String(rule["fwmask"])

	fields := 5
	if mask != "" {
		fields++
	}

	return len(rule) == fields && (mask == "" || mask == policyRuleMask(mark)) &&
		rule["src"] == "all" && rule["protocol"] == netaroRouteProtocol &&
		strconv.Itoa(int(data.Number(rule["priority"]))) == priority && rule["fwmark"] == mark && rule[tokenTable] == table
}

func policyRuleMask(mark string) string {
	number, _ := strconv.ParseUint(mark, 0, 32)
	if number > markBase && number <= markBase+maxExitSlots ||
		number > sourceMarkBase && number <= sourceMarkBase+maxSources {
		return fmt.Sprintf("0x%x", accountedRoutingMask)
	}

	return ""
}

func ensurePolicyRuleFor(ctx context.Context, t *awg.Target, family, priority, mark, table string) (bool, error) {
	existing, err := readIPRouting(ctx, t, family, tokenRule, tokenShow, "priority", priority)
	if err != nil {
		return false, err
	}

	mask := policyRuleMask(mark)

	var present, exact bool

	for _, row := range existing {
		if !isRoutingRule(row, priority, mark, table) {
			return false, fmt.Errorf("IP rule priority %s is already occupied", priority)
		}

		if data.String(row["fwmask"]) == mask {
			present = true
		} else {
			exact = true
		}
	}

	if !present {
		if _, err := t.Net(ctx, "", policyRuleArgsFor(family, "add", priority, mark, table, mask)...); err != nil {
			return false, err
		}
	}

	if exact {
		// Install the replacement before deleting the fully matched rule.
		if _, err := t.Net(ctx, "", policyRuleArgsFor(family, "del", priority, mark, table, "0xffffffff")...); err != nil {
			return false, err
		}
	}

	return !present, nil
}

func policyRuleArgsFor(family, action, priority, mark, table, mask string) []string {
	if mask != "" {
		mark += "/" + mask
	}

	return []string{"ip", family, tokenRule, action, "priority", priority, "fwmark", mark, tokenTable, table, "protocol", netaroRouteProtocol}
}
