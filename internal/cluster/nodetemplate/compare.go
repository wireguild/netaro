// Package nodetemplate compares stored gateway configurations.
package nodetemplate

import (
	"reflect"
	"slices"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
)

// Compare summarizes the routing changes between two node configuration snapshots.
func Compare(from, to data.Object) data.Object {
	fromRouting, toRouting := data.Map(from["routing"]), data.Map(to["routing"])
	fromLists, toLists := data.Rows(from["lists"]), data.Rows(to["lists"])
	added, changed, removed := templateListChanges(fromLists, toLists)

	return data.Object{
		"sourceLists": len(fromLists), "targetLists": len(toLists),
		"sourceRules": len(data.Rows(fromRouting["rules"])), "targetRules": len(data.Rows(toRouting["rules"])),
		"missingExits": missingTemplateExits(fromRouting, to),
		"listsAdded":   added, "listsChanged": changed, "listsRemoved": removed,
		"policyChanged": !reflect.DeepEqual(fromRouting, toRouting),
	}
}

// Compare the saved definitions only. Download metadata is local to each gateway.
func templateListChanges(from, to []data.Object) (added, changed, removed int) {
	type definition struct{ name, kind, source string }

	read := func(row data.Object) definition {
		return definition{data.String(row["name"]), data.String(row["kind"]), data.String(row["source"])}
	}

	current := make(map[string]definition, len(to))
	for _, row := range to {
		current[data.String(row["id"])] = read(row)
	}

	for _, row := range from {
		id := data.String(row["id"])
		if old, ok := current[id]; !ok {
			added++
		} else if read(row) != old {
			changed++
		}

		delete(current, id)
	}

	return added, changed, len(current)
}

func missingTemplateExits(fromRouting, to data.Object) []string {
	seen := make(map[string]bool)
	for _, exit := range data.Rows(to["upstreams"]) {
		seen[data.String(exit["id"])] = true
	}

	targetSources := data.Strings(data.Map(to["settings"])["out_hosts"])
	missing := make([]string, 0)
	check := func(out string) {
		if out == "" || out == policy.OutboundDirect || out == policy.OutboundBlock ||
			out == policy.OutboundInherit || out == policy.SystemSource || seen[out] {
			return
		}

		seen[out] = true

		if len(targetSources) > 0 {
			if ip := policy.SourceIP(out); ip.IsValid() && slices.Contains(targetSources, ip.String()) {
				return
			}
		}

		missing = append(missing, out)
	}
	check(data.String(fromRouting["default"]))

	for _, rule := range policy.ReadRules(fromRouting["rules"]) {
		if rule.Disabled {
			continue
		}

		check(rule.Outbound)
		check(rule.BalanceFallback)

		if rule.QuotaAction != policy.QuotaNotify {
			check(rule.QuotaAction)
		}

		for _, exit := range rule.Balance {
			check(exit)
		}
	}

	slices.Sort(missing)

	return missing
}
