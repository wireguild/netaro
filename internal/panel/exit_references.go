package panel

import (
	"net/http"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
)

func isUsed(st data.Object, out string) bool {
	seen := false

	replaceFields(st, out, out, func() { seen = true })

	return seen || len(exitReferences(st, data.Rows(st[keyUpstreams]))[out]) != 0
}

func exitReferences(st data.Object, exits []data.Object) map[string][]string {
	if len(exits) == 0 {
		return nil
	}

	refs := make(map[string][]string, len(exits))
	for _, exit := range exits {
		refs[data.String(exit["id"])] = []string{}
	}

	add := func(out, label string) {
		if values, ok := refs[out]; ok {
			refs[out] = append(values, label)
		}
	}

	for _, row := range data.Rows(st[keyLists]) {
		if row[keyKind] == routelist.KindSubscription {
			sub, _ := routelist.ParseSubscription(data.String(row[keySource]))
			add(sub.Via, data.String(row[keyName]))
		}
	}

	if routing := data.Map(st[keyRouting]); routing != nil {
		add(data.String(routing[keyDefault]), "Default")

		for _, r := range data.Rows(routing[keyRules]) {
			label := data.Or(data.String(r["comment"]), data.String(r["id"]))
			add(data.String(r[keyOutbound]), label)
			add(data.String(r["balance_fb"]), label)
			add(data.String(r[keyQuotaAction]), label)

			for _, id := range data.Strings(r["balance"]) {
				add(id, label)
			}
		}

		for _, id := range data.Strings(data.Map(routing["balance"])["skip"]) {
			add(id, "Balance")
		}
	}

	for pk, v := range data.Map(st[keyClients]) {
		client := data.Map(v)
		label := ""
		addClient := func(out string) {
			if values, ok := refs[out]; ok {
				if label == "" {
					label = pkLabel(pk)
				}

				refs[out] = append(values, label)
			}
		}
		addClient(data.String(client[keyOutbound]))

		for _, r := range data.Rows(client[keyRules]) {
			addClient(data.String(r[keyOutbound]))
			addClient(data.String(r["balance_fb"]))
			addClient(data.String(r[keyQuotaAction]))

			for _, id := range data.Strings(r["balance"]) {
				addClient(id)
			}
		}
	}

	settings := data.Map(st[keySettings])
	add(data.String(data.Map(settings["telegram"])[keyVia]), "Telegram")

	for _, u := range exits {
		label := data.String(u[keyName])
		add(data.String(u[keyFallback]), label)
		add(data.String(u[keyQuotaAction]), label)
	}

	for out, values := range refs {
		slices.Sort(values)
		refs[out] = slices.Compact(values)
	}

	return refs
}

func exitReplacementCreatesCycle(exits []data.Object, removed, replacement string) bool {
	byID := make(map[string]data.Object, len(exits))
	for _, exit := range exits {
		byID[data.String(exit["id"])] = exit
	}

	if byID[replacement] == nil {
		return false
	}

	for id, exit := range byID {
		if id == removed || exit[keyFallback] != removed && exit[keyQuotaAction] != removed {
			continue
		}

		seen := map[string]bool{removed: true}

		pending := []string{replacement}
		for len(pending) != 0 {
			next := pending[len(pending)-1]
			pending = pending[:len(pending)-1]

			if next == id {
				return true
			}

			if !seen[next] && byID[next] != nil {
				seen[next] = true
				pending = append(pending, data.String(byID[next][keyFallback]), data.String(byID[next][keyQuotaAction]))
			}
		}
	}

	return false
}

func replaceOutbound(st data.Object, out, replacement string) {
	replaceFields(st, out, replacement, func() {})
}

func removeRuleBalanceMember(st data.Object, id string) {
	prune := func(rules any) {
		for _, row := range data.Rows(rules) {
			members := data.Strings(row["balance"])
			if !slices.Contains(members, id) {
				continue
			}

			members = slices.DeleteFunc(members, func(member string) bool { return member == id })
			if len(members) == 0 {
				delete(row, "balance")
				delete(row, "balance_fb")
			} else {
				row["balance"] = members
			}
		}
	}
	routing := data.Map(st[keyRouting])
	prune(routing[keyRules])

	balance := data.Map(routing["balance"])
	if skip := data.Strings(balance["skip"]); slices.Contains(skip, id) {
		balance["skip"] = slices.DeleteFunc(skip, func(member string) bool { return member == id })
	}

	for _, value := range data.Map(st[keyClients]) {
		prune(data.Map(value)[keyRules])
	}
}

func replaceFields(st data.Object, old, next string, mark func()) {
	var visit func(any)

	visit = func(value any) {
		switch v := value.(type) {
		case data.Object:
			for k, child := range v {
				if s, ok := child.(string); ok && s == old && (k == keyDefault || k == keyOutbound || k == keyFallback || k == keyQuotaAction || k == "balance_fb" || k == keyVia) {
					v[k] = next

					mark()
				} else {
					visit(child)
				}
			}
		case []any:
			for _, item := range v {
				visit(item)
			}
		}
	}

	for _, row := range data.Rows(st[keyLists]) {
		if row[keyKind] != routelist.KindSubscription {
			continue
		}

		lines := strings.Split(data.String(row[keySource]), "\n")
		for i, line := range lines {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == keyVia && f[1] == old {
				mark()

				if old != next {
					lines[i] = "via " + next
					row[keySource] = strings.Join(lines, "\n")
					row["pending_source"] = true
				}
			}
		}
	}

	visit(st[keyRouting])
	visit(st[keyClients])
	visit(st[keyUpstreams])
	visit(st[keySettings])
}

func deleteExit(st data.Object, items []any, body data.Object, id, replacementRevision string) error {
	if replacementRevision != "" && replacementRevision != exitReplacementTag(st, id) {
		return problem(http.StatusConflict, "err.revision_conflict")
	}

	replace := policy.CanonicalOutbound(data.String(body["replace"]))
	if (replacementRevision != "" || isUsed(st, id)) && !outboundOK(st, replace) {
		return invalid("err.exit_in_use", "replace")
	}

	if replace == id || exitReplacementCreatesCycle(data.Rows(items), id, replace) {
		return invalid("err.bad_outbound", "replace")
	}

	if replace != policy.OutboundDirect && data.Find(items, replace) == nil {
		for _, row := range data.Rows(st[keyLists]) {
			if row[keyKind] == routelist.KindSubscription {
				if sub, _ := routelist.ParseSubscription(data.String(row[keySource])); sub.Via == id {
					return invalid("err.exit_in_use", "replace")
				}
			}
		}
	}

	replaceOutbound(st, id, data.Or(replace, policy.OutboundBlock))
	removeRuleBalanceMember(st, id)
	st[keyUpstreams] = slices.DeleteFunc(items, func(raw any) bool { return data.String(data.Map(raw)["id"]) == id })

	return nil
}
