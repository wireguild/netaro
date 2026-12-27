package agent

import (
	"sort"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Read only counters emitted by WritePolicy. Counters start again when nft
// replaces the table. These observations must never be used for quota billing.
func (w *router) ruleTraffic(index map[uuid.UUID]domain.Resource) []domain.RuleTraffic {
	if w.rulesHash == "" {
		return nil
	}

	if w.trafficHash == w.rulesHash && time.Since(w.trafficAt) < 10*time.Second {
		return w.traffic
	}

	// Do not dump large static address sets repeatedly when the previous
	// observation was empty and forwarding counters have not moved. Keep a
	// bounded refresh for dropped packets outside the accounting hook.
	if w.trafficHash == w.rulesHash && len(w.accountingDigest) > 0 && w.trafficDigest == string(w.accountingDigest) && len(w.sources.proxies) == 0 && len(w.destinations) == 0 && time.Since(w.trafficAt) < time.Minute {
		return w.traffic
	}

	w.trafficDigest = ""
	w.trafficHash, w.trafficAt, w.traffic = w.rulesHash, time.Now(), nil

	w.destinations = nil

	raw, err := w.trafficDump(index)
	if err == nil {
		w.trafficDigest = string(w.accountingDigest)
		w.traffic = parseRuleTraffic(raw, index)
		w.destinations = parseDestinations(raw, index)
	}

	return w.traffic
}

func parseRuleTraffic(raw string, index map[uuid.UUID]domain.Resource) []domain.RuleTraffic {
	type key struct {
		profile uuid.UUID
		rule    int
	}

	totals := map[key]*domain.RuleTraffic{}

	for line := range strings.SplitSeq(raw, "\n") {
		before, tail, ok := strings.Cut(line, `comment "netaro:`)
		if !ok {
			continue
		}

		label, _, ok := strings.Cut(tail, `"`)

		parts := strings.Split(label, ":")
		if !ok || len(parts) != 3 || (parts[2] != "true" && parts[2] != "false") {
			continue
		}

		p := index[domain.LookupID(parts[0])]

		num, err := strconv.Atoi(parts[1])
		if p.Kind != domain.KindProfile || err != nil || num < 0 || num > len(index[p.Policy].Rules) {
			continue
		}

		_, suffix, ok := strings.Cut(before, " bytes ")
		value, _, _ := strings.Cut(suffix, " ")

		count, err := strconv.ParseUint(value, 10, 64)
		if !ok || err != nil {
			continue
		}

		k := key{p.ID, num}
		if totals[k] == nil {
			totals[k] = &domain.RuleTraffic{Profile: p.ID, Rule: num}
		}

		// Several counters can contribute to one direction of a rule.
		direction := &totals[k].Up
		if parts[2] == "true" {
			direction = &totals[k].Down
		}

		*direction = addTraffic(*direction, count)
	}

	rows := make([]domain.RuleTraffic, 0, len(totals))
	for _, r := range totals {
		rows = append(rows, *r)
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if order := compareTraffic(a.Up, a.Down, b.Up, b.Down); order != 0 {
			return order > 0
		}

		if a.Profile != b.Profile {
			return a.Profile.Compare(b.Profile) < 0
		}

		return a.Rule < b.Rule
	})

	return rows[:min(1024, len(rows))]
}

// Large policy sets contain no traffic counters. Ask nft for the chains
// without members and read just the bounded per-profile destination sets.
func (w *router) trafficDump(index map[uuid.UUID]domain.Resource) (string, error) {
	table := iface(w.n.Link.ID)

	size := 0
	for _, value := range w.installedTargets {
		size += len(value)
	}

	if len(w.installedLive) != 0 || size >= 65536 {
		if raw, ok := w.selectiveTraffic(table, index); ok {
			return raw, nil
		}
	}

	return w.local("", "nft", "-nn", "list", "table", "inet", table)
}

func (w *router) selectiveTraffic(table string, index map[uuid.UUID]domain.Resource) (string, bool) {
	raw, err := w.local("", "nft", "-nn", "-t", "list", "table", "inet", table)
	if err != nil {
		return "", false
	}
	// Some nft versions cache only the last set in a multi-list batch.
	// Bound the number of subprocesses on gateways with many profiles.
	names := make(map[string]bool)

	for id, p := range index {
		if p.Kind == domain.KindProfile {
			for _, prefix := range []string{"dstup4", "dstdown4", "dstup6", "dstdown6"} {
				names[prefix+iface(id)] = true
			}
		}
	}

	var found []string

	for line := range strings.SplitSeq(raw, "\n") {
		decl, ok := strings.CutPrefix(strings.TrimSpace(line), "set ")
		if !ok {
			continue
		}

		name, _, _ := strings.Cut(decl, " ")
		if names[name] {
			found = append(found, name)
		}
	}

	if len(found) == 0 || len(found) > 16 {
		return "", false
	}

	var result strings.Builder
	result.WriteString(raw)

	for _, name := range found {
		data, e := w.local("", "nft", "-nn", "list", "set", "inet", table, name)
		if e != nil || !strings.Contains(data, "set "+name+" {") {
			return "", false
		}

		result.WriteByte('\n')
		result.WriteString(data)
	}

	return result.String(), true
}
