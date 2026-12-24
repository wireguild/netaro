package agent

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

// Read only counters emitted by WritePolicy. Counters start again when nft
// replaces the table. These observations must never be used for quota billing.
func (w *router) ruleTraffic(index map[string]domain.Resource) []domain.RuleTraffic {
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

	raw, err := w.local("", "nft", "-nn", "list", "table", "inet", iface(w.n.Link.ID))
	if err == nil {
		w.trafficDigest = string(w.accountingDigest)
		w.traffic = parseRuleTraffic(raw, index)
		w.destinations = parseDestinations(raw, index)
	}

	return w.traffic
}

func parseRuleTraffic(raw string, index map[string]domain.Resource) []domain.RuleTraffic {
	type key struct {
		profile string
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

		p := index[parts[0]]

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

		if parts[2] == "true" {
			totals[k].Down += count
		} else {
			totals[k].Up += count
		}
	}

	rows := make([]domain.RuleTraffic, 0, len(totals))
	for _, r := range totals {
		rows = append(rows, *r)
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Up+a.Down != b.Up+b.Down {
			return a.Up+a.Down > b.Up+b.Down
		}

		if a.Profile != b.Profile {
			return a.Profile < b.Profile
		}

		return a.Rule < b.Rule
	})

	return rows[:min(1024, len(rows))]
}
