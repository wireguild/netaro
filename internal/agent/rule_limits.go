package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

type monthlyUsage struct {
	Month string
	Used  map[string]int64
}

func (w *router) readRuleUsage(table, month string) (map[string]int64, error) {
	var saved monthlyUsage

	raw, found, err := w.n.HostState("routing-month")
	if err != nil {
		return nil, err
	}

	if found {
		if err = json.Unmarshal(raw, &saved); err != nil {
			return nil, err
		}
	}

	if saved.Month != month || saved.Used == nil {
		saved = monthlyUsage{month, map[string]int64{}}
	}

	text, err := w.local("", "nft", "-j", "list", "quotas")
	if err != nil {
		return nil, err
	}

	var data struct {
		Nftables []struct {
			Quota *struct {
				Family, Table, Name string
				Used                int64
			}
		}
	}
	if err = json.Unmarshal([]byte(text), &data); err != nil {
		return nil, err
	}

	for _, item := range data.Nftables {
		q := item.Quota
		if q != nil && q.Family == "inet" && q.Table == table && strings.HasPrefix(q.Name, "qr") && strings.HasSuffix(q.Name, month) {
			saved.Used[q.Name] = max(saved.Used[q.Name], q.Used)
		}
	}

	body, err := json.Marshal(saved)
	if err != nil {
		return nil, err
	}

	if string(body) != string(raw) {
		err = w.n.SaveHostState("routing-month", body)
	}

	return saved.Used, err
}

// Share each named bucket across all profiles, destinations and IP families.
// Seed only at install time so changing usage never invalidates the rules hash.
func (w *router) ruleLimits(b *strings.Builder, index map[string]domain.Resource, table string, now time.Time, timers []string) ([]string, error) {
	month := now.UTC().Format("200601")

	var used map[string]int64

	var usage map[string]int64

	for _, id := range sortedIDs(index) {
		p := index[id]
		if len(p.RuleSets) == 0 {
			continue
		}

		p.RuleSets = maps.Clone(p.RuleSets)
		for _, key := range slices.Sorted(maps.Keys(p.RuleSets)) {
			s := p.RuleSets[key]
			if s.Disabled {
				continue
			}

			meter := domain.RuleMeter(id, key)
			if s.Upload > 0 {
				fmt.Fprintf(b, "limit up%s { rate over %d bytes/second; }\n", meter, s.Upload)
			}

			if s.Download > 0 {
				fmt.Fprintf(b, "limit down%s { rate over %d bytes/second; }\n", meter, s.Download)
			}

			if s.MonthlyBytes == 0 {
				continue
			}

			if used == nil {
				var err error

				used, err = w.readRuleUsage(table, month)
				if err != nil {
					return nil, err
				}

				usage = map[string]int64{}
			}

			s.Month = month
			p.RuleSets[key] = s
			name := "q" + meter + month
			token := "__used_" + name + "__"

			limit := s.MonthlyBytes
			if !s.Block {
				limit = 1 << 62
			}

			fmt.Fprintf(b, "quota %s { over %d bytes used %s bytes; }\n", name, limit, token)
			timers = append(timers, token, strconv.FormatInt(min(used[name], limit), 10))
			usage[id+key] = used[name]
		}

		index[id] = p
	}

	// Removing the last active quota will replace the live table too.
	// Save its final reading before it disappears, even on a temporary disable.
	if used == nil && len(w.ruleUsage) > 0 {
		if _, err := w.readRuleUsage(table, month); err != nil {
			return nil, err
		}
	}

	w.ruleUsage = usage

	return timers, nil
}
