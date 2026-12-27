package agent

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func writeDestinationSets(b *strings.Builder, index map[uuid.UUID]domain.Resource) {
	for _, id := range sortedIDs(index) {
		p := index[id]
		if p.Kind != domain.KindProfile {
			continue
		}

		for _, dir := range []string{"up", "down"} {
			for _, family := range []string{"4", "6"} {
				if family == "6" && p.Address6 == "" && !index[p.Instance].IsProxy() {
					continue
				}

				fmt.Fprintf(b, "set dst%s%s%s { type ipv%s_addr; flags dynamic,timeout; timeout 2m; size 256; }\n", dir, family, iface(id), family)
			}
		}
	}
}

// Keep updates in separate, nonterminal rules. Exhausting a set must never
// skip the actual access verdict or consume a rate limit twice.
func countDestination(b *strings.Builder, match string, id uuid.UUID, proxy, ipv6, reply bool) {
	dir, field := "up", "daddr"
	if reply {
		dir, field = "down", "saddr"
	}

	if proxy || !ipv6 {
		fmt.Fprintf(b, "%s update @dst%s4%s { ip %s counter }\n", match, dir, iface(id), field)
	}

	if proxy || ipv6 {
		fmt.Fprintf(b, "%s update @dst%s6%s { ip6 %s counter }\n", match, dir, iface(id), field)
	}
}

var (
	destinationSets     = regexp.MustCompile(`(?s)\bset dst(up|down)([46])(nt[0-9a-f]{12})\s*\{[^{}]*elements\s*=\s*\{([^}]*)`)
	destinationElements = regexp.MustCompile(`^\s*([0-9a-fA-F.:]+)\s+[^,]*?counter packets [0-9]+ bytes ([0-9]+)\b`)
)

func parseDestinations(raw string, index map[uuid.UUID]domain.Resource) []domain.DestinationTraffic {
	profiles := map[string]uuid.UUID{}

	for id, p := range index {
		if p.Kind == domain.KindProfile {
			profiles[iface(id)] = id
		}
	}

	type key struct {
		profile uuid.UUID
		addr    string
	}

	totals := map[key]domain.DestinationTraffic{}

	for _, set := range destinationSets.FindAllStringSubmatch(raw, -1) {
		id := profiles[set[3]]
		if id == uuid.Nil() {
			continue
		}

		for entry := range strings.SplitSeq(set[4], ",") {
			m := destinationElements.FindStringSubmatch(entry)
			if m == nil {
				continue
			}

			ip, err := netip.ParseAddr(m[1])
			if err != nil || ip.Is4() != (set[2] == "4") {
				continue
			}

			n, err := strconv.ParseUint(m[2], 10, 64)
			if err != nil || n == 0 {
				continue
			}

			k := key{id, ip.String()}
			v := totals[k]

			v.Profile, v.Address = id, k.addr
			if set[1] == "up" {
				v.Up = n
			} else {
				v.Down = n
			}

			totals[k] = v
		}
	}

	rows := make([]domain.DestinationTraffic, 0, len(totals))
	for _, row := range totals {
		rows = append(rows, row)
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if order := compareTraffic(a.Up, a.Down, b.Up, b.Down); order != 0 {
			return order > 0
		}

		if a.Profile != b.Profile {
			return a.Profile.Compare(b.Profile) < 0
		}

		return a.Address < b.Address
	})

	return rows[:min(1024, len(rows))]
}
