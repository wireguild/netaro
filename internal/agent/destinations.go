package agent

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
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
	destinationSets     = regexp.MustCompile(`(?s)\bset dst(up|down)([46])(nt[0-9a-f]{12})\s*\{[^{}]*elements\s*=\s*\{`)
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
		addr    netip.Addr
	}

	type counters struct{ up, down uint64 }

	totals := map[key]counters{}

	// Match only the header. Walking the entire elements list through the
	// regexp engine is expensive for full sets. A closing brace is also
	// a non-word character for the next header.
	for {
		set := destinationSets.FindStringSubmatchIndex(raw)
		if set == nil {
			break
		}

		up, ipv4 := raw[set[2]:set[3]] == "up", raw[set[4]] == '4'
		id := profiles[raw[set[6]:set[7]]]

		var elements string

		elements, raw, _ = strings.Cut(raw[set[1]:], "}")

		if id == uuid.Nil() {
			continue
		}

		if len(totals) == 0 {
			// A destination set holds at most 256 entries. The opposite
			// direction often reports the same addresses.
			if count := strings.Count(elements, ",") + 1; count > 8 {
				totals = make(map[key]counters, min(256, count))
			}
		}

		for entry := range strings.SplitSeq(elements, ",") {
			m := destinationElements.FindStringSubmatch(entry)
			if m == nil {
				continue
			}

			ip, err := netip.ParseAddr(m[1])
			if err != nil || ip.Is4() != ipv4 {
				continue
			}

			n, err := strconv.ParseUint(m[2], 10, 64)
			if err != nil || n == 0 {
				continue
			}

			k := key{id, ip}
			v := totals[k]

			if up {
				v.up = n
			} else {
				v.down = n
			}

			totals[k] = v
		}
	}

	rows := make([]domain.DestinationTraffic, 0, len(totals))
	for k, v := range totals {
		rows = append(rows, domain.DestinationTraffic{Profile: k.profile, Address: k.addr.String(), Up: v.up, Down: v.down})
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

	// The router keeps this sample until its next refresh.
	if len(rows) > 1024 {
		return slices.Clone(rows[:1024])
	}

	return rows
}
