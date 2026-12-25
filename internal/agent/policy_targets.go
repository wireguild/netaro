package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Share large destination lists and frequently reused policies. Names follow
// deterministic rendering order, never user input. Match expressions, actions,
// limits and individual counters remain in the per-profile rules.
type policyTargets struct {
	live         map[uuid.UUID]*liveDNS
	writers      map[uuid.UUID]domain.PolicyWriter
	table        string
	users        map[uuid.UUID]int
	names        map[string]string
	declarations strings.Builder
	updates      setUpdates
	dnsSlots     [2][]int
}

func newPolicyTargets(table string, index map[uuid.UUID]domain.Resource) *policyTargets {
	t := &policyTargets{table: table, users: make(map[uuid.UUID]int), names: make(map[string]string)}

	for id := range index {
		p := index[id]
		if p.Enabled(index) && index[p.Instance].IsTunnel() {
			t.users[p.Policy]++
		}
	}

	// Reserve a stable set layout before the first DNS reply. Removing
	// the NFQUEUE base chain while its packet awaits a verdict loses that reply.
	slots := 0

	for policy := range t.users {
		slots += dnsSlots(index[policy])
	}

	for range slots {
		for family, typ := range []string{"ipv4_addr", "ipv6_addr"} {
			i := len(t.updates.values)
			fmt.Fprintf(&t.declarations, "set policy_addr_%d { type %s;  }\n", i, typ)
			t.dnsSlots[family] = append(t.dnsSlots[family], i)
			t.updates.values = append(t.updates.values, "")
		}
	}

	t.updates.table = table

	return t
}

func dnsSlots(p domain.Resource) int {
	slots := 0

	mixed := p.HasPatterns()

	host := func(name string) bool { _, ok := p.Domains[name]; return mixed && ok }
	for _, set := range p.RuleSets {
		if learnsDNS(set) || (!set.Disabled && slices.ContainsFunc(set.Targets, host)) {
			slots++
		}
	}

	for _, r := range p.Rules {
		if domain.IsPattern(r.Destination) || host(r.Destination) {
			slots++
		}
	}

	return slots
}

func learnsDNS(set domain.RuleSet) bool {
	if set.Disabled {
		return false
	}

	if len(set.Parts) == 0 && len(set.Lists) > 0 {
		return true
	}

	for _, part := range set.Parts {
		if part.Names {
			return true
		}
	}

	return slices.ContainsFunc(set.Targets, domain.IsPattern)
}

// Allocate by policy and rule, never by the current contents of a DNS
// answer. Two temporarily identical lists can diverge independently.
func (t *policyTargets) bindWriters(writers map[uuid.UUID]domain.PolicyWriter) {
	t.writers = writers
	if len(t.dnsSlots[0]) == 0 {
		return
	}

	for _, id := range slices.SortedFunc(maps.Keys(t.users), uuid.UUID.Compare) {
		w := writers[id]
		sets := map[int][2]string{}
		slots := map[string]int{}

		for j, r := range w.Rules {
			if len(t.dnsSlots[0]) == 0 {
				break
			}

			var group *dnsSet
			if l := t.live[id]; l != nil {
				group = l.groups[j]
			}

			if group == nil && !domain.IsPattern(r.Destination) && !learnsDNS(w.RuleSets[r.Destination]) {
				continue
			}

			var names [2]string
			for f := range names {
				n := t.dnsSlots[f][0]
				t.dnsSlots[f] = t.dnsSlots[f][1:]
				names[f] = fmt.Sprintf("@policy_addr_%d", n)
				slots[names[f]] = n

				if group != nil {
					if t.updates.live == nil {
						t.updates.live = map[int]*dnsSet{}
					}

					t.updates.live[n] = group
				}
			}

			sets[j+1] = names
		}

		if len(sets) > 0 {
			writers[id] = w.BindDNS(sets, func(name, value string) {
				if t.updates.live[slots[name]] != nil {
					return
				}

				dst := &t.updates.values[slots[name]]
				if *dst != "" {
					*dst += ", "
				}

				*dst += value
			})
		}
	}
}

func (t *policyTargets) binder(policy uuid.UUID) domain.DestinationBinder {
	if t == nil {
		return nil
	}

	if t.users[policy] < 64 && t.live[policy] == nil {
		return func(family, destination string) string {
			if len(destination) < 4096 && (len(t.writers[policy].RuleSets) == 0 || strings.Contains(destination, "/")) {
				return destination
			}

			return t.bind(family, destination)
		}
	}

	return t.bind
}

func (t *policyTargets) bind(family, destination string) string {
	if name, ok := t.names[destination]; ok {
		return name
	}
	// Bound the extra kernel objects even on very large routing lists.
	if t.dnsSlots[0] != nil && !strings.Contains(destination, "/") {
		f := 0
		if family == domain.NftIPv6 {
			f = 1
		}

		if len(t.dnsSlots[f]) == 0 {
			return destination
		}

		i := t.dnsSlots[f][0]
		t.dnsSlots[f] = t.dnsSlots[f][1:]
		t.updates.values[i] = strings.TrimSuffix(strings.TrimPrefix(destination, "{ "), " }")
		name := fmt.Sprintf("@policy_addr_%d", i)
		t.names[destination] = name

		return name
	}

	if len(t.names) >= 256 {
		return destination
	}

	name := fmt.Sprintf("policy_addr_%d", len(t.updates.values))

	typ := "ipv4_addr"
	if family == domain.NftIPv6 {
		typ = "ipv6_addr"
	}

	elements := destination
	flags := ""

	if after, ok := strings.CutPrefix(destination, "{ "); ok {
		elements = strings.TrimSuffix(after, " }")
		if strings.Contains(elements, "/") {
			flags = "flags interval;"
		}
	} else if strings.Contains(destination, "/") {
		flags = "flags interval;"
	}

	// Single-host prefixes can share the same netlink transaction as DNS changes.
	if flags != "" && len(t.live) > 0 {
		if p, err := netip.ParsePrefix(elements); err == nil && p.Bits() == p.Addr().BitLen() {
			elements = p.Addr().String()
			flags = ""
		}
	}

	fmt.Fprintf(&t.declarations, "set %s { type %s; %s }\n", name, typ, flags)
	t.updates.table = t.table
	t.updates.values = append(t.updates.values, elements)
	t.names[destination] = "@" + name

	return "@" + name
}

type cachedWriter struct {
	matcher *dnsMatcher
	version uint64
	key     string
	writer  domain.PolicyWriter
}

// Hash mixed policies because static resolver answers change independently
// of learned membership. RuleSet.Month is runtime-only, so always use the
// current configuration for rendering limits and verdicts.
func (w *router) prepareWriters(index map[uuid.UUID]domain.Resource) map[uuid.UUID]domain.PolicyWriter {
	next := map[uuid.UUID]cachedWriter{}
	writers := map[uuid.UUID]domain.PolicyWriter{}

	for _, v := range index {
		if v.Kind != domain.KindProfile {
			continue
		}

		id := v.Policy
		if _, ok := writers[id]; ok {
			continue
		}

		p := index[id].PolicyConfig
		if len(p.RuleSets) == 0 {
			writers[id] = domain.PolicyWriter{PolicyConfig: p}
			continue
		}

		// Pure learned policies are immutable within the matcher generation.
		// Refreshing a TTL does not change compiled destinations.
		if list, ok := w.dynamicLists[id]; ok && len(list.base) == 0 && !index[id].Disabled {
			cached := w.writers[id]
			if cached.matcher != list.matcher || cached.version != list.members.version {
				cached = cachedWriter{matcher: list.matcher, version: list.members.version, writer: p.PrepareWriter()}
			}

			cached.writer.PolicyConfig = p
			next[id] = cached
			writers[id] = cached.writer

			continue
		}

		raw, err := json.Marshal(p)
		if err != nil {
			writers[id] = p.PrepareWriter()
			continue
		}

		key := string(domain.Digest(raw))

		c := w.writers[id]
		if c.key != key {
			c = cachedWriter{key: key, writer: p.PrepareWriter()}
		}

		c.writer.PolicyConfig = p
		next[id] = c
		writers[id] = c.writer
	}

	w.writers = next

	return writers
}

func (t *policyTargets) writer(v domain.Resource) domain.PolicyWriter {
	if t != nil {
		if p, ok := t.writers[v.ID]; ok {
			return p
		}
	}

	return domain.PolicyWriter{PolicyConfig: v.PolicyConfig}
}

// Set numbers are stable while the table structure is unchanged.
type setUpdates struct {
	live   map[int]*dnsSet
	table  string
	values []string
}

func (u setUpdates) String() string { return u.delta(nil) }

func (u setUpdates) delta(previous []string) string {
	text, _ := u.plan(previous)
	return text
}

type elementChange struct {
	name string
	add  bool
	ips  []string
}

// Learned selectors are sorted. Walk the two lists together instead
// of hashing the entire set twice for each small batch of new answers.
func missingIPs(from, to []string, sorted bool) []string {
	var diff []string

	if sorted {
		for _, ip := range from {
			for len(to) > 0 && to[0] < ip {
				to = to[1:]
			}

			if ip != "" && (len(to) == 0 || to[0] != ip) {
				diff = append(diff, ip)
			}
		}

		return diff
	}

	keep := make(map[string]bool, len(to))
	for _, ip := range to {
		keep[ip] = true
	}

	for _, ip := range from {
		if ip != "" && !keep[ip] {
			diff = append(diff, ip)
		}
	}

	return diff
}

func (u setUpdates) plan(previous []string) (string, []elementChange) {
	var changeset []elementChange

	incremental := true

	var b strings.Builder

	for i, value := range u.values {
		if l := u.live[i]; l != nil {
			remove, add := l.changes(i%2 != 0, previous == nil)
			name := fmt.Sprintf("policy_addr_%d", i)

			for j, ips := range [][]string{remove, add} {
				if len(ips) == 0 {
					continue
				}

				action := "delete"
				if j == 1 {
					action = "add"
				}

				fmt.Fprintf(&b, "%s element inet %s %s { %s }\n", action, u.table, name, strings.Join(ips, ", "))
				changeset = append(changeset, elementChange{name, j == 1, ips})
			}

			continue
		}

		if i < len(previous) && previous[i] == value || i >= len(previous) && value == "" {
			continue
		}

		name := fmt.Sprintf("inet %s policy_addr_%d", u.table, i)
		if i < len(previous) && !strings.Contains(value, "/") && !strings.Contains(previous[i], "/") {
			before, after := strings.Split(previous[i], ", "), strings.Split(value, ", ")
			sorted := slices.IsSorted(before) && slices.IsSorted(after)
			changes := func(action string, from, to []string) {
				diff := missingIPs(from, to, sorted)
				if len(diff) > 0 {
					changeset = append(changeset, elementChange{fmt.Sprintf("policy_addr_%d", i), action == "add", diff})
					fmt.Fprintf(&b, "%s element %s { %s }\n", action, name, strings.Join(diff, ", "))
				}
			}
			changes("delete", before, after)
			changes("add", after, before)

			continue
		}

		incremental = false

		fmt.Fprintf(&b, "flush set %s\nadd element %s { %s }\n", name, name, value)
	}

	if !incremental {
		changeset = nil
	}

	return b.String(), changeset
}

func (u setUpdates) unchanged(previous []string) bool {
	for _, l := range u.live {
		if len(l.delta) > 0 {
			return false
		}
	}

	return slices.Equal(u.values, previous)
}
