package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// Share large destination lists and frequently reused policies. Names follow
// deterministic rendering order, never user input. Match expressions, actions,
// limits and individual counters remain in the per-profile rules.
type policyTargets struct {
	writers               map[string]domain.PolicyWriter
	table                 string
	users                 map[string]int
	names                 map[string]string
	declarations, updates strings.Builder
}

func newPolicyTargets(table string, index map[string]domain.Resource) *policyTargets {
	t := &policyTargets{table: table, users: make(map[string]int), names: make(map[string]string)}

	for id := range index {
		p := index[id]
		if p.Enabled(index) && index[p.Instance].IsTunnel() {
			t.users[p.Policy]++
		}
	}

	return t
}

func (t *policyTargets) binder(policy string) domain.DestinationBinder {
	if t == nil {
		return nil
	}

	if t.users[policy] < 64 {
		return func(family, destination string) string {
			if len(destination) < 4096 {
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
	if len(t.names) >= 256 {
		return destination
	}

	name := fmt.Sprintf("policy_addr_%d", len(t.names))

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
	} else {
		flags = "flags interval;"
	}

	fmt.Fprintf(&t.declarations, "set %s { type %s; %s }\n", name, typ, flags)
	fmt.Fprintf(&t.updates, "flush set inet %s %s\nadd element inet %s %s { %s }\n", t.table, name, t.table, name, elements)
	t.names[destination] = "@" + name

	return "@" + name
}

type cachedWriter struct {
	key    string
	writer domain.PolicyWriter
}

// Hash the resolved policy, including dynamic addresses, rather than relying
// on a generation number. RuleSet.Month is runtime-only, so always use the
// current configuration for rendering limits and verdicts.
func (w *router) prepareWriters(index map[string]domain.Resource) map[string]domain.PolicyWriter {
	next := map[string]cachedWriter{}
	writers := map[string]domain.PolicyWriter{}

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
