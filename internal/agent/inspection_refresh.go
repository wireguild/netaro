package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	nftChainObject = "chain"
	nftSetObject   = "set"
	nftTableObject = "table"
)

// Removing a base chain can invalidate packets awaiting NFQUEUE verdicts.
// Keep hooks across periodic repairs only while their kernel definitions
// (including handles and policies) still match our last full installation.
func (w *router) inspectionLayout(table string) (string, string) {
	// A terse table dump still includes every rule. Request only object
	// declarations and select this gateway from the inet namespace.
	const query = "list tables inet\nlist chains inet\nlist sets inet\n"

	raw, err := w.local(query, "nft", "-j", "-t", "-f", "-")
	if err == nil {
		if layout, reset := refreshLayout(table, raw, 3); layout != "" {
			return layout, reset
		}
	}

	raw, err = w.local("", "nft", "-j", "-t", "list", nftTableObject, "inet", table)
	if err != nil {
		return "", ""
	}

	return refreshLayout(table, raw, 1)
}

func refreshLayout(table, raw string, count int) (string, string) {
	var state hookState
	fmt.Fprintf(&state.reset, "flush table inet %s\n", table)

	decoder := json.NewDecoder(strings.NewReader(raw))

	for range count {
		var data struct{ Nftables []map[string]json.RawMessage }
		if decoder.Decode(&data) != nil {
			return "", ""
		}

		for _, item := range data.Nftables {
			for kind, obj := range item {
				if !state.add(table, kind, obj) {
					return "", ""
				}
			}
		}
	}

	if state.tables != 1 || state.chains == 0 || state.sets == 0 {
		return "", ""
	}

	return string(domain.Digest([]byte(state.layout.String()))), state.reset.String()
}

type hookState struct {
	tables, chains, sets int
	layout, reset        strings.Builder
}

func (s *hookState) add(table, kind string, obj json.RawMessage) bool {
	if kind != nftChainObject && kind != nftTableObject && kind != nftSetObject {
		return true
	}

	var header struct{ Name, Table, Family string }
	if json.Unmarshal(obj, &header) != nil {
		return false
	}

	if header.Family != "inet" {
		return true
	}

	if kind == nftTableObject {
		if header.Name != table {
			return true
		}

		s.tables++
	} else if header.Table != table {
		return true
	}

	s.layout.Write(obj)

	switch kind {
	case nftChainObject:
		s.chains++
	case nftSetObject:
		if header.Name == "" || strings.Trim(header.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return false
		}

		s.sets++
		fmt.Fprintf(&s.reset, "flush set inet %s %s\n", table, header.Name)
	}

	return true
}

// A profile change can alter the source lists, accounting commands and
// per-peer destination sets without changing any base hook. Compare only
// declarations emitted by the local rules compiler, never packet input.
func inspectionSchema(base string) string {
	var b strings.Builder

	for line := range strings.SplitSeq(base, "\n") {
		line = strings.TrimSpace(line)

		kind, _, _ := strings.Cut(line, " ")
		switch kind {
		case nftSetObject:
			if strings.HasPrefix(line, "set dst") {
				continue
			}
		case nftChainObject, "type", "limit", "quota", "counter", "map":
		default:
			continue
		}

		b.WriteString(line)
		b.WriteByte('\n')
	}

	return string(domain.Digest([]byte(b.String())))
}

// Named objects survive flush table. Remove obsolete destination sets,
// but retain the committed DNS sets and apply their delta atomically.
func resetProfileRules(reset, table, base string, live map[int]*dnsSet) string {
	keep := map[string]bool{}
	for n := range live {
		keep[fmt.Sprintf("policy_addr_%d", n)] = true
	}

	var b strings.Builder

	declared := map[string]bool{}

	for line := range strings.SplitSeq(base, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "set "); ok {
			name, _, _ := strings.Cut(rest, " ")
			declared[name] = true
		}
	}

	prefix := "flush set inet " + table + " "
	for line := range strings.SplitSeq(reset, "\n") {
		if name, ok := strings.CutPrefix(line, prefix); ok {
			if keep[name] {
				continue
			}

			if strings.HasPrefix(name, "dst") && !declared[name] {
				line = "delete set inet " + table + " " + name
			}
		}

		b.WriteString(line)
		b.WriteByte('\n')
	}

	return b.String()
}

func (w *router) refreshProfile(table, create, base, leases string, sets setUpdates) bool {
	layout, reset := w.inspectionLayout(table)
	if layout != w.hookLayout {
		return false
	}

	reset = resetProfileRules(reset, table, base, sets.live)
	updated := strings.Replace(base, "delete table inet "+table+"\n", reset, 1)

	previous := make([]string, len(sets.values))
	if _, err := w.local(create+updated+sets.delta(previous)+leases, "nft", "-f", "-"); err != nil {
		return false
	}

	w.hookLayout, _ = w.inspectionLayout(table)
	w.installedGeneration = 0

	return true
}
