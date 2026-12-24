package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// Removing a base chain can invalidate packets awaiting NFQUEUE verdicts.
// Keep hooks across periodic repairs only while their kernel definitions
// (including handles and policies) still match our last full installation.
func (w *router) inspectionLayout(table string) (string, string) {
	raw, err := w.local("", "nft", "-j", "-t", "list", "table", "inet", table)
	if err != nil {
		return "", ""
	}

	return refreshLayout(table, raw)
}

func refreshLayout(table, raw string) (string, string) {
	var data struct {
		Nftables []struct {
			Table, Chain, Set json.RawMessage
		}
	}
	if json.Unmarshal([]byte(raw), &data) != nil {
		return "", ""
	}

	var layout, reset strings.Builder
	fmt.Fprintf(&reset, "flush table inet %s\n", table)

	var chains int

	for _, item := range data.Nftables {
		if len(item.Chain) > 0 {
			chains++
		}

		layout.Write(item.Table)
		layout.Write(item.Chain)
		layout.Write(item.Set)

		if len(item.Set) == 0 {
			continue
		}

		var set struct{ Name string }
		if json.Unmarshal(item.Set, &set) != nil || set.Name == "" || strings.Trim(set.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return "", ""
		}

		fmt.Fprintf(&reset, "flush set inet %s %s\n", table, set.Name)
	}

	if chains == 0 {
		return "", ""
	}

	return string(domain.Digest([]byte(layout.String()))), reset.String()
}
