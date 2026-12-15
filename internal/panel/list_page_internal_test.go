package panel

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/wireguild/netaro/internal/router/routelist"
)

func TestListPage(t *testing.T) {
	entry := routelist.Entry{Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := range 160000 {
		entry.Domains = append(entry.Domains, fmt.Sprintf("site-%06d.example", i))
	}
	for _, tc := range []struct {
		kind, query           string
		page, matched, length int
		first                 string
	}{
		{"all", "", 1601, 160001, 1, "site-159999.example"},
		{"all", "SITE-159999", 1, 1, 1, "site-159999.example"},
		{"domains", "site-159", 10, 1000, 100, "site-159900.example"},
		{"ip", "192.0", 1, 1, 1, "192.0.2.0/24"},
		{"domains", "192.0", 1, 0, 0, ""},
		{"all", "", 999999999, 160001, 0, ""},
	} {
		got := listPage(entry, tc.kind, tc.query, tc.page)
		items, ok := got["items"].([]string)
		if !ok || got["matched"] != tc.matched || len(items) != tc.length || len(items) > 0 && items[0] != tc.first {
			t.Fatalf("%+v: %v", tc, got)
		}
	}
}
