package policy_test

import (
	"net/netip"
	"testing"

	"github.com/wireguild/netaro/internal/router/policy"
)

func TestMatchUsesEnabledDomainRuleBeforeAddressRule(t *testing.T) {
	rules := policy.Policy{Rules: []policy.Rule{
		{Lists: []string{"network"}},
		{Lists: []string{"site"}, Disabled: true},
		{Lists: []string{"site"}},
	}}
	table := policy.Table{Lists: policy.Lists{
		Networks: map[string][]netip.Prefix{"network": {netip.MustParsePrefix("198.51.100.0/24")}},
		Domains:  map[string][]string{"site": {"example.test"}},
	}}
	ip := netip.MustParseAddr("198.51.100.3")
	if slot, list := table.Match(rules, "CDN.Example.Test.", ip); slot != 2 || list != "site" {
		t.Errorf("domain and address matched slot %d, list %q, want slot 2 and site", slot, list)
	}
	if slot, list := table.Match(rules, "other.test", ip); slot != 0 || list != "" {
		t.Errorf("address matched slot %d, domain list %q, want slot 0", slot, list)
	}
}

func TestWithListPreviewKeepsActiveMatchersAndRevision(t *testing.T) {
	active := policy.NewLists(
		map[string][]netip.Prefix{"site": {netip.MustParsePrefix("192.0.2.0/24")}},
		map[string][]string{"site": {"example.test", "exclude:old.example.test"}, "shared": {"full:exact.test"}},
	)
	ip := netip.MustParseAddr("192.0.2.1")
	preview := active.WithList("site", nil, []string{"example.test", "exclude:new.example.test"})
	if !active.ContainsIP("site", ip) || preview.ContainsIP("site", ip) {
		t.Fatal("address replacement should affect only the preview")
	}
	if active.ContentRevision() != preview.ContentRevision() {
		t.Fatal("preview lost the content revision of its source")
	}
	for _, tc := range []struct {
		list, domain  string
		live, preview bool
	}{
		{"site", "x.old.example.test", false, true},
		{"site", "x.new.example.test", true, false},
		{"shared", "exact.test", true, true},
		{"shared", "x.exact.test", false, false},
	} {
		live := active.ContainsDomain(tc.list, tc.domain)
		next := preview.ContainsDomain(tc.list, tc.domain)
		if live != tc.live || next != tc.preview {
			t.Errorf("%s in %s: active=%v preview=%v, want %v and %v", tc.domain, tc.list, live, next, tc.live, tc.preview)
		}
	}
}
