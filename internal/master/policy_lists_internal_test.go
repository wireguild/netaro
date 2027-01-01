package master

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestFullSourceAcceptsOnlyNames(t *testing.T) {
	const url = "https://example.org/geosite.dat"
	const data = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	const source = url + "#geosite:US\n"
	ctx, cleanup := cacheFeeds(t.Context())
	defer cleanup()
	cache, ok := ctx.Value(feedCacheKey{}).(*feedCache)
	if !ok {
		t.Fatal("missing cache")
	}
	if err := cache.store(url, strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	n := testPanel(t)
	for _, invalid := range []string{"8.8.8.0/24", "2001:db8::1", "domain:example.org", "exact:example.org", "regexp:.*", " # empty", "-123", "123-.45", "a_b", "foo..bar"} {
		entries, err := n.fetchList(ctx, source+"full:"+invalid)
		var detail *listError
		if entries != "" || !errors.As(err, &detail) || detail.Code != "list.source.invalid" || detail.Line != 2 {
			t.Errorf("full:%s produced %q, err=%v", invalid, entries, err)
		}
	}
	got, err := n.fetchList(ctx, source+"full: Shop.Example.org. # note: /\nfull:8.8.8.8. # /24\ndomain:example.net")
	if err != nil || got != "example.org\nshop.example.org\nfull:8.8.8.8\ndomain:example.net" {
		t.Fatalf("entries %q, err=%v", got, err)
	}
	for _, name := range []string{"1-2.345", "printer"} {
		got, err = n.fetchList(ctx, source+"full:"+name+". # explicit selector")
		if err != nil || got != "example.org\nfull:"+name {
			t.Errorf("full:%s produced %q, err=%v", name, got, err)
		}
		if _, err = listEntries(name); err == nil {
			t.Errorf("accepted bare name %q", name)
		}
	}
}

func TestNumericNamesStayOutOfNetworkRules(t *testing.T) {
	const source = "https://example.org/geosite.dat"
	const data = "\x0a\x11\x0a\x02US\x12\x0b\x08\x03\x12\x078.8.8.8"
	ctx, cleanup := cacheFeeds(t.Context())
	defer cleanup()
	cache, ok := ctx.Value(feedCacheKey{}).(*feedCache)
	if !ok {
		t.Fatal("missing cache")
	}
	if err := cache.store(source, strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	n := testPanel(t)
	entries, err := n.fetchList(ctx, source+"#geosite:US\nfull:1.1.1.1\nfull:1-2.345\nfull:printer")
	if err != nil {
		t.Fatal(err)
	}
	if err = n.writeList(ctx, routeList{ID: fixtureSitesID, Entries: entries}, saveAction); err != nil {
		t.Fatal(err)
	}
	rows, err := n.listSummaries(ctx)
	if err != nil || len(rows) != 1 || rows[0].NetworksOnly {
		t.Fatalf("numeric names became networks: %+v, %v", rows, err)
	}
	set := domain.RuleSet{Lists: []domain.RuleList{{ID: fixtureSitesID.String(), Updated: rows[0].Updated}}}
	if err = n.withTx(ctx, func(tx *sql.Tx) error { return expandPolicySet(tx, &set) }); err != nil {
		t.Fatal(err)
	}
	if len(set.Parts) != 1 || !set.Parts[0].Names {
		t.Fatalf("unexpected sections for %q: %+v", entries, set.Parts)
	}
	p := domain.Resource{RuleSets: map[string]domain.RuleSet{"@list": set}}
	if err = n.AttachSections(domain.Snapshot{Items: []domain.Resource{p}}, nil); err != nil {
		t.Fatal(err)
	}
	match := p.NameRules()
	if !match.Matches("8.8.8.8") || !match.Matches("1.1.1.1") || match.Matches("x.8.8.8.8") {
		t.Fatalf("unexpected DNS selectors for %q", entries)
	}
	for _, name := range []string{"1-2.345", "printer"} {
		if !match.Matches(name) || match.Matches("x."+name) {
			t.Errorf("incorrect exact match for %q", name)
		}
	}
	for _, pattern := range []string{"exact:8.8.8.8", "full:1.1.1.1", "domain:8.8.8.8", "exact:1-2.345", "full:printer"} {
		if got, err := expand("site.example\n"+pattern, ""); err == nil || got != "" {
			t.Errorf("ambiguous static name %q expanded to %q, err=%v", pattern, got, err)
		}
	}
	if got, err := expand("keyword:8", "8.8.8.8"); err == nil || got != "" {
		t.Fatalf("numeric candidate expanded to %q, err=%v", got, err)
	}
	if got, err := expand("domain:ru", "example.ru"); err != nil || got != "example.ru" {
		t.Fatalf("suffix expansion = %q, err=%v", got, err)
	}
}

func TestPublishedListVersion(t *testing.T) {
	n := testPanel(t)
	id, key := domain.NewID(), "@"+domain.NewID().String()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')")
	must(err)
	modernGateways(t, n)
	_, err = n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES(?,?,?,1,0)", nodestore.IDKey(id), "", "site.example\ndomain:example.org\n8.8.8.0/24")
	must(err)
	p := domain.Resource{ID: fixturePID, Kind: domain.KindPolicy, Direct: true, DNS: "1.1.1.1", Rules: []domain.Rule{{Destination: key, Exit: domain.Route("deny")}}, RuleSets: map[string]domain.RuleSet{key: {Lists: []domain.RuleList{{ID: id.String(), Updated: 1}}}}}
	for dns, code := range map[string]string{"": "list.dns.required", "localhost": "policy.dns.invalid", "10.0.0.1": "policy.dns.invalid", "::1": "policy.dns.invalid"} {
		draft := p
		draft.DNS = dns
		if e := n.Change(Change{Gateway: fixtureGwID, Action: domain.ActionCreate, Resource: draft}); e == nil || e.Error() != code {
			t.Fatalf("DNS %q: expected %s, got %v", dns, code, e)
		}
	}
	must(n.Change(Change{Gateway: fixtureGwID, Action: domain.ActionCreate, Resource: p}))
	read := func() domain.Resource {
		var stored domain.Resource
		must(n.withTx(ctx, func(tx *sql.Tx) error {
			var e error
			stored, _, e = nodestore.FindResource(tx, fixtureGwID, fixturePID)
			return e
		}))
		return stored
	}
	p = read()
	must(n.AttachSections(domain.Snapshot{Items: []domain.Resource{p}}, nil))
	first := p.RuleSets[key]
	if len(first.Parts) != 2 || len(first.Targets) != 0 || !first.HasSelector("exact:site.example") || !first.HasSelector("domain:example.org") || p.NameRules().Matches("www.site.example") {
		t.Fatal(p.RuleSets)
	}
	compactPolicyLists(&p)
	if len(p.Domains) != 0 || len(p.RuleSets[key].Targets) != 0 {
		t.Fatal("uncompacted policy")
	}
	_, err = n.DB.ExecContext(ctx, "UPDATE route_lists SET entries='domain:new.example',updated=2 WHERE id=?", nodestore.IDKey(id))
	must(err)
	// A replay of the compact create request retains the original publication.
	must(n.Change(Change{Gateway: fixtureGwID, Action: domain.ActionCreate, Resource: p}))
	compactPolicyLists(&p)
	change := func(rev int) error {
		return n.Change(Change{Gateway: fixtureGwID, Revision: rev, Action: domain.KindPolicy, Resource: p})
	}
	p.Direct = false
	must(change(1))
	p = read()
	if len(p.RuleSets[key].Parts) != 2 || p.RuleSets[key].Parts[0].Hash != first.Parts[0].Hash {
		t.Fatal("implicit refresh")
	}
	compactPolicyLists(&p)
	set := p.RuleSets[key]
	set.Lists[0].Updated = 3
	set.Targets = []string{"9.9.9.0/24"}
	p.RuleSets[key] = set
	if e := change(2); e == nil || e.Error() != "list.stale" {
		t.Fatal("stale subscription", e)
	}
	set.Lists[0].Updated = 2
	must(change(2))
	p = read()
	must(n.AttachSections(domain.Snapshot{Items: []domain.Resource{p}}, nil))
	if len(p.Domains) != 0 || !p.RuleSets[key].HasSelector("domain:new.example") {
		t.Fatal(p)
	}
	p.Domains = map[string][]string{"domain:new.example": {}}
	p.Rules = append(p.Rules, domain.Rule{Destination: "domain:new.example", Exit: domain.Route("deny")})
	compactPolicyLists(&p)
	if _, ok := p.Domains["domain:new.example"]; !ok {
		t.Fatal("shared domain removed")
	}
}

func TestListHistoryAndExpansion(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	prefs, e := nodestore.ReadPreferences(ctx, n.DB)
	if e != nil {
		t.Fatal(e)
	}
	prefs.ListHours = 900
	prefs.ListVersions = 7
	if e = nodestore.WritePreferences(ctx, n.DB, prefs, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES(x'018f0000000070008000746573740000','','a.example',1,0)"); e != nil {
		t.Fatal(e)
	}
	var names strings.Builder
	for i := 2; i <= 10; i++ {
		if _, e = n.DB.ExecContext(ctx, "UPDATE route_lists SET entries=?,updated=?", fmt.Sprintf("%d.example", i), i); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e = n.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM list_history WHERE id=x'018f0000000070008000746573740000'").Scan(&count); e != nil || count != 7 {
		t.Fatal(count, e)
	}
	for i := range 2000 {
		fmt.Fprintf(&names, "s%d.example\n", i)
	}
	got, e := expand("subdomain:example", names.String())
	if e != nil || got != strings.TrimSpace(names.String()) {
		t.Fatal(e, len(got))
	}
}

func TestPublishedLineBoundaries(t *testing.T) {
	n := testPanel(t)
	id := domain.NewID()
	// Split a multibyte rune between two SQLite reads, including a final
	// unterminated record and an exact multiple of the read size.
	for i, raw := range []string{strings.Repeat("x\n", (1<<20)-1) + "aя\nz", strings.Repeat("a", 2<<20)} {
		_, err := n.DB.ExecContext(t.Context(), "INSERT OR REPLACE INTO route_lists VALUES(?,?,?,1,0)", nodestore.IDKey(id), "", raw)
		if err != nil {
			t.Fatal(err)
		}
		err = n.withTx(t.Context(), func(tx *sql.Tx) error {
			var result strings.Builder
			for line, e := range nodestore.PublishedLines(tx, id, 1) {
				if e != nil {
					return e
				}
				if result.Len() > 0 {
					result.WriteByte('\n')
				}
				result.WriteString(line)
			}
			if result.String() != raw {
				t.Errorf("chunk boundary %d", i)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAmneziaDNSPolicyInput(t *testing.T) {
	var c Change
	fields := map[string]string{"dns": domain.AmneziaDNS, "dnsexit": fixturePID.String(), "transport": "udp"}
	if err := readPolicy(&c.Resource, func(k string) string { return fields[k] }); err != nil {
		t.Fatal(err)
	}
	if c.Resource.DNSExit.ID != fixturePID || c.Resource.DNS != domain.AmneziaDNS {
		t.Fatal("missing resolver or exit")
	}
	if err := resolvePolicyLists(nil, &c); err != nil {
		t.Fatal(err)
	}
	c.Resource.DNSExit = domain.Route(domain.RouteDirect)
	if err := resolvePolicyLists(nil, &c); err == nil {
		t.Fatal("accepted private resolver via ingress")
	}
}

func TestListPreviewUsesReviewedVersionWithoutPublishing(t *testing.T) {
	n := addressMaster(t)
	ctx := t.Context()
	if err := n.demoReport(ctx, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := n.writeList(ctx, routeList{ID: fixtureSitesID, Entries: "8.8.8.8\n9.9.9.9"}, saveAction); err != nil {
		t.Fatal(err)
	}
	lists, err := n.listSummaries(ctx)
	if err != nil || len(lists) != 1 {
		t.Fatalf("read catalog: %v", err)
	}

	post := func(form url.Values, want int) string {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, listPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		n.lists(w, r)
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d: %s", form.Get("action"), w.Code, want, w.Body)
		}
		return w.Body.String()
	}

	list := lists[0]
	form := url.Values{"action": {"expand"}, "id": {list.ID.String()}, "updated": {strconv.FormatInt(list.Updated, 10)}, "filter": {"8.8."}}
	if got := post(form, http.StatusOK); got != "8.8.8.8/32" {
		t.Fatalf("expanded %q", got)
	}

	key := "@" + domain.NewID().String()
	p := domain.Resource{ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true, Rules: []domain.Rule{{Destination: key, Exit: domain.Route("deny")}}, RuleSets: map[string]domain.RuleSet{key: {Lists: []domain.RuleList{{ID: list.ID.String(), Updated: list.Updated}}}}}
	draft, err := json.Marshal(Change{Action: domain.KindPolicy, Gateway: fixtureGwID, Revision: 1, Resource: p})
	if err != nil {
		t.Fatal(err)
	}
	impact := url.Values{"action": {impactAction}, "address": {"8.8.8.8"}, "draft": {string(draft)}}
	var changes []routeDelta
	if err := json.Unmarshal([]byte(post(impact, http.StatusOK)), &changes); err != nil || len(changes) != 1 || changes[0] != (routeDelta{fixtureOldID, domain.Route("direct"), domain.Route("deny")}) {
		t.Fatalf("impact: %v, %v", changes, err)
	}
	var sections int
	if err := n.DB.QueryRowContext(ctx, "SELECT count(*) FROM route_sections").Scan(&sections); err != nil || sections != 0 {
		t.Fatalf("preview left %d sections: %v", sections, err)
	}
	list.Entries = "1.1.1.1"
	if err := n.writeList(ctx, list, saveAction); err != nil {
		t.Fatal(err)
	}
	post(form, http.StatusConflict)
	post(impact, http.StatusConflict)
}
