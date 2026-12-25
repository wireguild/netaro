package master

import (
	"encoding/json"
	"fmt"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestListCatalog(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.9.9.9", "::ffff:127.0.0.1", "169.254.169.254", "fc00::1", "100.64.2.3", "::1"} {
		if listTarget(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, raw := range []string{"# empty", "0.0.0.0/0", "bad/name", "999.999.999.999", "a b.c"} {
		if _, err := listEntries(raw); err == nil {
			t.Fatal(raw)
		}
	}
	n := testPanel(t)
	ctx := t.Context()
	v := routeList{ID: fixtureSitesID, Entries: "Example.org\n8.8.8.8 # test\nexample.org\n2606:4700::1/32"}
	if err := n.writeList(ctx, v, "save"); err != nil {
		t.Fatal(err)
	}
	rows, err := n.routeLists(ctx)
	if err != nil || len(rows) != 1 || rows[0].Entries != "example.org\n8.8.8.8/32\n2606:4700::/32" {
		t.Fatal(rows, err)
	}
	if n.writeList(ctx, v, "save") == nil {
		t.Fatal("overwritten")
	}
	v = rows[0]
	if n.writeList(ctx, v, "save") != nil || n.writeList(ctx, v, removeAction) == nil {
		t.Fatal("revision")
	}
	rows, err = n.routeLists(ctx)
	if err != nil || len(rows) != 1 || n.writeList(ctx, rows[0], removeAction) != nil {
		t.Fatal("remove")
	}
}

func TestExpandPatterns(t *testing.T) {
	raw, err := listEntries("domain:example.org\nsubdomain:sample.net\nkeyword:docs\nregexp:^img[0-9]+\\.test$\n8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	names, err := expand(raw, "www.example.org myexample.org sample.net x.sample.net docs.org img2.test img.test")
	if err != nil || names != "example.org\nwww.example.org\nx.sample.net\ndocs.org\nimg2.test\n8.8.8.8/32" {
		t.Fatal(names, err)
	}
	if _, err = listEntries("regexp:["); err == nil {
		t.Fatal("invalid regex accepted")
	}
}

func TestCatalogSources(t *testing.T) {
	got, err := readNetworkEntries(strings.NewReader(`{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"},{"ipv6Prefix":"2600::/32"}]}`), "")
	if err != nil || got != "8.8.8.0/24\n2600::/32" {
		t.Fatal(got, err)
	}
	panel := testPanel(t)
	for _, src := range []string{"domain:ru", "domain:ru\nhttp://example.org"} {
		if _, err := panel.fetchList(t.Context(), src); err == nil {
			t.Fatal(src)
		}
	}
	via := []*http.Request{{URL: &url.URL{Scheme: "https", Host: "github.com", Path: "/start"}}}
	for _, host := range []string{"github.com", "release-assets.githubusercontent.com", "example.com", "github.com:80"} {
		err := feedRedirect(&http.Request{URL: &url.URL{Scheme: "https", Host: host}}, via)
		if (err == nil) != (host == "github.com" || host == "release-assets.githubusercontent.com") {
			t.Fatal(host, err)
		}
	}
}

func TestSubscriptionVersions(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	v := routeList{ID: fixtureSitesID, Entries: "first.example"}
	if err := n.writeList(ctx, v, "save"); err != nil {
		t.Fatal(err)
	}
	rows, _ := n.routeLists(ctx)
	first := rows[0]
	v = first
	v.Entries = "next.example"
	if err := n.writeList(ctx, v, "save"); err != nil {
		t.Fatal(err)
	}
	rows, _ = n.routeLists(ctx)
	v = rows[0]
	v.Entries = strconv.FormatInt(first.Updated, 10)
	if err := n.writeList(ctx, v, "restore"); err != nil {
		t.Fatal(err)
	}
	if n.writeList(ctx, v, "restore") == nil {
		t.Fatal("stale restore")
	}
	rows, _ = n.routeLists(ctx)
	if rows[0].Entries != first.Entries {
		t.Fatal(rows)
	}
	p, err := n.providers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.DB.ExecContext(ctx, "UPDATE route_lists SET source=?,updated=updated+1 WHERE id=?", p.Addresses["runetSite"]+"#geosite:youtube", nodestore.IDKey(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	p.Addresses["runetSite"] = "https://feeds.example/site"
	raw, _ := json.Marshal(p.Addresses)
	if err = n.updateProviders(ctx, 0, string(raw)); err != nil {
		t.Fatal(err)
	}
	if n.updateProviders(ctx, 0, string(raw)) == nil {
		t.Fatal("stale update")
	}
	rows, _ = n.routeLists(ctx)
	if rows[0].Source != "https://feeds.example/site#geosite:youtube" || rows[0].Entries != first.Entries {
		t.Fatal(rows)
	}
	changed, err := n.providers(ctx)
	if err != nil || changed.Defaults["runetSite"] != runetURL+"geosite.dat" || changed.Addresses["runetSite"] != "https://feeds.example/site" {
		t.Fatal(changed, err)
	}
	changed.Addresses["runetSite"] = changed.Defaults["runetSite"]
	raw, _ = json.Marshal(changed.Addresses)
	if err = n.updateProviders(ctx, changed.Revision, string(raw)); err != nil {
		t.Fatal(err)
	}
	rows, err = n.routeLists(ctx)
	if err != nil || len(rows) != 1 || rows[0].Source != runetURL+"geosite.dat#geosite:youtube" || rows[0].Entries != first.Entries {
		t.Fatal(rows, err)
	}
}

func TestNetworkProviders(t *testing.T) {
	n := testPanel(t)
	p, e := n.providers(t.Context())
	if e != nil || len(p.Addresses) != 13 {
		t.Fatal(e, len(p.Addresses))
	}
	raw, _ := json.Marshal(p.Addresses)
	if err := n.updateProviders(t.Context(), p.Revision, string(raw)); err != nil {
		t.Fatal(err)
	}
	p.Addresses["asn"] = "https://example.org/no-placeholder"
	raw, _ = json.Marshal(p.Addresses)
	if n.updateProviders(t.Context(), p.Revision+1, string(raw)) == nil {
		t.Fatal("missing placeholder")
	}
	for _, tc := range []struct {
		kind string
		raw  string
		want string
	}{
		{"country", `{"prefixes":{"ipv4":["1.1.1.0/24"],"ipv6":["2606:4700::/32"]}}`, "1.1.1.0/24\n2606:4700::/32"},
		{"asnBackup", `{"data":{"prefixes":[{"prefix":"8.8.8.0/24"}]}}`, "8.8.8.0/24"},
		{"country4", "1.1.1.0/24\n", "1.1.1.0/24"},
		{"country6", "2606:4700::/32", "2606:4700::/32"},
		{"country6", "1.1.1.0/24", ""},
		{"asnBackup", `{"data":{"prefixes":[{"prefix":"example.com"}]}}`, ""},
	} {
		got, err := readNetworkEntries(strings.NewReader(tc.raw), tc.kind)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Fatal(tc.kind, got, err)
		}
	}
	for _, source := range []string{"country:de/", "asn:0", "asn:123&other=1", "asn:4294967296"} {
		if _, e = n.fetchSource(t.Context(), source); e == nil {
			t.Error(source)
		}
	}
}

func TestExpandMixedCasePatterns(t *testing.T) {
	entries, err := listEntries("domain:Example.ORG\nfull:Shop.EXAMPLE.org\nexact:News.Example.org\nexclude:shop.example.org\n8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	got, err := expand(entries, "")
	if err != nil || got != "example.org\nnews.example.org\n8.8.8.8/32" {
		t.Fatalf("expanded names = %q, err = %v", got, err)
	}
}

func TestUpdateProvidersCompositeSource(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	p, err := n.providers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original := p.Addresses["blackbook"] + "\r\n  " + p.Addresses["runetSite"] + "#geosite:youtube\ndomain:example.org"
	_, err = n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES(x'018f0000000070008000736974657300',?,'example.org',1,0)", original)
	if err != nil {
		t.Fatal(err)
	}
	p.Addresses["blackbook"] = "https://feeds.example/book"
	p.Addresses["runetSite"] = "https://feeds.example/site"
	raw, err := json.Marshal(p.Addresses)
	if err != nil {
		t.Fatal(err)
	}
	if err = n.updateProviders(ctx, p.Revision, string(raw)); err != nil {
		t.Fatal(err)
	}
	rows, err := n.routeLists(ctx)
	want := "https://feeds.example/book\r\n  https://feeds.example/site#geosite:youtube\ndomain:example.org"
	if err != nil || len(rows) != 1 || rows[0].Source != want || rows[0].Updated <= 1 || rows[0].Entries != "example.org" {
		t.Fatalf("updated lists = %+v, err = %v", rows, err)
	}
}

func TestListCatalogBeyond64(t *testing.T) {
	n := testPanel(t)
	for i := range 65 {
		v := routeList{ID: domain.LookupID(fmt.Sprintf("018f0000-0000-7000-8000-%012x", i)), Entries: "example.org"}
		if err := n.writeList(t.Context(), v, saveAction); err != nil {
			t.Fatalf("save %s: %v", v.ID, err)
		}
	}
	rows, err := n.listSummaries(t.Context())
	if err != nil || len(rows) != 65 {
		t.Fatalf("got %d lists, err=%v", len(rows), err)
	}
}

func TestLargeListOverview(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	entries := strings.Repeat("10.0.0.0/8\n", 100000) + "::1/128"
	for i := range 4 {
		if _, err := n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES(?, '', ?, 1, 0)", nodestore.IDKey(domain.LookupID(fmt.Sprintf("018f0000-0000-7000-8000-%012x", i))), entries); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for range 5 {
		rows, err := n.listSummaries(ctx)
		if err != nil || len(rows) != 4 {
			t.Fatalf("rows=%d err=%v", len(rows), err)
		}
		for _, v := range rows {
			if v.Count != 100001 || !v.NetworksOnly || v.Entries != "" {
				t.Fatal("incorrect network summary")
			}
		}
	}
	t.Log("five polls", time.Since(start))
	if _, err := n.DB.ExecContext(ctx, "UPDATE route_lists SET entries='example.org',updated=2 WHERE id=x'018f0000000070008000000000000000'"); err != nil {
		t.Fatal(err)
	}
	rows, err := n.listSummaries(ctx)
	if err != nil || len(rows) != 4 || rows[0].Count != 1 || rows[0].NetworksOnly || rows[0].Entries != "example.org" {
		t.Fatal("stale summary", err)
	}
}
