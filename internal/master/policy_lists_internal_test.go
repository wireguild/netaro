package master

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestPublishedListVersion(t *testing.T) {
	n := testPanel(t)
	id, key := domain.NewID(), "@"+domain.NewID()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('gw',0,X'01',unixepoch(),'[]')")
	must(err)
	modernGateways(t, n)
	_, err = n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES(?,?,?,1,0)", id, "", "site.example\ndomain:example.org\n8.8.8.0/24")
	must(err)
	p := domain.Resource{ID: "p", Kind: domain.KindPolicy, Direct: true, DNS: "1.1.1.1", Rules: []domain.Rule{{Destination: key, Exit: "deny"}}, RuleSets: map[string]domain.RuleSet{key: {Lists: []domain.RuleList{{ID: id, Updated: 1}}}}}
	must(n.Change(Change{Gateway: "gw", Action: domain.ActionCreate, Resource: p}))
	read := func() domain.Resource {
		var stored domain.Resource
		must(n.withTx(ctx, func(tx *sql.Tx) error { var e error; stored, _, e = nodestore.FindResource(tx, "gw", "p"); return e }))
		return stored
	}
	p = read()
	if strings.Join(p.RuleSets[key].Targets, ",") != "exact:site.example,domain:example.org,8.8.8.0/24" {
		t.Fatal(p.RuleSets)
	}
	compactPolicyLists(&p)
	if len(p.Domains) != 0 || len(p.RuleSets[key].Targets) != 0 {
		t.Fatal("uncompacted policy")
	}
	_, err = n.DB.ExecContext(ctx, "UPDATE route_lists SET entries='domain:new.example',updated=2 WHERE id=?", id)
	must(err)
	// A replay of the compact create request retains the original publication.
	must(n.Change(Change{Gateway: "gw", Action: domain.ActionCreate, Resource: p}))
	compactPolicyLists(&p)
	change := func(rev int) error {
		return n.Change(Change{Gateway: "gw", Revision: rev, Action: domain.KindPolicy, Resource: p})
	}
	p.Direct = false
	must(change(1))
	p = read()
	if len(p.RuleSets[key].Targets) != 3 {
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
	if len(p.Domains) != 1 || p.RuleSets[key].Targets[0] != "domain:new.example" {
		t.Fatal(p)
	}
	p.Rules = append(p.Rules, domain.Rule{Destination: "domain:new.example", Exit: "deny"})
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
	if _, e = n.DB.ExecContext(ctx, "INSERT INTO route_lists VALUES('test','','a.example',1,0)"); e != nil {
		t.Fatal(e)
	}
	var names strings.Builder
	for i := 2; i <= 10; i++ {
		if _, e = n.DB.ExecContext(ctx, "UPDATE route_lists SET entries=?,updated=?", fmt.Sprintf("%d.example", i), i); e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e = n.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM list_history WHERE id='test'").Scan(&count); e != nil || count != 7 {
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
