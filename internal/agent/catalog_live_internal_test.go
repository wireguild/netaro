package agent

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

// Run only in a disposable Linux network namespace with the normalized files
// from TestCatalogFiles mounted read-only.
func TestLiveCatalogGateway(t *testing.T) {
	dir := os.Getenv("NETARO_CATALOG_FILES")
	if os.Getenv("NETARO_ISOLATED") != "yes" || dir == "" {
		t.Skip("requires isolated gateway and catalog fixtures")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.entries"))
	if err != nil || len(files) == 0 {
		t.Fatal("missing fixtures", err)
	}
	_, err = runTool("", "ip", "addr", "add", "198.18.5.2/32", "dev", "lo")
	check(t, err)
	m := freshMaster(t)
	inv, err := m.Invite()
	check(t, err)
	a := freshAgent(t, inv)
	defer cleanupGuest(a)
	w := newGateway(hostRuntime{n: a})
	defer w.inspection.close()
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	client, err := a.client()
	check(t, err)
	defer client.CloseIdleConnections()
	hello := syncwire.Hello{Version: syncwire.Contract, ID: inv.ID, Epoch: inv.Epoch, Token: inv.Token, Capabilities: detect()}
	syncState := func() syncwire.Reply {
		t.Helper()
		reply, err := exchange(t.Context(), client, strings.TrimPrefix(ts.URL, "https://"), hello)
		check(t, err)
		hello.Token = ""
		return reply
	}
	syncState()
	revision := 0
	change := func(action string, resource domain.Resource) {
		t.Helper()
		check(t, m.Change(master.Change{Gateway: inv.ID, Action: action, Revision: revision, Owner: "alice", Resource: resource}))
		revision++
	}
	change("user", domain.Resource{ID: "alice"})
	change("device", domain.Resource{ID: "mobile"})
	for _, v := range example().Items {
		if v.IsInstance() {
			v.Address6 = "fd77::1/64"
			v.Endpoint = "198.18.5.2"
			v.Listen = v.Endpoint
		}
		change("create", v)
	}
	browser := testsession.New(t)
	cookie := browser.Login(t, m.ServeAdmin, m.Admin)
	post := func(t *testing.T, path, kind, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", kind)
		req.AddCookie(cookie)
		browser.Prepare(m.ServeAdmin, req)
		rec := httptest.NewRecorder()
		m.ServeAdmin(rec, req)
		if rec.Code != 204 {
			t.Fatalf("%s: %d %.180s", path, rec.Code, rec.Body.String())
		}
	}
	var refs []domain.RuleList
	var combined []string
	seen := map[string]bool{}
	for _, file := range append(files, "combined") {
		name := strings.TrimSuffix(filepath.Base(file), ".entries")
		if !t.Run(name, func(t *testing.T) {
			selected, expected := refs, combined
			if name != "combined" {
				raw, err := os.ReadFile(file)
				check(t, err)
				id := domain.NewID()
				form := url.Values{"action": {"save"}, "updated": {"0"}, "id": {id}, "name": {name}, "entries": {string(raw)}}
				post(t, "/console/lists", "application/x-www-form-urlencoded", form.Encode())
				var version int64
				check(t, m.DB.QueryRowContext(t.Context(), "SELECT updated FROM route_lists WHERE id=?", id).Scan(&version))
				selected = []domain.RuleList{{ID: id, Updated: version, Name: name}}
				refs = append(refs, selected...)
				expected = strings.Split(string(raw), "\n")
				for _, entry := range expected {
					canonical := entry
					if !domain.IsPattern(entry) && !strings.Contains(entry, "/") {
						canonical = "exact:" + entry
					}
					if !seen[canonical] {
						combined = append(combined, canonical)
						seen[canonical] = true
					}
				}
			}
			key := "@" + domain.NewID()
			p := example().Items[1]
			p.DNS = "1.1.1.1"
			p.Rules = []domain.Rule{{Destination: key, Exit: "deny"}}
			p.RuleSets = map[string]domain.RuleSet{key: {Lists: selected}}
			body, err := json.Marshal(master.Change{Gateway: inv.ID, Action: "policy", Revision: revision, Resource: p})
			check(t, err)
			post(t, "/api", "application/json", string(body))
			revision++
			reply := syncState()
			if reply.Snapshot == nil {
				t.Fatal("no snapshot")
			}
			check(t, a.accept(reply.Snapshot))
			target, _, err := a.loopTarget()
			check(t, err)
			saved := target.ByID()["allow"]
			got := saved.RuleSets[key].Targets

			if len(got) != len(expected) {
				t.Fatalf("received %d/%d", len(got), len(expected))
			}
			matcher := saved.NameRules()
			ips := 0
			for j, entry := range expected {
				if _, err := netip.ParsePrefix(entry); err == nil {
					ips++
				} else if !domain.IsPattern(entry) {
					entry = "exact:" + entry
				}
				if got[j] != entry {
					t.Fatalf("target mismatch at %d", j)
				}
				if kind, value, _ := strings.Cut(entry, ":"); (kind == "domain" || kind == "exact") && !matcher.Matches(value) {
					t.Fatalf("missing domain at %d", j)
				}
			}
			for range 2 {
				hello.Report, err = a.reconcile(w)
				check(t, err)
				if hello.Report.Applied != revision {
					status, _ := json.Marshal(hello.Report.Status)
					t.Fatalf("revision %d not applied: %.600s", revision, status)
				}
			}
			rules, err := runTool("", "nft", "-nn", "list", "table", "inet", iface(inv.ID))
			check(t, err)
			if rules == "" {
				t.Fatal("empty nft rules")
			}
			clientIP := netip.MustParseAddr("10.77.0.2")
			ins := &w.inspection
			ins.mu.Lock()
			c := ins.clients[clientIP]
			ins.mu.Unlock()
			if len(expected) > ips {
				if c.dynamic == nil {
					t.Fatal("missing installed DNS matcher")
				}
				for _, entry := range got {
					if kind, value, _ := strings.Cut(entry, ":"); (kind == "domain" || kind == "exact") && !c.dynamic.rules.Matches(value) {
						t.Fatalf("missing installed DNS rule %s", entry)
					}
				}
			}
			if ips > 0 {
				verifyCatalogNetworks(t, rules, expected, " daddr ")
				if name == "blocked-ip" {
					var b strings.Builder
					b.WriteString("table inet catalog_filter {\nchain test {\n")
					writeBlocks(&b, domain.Binding{Address: "*", Transport: "udp", Port: 51111}, expected, "")
					b.WriteString("}\n}\n")
					_, err = runTool(b.String(), "nft", "-f", "-")
					check(t, err)
					filter, err := runTool("", "nft", "-nn", "list", "table", "inet", "catalog_filter")
					check(t, err)
					verifyCatalogNetworks(t, filter, expected, " saddr ")
				}
			}
			if name == "blocked" || name == "russia" {
				for _, line := range got {
					if !strings.HasPrefix(line, "domain:") {
						continue
					}
					domainName := strings.TrimPrefix(line, "domain:")
					flow := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.AddrPortFrom(clientIP, 40001)}
					q := dnsmessage.Question{Name: dnsmessage.MustNewName(domainName + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
					msg := dnsmessage.Message{ID: 37, Response: true, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
						{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 45}, Body: &dnsmessage.AResource{A: [4]byte{198, 18, 25, 77}}},
					}}
					data, err := msg.Pack()
					check(t, err)
					ins.rememberQuestion(c, connection{flow.dst, flow.src}, 37, domainName, q.Type)
					ins.mu.Lock()
					binding, ok := ins.learn(c, flow, data, time.Now().Unix())
					ins.mu.Unlock()
					if !ok || binding.name != domainName {
						t.Fatal("DNS learning failed")
					}
					check(t, w.route(target.ByID(), map[string]bool{}))
					after, err := runTool("", "nft", "-nn", "list", "table", "inet", iface(inv.ID))
					check(t, err)
					if !strings.Contains(after, "198.18.25.77") {
						t.Fatal("learned address missing from nft")
					}
					break
				}
			}
			t.Logf("applied=%d targets=%d prefixes=%d nft=%d", revision, len(got), ips, len(rules))
		}) {
			return
		}
	}
}

// Inspect installed drop rules. A larger prefix or two adjacent ranges
// may represent many original destinations after nft interval compaction.
func verifyCatalogNetworks(t *testing.T, rules string, expected []string, direction string) {
	t.Helper()
	type interval struct{ start, end netip.Addr }
	var ranges []interval
	for line := range strings.SplitSeq(strings.ReplaceAll(rules, ",\n", ", "), "\n") {
		if !strings.Contains(line, " drop") || strings.Contains(line, " != ") {
			continue
		}
		_, values, ok := strings.Cut(line, direction)
		if !ok {
			continue
		}
		for tok := range strings.FieldsSeq(values) {
			token := strings.Trim(tok, "{},")
			if prefix, err := netip.ParsePrefix(token); err == nil {
				ranges = append(ranges, interval{prefix.Addr(), catalogEnd(prefix)})
			} else if addr, err := netip.ParseAddr(token); err == nil {
				ranges = append(ranges, interval{addr, addr})
			} else if a, b, ok := strings.Cut(token, "-"); ok {
				l, e := netip.ParseAddr(a)
				h, f := netip.ParseAddr(b)
				if e == nil && f == nil {
					ranges = append(ranges, interval{l, h})
				}
			}
		}
	}
	slices.SortFunc(ranges, func(a, b interval) int { return a.start.Compare(b.start) })
	merged := ranges[:0]
	for _, r := range ranges {
		if n := len(merged); n > 0 && (r.start.Compare(merged[n-1].end) <= 0 || merged[n-1].end.Next() == r.start) {
			if merged[n-1].end.Less(r.end) {
				merged[n-1].end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	for _, entry := range expected {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			continue
		}
		i, _ := slices.BinarySearchFunc(merged, prefix.Addr(), func(r interval, a netip.Addr) int { return r.end.Compare(a) })
		if i == len(merged) || prefix.Addr().Less(merged[i].start) || merged[i].end.Less(catalogEnd(prefix)) {
			t.Fatalf("missing %s", entry)
		}
	}
}

func catalogEnd(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for j := p.Bits(); j < len(b)*8; j++ {
		b[j/8] |= 128 >> (j % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
