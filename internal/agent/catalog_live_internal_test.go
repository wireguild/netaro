package agent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

// Run only in a disposable Linux network namespace with the normalized files
// from TestCatalogFiles mounted read-only.
func TestLiveCatalogGateway(t *testing.T) {
	dir := os.Getenv("NETARO_CATALOG_FILES")
	if os.Getenv(isolatedTestEnv) != "yes" || dir == "" {
		t.Skip("requires isolated gateway and catalog fixtures")
	}
	if os.Getenv("NETARO_MEMORY_TEST") == "yes" {
		membudget.Start(t.Context())
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.entries"))
	if err != nil || len(files) == 0 {
		t.Fatal("missing fixtures", err)
	}
	vpn := os.Getenv("NETARO_CATALOG_VPN") == "yes"
	if !vpn {
		_, err = runTool("", "ip", "addr", "add", "198.18.5.2/32", "dev", "lo")
		check(t, err)
	}
	measure := catalogMeter(t)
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
	syncState := func(t *testing.T) syncwire.Reply {
		t.Helper()
		reply, err := exchange(t.Context(), client, strings.TrimPrefix(ts.URL, "https://"), hello)
		check(t, err)
		hello.Token = ""
		return reply
	}
	syncState(t)
	revision := 0
	change := func(action string, resource domain.Resource) {
		t.Helper()
		check(t, m.Change(master.Change{Gateway: inv.ID, Action: action, Revision: revision, Owner: fixtureAliceID, Resource: resource}))
		revision++
	}
	change("user", domain.Resource{ID: fixtureAliceID})
	change("device", domain.Resource{ID: fixtureMobileID})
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
				form := url.Values{"action": {"save"}, "updated": {"0"}, "id": {id.String()}, "name": {name}, "entries": {string(raw)}}
				post(t, "/console/lists", "application/x-www-form-urlencoded", form.Encode())
				var version int64
				check(t, m.DB.QueryRowContext(t.Context(), "SELECT updated FROM route_lists WHERE id=?", nodestore.IDKey(id)).Scan(&version))
				selected = []domain.RuleList{{ID: id.String(), Updated: version, Name: name}}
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
			key := "@" + domain.NewID().String()
			p := example().Items[1]
			p.DNS = "1.1.1.1"
			p.Rules = []domain.Rule{{Destination: key, Exit: domain.Route("deny")}}
			p.RuleSets = map[string]domain.RuleSet{key: {Lists: selected}}
			body, err := json.Marshal(master.Change{Gateway: inv.ID, Action: "policy", Revision: revision, Resource: p})
			check(t, err)
			post(t, "/api", "application/json", string(body))
			revision++
			reply := syncState(t)
			if reply.Snapshot == nil {
				t.Fatal("no snapshot")
			}
			check(t, a.accept(reply.Snapshot))
			target, _, err := a.loopTarget()
			check(t, err)
			saved := target.ByID()[fixtureAllowID]
			set := saved.RuleSets[key]

			networks := map[netip.Prefix]bool{}
			for prefix := range set.NetworkTargets {
				networks[prefix] = true
			}
			if len(reply.Snapshot.Body) > 1<<20 {
				t.Fatal("catalog leaked into snapshot")
			}
			hello.RouteSections = target.RouteHashes()
			matcher := saved.NameRules()
			ips := 0
			for j, entry := range expected {
				if prefix, err := netip.ParsePrefix(entry); err == nil {
					if !networks[prefix] {
						t.Fatal("missing network", entry)
					}
					ips++
				} else if !domain.IsPattern(entry) {
					entry = "exact:" + entry
				}
				if !strings.Contains(entry, "/") && !set.HasSelector(entry) && !slices.Contains(set.Targets, entry) {
					t.Fatalf("missing selector at %d", j)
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
				for _, entry := range expected {
					if !domain.IsPattern(entry) && !strings.Contains(entry, "/") {
						entry = "exact:" + entry
					}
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
					_, err = runTool("", "nft", "delete", "table", "inet", "catalog_filter")
					check(t, err)
				}
			}
			if name == "blocked" || name == "russia" {
				for _, line := range expected {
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
					if !ok || binding.key.Name != domainName {
						t.Fatal("DNS learning failed")
					}
					check(t, w.route(target.ByID(), map[uuid.UUID]bool{}))
					after, err := runTool("", "nft", "-nn", "list", "table", "inet", iface(inv.ID))
					check(t, err)
					if !strings.Contains(after, "198.18.25.77") {
						t.Fatal("learned address missing from nft")
					}
					break
				}
			}
			t.Logf("applied=%d targets=%d prefixes=%d nft=%d", revision, len(expected), ips, len(rules))
		}) {
			return
		}
	}
	measure("import+combined")
	if os.Getenv("NETARO_CATALOG_SPLIT") == "yes" {
		t.Run("separate-rules", func(t *testing.T) {
			p := example().Items[1]
			p.DNS = "1.1.1.1"
			if vpn {
				p.DNS = "198.18.5.4"
			}
			p.RuleSets = map[string]domain.RuleSet{}
			for i, ref := range refs {
				key := "@" + domain.NewID().String()
				exit := domain.RouteDeny
				if i%2 != 0 && (!vpn || ref.Name != "russia") {
					exit = domain.RouteDirect
				}
				p.Rules = append(p.Rules, domain.Rule{Destination: key, Exit: domain.Route(exit)})
				p.RuleSets[key] = domain.RuleSet{Lists: []domain.RuleList{ref}}
			}
			body, err := json.Marshal(master.Change{Gateway: inv.ID, Action: "policy", Revision: revision, Resource: p})
			check(t, err)
			post(t, "/api", "application/json", string(body))
			revision++
			reply := syncState(t)
			check(t, a.accept(reply.Snapshot))
			target, _, err := a.loopTarget()
			check(t, err)
			saved := target.ByID()[fixtureAllowID]
			if len(reply.Snapshot.Sections) != 0 {
				t.Fatal("unchanged sections retransmitted")
			}
			if !slices.Equal(saved.Rules, p.Rules) {
				t.Fatal("rule order or actions changed")
			}
			for _, rule := range saved.Rules {
				if len(saved.RuleSets[rule.Destination].Targets) == 0 && len(saved.RuleSets[rule.Destination].Parts) == 0 {
					t.Fatal("empty published list")
				}
			}
			for range 2 {
				hello.Report, err = a.reconcile(w)
				check(t, err)
				if hello.Report.Applied != revision {
					t.Fatal("separate rules not applied")
				}
			}
			t.Logf("applied=%d rules=%d snapshot=%d", revision, len(saved.Rules), len(reply.Snapshot.Body))
			measure("split")
			if vpn {
				cfg := a.renderProfile(&syncwire.Ticket{}, target.index[fixtureClientID], target.index[fixtureWgID], saved.PolicyConfig, &syncwire.Transfer{})
				if cfg.File == "" {
					t.Fatal("empty test profile")
				}
				check(t, os.WriteFile(filepath.Join(a.Dir, "test-wg.conf"), []byte(cfg.File), 0o600))
			}
			if os.Getenv("NETARO_CATALOG_LOAD") == "yes" {
				ins := &w.inspection
				flow := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.77.0.2:40001")}
				for j := range 200 {
					start := time.Now()
					name := fmt.Sprintf("load%d.ru", j%100)
					q := dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
					msg := dnsmessage.Message{ID: uint16(j), Response: true, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
						{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{198, 19, 1, byte(j + 1)}}},
					}}
					data, err := msg.Pack()
					check(t, err)
					ins.mu.Lock()
					client := ins.clients[flow.dst.Addr()]
					ins.mu.Unlock()
					if client.dynamic == nil {
						t.Fatal("missing dynamic client")
					}
					ins.rememberQuestion(client, connection{flow.dst, flow.src}, msg.ID, name, q.Type)
					ins.mu.Lock()
					binding, ok := ins.learn(client, flow, data, start.Unix())
					ins.mu.Unlock()
					if !ok || binding.key.Name != name {
						t.Fatal("DNS learning failed", name)
					}
					check(t, w.route(target.index, map[uuid.UUID]bool{}))
					if j%20 == 0 {
						hello.Report, err = a.reconcile(w)
						check(t, err)
						syncState(t)
					}
					time.Sleep(50*time.Millisecond - time.Since(start))
				}
				measure("dns")
				rules, err := runTool("", "nft", "-nn", "list", "table", "inet", iface(inv.ID))
				check(t, err)
				if !strings.Contains(rules, "198.19.1.200") || strings.Contains(rules, "198.19.1.1,") {
					t.Fatal("DNS rotation failed")
				}
			}
		})
	}

	if dest := os.Getenv("NETARO_CATALOG_EXPORT"); dest != "" && !t.Failed() {
		ts.Close()
		check(t, m.Close())
		check(t, a.DB.Close())
		check(t, os.Rename(m.Dir, filepath.Join(dest, "master")))
		check(t, os.Rename(a.Dir, filepath.Join(dest, "agent")))
	}
}

func catalogMeter(t *testing.T) func(string) {
	read := func(name, format string) int64 {
		b, err := os.ReadFile("/sys/fs/cgroup/" + name)
		if err != nil {
			return 0
		}
		var n int64
		fmt.Sscanf(string(b), format, &n)
		return n
	}
	cpu := func() int64 { return read("cpu.stat", "usage_usec %d") }
	start, prev := time.Now(), cpu()
	return func(label string) {
		now, total := time.Now(), cpu()
		elapsed := now.Sub(start).Seconds()
		t.Logf("phase=%s wall=%.3fs cpu=%.1f%% cpu_s=%.3f current=%d peak=%d", label, elapsed, float64(total-prev)/1e4/elapsed, float64(total-prev)/1e6, read("memory.current", "%d"), read("memory.peak", "%d"))
		start, prev = now, total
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
		// Large policies use named nftables sets. Inspect only a set
		// referenced by a drop rule in the requested direction.
		if strings.HasPrefix(values, "@policy_addr_") {
			name, _, _ := strings.Cut(values[1:], " ")
			_, body, found := strings.Cut(rules, "set "+name+" {")
			body, _, _ = strings.Cut(body, "}")
			_, values, ok = strings.Cut(body, "elements = {")
			if !found {
				t.Fatalf("missing set %s", name)
			}
			// A mixed rule also references reserved DNS sets, which are
			// empty before the first answer. Verify every expected prefix
			// against the union of the populated sets below.
			if !ok {
				continue
			}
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
