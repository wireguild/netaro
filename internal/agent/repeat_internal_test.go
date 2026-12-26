package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestRepeatGrantAndSnapshot(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	send := func() {
		totals, e := a.outgoing(now)
		check(t, e)
		if len(totals) != 1 {
			t.Fatal(totals)
		}
		r, e := a.reconcile(recorded{})
		check(t, e)
		ans, e := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Report: r, Totals: totals})
		check(t, e)
		a.applyGrants(ans, true, now, now)
		if ans.Snapshot != nil {
			check(t, a.accept(ans.Snapshot))
		}
	}
	send()
	if len(a.leases) == 0 {
		t.Fatal("precondition")
	}
	check(t, m.Change(master.Change{Gateway: a.Link.ID, Revision: 2, Action: "create", Resource: domain.Resource{Kind: "policy", ID: fixtureUnrelatedID, PolicyConfig: domain.PolicyConfig{Direct: true}}}))
	a.nextReport = time.Time{}
	send()
	if len(a.leases) == 0 {
		t.Error("grant lost when new snapshot coincides with report")
	}
}

func TestRepeatColdRollback(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Now()
	_, e := a.charge(map[uuid.UUID]domain.Resource{fixtureOldID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAID}}}, map[uuid.UUID]reading{fixtureOldID: {}}, now)
	check(t, e)
	check(t, a.DB.Close())
	b, e := openAgent(a.Dir)
	check(t, e)
	defer b.DB.Close()
	st, e := b.charge(map[uuid.UUID]domain.Resource{fixtureNewID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureBID, Expires: now.Unix() - 10}}}, map[uuid.UUID]reading{fixtureNewID: {}}, now.Add(-time.Hour))
	check(t, e)
	if st[fixtureNewID].Blocked == "" {
		t.Error("new source allowed after cold clock rollback")
	}
}

func TestRepeatIdleBackoff(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	v := domain.Resource{Kind: "shadowsocks", ID: fixtureSsID, Generation: 1}
	h := &broken{recorded: recorded{}}
	now := time.Now()
	_, e := a.start(h, v, map[uuid.UUID]domain.Resource{fixturePID: {Kind: "profile", ProfileConfig: domain.ProfileConfig{Instance: v.ID}}}, now)
	check(t, e)
	spy := &occupiedHost{recorded: recorded{}}
	st, e := a.start(spy, v, nil, now.Add(time.Second))
	check(t, e)
	if spy.removed == 0 && len(spy.recorded) == 0 {
		t.Error("idle stop skipped", st.Problem)
	}
}

func TestRepeatCatchAll(t *testing.T) {
	p := domain.PolicyConfig{Direct: true, Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}}, Rules: []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("pool")}}}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {Kind: "wg-exit", ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}}
	down := map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): true}
	var b strings.Builder
	p.WriteRules(&b, "match", fixtureClientID, idx, down, false, nil)
	if !strings.Contains(b.String(), "0.0.0.0/0 counter drop") || !p.Unavailable(idx, down) {
		t.Error("available despite", b.String())
	}
}

func TestRepeatInvalidReport(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	r, e := a.reconcile(recorded{})
	check(t, e)
	send := func() error {
		_, err := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Report: r, Capabilities: []syncwire.Capability{}})
		return err
	}
	check(t, send())
	requireFirstProfileStatus(t, m, "работает")
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET seen=1 WHERE id=?", nodestore.IDKey(a.Link.ID))
	check(t, e)
	r.Status[0].Generation++
	if send() == nil {
		t.Fatal("precondition")
	}
	requireFirstProfileStatus(t, m, "нет связи")
}

type repeatFence struct {
	occupiedHost
	holds int
}

func (h *repeatFence) fence(_ map[uuid.UUID]domain.Resource, p []domain.Resource) error {
	for _, v := range p {
		if v.ID == fixtureWgID {
			h.holds++
		}
	}
	return nil
}

func TestRepeatFallbackFence(t *testing.T) {
	s := example()
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	h := &repeatFence{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	s.Revision++
	s.Items[0].Generation++
	s.Items[0].Port++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(h)
	check(t, e)
	if r.Status[0].Applied != 1 {
		t.Fatal("precondition")
	}
	h.holds = 0
	for range 3 {
		_, e = a.reconcile(h)
		check(t, e)
	}
	if h.holds > 0 {
		t.Error("unchanged fallback was fenced", h.holds, "times")
	}
}

func TestRepeatAPI(t *testing.T) {
	m, aa := pair(t, 100)
	for _, tc := range []struct {
		field         string
		status, limit int
	}{
		{"", 400, 100},
		{`,"Global":0`, 204, 0},
	} {
		body := `{"Action":"global","Gateway":"` + aa[0].Link.ID.String() + `","Revision":2,"Resource":{"ID":"` + fixtureAliceID.String() + `"` + tc.field + `}}`
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api", strings.NewReader(body))
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		var limit int
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT global_limit FROM users WHERE id=?", nodestore.IDKey(fixtureAliceID)).Scan(&limit))
		if w.Code != tc.status || limit != tc.limit {
			t.Fatalf("field %q: status %d, limit %d", tc.field, w.Code, limit)
		}
	}
}

func TestRepeatOfflineRevoke(t *testing.T) {
	m, aa := pair(t, 100)
	check(t, m.Change(master.Change{Gateway: aa[0].Link.ID, Revision: 2, Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}))
	rows, e := m.OwnedProfiles(fixtureAliceID)
	check(t, e)
	for _, p := range rows {
		if p.Profile.String() == fixtureP0ID.String() && strings.HasPrefix(p.Status, "отозван") {
			t.Error(p.Status)
		}
	}
}

type repeatExit struct {
	broken
	cleanup int
}

func (h *repeatExit) remove(domain.Resource) error { h.cleanup++; return nil }

func TestRepeatExit(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	v := domain.Resource{Kind: "socks5-exit", ID: fixtureOutID, Generation: 1, Address: "10.88.0.1/24", Endpoint: "198.18.6.1:1234"}
	check(t, a.accept(domain.Pack(domain.Snapshot{ID: fixtureGwID, Epoch: 1, Revision: 1, Items: []domain.Resource{v}})))
	h := &repeatExit{recorded: recorded{}}
	for range 3 {
		_, err := a.reconcile(h)
		check(t, err)
	}
	if h.cleanup > 1 {
		t.Error(h.cleanup, "cleanups for", h.attempts, "launches")
	}
}

func TestExplicitLimits(t *testing.T) {
	for action, fields := range map[string]string{"global": `"Global":0`, "limit": `"Quota":0,"Expires":0`, "expire-device": `"Expires":0`, "expire-user": `"Expires":0`} {
		for _, v := range []string{"", strings.Replace(fields, "0", "null", 1), fields} {
			var c master.Change
			err := json.Unmarshal([]byte(`{"Batch":[{"Action":"`+action+`","Resource":{`+v+`}}]}`), &c)
			if (err == nil) != (v == fields) {
				t.Errorf("%s %q: %v", action, v, err)
			}
		}
	}
}

func TestConfirmedStop(t *testing.T) {
	v := domain.Resource{Kind: "profile", ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Generation: 2, Disabled: true}
	g := master.View{States: map[uuid.UUID]domain.Status{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): {Generation: 2, Applied: 2, State: "stopped"}}}
	if g.DisabledState(v) != "отозван" {
		t.Fatal(g.DisabledState(v))
	}
	v.Kind = "wireguard"
	if g.DisabledState(v) != "остановлен" {
		t.Fatal(g.DisabledState(v))
	}
	g.Stale = true
	if g.DisabledState(v) == "остановлен" {
		t.Fatal("stale confirmation")
	}
}

func TestRepeatHandshake(t *testing.T) {
	w := newGateway(hostRuntime{})
	calls := 0
	now := time.Unix(100, 0)
	w.linkCommand = func(uuid.UUID, ...string) (string, error) {
		calls++
		time.Sleep(1010 * time.Millisecond)
		return "key 101", nil
	}
	w.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if calls != 1 {
			t.Error("handshake checks before DNS", calls)
		}
		return []netip.Addr{netip.MustParseAddr("198.18.11.3")}, nil
	}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-ba2df4903a2c"): {Kind: "wg-exit", ID: uuid.MustParse("018f0000-0000-7000-8000-ba2df4903a2c"), ExitConfig: domain.ExitConfig{PublicKey: "key"}}}
	for i := range 2 {
		id := fmt.Sprint("p", i)
		idx[testResourceID(id)] = domain.Resource{ID: testResourceID(id), Kind: "policy", Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-ba2df4903a2c")}}, Domains: map[string][]string{"test.example": nil}}
	}
	_, down := w.prepare(idx, nil, now)
	if calls != 1 || len(down) != 0 {
		t.Fatal(calls, down)
	}
}

func TestShadowedDirect(t *testing.T) {
	p := domain.PolicyConfig{Direct: true, Rules: []domain.Rule{{Destination: "0.0.0.0/1", Exit: domain.Route("018f0000-0000-7000-8000-1f3055ba62bd")}, {Destination: "128.0.0.0/1", Exit: domain.Route("deny")}, {Destination: "0.0.0.0/0", Exit: domain.Route("direct")}}}
	if !p.Unavailable(nil, nil) {
		t.Fatal("unreachable direct route")
	}
	p.Rules = p.Rules[:1]
	if p.Unavailable(nil, nil) {
		t.Fatal("partial coverage")
	}
}

func TestRepeatReplies(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable network namespace")
	}
	idx := example().ByID()
	var rules strings.Builder
	policy := idx[fixtureAllowID]
	policy.Rules = []domain.Rule{{Destination: "198.18.11.2/32", Exit: domain.Route("deny")}}
	idx[fixtureAllowID] = policy
	replyRules(&rules, idx, nil, &rules, nil)
	if !strings.Contains(rules.String(), "ip daddr 10.77.0.2 ip saddr 198.18.11.2/32 counter drop") {
		t.Fatal(rules.String())
	}
	idx[fixtureWgID] = domain.Resource{ID: fixtureWgID, Kind: "shadowsocks"}
	_, err := runTool("", "ip", "addr", "add", "198.18.11.2/32", "dev", "lo")
	check(t, err)
	defer runTool("", "ip", "addr", "del", "198.18.11.2/32", "dev", "lo")
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(198, 18, 11, 2)})
	check(t, err)
	defer peer.Close()
	endpoint, ok := peer.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("UDP address")
	}
	client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, endpoint)
	check(t, err)
	defer client.Close()
	install := func(deny bool) {
		p := policy
		if !deny {
			p.Rules = nil
		}
		idx[fixtureAllowID] = p
		rules.Reset()
		fmt.Fprintf(&rules, "add table inet proof\ndelete table inet proof\ntable inet proof {\nchain tag { type filter hook output priority -150; udp dport %d ct mark set %d\n}\n", endpoint.Port, idx[fixtureClientID].Mark())
		writeDestinationSets(&rules, idx)
		replyRules(&rules, idx, nil, &rules, nil)
		rules.WriteString("}\n")
		_, err := runTool(rules.String(), "nft", "-f", "-")
		check(t, err)
	}
	install(false)
	defer runTool("", "nft", "delete", "table", "inet", "proof")
	_, err = client.Write([]byte("start"))
	check(t, err)
	buf := make([]byte, 16)
	check(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	_, addr, err := peer.ReadFromUDP(buf)
	check(t, err)
	for i, deny := range []bool{false, true, false} {
		if i > 0 {
			install(deny)
		}
		_, err = peer.WriteToUDP([]byte{byte(i)}, addr)
		check(t, err)
		check(t, client.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		n, err := client.Read(buf)
		if deny {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("reply after deny", n, err)
			}
		} else if err != nil || n != 1 || buf[0] != byte(i) {
			t.Fatal("missing reply", i, n, err)
		}
	}
}
