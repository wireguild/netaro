package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/testsession"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"
)

func TestOperatorKey(t *testing.T) {
	m, aa := pair(t, 100)
	target := aa[0].Link.ID
	form := func(action string) string {
		v := url.Values{"action": {action}, "gateway": {target.String()}, "days": {"1"}, "id": {"0193dfcb-4593-79a4-b738-ab683ac30321"}, "password": {m.Admin}}
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/console/integrations", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		if w.Code != 200 {
			t.Fatal(action, w.Code)
		}
		var key string
		check(t, json.Unmarshal(w.Body.Bytes(), &key))
		return key
	}
	token := form("issue")
	post := func(c master.Change, want int) {
		b, err := json.Marshal(c)
		check(t, err)
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatal(c.Action, w.Code, w.Body.String())
		}
	}
	c := master.Change{Gateway: target, Revision: 2, Action: "stop", Resource: domain.Resource{ID: fixtureWg0ID}}
	post(master.Change{Gateway: aa[1].Link.ID, Revision: 2, Action: "stop", Resource: domain.Resource{ID: fixtureWg1ID}}, 409)
	c.Batch = []master.Change{{Action: "delete", Resource: domain.Resource{ID: fixtureWg0ID}}}
	post(c, 403)
	c.Batch = nil
	post(c, 204)
	form("withdraw")
	post(c, 401)
}
func TestDNSOptions(t *testing.T) {
	now := time.Now()
	w := newGateway(hostRuntime{n: freshAgent(t, nodestore.Invitation{})})
	w.lookup = func(ctx context.Context, dns, name string) ([]netip.Addr, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 200*time.Millisecond || dns != "8.8.8.8" || name != "example.org" {
			t.Error("wrong query")
		}
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	p := domain.PolicyConfig{DNS: "8.8.8.8", DNSTTL: 10, DNSTimeout: 200, DNSTCP: true, Domains: map[string][]string{"example.org": nil}}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): {Kind: "policy", ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), PolicyConfig: p}}
	w.prepare(idx, nil, now)
	answers := w.routeAnswers(idx)
	if _, ok := p.ResolveForTrace(answers, now.Unix()); !ok {
		t.Fatal("no DNS answer")
	}
	if _, ok := p.ResolveForTrace(answers, now.Unix()+10); ok {
		t.Fatal("expired answer")
	}
	p.DNSTCP = false
	if _, ok := p.ResolveForTrace(answers, now.Unix()); ok {
		t.Fatal("reused TCP answer")
	}
	p.DNSTTL = 61
	if p.ValidPolicy(nil) {
		t.Fatal("unchecked lifetime")
	}
}
