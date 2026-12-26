package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

type warpFixture func(*http.Request) (*http.Response, error)

func (f warpFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWarpRegistration(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"revision": {"0"}, "gateway": {fixtureGwID.String()}, "address": {"10.11.0.1/24"}, "name": {"Warp"}, "port": {"51820"}}
	count, deleted := 0, 0
	valid := false
	client := &http.Client{Transport: warpFixture(func(r *http.Request) (*http.Response, error) {
		count++
		response := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}
		if r.Method == http.MethodDelete {
			if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.String() != warpRegistrationURL+"/test-id" {
				t.Fatal("cleanup")
			}
			deleted++
			return response, nil
		}
		if r.Method != "POST" || r.URL.String() != warpRegistrationURL {
			t.Fatal("request")
		}
		public := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
		host := "127.0.0.1:2408"
		if valid {
			host = "162.159.192.1:2408"
		}
		response.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"id":"test-id","token":"fixture","config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"%s","endpoint":{"v4":"%s"}}]}}`, public, host)))
		return response, nil
	})}
	call := func(want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, nil)
		r.PostForm = form
		w := httptest.NewRecorder()
		n.registerWarp(w, r, client)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	call(400)
	form.Set("terms", "yes")
	form.Set("id", "invalid")
	call(409)
	if count != 0 {
		t.Fatal("invalid exit ID reached the provider")
	}
	form.Del("id")
	call(409)
	if count != 2 || deleted != 1 {
		t.Fatal(count, deleted)
	}
	valid = true
	form.Del("port")
	call(204)
	call(409)
	if count != 3 {
		t.Fatal("duplicate registration")
	}
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	jobs, err := operations(tx, fixtureGwID, true)
	if err != nil || len(jobs) != 1 || jobs[0].Input != nil || jobs[0].Generation != 1 {
		t.Fatal("missing or unsafe import job", err)
	}
	n.attachInput(fixtureGwID, &jobs[0])
	if len(jobs[0].Input) != 44 {
		t.Fatal("missing key")
	}
}

func TestWarpProviderHostname(t *testing.T) {
	var d warpDevice
	if err := json.Unmarshal([]byte(`{"config":{"peers":[{"endpoint":{"host":"engage.cloudflareclient.com:2408"}}]}}`), &d); err != nil {
		t.Fatal(err)
	}
	calls := 0
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		calls++
		if network != "ip4" || name != "engage.cloudflareclient.com" {
			t.Fatal(network, name)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("162.159.192.1")}, nil
	}
	d.resolveEndpoint(t.Context(), lookup)
	ep := &d.Config.Peers[0].Endpoint
	if ep.V4 != "162.159.192.1:2408" {
		t.Fatal(ep.V4)
	}
	ep.V4, ep.Host = "", "untrusted.example:2408"
	d.resolveEndpoint(t.Context(), lookup)
	if calls != 1 || ep.V4 != "" {
		t.Fatal(calls, ep.V4)
	}
}
