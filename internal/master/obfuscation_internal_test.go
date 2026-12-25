package master

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestEditObfuscationForm(t *testing.T) {
	for _, kind := range []string{domain.KindAWG31, domain.ExitAWG, domain.KindWireGuard} {
		t.Run(kind, func(t *testing.T) {
			n := testPanel(t)
			if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
				t.Fatal(err)
			}
			modernGateways(t, n)
			v := domain.Resource{Kind: kind, ID: domain.NewID(), Endpoint: "192.0.2.1", Port: 51115, Address: "10.7.0.1/24"}
			if v.IsExit() {
				v.Endpoint += ":51820"
				v.PublicKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
			}
			if err := n.Change(Change{Action: domain.ActionCreate, Resource: v, Gateway: fixtureGwID, displayName: "VPN"}); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"action": {"obfuscation"}, "replace": {"obfuscation"}, "id": {v.ID.String()}, "gateway": {fixtureGwID.String()}, "revision": {"1"}, "jc": {"4"}, "jmin": {"12"}, "jmax": {"64"}, "h1": {"17"}, "i1": {"<r 12>"}, "randomtrailers": {"off"}, "rotateheader": {"on"}}
			send := func(code int) {
				t.Helper()
				req := httptest.NewRequestWithContext(t.Context(), "POST", "/change", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Accept", "application/json")
				testsession.Authenticate(t, n.ServeAdmin, n.Admin, req)
				w := httptest.NewRecorder()
				n.ServeAdmin(w, req)
				if w.Code != code {
					t.Fatal(w.Code, w.Body.String())
				}
			}
			if !v.IsExit() {
				send(409)
				if err := n.Change(Change{Action: ActionStop, Resource: v, Revision: 1, Gateway: fixtureGwID}); err != nil {
					t.Fatal(err)
				}
				form.Set("revision", "2")
				form.Set("profileoptions", "on")
				form.Set("clientmtu", "1376")
				form.Set("clientkeepalive", "25-35")
			}
			if !v.IsAWG() {
				send(409)
				return
			}
			form.Set("i2", "<r 1>\nPrivateKey = x")
			send(409)
			form.Del("i2")
			send(204)
			send(409)
			tx, err := n.DB.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			saved, found, err := nodestore.FindResource(tx, fixtureGwID, v.ID)
			if v.IsInstance() && (saved.ClientMTU != 1376 || saved.ClientKeepalive != 25 || saved.ClientKeepaliveMax != 35) {
				t.Fatal("missing profile settings")
			}
			if err != nil || !found || saved.H1 != "17" || saved.Jc != 4 || saved.HeaderVersion != 2 || !strings.Contains(saved.AWGOptions, "RandomTrailers") || saved.Endpoint != v.Endpoint || saved.PublicKey != v.PublicKey || saved.Disabled == v.IsExit() {
				t.Fatalf("incorrect edit: %+v %v", saved, err)
			}
		})
	}
}

func TestClientKeepaliveRange(t *testing.T) {
	for _, tc := range []struct {
		kind, interval string
		valid          bool
	}{
		{domain.KindAWG31, "25-35", true}, {domain.KindAWG31, "0-35", false}, {domain.KindAWG31, "30-10", false}, {domain.KindAWG31, "30-", false}, {domain.KindAWG31, "1-65536", false}, {domain.KindAWG20, "25-35", false}, {domain.KindWireGuard, "25-35", false}, {domain.KindWireGuard, "25", true},
	} {
		c := Change{Action: ActionListener}
		f := url.Values{"kind": {tc.kind}, "clientmtu": {"1376"}, "clientkeepalive": {tc.interval}}
		valid := c.ReadListenerForm(f.Get) == nil && c.Resource.ValidShape()
		if valid != tc.valid || valid && (c.Resource.ClientMTU != 1376 || c.Resource.ClientKeepalive != 25 || tc.kind == domain.KindAWG31 && c.Resource.ClientKeepaliveMax != 35) {
			t.Errorf("bad interval %+v", tc)
		}
	}
}

func TestGeneratedAWGListener(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	id := domain.NewID()
	f := url.Values{"kind": {domain.KindAWG31}, "id": {id.String()}, "awgsettings": {"on"}, "endpoint": {"192.0.2.1"}, "port": {"51115"}, "address": {"10.7.0.1/24"}, "jc": {"4"}, "jmin": {"10"}, "jmax": {"50"}, "s1": {"12"}, "s2": {"12"}, "s3": {"12"}, "s4": {"12"}, "h1": {"1"}, "h2": {"2"}, "h3": {"3"}, "h4": {"4"}, "i1": {"<r 12>"}, "rekeytimeout": {"7-9"}}
	submit := func(action string, rev int) {
		t.Helper()
		c := Change{Action: action, Revision: rev, Gateway: fixtureGwID, displayName: "AWG"}
		if err := c.ReadListenerForm(f.Get); err != nil {
			t.Fatal(err)
		}
		if err := n.Change(c); err != nil {
			t.Fatal(action, err)
		}
	}
	read := func() domain.Resource {
		t.Helper()
		tx, err := n.DB.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		v, found, err := nodestore.FindResource(tx, fixtureGwID, id)
		if !found || err != nil {
			t.Fatal("missing server", err)
		}
		return v
	}
	submit(domain.ActionCreate, 0)
	v := read()
	if v.Jc != 4 || v.HeaderVersion != 0 || !strings.Contains(v.AWGOptions, "7-9") {
		t.Fatal("wrong preview", v)
	}
	submit(ActionStop, 1)
	f.Set("rotateheader", "on")
	f.Set("jc", "6")
	f.Set("rekeytimeout", "3-7")
	submit(ActionListener, 2)
	v = read()
	if v.Jc != 6 || v.HeaderVersion != 2 || !strings.Contains(v.AWGOptions, "3-7") || !strings.Contains(v.AWGOptions, "I1") {
		t.Fatal("rotation or preview lost", v)
	}
	f.Del("rotateheader")
	f.Del("awgsettings")
	f.Set("port", "51116")
	submit(ActionListener, 3)
	again := read()
	if again.HeaderVersion != 2 || again.AWGOptions != v.AWGOptions {
		t.Fatal("unrelated edit changed AWG settings")
	}
}
