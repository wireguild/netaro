package agent

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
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

func TestFormats(t *testing.T) {
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	a := freshAgent(t, i)
	w := newGateway(hostRuntime{n: a, labTarget: "198.18.14.2"})
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=?,capabilities=x'80',seen=1", domain.Digest(a.Cert))
	check(t, e)
	advertiseFeatures(t, m, i.ID.String())
	c := master.Change{Gateway: i.ID, Action: "user", Resource: domain.Resource{ID: fixtureOwnerID}, Batch: []master.Change{{Action: "device", Owner: fixtureOwnerID, Resource: domain.Resource{ID: fixturePhoneID}}, {Action: "create", Resource: domain.Resource{ID: fixtureAllowID, Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}}}
	servers := make([]domain.Resource, 0, 6)
	profiles := make([]domain.Resource, 0, 6)
	for j, kind := range []string{"wireguard", "awg3.1", "openvpn-udp", "vless", "shadowsocks", "ikev2"} {
		v := domain.Resource{ID: domain.LookupID(fmt.Sprintf("018f0001-0000-7000-8000-%012x", j)), Kind: kind, Address: fmt.Sprintf("10.%d.0.1/24", 90+j), Generation: 1, Port: 51000 + j, Endpoint: "198.18.13.1"}
		p := domain.Resource{ID: guestProfileID(j), Kind: "profile", Address: fmt.Sprintf("10.%d.0.2", 90+j), Generation: 1, Instance: v.ID, KeyGeneration: 1, Device: fixturePhoneID, Policy: fixtureAllowID}
		if v.IsIKE() {
			v.Port = 500
		}
		if v.IsProxy() {
			v.Address = ""
			if v.Kind == "vless" {
				v.SNI = "lab.test"
				v.Target = "198.18.14.2:443"
			}
			p.Address = ""
		}
		c.Batch = append(c.Batch, master.Change{Action: "create", Resource: v}, master.Change{Action: "create", Resource: p})
		servers = append(servers, v)
		profiles = append(profiles, p)
	}
	check(t, m.Change(c))
	env, e := m.delivery(syncwire.Hello{ID: i.ID, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
	check(t, e)
	check(t, a.accept(env))
	report := &domain.Report{Revision: 1, Applied: 1}
	dir := t.TempDir()
	if os.Getenv("XFRM_GUEST") == "1" {
		dir = "/tmp/six"
		check(t, os.Mkdir(dir, 0700))
	}
	write := func(name, value string) { check(t, os.WriteFile(dir+"/"+name, []byte(value), 0600)) }
	for j, v := range servers {
		p := profiles[j]
		report.Status = append(report.Status, domain.Status{ID: p.ID, Generation: 1, Applied: 1, State: domain.StateRunning})
		write(fmt.Sprintf("srv%d", j)+".name", iface(v.ID))
		switch {
		case v.IsProxy():
			cfg, e := w.xray.proxyConfig(v.XraySettings(), []domain.PeerSpec{p.Peer()})
			check(t, e)
			b, _ := json.Marshal(cfg)
			write(fmt.Sprintf("srv%d", j)+".json", string(b))
		case v.IsOpenVPN():
			ca, e := a.issue(v.Link(), namedKey("@ca"), 1)
			check(t, e)
			server, e := a.issue(v.Link(), namedKey("@server"), 1)
			check(t, e)
			write("peer2.cn", p.Email())
			write("server.ovpn", openConfig(v.Link(), ca, server, "10.92.0.0", "255.255.255.0"))
			crl, e := a.crl(v.Link())
			check(t, e)
			write("crl.pem", crl)
			_, e = a.issue(v.Link(), entityKey(p.ID), 1)
			check(t, e)
		case v.IsIKE():
			_, e := a.ikeFiles(v.Link(), []domain.PeerSpec{p.Peer()}, false)
			check(t, e)
			_, e = a.issue(v.Link(), entityKey(p.ID), 1)
			check(t, e)
		default:
			server, e := w.key(entityKey(v.ID), 1, true)
			check(t, e)
			client, e := w.key(entityKey(p.ID), 1, true)
			check(t, e)
			params := ""
			if v.Kind == "awg3.1" {
				params, e = w.wg.params(v.Link())
				check(t, e)
			}
			write(fmt.Sprintf("srv%d", j)+".conf", fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n%s[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", base64.StdEncoding.EncodeToString(server.Bytes()), v.Port, params, public(client), p.Address))
		}
	}
	srv := m.Server("")
	for _, path := range []string{"/console/state", "/api"} {
		req := httptest.NewRequestWithContext(t.Context(), "GET", "https://netaro.internal"+path, nil)
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
		res := httptest.NewRecorder()
		srv.Handler.ServeHTTP(res, req)
		if res.Code != 200 {
			t.Fatal(res.Code)
		}
		for _, secret := range []string{m.Admin, i.Token, base64.StdEncoding.EncodeToString(a.Storage), base64.StdEncoding.EncodeToString(a.Key), "PrivateKey =", "PRIVATE KEY", "vpn://", "vless://", "ss://"} {
			if secret != "" && strings.Contains(res.Body.String(), secret) {
				t.Fatal("secret in status response", path)
			}
		}
	}
	base := t.TempDir()
	check(t, nodestore.CreateBackupKey(base+"/key"))
	check(t, a.Backup(base+"/key", base+"/node"))
	box, e := nodestore.Vault(base + "/key")
	check(t, e)
	restored, b, e := unpack(box, base+"/node", "agent", base+"/restored")
	check(t, e)
	defer restored.DB.Close()
	restored.Storage = b.Storage
	for j, p := range profiles {
		form := url.Values{"id": {p.ID.String()}, "gateway": {i.ID.String()}, "format": {"file"}}
		req := httptest.NewRequestWithContext(t.Context(), "POST", "https://netaro.internal/export", strings.NewReader(form.Encode()))
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { srv.Handler.ServeHTTP(res, req); close(done) }()
		var ticket *syncwire.Ticket
		for range 500 {
			ticket = m.Pending(syncwire.Hello{ID: i.ID})
			if ticket != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if ticket == nil {
			t.Fatal("no request")
		}
		data := a.export(ticket, report)
		if data.File == "" || data.File != restored.export(ticket, report).File {
			t.Fatal("recovery mismatch", j)
		}
		m.Pending(syncwire.Hello{ID: i.ID, Transfer: data})
		<-done
		if res.Code != 200 || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(res.Code)
		}
		if j == 5 {
			r, e := zip.NewReader(bytes.NewReader(res.Body.Bytes()), int64(res.Body.Len()))
			check(t, e)
			if len(r.File) != 4 {
				t.Fatal("incomplete IKE bundle")
			}
		}
		write(fmt.Sprintf("peer%d", j), res.Body.String())
	}
}

func TestGuestPolicy(t *testing.T) {
	if os.Getenv("XFRM_GUEST") != "1" {
		t.Skip("guest only")
	}
	dir := "/tmp/account"
	first := os.Getenv("INITIAL") == "1"
	if first {
		check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-874a9ce4bb06"), Epoch: 1}))
	}
	a, e := openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	w := newGateway(hostRuntime{n: a, localXray: true})
	index := map[uuid.UUID]domain.Resource{fixtureAllowID: {ID: fixtureAllowID, Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}
	for j, kind := range []string{"wireguard", "awg3.1", "openvpn-udp", "vless", "shadowsocks", "ikev2"} {
		v := domain.Resource{ID: domain.LookupID(fmt.Sprintf("018f0001-0000-7000-8000-%012x", j)), Kind: kind}
		p := domain.Resource{ID: guestProfileID(j), Kind: "profile", Address: fmt.Sprintf("10.%d.0.2", 90+j), Owner: fixtureOwnerID, Instance: v.ID, Policy: fixtureAllowID, KeyGeneration: 1}
		if v.IsIKE() {
			p.Address = "10.80.0.3"
		}
		if !v.IsProxy() {
			if first {
				_, e = runTool("", "ip", "link", "set", iface(v.ID), "alias", "netaro:"+a.Link.ID.String()+":"+v.ID.String())
				check(t, e)
			}
		} else {
			p.Address = ""
		}
		if os.Getenv("LEASE") == "1" && j != 5 {
			p.Quota = 1 << 30
		}
		index[p.ID] = p
		index[v.ID] = v
	}
	if os.Getenv("STRICT") == "1" {
		index[fixtureAllowID] = domain.Resource{ID: fixtureAllowID, Kind: "policy", Direct: true, RequireDomain: true, RateKB: 4, DNS: "198.18.14.10", Domains: map[string][]string{"known.test": {"198.18.14.10"}}, Rules: []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("direct")}, {Destination: "known.test", Exit: domain.Route("direct")}}}
	}
	check(t, w.route(index, map[uuid.UUID]bool{}))
	if !first {
		for id, r := range w.usage {
			t.Log(id, r.RX, r.TX)
			if r.RX == 0 || r.TX == 0 {
				t.Fatal(id)
			}
		}
		if os.Getenv("LEASE") == "1" {
			ref, e := os.ReadFile("/tmp/reference")
			check(t, e)
			values := strings.NewReader(string(ref))
			for _, j := range []int{0, 1, 2, 5} {
				id := guestProfileID(j)
				var rx, tx uint64
				_, e = fmt.Fscan(values, &rx, &tx)
				check(t, e)
				st := w.usage[id]
				if st.RX != rx || st.TX != tx {
					t.Fatal(id, rx, tx, st.RX, st.TX)
				}
			}
			for _, j := range []int{3, 4} {
				id := guestProfileID(j)
				st := w.usage[id]
				if st.RX != 2*210*128+6 || st.TX != st.RX {
					t.Fatal(id, st)
				}
			}
			t.Log("reference counters match")
			for _, st := range w.usage {
				if st.Blocked != "" || st.RX < 210*128 || st.TX < 210*128 {
					t.Fatal("missing benchmark payload", st)
				}
			}
			check(t, os.WriteFile("/tmp/leased", []byte("ok"), 0600))
			time.Sleep(time.Minute)
		}
		if len(w.usage) != 6 {
			t.Fatal("missing counters")
		}
	}
}

func guestProfileID(j int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("018f0002-0000-7000-8000-%012x", j))
}
