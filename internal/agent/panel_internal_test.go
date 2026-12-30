package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestLivePanel(t *testing.T) {
	if os.Getenv("NETARO_PANEL") != "yes" {
		t.Skip("requires disposable bridge")
	}
	m := freshMaster(t)
	keyFile := t.TempDir() + "/test.key"
	check(t, nodestore.CreateBackupKey(keyFile))
	t.Setenv("NETARO_BACKUP_KEY_FILE", keyFile)
	m.Recover = recoverReport
	s := m.Server("")
	ts := httptest.NewUnstartedServer(s.Handler)
	ts.TLS = s.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	i, e := m.Invite()
	check(t, e)
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", i))
	a, e := openAgent(dir)
	check(t, e)
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	addr := strings.TrimPrefix(ts.URL, "https://")
	_, e = exchange(t.Context(), c, addr, syncwire.Hello{Version: syncwire.Contract, ID: i.ID, Epoch: 1, Token: i.Token, Capabilities: detect()})
	check(t, e)
	check(t, a.DB.Close())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, dir, addr) }()
	defer func() {
		cancel()
		check(t, <-done)
	}()
	browser := testsession.New(t)
	var cookie *http.Cookie
	send := func(path, body, kind string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req, e := http.NewRequestWithContext(t.Context(), method, ts.URL+path, strings.NewReader(body))
		check(t, e)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("Content-Type", kind)
		res, e := browser.Do(c, req)
		check(t, e)
		defer res.Body.Close()
		b, e := io.ReadAll(res.Body)
		check(t, e)
		if res.StatusCode != want {
			t.Fatalf("%s got %d expected %d", path, res.StatusCode, want)
		}
		if path == "/login" {
			cookie = res.Cookies()[0]
		}
		return string(b)
	}
	send("/", "", "", 401)
	send("/login", url.Values{"password": {m.Admin}}.Encode(), "application/x-www-form-urlencoded", 204)
	if !strings.Contains(send("/console/state", "", "", 200), i.ID.String()) {
		t.Fatal("panel missing gateway")
	}
	rev := 0

	owner, device, server, policy, profile, egress, list := domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID()
	changeAPI := func(action string, v domain.Resource) {
		b, _ := json.Marshal(master.Change{Gateway: i.ID, Action: action, Owner: owner, Revision: rev, Resource: v})
		send("/api", string(b), "application/json", 204)
		rev++
	}
	changeAPI("user", domain.Resource{ID: owner})
	changeAPI("device", domain.Resource{ID: device})
	s1 := example()
	s1.Items[0].ID = server
	s1.Items[1].ID = policy
	s1.Items[2].ID = profile
	s1.Items[2].Instance = server
	s1.Items[2].Policy = policy
	s1.Items[2].Owner = owner
	s1.Items[2].Device = device
	s1.Items[0].Endpoint = "198.18.5.2"
	s1.Items[0].Listen = s1.Items[0].Endpoint
	s1.Items[1].DNS = "198.18.5.4"
	s1.Items[1].DNSFallback = "198.18.5.5"
	s1.Items[1].DNSRedirect = true
	s1.Items[1].DNSHistory = true
	amnezia := os.Getenv("NETARO_TEST_DNS") == "amnezia"
	if amnezia {
		s1.Items[1].DNS = domain.AmneziaDNS
		s1.Items[1].DNSFallback = ""
		s1.Items[1].DNSExit = domain.RouteTarget{ID: egress}
	} else if mode := os.Getenv("NETARO_TEST_DNS"); mode != "" {
		s1.Items[1].DNSTLS = mode == "dot"
		s1.Items[1].DNSHTTPS = mode == "doh"
		s1.Items[1].DNSTLSName = "dns.example"
		s1.Items[1].DNSFallbackTLSName = "dns.example"
	}
	if key := os.Getenv("EXIT_PEER"); key != "" {
		changeAPI("create", domain.Resource{ID: egress, Kind: "wg-exit", Address: "10.79.0.2/24", PublicKey: key, Endpoint: "198.18.5.4:52222", Port: 52223})
		s1.Items[1].Direct = false
		s1.Items[1].Rules = []domain.Rule{{Destination: "198.18.5.4/32", Exit: domain.RouteTarget{ID: egress}}}
	}
	s1.Items[1].Strict = true
	s1.Items[1].Domains = map[string][]string{"test.example": {"198.18.5.4"}, "subdomain:live.example": {}}
	exit := domain.RouteDirect
	if os.Getenv("EXIT_PEER") != "" {
		exit = egress.String()
	}
	s1.Items[1].Rules = append(s1.Items[1].Rules, domain.Rule{Destination: "test.example", Exit: domain.Route(exit)}, domain.Rule{Destination: "subdomain:live.example", Exit: domain.Route(exit)}, domain.Rule{Destination: "198.18.5.7/32", Exit: domain.Route("deny")})
	for _, v := range s1.Items {
		changeAPI("create", v)
	}
	send("/console/lists", url.Values{"password": {m.Admin}, "action": {"save"}, "updated": {"0"}, "id": {list.String()}, "entries": {"198.18.5.4/32"}}.Encode(), "application/x-www-form-urlencoded", 204)
	var lists []struct{ Updated int64 }
	check(t, json.Unmarshal([]byte(send("/console/lists", "", "", 200)), &lists))
	protect := url.Values{"password": {m.Admin}, "gateway": {i.ID.String()}, "revision": {strconv.Itoa(rev)}, "action": {"trial"}, "list": {list.String()}, "updated": {strconv.FormatInt(lists[0].Updated, 10)}, "targets": {s1.Items[0].ID.String()}}
	send("/console/protection", protect.Encode(), "application/x-www-form-urlencoded", 204)
	rev++
	var rx, tx uint64
	wait := func(traffic bool) {
		for range 220 {
			var views []master.View
			check(t, json.Unmarshal([]byte(send("/api", "", "", 200)), &views))
			r := views[0].Report
			if r.Applied == rev {
				if !traffic {
					return
				}
				for _, st := range r.Status {
					if st.ID.String() == profile.String() && st.RX > rx && st.TX > tx {
						rx, tx = st.RX, st.TX
						return
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no report revision %d, traffic=%t", rev, traffic)
	}
	form := url.Values{"id": {profile.String()}, "gateway": {i.ID.String()}}.Encode()
	for j := range 2 {
		wait(false)
		if j == 0 {
			values := url.Values{"action": {syncwire.ActionDiagnostics}, "id": {i.ID.String()}, "gateway": {i.ID.String()}, "revision": {strconv.Itoa(rev)}, "password": {m.Admin}}
			var info syncwire.Diagnostics
			check(t, json.Unmarshal([]byte(send("/console/maintenance", values.Encode(), "application/x-www-form-urlencoded", 200)), &info))
			if !strings.Contains(info.Ruleset, "vpn_sources") || !strings.Contains(info.Rules, "local") || !strings.Contains(info.Routes, "198.18.5.") {
				t.Fatal("missing network report", info.Error)
			}
			values.Set("action", syncwire.ActionReconcile)
			send("/console/maintenance", values.Encode(), "application/x-www-form-urlencoded", 204)
			policy := protection.Default()
			policy.Enabled = true
			policy.Rules = []protection.Rule{{Protocol: "both", Port: 2223, Deny: true}}
			for index, mode := range []string{"trial", "confirm"} {
				payload, _ := json.Marshal(protection.Change{Mode: mode, Revision: index, Policy: &policy})
				values := url.Values{"action": {protection.Action}, "id": {i.ID.String()}, "gateway": {i.ID.String()}, "revision": {strconv.Itoa(rev)}, "password": {m.Admin}, "policy": {string(payload)}}
				send("/console/maintenance", values.Encode(), "application/x-www-form-urlencoded", 204)
				for attempt := 0; ; attempt++ {
					host, err := runTool("", "nft", "list", "table", "inet", "netaro_host")
					if err == nil && strings.Contains(host, "2223") && strings.Contains(host, "goto candidate") == (index == 0) {
						break
					}
					if attempt > 80 {
						t.Fatalf("host %s failed: %v %s", mode, err, host)
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			rules, err := runTool("", "nft", "list", "chain", "inet", iface(i.ID), "vpn_sources")
			check(t, err)
			if !strings.Contains(rules, "@trial_") || !strings.Contains(rules, "198.18.5.4") {
				t.Fatal("missing source guard")
			}
		}
		if j == 0 && os.Getenv("EXIT_PEER") != "" {
			pub, err := runTool("", "wg", "show", iface(egress), "public-key")
			check(t, err)
			check(t, os.WriteFile("/tmp/exitpub", []byte(pub), 0o600))
			for attempt := 0; ; attempt++ {
				if _, err := os.Stat("/tmp/peer-ready"); err == nil {
					break
				}
				if attempt > 120 {
					t.Fatal("exit handshake timeout")
				}
				time.Sleep(100 * time.Millisecond)
			}
			if amnezia {
				// Resolve the static rule through the same tunnel after the peer is enrolled.
				s1.Items[1].Domains["test.example"] = nil
				changeAPI(domain.KindPolicy, s1.Items[1])
				wait(false)
			}
			via := i.ID.String() + "/" + egress.String()
			if !strings.Contains(send("/console/integrations", "", "", 200), via) {
				t.Fatal("missing Telegram tunnel")
			}
			payload := url.Values{"action": {"test-bot"}, "password": {m.Admin}, "token": {"123456:" + strings.Repeat("x", 32)}, "chat": {"123"}, "via": {via}}
			send("/console/integrations", payload.Encode(), "application/x-www-form-urlencoded", 200)
			t.Log("Telegram TLS delivery through WireGuard PASS")
			agent, err := openAgent(dir)
			check(t, err)
			_, applied, err := agent.Target()
			check(t, err)
			check(t, agent.publishArchive(t.Context(), c, addr, keyFile, applied))
			check(t, agent.DB.Close())
			payload.Set("action", "configure-bot")
			payload.Set("chat_id", "123")
			send("/console/integrations", payload.Encode(), "application/x-www-form-urlencoded", 200)
			send("/console/backup", "delivery=telegram&chat=123&password="+url.QueryEscape(m.Admin), "application/x-www-form-urlencoded", 204)
			t.Log("Encrypted Telegram ZIP through WireGuard PASS")
		}
		page := send("/console/state", "", "", 200)
		if !strings.Contains(page, `"Downloads":{"`+profile.String()+`":[{"ID":"file"`) || !strings.Contains(page, `"Device":"`+device.String()+`"`) {
			t.Fatal("applied profile unavailable in panel")
		}
		file := send("/export", form, "application/x-www-form-urlencoded", 200)
		if !strings.Contains(file, "PrivateKey = ") {
			t.Fatal("missing export")
		}
		check(t, os.WriteFile(fmt.Sprintf("/tmp/profile%d", j), []byte(file), 0o600))
		wait(true)
		_, err := os.Stat(fmt.Sprintf("/tmp/verified%d", j))
		for attempts := 0; err != nil && attempts < 200; attempts++ {
			time.Sleep(100 * time.Millisecond)
			_, err = os.Stat(fmt.Sprintf("/tmp/verified%d", j))
		}
		check(t, err)
		for attempt := range 50 {
			var views []master.View
			check(t, json.Unmarshal([]byte(send("/api", "", "", 200)), &views))
			var observations []domain.DNSObservation
			resolved := false
			for _, o := range views[0].Report.DNSHistory {
				if o.Name == "test.example" && o.Client == "" && o.Resolver == domain.AmneziaDNS && len(o.Addresses) == 1 && o.Addresses[0] == "198.18.5.4" {
					resolved = true
				}
				if o.Name == "test.example" && o.Client != "" {
					observations = append(observations, o)
				}
			}
			if len(observations) > j && (!amnezia || resolved) {
				o := observations[j]
				if o.Client != "10.77.0.2" || o.Profile != profile || o.Name != "test.example" || o.Resolver != s1.Items[1].DNS {
					t.Fatal(o)
				}
				break
			}
			if attempt == 49 {
				t.Fatalf("missing DNS observation: clients=%d, static=%v", len(observations), resolved)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if j == 0 {
			rules, err := runTool("", "nft", "list", "chain", "inet", iface(i.ID), "vpn_sources")
			check(t, err)
			if !strings.Contains(rules, "counter packets 1 ") {
				t.Fatalf("expected a blocked datagram: %s", rules)
			}
			body, err := json.Marshal(master.Change{Action: syncwire.ActionProbe, Gateway: i.ID, Revision: rev, RequestID: domain.NewID(), Resource: domain.Resource{ID: profile}})
			check(t, err)
			send("/api", string(body), "application/json", 204)
			for attempt := 0; ; attempt++ {
				var views []master.View
				check(t, json.Unmarshal([]byte(send("/api", "", "", 200)), &views))
				if len(views[0].Jobs) > 0 && views[0].Jobs[0].ValidMeasurement() {
					break
				}
				if attempt > 60 {
					t.Fatal("no ICMP measurement", views[0].Jobs)
				}
				time.Sleep(100 * time.Millisecond)
			}
			protect.Set("action", "confirm")
			protect.Set("revision", strconv.Itoa(rev))
			send("/console/protection", protect.Encode(), "application/x-www-form-urlencoded", 204)
			rev++
			wait(false)
			rules, err = runTool("", "nft", "list", "chain", "inet", iface(i.ID), "vpn_sources")
			check(t, err)
			if strings.Contains(rules, "@trial_") || !strings.Contains(rules, "198.18.5.4") {
				t.Fatal("not confirmed")
			}
			changeAPI("rotate", domain.Resource{ID: profile})
		}
	}
	changeAPI("revoke", domain.Resource{ID: profile})
	send("/export", form, "application/x-www-form-urlencoded", 403)
	wait(false)
	if strings.Contains(send("/console/state", "", "", 200), `"Downloads":{"`+profile.String()+`":`) {
		t.Fatal("revoked profile still offered in panel")
	}
	peers, e := runTool("", "wg", "show", iface(server), "peers")
	check(t, e)
	if peers != "" {
		t.Fatal("revoked peer active")
	}
}

func TestHTTPDestination(t *testing.T) {
	if os.Getenv("NETARO_HTTP_TARGET") != "yes" {
		t.Skip("requires disposable bridge")
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt)
	defer stop()
	startTestServices(t)
	srv := &http.Server{Addr: "198.18.5.4:80", ReadHeaderTimeout: 4 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "received ", r.Host) })}
	defer context.AfterFunc(ctx, func() { _ = srv.Close() })()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}
