package agent

import (
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
)

// This test owns both namespaces and the Docker daemon of a disposable VM.
func TestGuestAWGSwitch(t *testing.T) {
	if os.Getenv("NETARO_AWG_GUEST") != "yes" {
		t.Skip("requires tests/awg-kernel.sh")
	}
	pinAWGFixture(t)
	if !kernelAWGAvailable() {
		t.Fatal("missing amneziawg module or tools")
	}
	for _, kind := range []string{domain.KindAWG15, domain.KindAWG20, domain.KindAWG31} {
		if !t.Run(kind, func(t *testing.T) { guestSwitch(t, kind) }) {
			t.FailNow()
		}
	}
}

// Fail the last startup check after the real interface has been created.
type rejectAWGLaunch struct {
	engine
	kernel   bool
	rejected bool
}

func (h *rejectAWGLaunch) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	st, err := h.engine.ensure(v, index)
	if err == nil && v.SupportsKernelAWG() && v.KernelAWG == h.kernel {
		h.rejected = true
		return domain.Status{}, errors.New("injected startup failure")
	}
	return st, err
}

func guestSwitch(t *testing.T, kind string) {
	m := freshMaster(t)
	inv, e := m.Invite()
	check(t, e)
	a := freshAgent(t, inv)
	w := newGateway(hostRuntime{n: a})
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	hello := syncwire.Hello{Version: syncwire.Contract, ID: inv.ID, Epoch: inv.Epoch, Token: inv.Token}
	syncState := func() syncwire.Reply {
		t.Helper()
		hello.Capabilities = detect()
		reply, err := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), hello)
		check(t, err)
		hello.Token = ""
		return reply
	}
	syncState()
	revision := 0
	change := func(action string, resource domain.Resource) {
		t.Helper()
		check(t, m.Change(master.Change{Gateway: inv.ID, Owner: fixtureAliceID, Action: action, Revision: revision, Resource: resource}))
		revision++
	}
	apply := func() {
		t.Helper()
		reply := syncState()
		if reply.Snapshot == nil {
			t.Fatalf("no snapshot for revision %d", revision)
		}
		check(t, a.accept(reply.Snapshot))
		for range 2 {
			hello.Report, e = a.reconcile(w)
			check(t, e)
			if hello.Report.Revision != revision || !hello.Report.FullyApplied() {
				t.Fatalf("revision %d not applied: %+v", revision, hello.Report.Status)
			}
		}
		syncState()
	}
	change("user", domain.Resource{ID: fixtureAliceID})
	change("device", domain.Resource{ID: fixtureMobileID})
	s := example()
	server := s.Items[0]
	server.Kind = kind
	server.Jc, server.Jmin, server.Jmax = 3, 16, 64
	server.S1, server.S2, server.H1, server.H4 = "18", "27", "1234567", "7654321"
	s.Items[1].DockerClients = true
	s.Items[1].DownloadKB = 512
	s.Items[1].Outbound = "198.18.2.1"
	s.Items[2].Inbound = "198.18.1.1"
	server.ClientMTU, server.ClientKeepalive = 1360, 25
	server.Endpoint = "198.18.1.1"
	change("create", server)
	change("create", s.Items[1])
	change("create", s.Items[2])
	var profile, pk string
	for round, kernel := range []bool{false, false, true, true, false} {
		t.Logf("step %d kernel=%t", round, kernel)
		switch {
		case round%2 == 1:
			change(master.ActionAWGEngine, domain.Resource{ID: server.ID, KernelAWG: !kernel})
			check(t, a.accept(syncState().Snapshot))
			h := &rejectAWGLaunch{engine: w, kernel: !kernel}
			hello.Report, e = a.reconcile(h)
			check(t, e)
			if !h.rejected || hello.Report.FullyApplied() {
				t.Fatal("expected failed AWG switch", hello.Report)
			}
			reply := syncState()
			if reply.Snapshot == nil {
				t.Fatal("master did not acknowledge rollback", hello.Report.Status)
			}
			revision++
			check(t, a.accept(reply.Snapshot))
			hello.Report, e = a.reconcile(w)
			check(t, e)
			if hello.Report.Revision != revision || !hello.Report.FullyApplied() {
				t.Fatal("rollback not applied", hello.Report.Status)
			}
			syncState()
			t.Log("automatic rollback confirmed")
		case round > 0:
			change(master.ActionAWGEngine, domain.Resource{ID: server.ID, KernelAWG: kernel})
			apply()
		default:
			apply()
		}
		dev := iface(server.ID)
		out, err := w.wg.control(server.ID, "show", dev, "public-key")
		check(t, err)
		if round == 0 {
			pk = out
			profile = a.export(&syncwire.Ticket{ID: fixtureClientID, Generation: 1}, hello.Report).File
			for _, want := range []string{"S1 = 18\n", "H4 = 7654321\n", "Jc = 3\n", "Jmin = 16\n", "Jmax = 64\n", "MTU = 1360\n", "PersistentKeepalive = 25\n"} {
				if !strings.Contains(profile, want) {
					t.Fatalf("missing client option %s", want)
				}
			}
			if kind == domain.KindAWG31 && (!strings.Contains(profile, "HeaderProtectionKey = ") || !strings.Contains(profile, "RandomTrailers = on")) {
				t.Fatal("missing AWG 3.1 profile options")
			}
			if pk == "" || profile == "" {
				t.Fatal("missing identity or profile")
			}
		}
		if out != pk {
			t.Fatal("server key changed")
		}
		links, err := runTool("", "ip", "-o", "link", "show", "type", "amneziawg")
		check(t, err)
		if strings.Contains(links, dev) != kernel {
			t.Fatal("wrong engine", links)
		}
		port, err := w.wg.control(server.ID, "show", dev, "listen-port")
		check(t, err)
		if port != "51111" {
			t.Fatal("port changed", port)
		}
		if err := m.Change(master.Change{Gateway: inv.ID, Revision: revision, Action: "listener", Resource: domain.Resource{ID: server.ID, Kind: kind, ListenerConfig: domain.ListenerConfig{Endpoint: server.Endpoint, Port: server.Port, KernelAWG: !kernel}}}); err == nil {
			t.Fatal("live switch was allowed")
		}
		guestPing(t, profile, kernel, func() {
			hello.Report, e = a.reconcile(w)
			check(t, e)
			if hello.Report.Revision != revision || !hello.Report.FullyApplied() {
				t.Fatal("lost revision under load")
			}
			syncState()
		})
		w.trafficHash = ""
		rows := w.ruleTraffic(s.ByID())
		if len(rows) == 0 || rows[0].Up == 0 || rows[0].Down == 0 {
			t.Fatal("missing rule traffic", rows)
		}
		if len(w.destinations) == 0 || w.destinations[0].Address != "198.18.2.2" || w.destinations[0].Up == 0 || w.destinations[0].Down == 0 {
			t.Fatal("missing destination", w.destinations)
		}
	}
	change("stop", domain.Resource{ID: server.ID})
	apply()
	if _, err := runTool("", "ip", "link", "show", iface(server.ID)); err == nil {
		t.Fatal("server still present")
	}
	for _, suffix := range []string{"", "hold", "acct"} {
		_, err := runTool("", "nft", "delete", "table", "inet", iface(inv.ID)+suffix)
		check(t, err)
	}
}

func guestPing(t *testing.T, profile string, kernel bool, refresh func()) {
	t.Helper()
	out, err := runTool(profile, "ip", "netns", "exec", "client", "bash", "-euc", `
 ip link add peer type amneziawg

 sed '/^Address/d; /^MTU/d' | awg setconf peer /dev/stdin
 ip addr add 10.77.0.2/32 dev peer
 ip link set peer mtu 1360 up
 ip route add 198.18.2.2/32 dev peer
 ping -c 2 -i .2 -W 1 198.18.2.2
 awg show peer latest-handshakes | awk '$2>0{ok=1} END{exit !ok}'`)
	check(t, err)

	if !strings.Contains(out, ", 0% packet loss") {
		t.Fatal(out)
	}
	t.Log("handshake confirmed, 2/2 pings received")
	defer func() { _, e := runTool("", "ip", "-n", "client", "link", "del", "peer"); check(t, e) }()
	if !kernel || os.Getenv("NETARO_AWG_SOAK") != "yes" {
		return
	}
	start := time.Now()
	count := 0
	for time.Since(start) < 150*time.Second {
		out, e := runTool("", "ip", "netns", "exec", "client", "ping", "-c", "50", "-s", "1200", "-i", "0.02", "-W", "1", "198.18.2.2")
		check(t, e)
		if !strings.Contains(out, ", 0% packet loss") {
			t.Fatal(out)
		}
		count += 50
		refresh()
	}
	t.Logf("kernel load duration=%v packets=%d loss=0", time.Since(start), count)
}
