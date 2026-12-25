package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestListenerReservations(t *testing.T) {
	x := domain.Resource{ID: fixtureFirstID, Kind: domain.KindVLESS, Generation: 1, Listen: "198.18.0.1", Port: 443, SNI: "lab.test", Target: "198.18.0.9:443"}
	y := x
	y.ID = fixtureSecondID
	y.Listen = "198.18.0.2"
	z := example().Items[0]
	z.Port = 443
	for _, tc := range []struct {
		name string
		a    domain.Resource
		b    domain.Resource
		ok   bool
	}{
		{"different IPs", x, y, true},
		{"different transports", x, z, true},
		{"wildcard", x, domain.Resource{ID: fixtureAnyID, Kind: "openvpn-tcp", Port: 443}, false},
		{"both transports", z, domain.Resource{ID: fixtureSsID, Kind: "shadowsocks", Port: 443}, false},
		{"API", x, domain.Resource{ID: fixtureApiID, Kind: "openvpn-tcp", Port: x.Link().APIPort()}, false},
		{"fixed IKE", domain.Resource{ID: fixtureIkeID, Kind: "ikev2", Port: 500}, domain.Resource{ID: fixtureVpnID, Kind: domain.KindWireGuard, Port: 4500}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pair := range [][2]domain.Resource{{tc.a, tc.b}, {tc.b, tc.a}} {
				m := domain.NewPortManager(0)
				if !m.Reserve(pair[0]) || m.Reserve(pair[1]) != tc.ok {
					t.Fatal("unexpected reservation result")
				}
			}
		})
	}
	if domain.NewPortManager(443).Reserve(x) {
		t.Fatal("panel collision")
	}
	if (domain.Binding{Transport: domain.TransportTCP, Address: x.Listen, Port: 443}).MatchesSocket("020012C6") || !(domain.Binding{Transport: domain.TransportTCP, Address: x.Listen, Port: 443}).MatchesSocket("010012C6") {
		t.Fatal("proc address mismatch")
	}
}

func TestListenerAllocation(t *testing.T) {
	n := freshMaster(t)
	inv, err := n.InviteLocal()
	check(t, err)
	_, err = n.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=X'01'")
	check(t, err)
	advertiseFeatures(t, n, inv.ID.String())
	n.PanelPort = 10000
	first := example().Items[0]
	first.Listen = "198.18.5.2"
	first.Endpoint = "203.0.113.2"
	first.Port = 443
	second := first
	second.ID = fixtureOtherID
	second.Address = "10.78.0.1/24"
	second.Listen = "198.18.5.3"
	add := master.Change{Gateway: inv.ID, Action: domain.ActionCreate, Resource: first}
	check(t, n.Change(add))
	check(t, n.Change(add))
	add.Resource = second
	add.Revision = 1
	check(t, n.Change(add))
	add.Revision = 2
	add.AutoPort = true
	add.Resource = domain.Resource{ID: fixtureOvpnID, Kind: "openvpn-tcp", Address: "10.79.0.1/24", Endpoint: first.Endpoint, Listen: first.Listen}
	check(t, n.Change(add))
	check(t, n.Change(add))
	read := func(id string) domain.Resource {
		var raw []byte
		check(t, n.DB.QueryRowContext(context.Background(), "SELECT config FROM resources WHERE id=?", nodestore.IDKey(domain.LookupID(id))).Scan(&raw))
		var r domain.Resource
		check(t, nodestore.DecodeResource(raw, &r))
		return r
	}
	a, b, c := read(first.ID.String()), read(second.ID.String()), read(fixtureOvpnID.String())
	if a.LocalPort == 0 || b.LocalPort == 0 || a.LocalPort == b.LocalPort || c.Port != 10001 || a.Port != b.Port {
		t.Fatal(a, b, c)
	}
	edit := master.Change{Gateway: inv.ID, Revision: 3, Action: master.ActionListener, Resource: b}
	edit.Resource.Listen = a.Listen
	if n.Change(edit) == nil {
		t.Fatal("edited live listener")
	}
	check(t, n.Change(master.Change{Gateway: inv.ID, Revision: 3, Action: master.ActionStop, Resource: b}))
	edit.Revision++
	if n.Change(edit) == nil || read(b.ID.String()).Listen != b.Listen {
		t.Fatal("duplicate committed")
	}
	edit.Resource.Listen = "198.18.5.4"
	check(t, n.Change(edit))
	if read(b.ID.String()).Listen != edit.Resource.Listen {
		t.Fatal("new listen lost")
	}
}

func TestListenerForm(t *testing.T) {
	form := url.Values{
		"id": {fixtureWgID.String()}, "listen": {"198.18.6.2"}, "endpoint": {"203.0.113.1"},
		"autoport": {"on"}, "fallbacks": {`[{"dest":"127.0.0.1:8080"}]`},
	}
	c := master.Change{Action: master.ActionListener}
	check(t, c.ReadListenerForm(form.Get))
	if !c.AutoPort || c.Resource.Listen != form.Get("listen") || c.Resource.Endpoint != form.Get("endpoint") || len(c.Resource.Fallbacks) != 1 {
		t.Fatal(c)
	}
	for key, bad := range map[string]string{"port": "443", "localport": "bad", "fallbacks": `[{"destination":"127.0.0.1:8080"}]`} {
		f := form
		f.Set(key, bad)
		if c.ReadListenerForm(f.Get) == nil {
			t.Fatal("accepted invalid field", key)
		}
		f.Del(key)
	}
}

func TestListenerFallbacks(t *testing.T) {
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-db6756584c1f"), Kind: domain.KindVLESS, Generation: 1, Port: 443, Listen: "198.18.8.2", Target: "198.18.8.4:443", SNI: "lab.test"}
	v.Fallbacks = []domain.XrayFallback{{Name: v.SNI, ALPN: "http/1.1", Path: "/ws", Dest: "127.0.0.1:8080", Xver: 1}, {Dest: "127.0.0.1:8080"}}
	if !domain.NewPortManager(0).Reserve(v) {
		t.Fatal("allowed routes rejected")
	}
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	g := newGateway(hostRuntime{n: a})
	cfg, err := g.xray.proxyConfig(v.XraySettings(), nil)
	check(t, err)
	raw, err := json.Marshal(cfg)
	check(t, err)
	if !strings.Contains(string(raw), `"listen":"198.18.8.2"`) || !strings.Contains(string(raw), `"fallbacks":[{"name":"lab.test","alpn":"http/1.1","path":"/ws","dest":"127.0.0.1:8080","xver":1}`) {
		t.Fatal("missing Xray settings")
	}
	if domain.NewPortManager(8080).Reserve(v) {
		t.Fatal("panel exposed")
	}
	backend := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d"), Kind: "openvpn-tcp", Port: 8080}
	for _, pair := range [][2]domain.Resource{{v, backend}, {backend, v}} {
		m := domain.NewPortManager(0)
		if !m.Reserve(pair[0]) || m.Reserve(pair[1]) {
			t.Fatal("fallback shadows a managed listener")
		}
	}
	for _, bad := range []domain.XrayFallback{
		{Dest: "192.0.2.1:80"}, {Dest: "127.0.0.1:0"}, {Dest: fmt.Sprintf("127.0.0.1:%d", v.Link().APIPort())},
		{Dest: "127.0.0.1:80", Path: "ws"}, {Dest: "127.0.0.1:80", ALPN: "h2", Path: "/ws"}, {Dest: "127.0.0.1:80", Xver: 3},
	} {
		v.Fallbacks = []domain.XrayFallback{bad}
		if domain.NewPortManager(0).Reserve(v) {
			t.Fatalf("invalid fallback accepted: %+v", bad)
		}
	}
}

func TestListenerUDP(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	addresses := []string{"198.18.17.1", "198.18.17.2"}
	if os.Getenv("NETARO_DUAL_STACK") == "yes" {
		addresses[1] = "2001:db8:17::2"
	}
	for i, addr := range addresses {
		_, err := runTool("", "ip", "addr", "add", domain.HostPrefix(addr), "dev", "lo")
		check(t, err)
		defer runTool("", "ip", "addr", "del", domain.HostPrefix(addr), "dev", "lo")
		server, peer := s.Items[0], s.Items[2]
		server.Listen, server.Endpoint, server.Port, server.LocalPort = addr, addr, 54443, 31001+i
		if i == 0 {
			s.Items[0] = server
			continue
		}
		server.ID, server.Address = fixtureWg1ID, "10.78.0.1/24"
		peer.ID, peer.Instance, peer.Address = fixtureTabletID, server.ID, "10.78.0.2"
		s.Items = append(s.Items, server, peer)
	}
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a})
	defer cleanupGuest(a)
	defer w.remove(s.Items[3])
	for _, address := range []string{"198.18.17.1:54443", "0.0.0.0:31001", "[::]:54443"} {
		busy, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", address)
		check(t, err)
		err = w.checkMapping(s.Items[0], false)
		check(t, busy.Close())
		if !errors.Is(err, errBusyPort) {
			t.Fatal("foreign socket not detected", address, err)
		}
	}
	r, err := a.reconcile(w)
	check(t, err)
	if r.Applied != 1 {
		t.Fatal(r)
	}
	for i, id := range []string{fixtureClientID.String(), fixtureTabletID.String()} {
		dev := fmt.Sprintf("client%d", i)
		_, err = runTool("", "ip", "link", "add", dev, "type", "wireguard")
		check(t, err)
		defer runTool("", "ip", "link", "del", dev)
		file := a.export(&syncwire.Ticket{ID: domain.LookupID(id), Generation: 1}, r).File
		public := net.JoinHostPort(addresses[i], "54443")
		if !strings.Contains(file, public) {
			t.Fatal("wrong public endpoint")
		}
		var cfg strings.Builder
		for line := range strings.SplitSeq(file, "\n") {
			if !strings.HasPrefix(line, "Address") && !strings.HasPrefix(line, "PersistentKeepalive") {
				fmt.Fprintln(&cfg, line)
			}
		}
		fmt.Fprintln(&cfg, "PersistentKeepalive = 1")
		private := net.JoinHostPort(addresses[i], strconv.Itoa(31001+i))
		_, err = runTool(strings.ReplaceAll(cfg.String(), public, private), "wg", "setconf", dev, "/dev/stdin")
		check(t, err)
		_, err = runTool("", "ip", "link", "set", dev, "up")
		check(t, err)
		time.Sleep(300 * time.Millisecond)
		out, err := runTool("", "wg", "show", dev, "latest-handshakes")
		check(t, err)
		if fields := strings.Fields(out); len(fields) != 2 || fields[1] != "0" {
			t.Fatal("direct access to internal port", dev)
		}
		_, err = runTool("", "ip", "link", "set", dev, "down")
		check(t, err)
		_, err = runTool(cfg.String(), "wg", "setconf", dev, "/dev/stdin")
		check(t, err)
		_, err = runTool("", "ip", "link", "set", dev, "up")
		check(t, err)
		start := time.Now()
		for {
			out, e := runTool("", "wg", "show", dev, "latest-handshakes")
			check(t, e)
			if fields := strings.Fields(out); len(fields) == 2 && fields[1] != "0" {
				break
			}
			if time.Since(start) > 4*time.Second {
				t.Fatal("missing handshake", dev)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}
