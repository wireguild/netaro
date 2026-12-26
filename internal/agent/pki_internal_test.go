package agent

import (
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestCertificates(t *testing.T) {
	image := os.Getenv("NETARO_PKI_IMAGE")
	if image == "" {
		t.Skip("requires local OpenVPN image")
	}
	pinFixture(t, domain.PkiImage, "netaro-pki")
	name := "cert-" + strings.ToLower(rand.Text())
	_, e := runTool("", "docker", "network", "create", "--internal", "--ipv6", "--subnet", "fd42:9::/64", "--subnet", "198.18.9.0/24", name)
	check(t, e)
	defer runTool("", "docker", "network", "rm", name)
	t.Setenv("NETARO_GATEWAY_CONTAINER", name)
	for j, id := range []string{name, name + "-client"} {
		_, e = runTool("", "docker", "run", "-d", "--rm", "--network", name, "--ip6", []string{"fd42:9::2", "fd42:9::3"}[j], "--ip", []string{"198.18.9.2", "198.18.9.3"}[j], "--name", id, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--tmpfs", "/tmp", image, "sleep", "120")
		check(t, e)
		defer runTool("", "docker", "stop", "-t", "1", id)
	}
	a := freshAgent(t, nodestore.Invitation{ID: domain.NewID(), Epoch: 1})
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		return runTool(input, "docker", append([]string{"exec", "-i", name, tool}, args...)...)
	}})
	server := example().Items[0]
	server.Kind = "openvpn-udp"
	server.Endpoint = "198.18.9.2"
	server.Listen = server.Endpoint
	peer := example().Items[2]
	server.Address6, peer.Address6 = "fd77::1/64", "fd77::2"
	if os.Getenv("NETARO_DUAL_STACK") == "yes" {
		server.Endpoint, server.Listen = "fd42:9::2", "fd42:9::2"
	}
	defer w.stopContainer(server.ID)
	start := func() {
		e = w.vpn.ensureDaemon(server.Link(), []domain.PeerSpec{peer.Peer()})
		check(t, e)
	}
	start()
	first := w.vpn.configs[server.ID]
	start()
	if first.key == "" || w.vpn.configs[server.ID] != first {
		t.Fatal("unchanged daemon reconfigured")
	}
	connect := func(file string, want bool) {
		t.Helper()
		_, e = runTool(file, "docker", "exec", "-i", name+"-client", "bash", "-ec", `if test -f /tmp/pid;then kill "$(cat /tmp/pid)" || true;sleep .15;fi
 umask 077;cat >/tmp/client; : >/tmp/log
 openvpn --config /tmp/client --disable-dco --log /tmp/log --daemon --writepid /tmp/pid`)
		check(t, e)
		connected := dockerProbe(t, name+"-client", "124", "timeout", "3", "bash", "-ec", "until grep -q 'Initialization Sequence Completed' /tmp/log; do test $? = 1; sleep .1; done")
		if connected != want {
			log, _ := runTool("", "docker", "exec", name+"-client", "tail", "-8", "/tmp/log")
			t.Fatal(log)
		}
	}
	old, e := a.ovpnFile(server.Link(), peer.Peer(), peer.Inbound)
	check(t, e)
	connect(old, true)
	_, e = runTool("", "docker", "exec", name+"-client", "ping", "-6", "-c", "1", "-W", "3", "fd77::1")
	check(t, e)
	state, e := w.vpn.manage(server.ID, "status 3")
	check(t, e)
	if !strings.Contains(state, peer.Email()) {
		t.Fatal(state)
	}
	check(t, w.vpn.removeClient(peer.Peer(), domain.FamilyOpenVPN, true))
	connect(old, false)
	start()
	connect(old, true)
	check(t, w.vpn.removeClient(peer.Peer(), domain.FamilyOpenVPN, false))
	time.Sleep(150 * time.Millisecond)
	connect(old, false)
	if _, e = a.ovpnFile(server.Link(), peer.Peer(), peer.Inbound); e == nil {
		t.Fatal("revoked export")
	}
	peer.KeyGeneration++
	peer.Generation++
	start()
	renewed, e := a.ovpnFile(server.Link(), peer.Peer(), peer.Inbound)
	check(t, e)
	connect(renewed, true)
	base := t.TempDir()
	check(t, nodestore.CreateBackupKey(base+"/key"))
	check(t, a.Backup(base+"/key", base+"/node"))
	box, e := nodestore.Vault(base + "/key")
	check(t, e)
	restored, b, e := unpack(box, base+"/node", "agent", base+"/restored")
	check(t, e)
	defer restored.DB.Close()
	restored.Storage = b.Storage
	same, e := restored.ovpnFile(server.Link(), peer.Peer(), peer.Inbound)
	check(t, e)
	if same != renewed || same == old {
		t.Fatal("credential recovery")
	}
	tcp := server
	tcp.Kind = "openvpn-tcp"
	tcp.ID = domain.NewID()
	tcp.Port++
	tcp.Address = "10.78.0.1/24"
	tcp.Address6 = "fd78::1/64"
	defer w.stopContainer(tcp.ID)
	tcpPeer := peer
	tcpPeer.ID = domain.NewID()
	tcpPeer.Address6 = "fd78::2"
	tcpPeer.Instance = tcp.ID
	tcpPeer.Address = "10.78.0.2"
	s := domain.Snapshot{ID: a.Link.ID, Epoch: 1, Revision: 1, Items: []domain.Resource{server, peer, example().Items[1], tcp, tcpPeer}}
	check(t, a.accept(domain.Pack(s)))
	report, e := a.reconcile(w)
	check(t, e)
	if report.Applied != 1 {
		t.Fatal(report)
	}
	for _, p := range []domain.Resource{peer, tcpPeer} {
		file := a.export(&syncwire.Ticket{ID: p.ID, Generation: p.Generation}, report).File
		if file == "" {
			t.Fatal("missing export")
		}
		connect(file, true)
		raw, err := runTool("", "docker", "exec", name+"-client", "ip", "-6", "addr", "show")
		check(t, err)
		if !strings.Contains(raw, p.Address6+"/64") {
			t.Fatal("missing client IPv6", raw)
		}
		if domain.IsIPv6(server.Endpoint) {
			continue
		}
		_, e = runTool("", "docker", "exec", name+"-client", "bash", "-ec", "ip addr replace 198.18.9.9/24 dev eth0")
		check(t, e)
		connect(strings.Replace(file, "nobind", "local 198.18.9.9", 1), true)
		state, e = w.vpn.manage(p.Instance, "status 3")
		check(t, e)
		if !strings.Contains(state, p.Email()) || !strings.Contains(state, "198.18.9.9:") {
			t.Fatal(state)
		}
	}
}
