//go:build linux

package panel

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/protection"
)

// Run only in an empty disposable network namespace.
func TestSecurityJournalPackets(t *testing.T) {
	if os.Getenv("NETARO_TEST_EMPTY_NETNS") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	devices, err := net.Interfaces()
	if err != nil || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatal("requires loopback only")
	}
	ctx := t.Context()
	if _, err := nscmd.Run(ctx, "", "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p := openDemoPanel(t)
	p.cfg.Discovery.Demo = false
	target := network{target: &awg.Target{Kind: awg.TargetHost}}
	nw := protection.Network{Port: 51820, Interface: "lo"}
	policy := protection.Default()
	policy.Enabled = true
	policy.Isolate = true
	p.protection.record.Policy = policy
	now := time.Now()
	if err := protection.Apply(ctx, nscmd.Run, nw, protection.Plan{Current: policy}, protection.Plan{Current: protection.Default()}, now.Unix()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := protection.Remove(ctx, nscmd.Run, nw); err != nil {
			t.Error(err)
		}
	}()
	conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("expected blocked connection")
	}
	p.sampleDrops(ctx, target, now)
	p.sampleDrops(ctx, target, now.Add(time.Minute))
	client := testPanelClient{panel: p}
	client.login(t)
	result := decodePanelResponse(t, client.do(t, "GET", "/secret/api/v1/server/protection/events", nil, 200))
	entries := data.Rows(result["items"])
	if len(entries) != 2 || entries[1]["kind"] != "vpn_drop" || data.Number(entries[1]["count"]) != 1 {
		t.Fatal(entries)
	}
}

// Loopback represents the tunnel in a private namespace. An idle trial and
// traffic outside the management ports must not satisfy the confirmation gate.
func TestSecurityManagementProof(t *testing.T) {
	if os.Getenv("NETARO_TEST_EMPTY_NETNS") != "1" {
		t.Skip("requires disposable network namespace")
	}
	devices, err := net.Interfaces()
	if err != nil || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatal("requires loopback only")
	}
	ctx := t.Context()
	if _, err := nscmd.Run(ctx, "", "ip", "link", "set", "lo", "up"); err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		t.Helper()
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	management, other := listen(), listen()
	p := openDemoPanel(t)
	p.cfg.Discovery.Demo = false
	target := network{target: &awg.Target{Kind: awg.TargetHost, HostLocal: true}}
	ip := netip.MustParseAddr("127.0.0.1")
	nw := protection.Network{Port: 51820, Interface: "lo", Local: []netip.Addr{ip}, Peers: map[string][]netip.Addr{"test": {ip}}}
	policy := protection.Default()
	policy.Enabled, policy.Isolate, policy.VPNOnly = true, true, true
	policy.Profiles["test"] = "admin"
	addr, ok := management.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected management address %T", management.Addr())
	}
	policy.PanelPort = addr.Port
	now := time.Now().Unix()
	saved := protection.Plan{Current: protection.Default()}
	plan := protection.Plan{Current: saved.Current, Trial: &policy, Deadline: now + 60}
	if err := protection.Apply(ctx, nscmd.Run, nw, plan, saved, now); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := protection.Remove(ctx, nscmd.Run, nw); err != nil {
			t.Error(err)
		}
	}()
	if p.vpnProof(ctx, target) {
		t.Fatal("idle trial")
	}
	for _, listener := range []net.Listener{other, management} {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if p.vpnProof(ctx, target) != (listener == management) {
			t.Fatal("unexpected proof for", listener.Addr())
		}
	}
}
