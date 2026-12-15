package protection_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/protection"
)

// Run only in a disposable, empty network namespace. Loopback stands in for
// the VPN interface so the test cannot change a real gateway's ingress.
func TestKernelProtection(t *testing.T) {
	if os.Getenv("NETARO_TEST_EMPTY_NETNS") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	devices, err := net.Interfaces()
	if err != nil || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatal("expected only loopback", err, devices)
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
	check := func(want bool) {
		t.Helper()
		c, e := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp4", listener.Addr().String())
		if c != nil {
			c.Close()
		}
		if (e == nil) != want {
			t.Fatalf("connection wanted %v, got %v", want, e)
		}
	}
	check(true)
	n := protection.Network{Port: 51820, Interface: "lo", DNS: true}
	p := protection.Default()
	p.Enabled = true
	p.LogDrops = true
	p.AutoBan = true
	p.Isolate = true
	p.DefaultDeny = true
	p.Trusted = []string{"2001:db8::/32", "192.0.2.0/24"}
	now := time.Now().Unix()
	p.Rules = []protection.Rule{{Protocol: "tcp", Port: 22, Source: "trusted", Until: now + 60}, {Protocol: "udp", Port: 9000, Deny: true}}
	saved := protection.Plan{Current: protection.Default()}
	plan := protection.Plan{Current: saved.Current, Trial: &p, Deadline: now + 2, Bans: []protection.Ban{{IP: netip.MustParseAddr("198.51.100.1"), Until: now + 50}}}
	defer func() {
		if err := protection.Remove(context.Background(), nscmd.Run, n); err != nil {
			t.Error(err)
		}
	}()
	if err := protection.Apply(ctx, nscmd.Run, n, plan, saved, now); err != nil {
		t.Fatal(err)
	}
	check(false)
	time.Sleep(2200 * time.Millisecond)
	check(true)
	plan.Current = p
	plan.Trial = nil
	if err := protection.Apply(ctx, nscmd.Run, n, plan, saved, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := protection.Apply(ctx, nscmd.Run, n, saved, plan, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	check(true)
}

// TestIngress checks the original destination port before a Docker-style DNAT.
// It requires the extra namespace capabilities available in the disposable VM.
func TestIngress(t *testing.T) {
	if os.Getenv("NETARO_TEST_VETH") != "1" {
		t.Skip("requires nested network namespaces")
	}
	devices, err := net.Interfaces()
	if err != nil || len(devices) != 1 || devices[0].Name != "lo" {
		t.Fatal("requires empty network namespace")
	}
	ctx := t.Context()
	peer := exec.CommandContext(ctx, "unshare", "--net", "sleep", "45")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Process.Kill(); _ = peer.Wait() }()
	pid := strconv.Itoa(peer.Process.Pid)
	for i := 0; i < 100; i++ {
		a, _ := os.Readlink("/proc/self/ns/net")
		b, _ := os.Readlink("/proc/" + pid + "/ns/net")
		if b != "" && a != b {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	run := func(args ...string) {
		t.Helper()
		if _, err := nscmd.Run(ctx, "", args...); err != nil {
			t.Fatal(err)
		}
	}
	run("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "test0", "netns", pid)
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "wan0")
	run("ip", "link", "set", "wan0", "up")
	run("nsenter", "-t", pid, "-n", "ip", "addr", "add", "192.0.2.2/24", "dev", "test0")
	run("nsenter", "-t", pid, "-n", "ip", "link", "set", "test0", "up")
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "192.0.2.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := nscmd.Run(ctx, "table ip demo { chain pre { type nat hook prerouting priority dstnat; tcp dport 18443 dnat to 192.0.2.1:18080\n}\n}\n", "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	check := func(port string, want bool) {
		t.Helper()
		_, e := nscmd.Run(ctx, "", "nsenter", "-t", pid, "-n", "timeout", "1", "bash", "-c", "exec 3<>/dev/tcp/192.0.2.1/"+port)
		if (e == nil) != want {
			t.Fatalf("port %s expected %v, got %v", port, want, e)
		}
	}
	check("18443", true)
	check("18080", true)
	p := protection.Default()
	p.Enabled = true
	p.LogDrops = true
	p.DefaultDeny = true
	p.Trusted = []string{"192.0.2.2"}
	p.Rules = []protection.Rule{{Protocol: "tcp", Port: 18443, Source: "trusted", Until: time.Now().Unix() + 4}}
	if err := protection.Boot(ctx, nscmd.Run, 51820, protection.Plan{Current: p}); err != nil {
		t.Fatal(err)
	}
	check("18443", true)
	check("18080", false)
	time.Sleep(3300 * time.Millisecond)
	check("18443", false)
	if err := protection.Remove(ctx, nscmd.Run, protection.Network{}); err != nil {
		t.Fatal(err)
	}
	check("18443", true)
}
