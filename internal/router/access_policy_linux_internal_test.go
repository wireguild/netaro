//go:build linux

package router

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/router/dockerpolicy"
	"github.com/wireguild/netaro/internal/router/policy"
)

func TestVPNAccessPolicyInNetworkNamespace(t *testing.T) {
	if os.Getenv("NETARO_TEST_HTTP3_VPN") != "1" {
		t.Skip("requires isolated Linux network namespaces")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("VPN access test must start in a dedicated namespace with only a loopback interface")
	}
	run := func(args ...string) { http3Run(t, "", args...) }
	link := func(ns, host, peer, host4, peer4, host6, peer6 string) {
		run("ip", "netns", "add", ns)
		t.Cleanup(func() { _, _ = cleanupNetworkCommand(t, "ip", "netns", "del", ns) })
		run("ip", "-n", ns, "link", "set", "lo", "up")
		run("ip", "link", "add", host, "type", "veth", "peer", "name", peer, "netns", ns)
		t.Cleanup(func() { _, _ = cleanupNetworkCommand(t, "ip", "link", "del", host) })
		run("ip", "addr", "add", host4+"/24", "dev", host)
		run("ip", "-6", "addr", "add", host6+"/64", "dev", host, "nodad")
		run("ip", "link", "set", host, "up")
		run("ip", "-n", ns, "link", "set", peer, "up")
		run("ip", "-n", ns, "addr", "add", peer4+"/24", "dev", peer)
		run("ip", "-n", ns, "-6", "addr", "add", peer6+"/64", "dev", peer, "nodad")
		run("ip", "-n", ns, "route", "add", "default", "via", host4)
		run("ip", "-n", ns, "-6", "route", "add", "default", "via", host6)
		// The production WireGuard link is L3. Seed the veth pair's neighbors
		// so the fixture can apply the same multicast restriction.
		device, err := net.InterfaceByName(host)
		if err != nil {
			t.Fatal(err)
		}
		var remote []struct{ Address string }
		if err := json.Unmarshal([]byte(http3Run(t, "", "ip", "-n", ns, "-j", "link", "show", "dev", peer)), &remote); err != nil || len(remote) != 1 {
			t.Fatalf("read fixture peer link address: %v", err)
		}
		run("ip", "-n", ns, "-6", "neigh", "replace", host6, "lladdr", device.HardwareAddr.String(), "nud", "permanent", "dev", peer)
		run("ip", "-6", "neigh", "replace", peer6, "lladdr", remote[0].Address, "nud", "permanent", "dev", host)
	}
	const (
		clientNS = "netaro-policy-client"
		serverNS = "netaro-policy-service"
		vpn4     = "10.77.0.1"
		client4  = "10.77.0.2"
		vpn6     = "fd77::1"
		client6  = "fd77::2"
		service4 = "10.77.1.2"
		service6 = "fd77:1::2"
	)
	link(clientNS, "access_vpn", "vpn_client", vpn4, client4, vpn6, client6)
	link(serverNS, "access_dock", "dock_service", "10.77.1.1", service4, "fd77:1::1", service6)
	curl := func(ns, addr, port string) error {
		out, err := exec.CommandContext(t.Context(), "ip", "netns", "exec", ns, "curl",
			"--noproxy", "*", "-fsS", "--max-time", "2", "http://"+net.JoinHostPort(addr, port)+"/").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	sockets := make([]string, 0, 6)
	for _, host := range []string{service4, service6} {
		for _, port := range []string{"8080", "853", "53"} {
			sockets = append(sockets, net.JoinHostPort(host, port))
		}
	}
	origin := exec.CommandContext(t.Context(), "ip", "netns", "exec", serverNS, os.Args[0], "-test.run", "^TestVPNAccessPolicyOrigin$")
	origin.Env = append(os.Environ(), "NETARO_TEST_VPN_POLICY_ADDRESSES="+strings.Join(sockets, ","))
	origin.Stderr, origin.Stdout = os.Stderr, os.Stderr
	if err := origin.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = origin.Process.Kill(); _ = origin.Wait() })
	for _, host := range []string{service4, service6} {
		for _, port := range []string{"8080", "853", "53"} {
			for deadline := time.Now().Add(2 * time.Second); ; {
				err := curl(serverNS, host, port)
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("fixture HTTP server on %s did not become ready: %v", net.JoinHostPort(host, port), err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	dnat := fmt.Sprintf(`
table ip access_test { chain published { type nat hook prerouting priority dstnat; policy accept;
 ip daddr %s tcp dport { 8081, 853 } dnat to %s:8080
}
}
table ip6 access_test { chain published { type nat hook prerouting priority dstnat; policy accept;
 ip6 daddr %s tcp dport { 8081, 853 } dnat to [%s]:8080
}
}
`, vpn4, service4, vpn6, service6)
	t.Cleanup(func() {
		for _, family := range []string{"ip", "ip6"} {
			_, _ = cleanupNetworkCommand(t, "nft", "delete", "table", family, "access_test")
		}
	})
	http3Run(t, dnat, "nft", "-f", "-")

	direct := policy.Policy{Default: policy.OutboundDirect}
	plan := Plan{Interface: "access_vpn", VPNIPv6: vpn6, NeedsDNS: true,
		IPv6Clients:   map[string]string{client6: client4},
		routingPolicy: routingPolicy{Table: policy.Table{Global: direct, Clients: map[string]policy.Policy{client4: direct}}},
		docker: dockerpolicy.Policy{Networks4: []string{"10.77.0.0/16"}, Networks6: []string{"fd77::/16"},
			DNS4: []string{service4}, DNS6: []string{service6}},
	}
	plan.DNSPort, plan.ListenHost = 10553, vpn4
	t.Cleanup(func() {
		_, _ = cleanupNetworkCommand(t, "nft", "delete", "table", "ip", routingNFTTable)
		_, _ = cleanupNetworkCommand(t, "nft", "delete", "table", "ip6", ipv6GuardNFTTable)
	})
	wantAccess := func(host, port string, want bool) {
		t.Helper()
		if err := curl(clientNS, host, port); (err == nil) != want {
			t.Fatalf("HTTP to %s, expected access=%t: %v", net.JoinHostPort(host, port), want, err)
		}
	}
	http3Run(t, Render(plan), "nft", "-f", "-")
	for _, pair := range [][2]string{{vpn4, service4}, {vpn6, service6}} {
		wantAccess(pair[0], "8081", true)
		wantAccess(pair[0], "853", false)
		wantAccess(pair[1], "8080", false)
	}
	plan.docker.Allow = true
	http3Run(t, Render(plan), "nft", "-f", "-")
	for _, host := range []string{service4, service6} {
		wantAccess(host, "8080", true)
		wantAccess(host, "853", false)
	}
	plan.NeedsDNS, plan.DNSPort = false, 0
	plan.docker.Allow = false
	http3Run(t, Render(plan), "nft", "-f", "-")
	for _, pair := range [][2]string{{vpn4, service4}, {vpn6, service6}} {
		wantAccess(pair[0], "853", true)
		wantAccess(pair[1], "853", false)
		wantAccess(pair[1], "53", true)
	}
}

func TestVPNAccessPolicyOrigin(t *testing.T) {
	sockets := os.Getenv("NETARO_TEST_VPN_POLICY_ADDRESSES")
	if sockets == "" {
		t.Skip("starts the fixture service in its own network namespace")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for address := range strings.SplitSeq(sockets, ",") {
		listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() { _ = http.Serve(listener, handler) }()
	}
	<-t.Context().Done()
}
