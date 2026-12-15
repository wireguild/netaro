//go:build linux

package router

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/awg/config"
	resourcecleanup "github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
)

const (
	http3VPNEnabled    = "NETARO_TEST_HTTP3_VPN"
	http3VPNRole       = "NETARO_TEST_HTTP3_VPN_ROLE"
	http3VPNFamily     = "NETARO_TEST_HTTP3_VPN_FAMILY"
	http3VPNVersion    = "NETARO_TEST_HTTP3_VPN_VERSION"
	http3VPNCertDir    = "NETARO_TEST_HTTP3_VPN_CERT_DIR"
	http3VPNServer     = "awgtest"
	http3VPNClient     = "awgclient"
	http3VPNWAN        = "uplink0"
	http3VPNOrigin     = "edge0"
	http3VPNDomain     = "selected.example.test"
	http3SystemName    = "system.example.test"
	http3VPNPort       = 443
	http3FreshPort     = 14443
	http3ProbeIPv4     = "1.1.1.1"
	http3ProbeIPv6Name = "ipinfo.io"
	http3VPNIPv4       = "10.8.1.1"
	http3ClientIPv4    = "10.8.1.2"
)

type http3VPNNetwork struct {
	name, ipFlag, nftFamily, udpNetwork string
	tunnel, peer, selected, system      netip.Prefix
	gateway, origin                     netip.Prefix
}

var http3VPNNetworks = []http3VPNNetwork{
	{
		name: "IPv4", ipFlag: "-4", nftFamily: "ip", udpNetwork: "udp4",
		tunnel: netip.MustParsePrefix(http3VPNIPv4 + "/24"), peer: netip.MustParsePrefix(http3ClientIPv4 + "/32"),
		selected: netip.MustParsePrefix("198.51.100.2/32"), system: netip.MustParsePrefix("198.51.100.4/24"),
		gateway: netip.MustParsePrefix("198.51.100.1/24"), origin: netip.MustParsePrefix("203.0.113.1/32"),
	},
	{
		name: "IPv6", ipFlag: "-6", nftFamily: "ip6", udpNetwork: "udp6",
		tunnel: netip.MustParsePrefix("fd34::1/64"), peer: netip.MustParsePrefix("fd34::2/128"),
		selected: netip.MustParsePrefix("2001:db8:20::2/64"), system: netip.MustParsePrefix("2001:db8:20::4/64"),
		gateway: netip.MustParsePrefix("2001:db8:20::1/64"), origin: netip.MustParsePrefix("2001:db8:30::1/128"),
	},
}

var http3VPNVersions = []quic.Version{quic.Version1, quic.Version2}

func TestHTTP3VPNThroughMaster(t *testing.T) {
	if os.Getenv(http3VPNEnabled) != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			t.Fatalf("test requires --network none, found %q", iface.Name)
		}
	}
	certDir := t.TempDir()
	writeHTTP3VPNCert(t, certDir)
	for _, network := range http3VPNNetworks {
		for _, version := range http3VPNVersions {
			t.Run(network.name+"/"+version.String(), func(t *testing.T) {
				testHTTP3VPN(t, certDir, network, version)
			})
		}
	}
}

func TestHTTP3VPNProcess(t *testing.T) {
	role := os.Getenv(http3VPNRole)
	if os.Getenv(http3VPNEnabled) != "1" || role == "" {
		t.Skip("started by TestHTTP3VPN")
	}
	var version quic.Version
	for _, supported := range http3VPNVersions {
		if supported.String() == os.Getenv(http3VPNVersion) {
			version = supported
		}
	}
	if version == 0 {
		t.Fatal("missing HTTP/3 test QUIC version")
	}
	for _, network := range http3VPNNetworks {
		if network.name != os.Getenv(http3VPNFamily) {
			continue
		}
		address := netip.AddrPortFrom(network.origin.Addr(), http3VPNPort)
		certDir := os.Getenv(http3VPNCertDir)
		switch role {
		case "origin":
			serveHTTP3VPNOrigin(t, network.udpNetwork, address, certDir)
		case "client":
			runHTTP3VPNClient(t, network, version, address, certDir)
		default:
			t.Fatalf("unexpected HTTP/3 test process %q", role)
		}
		return
	}
	t.Fatal("missing HTTP/3 test network")
}

func cleanupNetworkCommand(t *testing.T, name string, args ...string) ([]byte, error) {
	t.Helper()
	// The test context is already canceled when cleanup callbacks run.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func testHTTP3VPN(t *testing.T, certDir string, network http3VPNNetwork, version quic.Version) {
	clientNS := "http3-client"
	originNS := "http3-origin"
	for _, ns := range []string{clientNS, originNS} {
		http3Run(t, "", "ip", "netns", "add", ns)
		t.Cleanup(func() {
			if out, err := cleanupNetworkCommand(t, "ip", "netns", "delete", ns); err != nil {
				t.Errorf("delete namespace %s: %v\n%s", ns, err, out)
			}
		})
		http3Run(t, "", "ip", "-n", ns, "link", "set", "lo", "up")
	}
	for _, link := range [][3]string{{"transport0", "client0", clientNS}, {http3VPNWAN, http3VPNOrigin, originNS}} {
		local, peer, ns := link[0], link[1], link[2]
		http3Run(t, "", "ip", "link", "add", local, "type", "veth", "peer", "name", peer, "netns", ns)
		t.Cleanup(func() {
			if out, err := cleanupNetworkCommand(t, "ip", "link", "del", local); err != nil {
				t.Errorf("delete interface %s: %v\n%s", local, err, out)
			}
		})
		http3Run(t, "", "ip", "link", "set", local, "up")
		http3Run(t, "", "ip", "-n", ns, "link", "set", peer, "up")
	}
	http3Run(t, "", "ip", "addr", "add", "192.0.2.1/24", "dev", "transport0")
	http3Run(t, "", "ip", "-n", clientNS, "addr", "add", "192.0.2.2/24", "dev", "client0")

	addr := func(ns, dev string, prefix netip.Prefix) {
		t.Helper()
		args := []string{"ip"}
		if ns != "" {
			args = append(args, "-n", ns)
		}
		args = append(args, network.ipFlag, "addr", "add", prefix.String(), "dev", dev)
		if prefix.Addr().Is6() {
			args = append(args, "nodad")
		}
		http3Run(t, "", args...)
	}
	// The system address is the primary IPv4 and the most recently added IPv6.
	if network.system.Addr().Is4() {
		addr("", http3VPNWAN, network.system)
		addr("", http3VPNWAN, network.selected)
	} else {
		addr("", http3VPNWAN, network.selected)
		addr("", http3VPNWAN, network.system)
	}
	addr(originNS, http3VPNOrigin, network.gateway)
	addr(originNS, "lo", network.origin)
	if network.origin.Addr().Is4() {
		// The production IPv4 source check connects to this well-known address.
		// Its route ends in the test origin namespace with no external network.
		addr(originNS, "lo", netip.MustParsePrefix(http3ProbeIPv4+"/32"))
	}
	http3Run(t, "", "ip", network.ipFlag, "route", "replace", "default", "via", network.gateway.Addr().String(),
		"dev", http3VPNWAN, "src", network.system.Addr().String())

	awgDir := t.TempDir()
	configureHTTP3VPNPeers(t, clientNS, awgDir)
	addr("", http3VPNServer, network.tunnel)
	addr(clientNS, http3VPNClient, network.peer)
	http3Run(t, "", "ip", "link", "set", http3VPNServer, "mtu", "1420", "up")
	http3Run(t, "", "ip", "-n", clientNS, "link", "set", http3VPNClient, "mtu", "1420", "up")
	http3Run(t, "", "ip", "-n", clientNS, network.ipFlag, "route", "add", network.origin.String(), "dev", http3VPNClient)
	if network.peer.Addr().Is6() {
		http3Run(t, "", "ip", "addr", "add", http3VPNIPv4+"/24", "dev", http3VPNServer)
	} else {
		http3Run(t, "", "ip", "-6", "addr", "add", http3VPNNetworks[1].tunnel.String(), "dev", http3VPNServer, "nodad")
	}

	fromVPN, fromFreshSocket, atOrigin := http3Counters(t, originNS, network)
	origin := startHTTP3Process(t, originNS, "origin", network, version, certDir)
	origin.expect(t, "READY")
	panel := startHTTP3VPNPanel(t, awgDir, certDir)
	ip := network.selected.Addr().String()
	panel.request(t, http.MethodPatch, "system/preferences", data.Object{"on_stop": "restore"}, "", http.StatusOK)
	serverRevision := panel.waitForServerConfiguration(t)
	panel.request(t, http.MethodPatch, "server/configuration", data.Object{"out_hosts": []string{ip}, "confirm": true}, serverRevision, http.StatusOK)
	list := panel.request(t, http.MethodPost, "routing/lists", data.Object{"kind": routelist.KindDomains, "source": http3VPNDomain}, "", http.StatusCreated)
	id := data.String(list["id"])
	if id == "" {
		t.Fatal("panel did not create the domain list")
	}
	const configuration = "routing/policy/configuration"
	current := panel.request(t, http.MethodGet, configuration, nil, "", http.StatusOK)
	revision := data.String(current["revision"])
	if revision == "" {
		t.Fatal("panel did not return the routing revision")
	}
	receipt := panel.request(t, http.MethodPatch, configuration, data.Object{
		"default": policy.SystemSource,
		"rules":   []data.Object{{"outbound": ip, "lists": []string{id}}},
	}, revision, http.StatusAccepted)
	applied := panel.waitForOperation(t, data.String(receipt["operationId"]))
	if applied["state"] != "succeeded" || data.String(applied["appliedRevision"]) == "" {
		t.Fatalf("panel did not apply the routing configuration: %v", applied)
	}
	panel.wait(t, "selected IP and domain rules to become active", func(state data.Object) bool {
		addrs := data.Rows(data.Map(state["addrs"])["out"])
		sni := data.Map(state["sni"])
		return len(addrs) == 1 && addrs[0]["ip"] == ip && addrs[0]["state"] == SourceOK &&
			sni["state"] == "on" && sni["quic"] == "on" && data.Map(state["engine"])["last_error"] == nil
	})
	client := startHTTP3Process(t, clientNS, "client", network, version, certDir)
	client.expect(t, "OPEN")

	// A successful API response saves settings. Wait for the background
	// reconciler to commit its new nftables transaction before probing traffic.
	nftRevision := func() string {
		return http3Run(t, "", "nft", "list", "chain", "ip", routingNFTTable, applyRevisionChain)
	}
	previous := nftRevision()
	requested := data.Now()
	server := panel.request(t, http.MethodGet, "server/configuration", nil, "", http.StatusOK)
	result := panel.request(t, http.MethodPatch, "server/configuration", data.Object{"out_hosts": []string{}, "confirm": true}, data.String(server["revision"]), http.StatusOK)
	if result["ok"] != true || result["restarted"] != false {
		t.Fatalf("unexpected API response when removing %s: %v", ip, result)
	}
	state := panel.wait(t, "panel to commit address removal", func(state data.Object) bool {
		engine := data.Map(state["engine"])
		return len(data.Strings(data.Map(state["settings"])["out_hosts"])) == 0 &&
			engine["last_error"] == nil && data.Number(engine["last_apply"]) >= requested && nftRevision() != previous
	})
	routing := data.Map(state["routing"])
	if rules := data.Rows(routing["rules"]); routing["default"] != policy.SystemSource ||
		len(rules) != 1 || rules[0]["outbound"] != ip {
		t.Fatalf("removing %s via API changed the domain rule or default route: %v", ip, routing)
	}
	t.Logf("panel applied removal of %s through PATCH /api/v1/server/configuration", ip)
	expectBlocked := func(phase string, ingress func() uint64) {
		t.Helper()
		in, out := ingress(), atOrigin()
		client.send(t, phase)
		client.expect(t, "BLOCKED "+phase)
		if count := ingress(); count <= in {
			t.Fatalf("%s: HTTP/3 attempt did not reach the VPN interface, UDP packets %d → %d", phase, in, count)
		}
		if count := atOrigin(); count != out {
			t.Fatalf("%s: HTTP/3 traffic escaped the VPN after removal, origin UDP packets %d → %d", phase, out, count)
		}
		t.Logf("%s: VPN received the attempt and origin received zero packets", phase)
	}
	expectBlocked("remove-via-api", fromVPN)
	expectBlocked("new-connection", fromFreshSocket)
	http3Run(t, "", "ip", network.ipFlag, "addr", "del", network.selected.String(), "dev", http3VPNWAN)
	expectBlocked("remove-from-interface", fromVPN)
	client.send(t, "control-system")
	client.expect(t, "SYSTEM")
	for client.output.Scan() {
		t.Log(client.output.Text())
	}
	if err := client.output.Err(); err != nil {
		t.Fatal(err)
	}
	if err := client.command.Wait(); err != nil {
		t.Fatal(err)
	}
}

func http3Run(t *testing.T, input string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func configureHTTP3VPNPeers(t *testing.T, clientNS, awgDir string) {
	t.Helper()
	client := []string{"ip", "netns", "exec", clientNS}
	for _, side := range []struct {
		iface  string
		prefix []string
	}{{http3VPNServer, nil}, {http3VPNClient, client}} {
		argv := slices.Concat(side.prefix, []string{"amneziawg-go", "-f", side.iface})
		cmd := exec.CommandContext(t.Context(), argv[0], argv[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		var waitErr error
		go func() {
			waitErr = cmd.Wait()
			close(done)
		}()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			<-done
		})
		probe := slices.Concat(side.prefix, []string{"awg", "show", side.iface})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		t.Cleanup(cancel)
		ticker := time.NewTicker(20 * time.Millisecond)
		t.Cleanup(ticker.Stop)
		for {
			out, err := exec.CommandContext(ctx, probe[0], probe[1:]...).CombinedOutput()
			if err == nil {
				ticker.Stop()
				cancel()
				break
			}
			select {
			case <-done:
				t.Fatalf("AmneziaWG exited before interface %s became ready: %v; last probe: %v\n%s", side.iface, waitErr, err, out)
			case <-ctx.Done():
				t.Fatalf("AmneziaWG interface %s is unavailable: %v; last probe: %v\n%s", side.iface, ctx.Err(), err, out)
			case <-ticker.C:
			}
		}
	}
	dir := t.TempDir()
	serverPrivate, serverPublic := config.Keys()
	clientPrivate, clientPublic := config.Keys()
	serverKey, clientKey := filepath.Join(dir, "server.key"), filepath.Join(dir, "client.key")
	for path, key := range map[string]string{serverKey: serverPrivate, clientKey: clientPrivate} {
		if err := os.WriteFile(path, []byte(key+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tunnels := http3VPNNetworks[0].tunnel.String() + ", " + http3VPNNetworks[1].tunnel.String()
	peers := http3VPNNetworks[0].peer.String() + ", " + http3VPNNetworks[1].peer.String()
	server := &config.Config{HasInterface: true, Peers: []config.Peer{{Key: clientPublic, Allowed: peers, Enabled: true}}}
	server.Set("PrivateKey", serverPrivate)
	server.Set("ListenPort", "51820")
	server.Set("Address", tunnels)
	params := []string{"Jc", "4", "Jmin", "40", "Jmax", "70", "S1", "64", "S2", "67", "H1", "123456789", "H2", "987654321", "H3", "123321456", "H4", "456654321"}
	var obfuscation []string
	for i := 0; i < len(params); i += 2 {
		server.Set(params[i], params[i+1])
		obfuscation = append(obfuscation, strings.ToLower(params[i]), params[i+1])
	}
	if err := os.WriteFile(filepath.Join(awgDir, http3VPNServer+".conf"), []byte(server.Render(false)), 0600); err != nil {
		t.Fatal(err)
	}
	serverArgs := append([]string{"awg", "set", http3VPNServer, "private-key", serverKey, "listen-port", "51820"}, obfuscation...)
	http3Run(t, "", append(serverArgs, "peer", clientPublic, "allowed-ips", strings.ReplaceAll(peers, " ", ""))...)
	clientArgs := slices.Concat(client, []string{"awg", "set", http3VPNClient, "private-key", clientKey})
	clientArgs = append(clientArgs, obfuscation...)
	http3Run(t, "", append(clientArgs, "peer", serverPublic, "endpoint", "192.0.2.1:51820", "allowed-ips", "0.0.0.0/0,::/0")...)
}

func http3Counters(t *testing.T, originNS string, network http3VPNNetwork) (fromVPN, fromFreshSocket, atOrigin func() uint64) {
	t.Helper()
	count := func(prefix []string, hook, match string, countFreshSocket bool) func(string) uint64 {
		args := slices.Concat(prefix, []string{"nft"})
		family := network.nftFamily
		match += fmt.Sprintf(" %s daddr %s udp dport %d", family, network.origin.Addr(), http3VPNPort)
		var freshCounter, freshRule string
		if countFreshSocket {
			freshCounter = "counter fresh {}"
			freshRule = fmt.Sprintf("%s udp sport %d counter name fresh", match, http3FreshPort)
		}
		rules := fmt.Sprintf(`table %s http3_witness {
	counter received {}
	%s
	chain observe { type filter hook %s priority raw; policy accept;
		%s counter name received
		%s
	}
}
`, family, freshCounter, hook, match, freshRule)
		http3Run(t, rules, append(args, "-f", "-")...)
		return func(name string) uint64 {
			t.Helper()
			// A named counter has one "packets" field in nft's text output.
			raw := http3Run(t, "", append(args, "list", "counter", family, "http3_witness", name)...)
			_, units, ok := strings.Cut(raw, "packets ")
			if ok {
				packets, _, _ := strings.Cut(units, " ")
				if n, err := strconv.ParseUint(packets, 10, 64); err == nil {
					return n
				}
			}
			t.Fatalf("unexpected nft counter output %q", raw)
			return 0
		}
	}
	vpn := count(nil, "prerouting", "iifname "+http3VPNServer, true)
	origin := count([]string{"ip", "netns", "exec", originNS}, "input", "", false)
	t.Cleanup(func() {
		if out, err := cleanupNetworkCommand(t, "nft", "delete", "table", network.nftFamily, "http3_witness"); err != nil {
			t.Errorf("remove VPN witness counter: %v\n%s", err, out)
		}
	})
	return func() uint64 { return vpn("received") },
		func() uint64 { return vpn("fresh") },
		func() uint64 { return origin("received") }
}

type http3VPNPanel struct {
	client  *http.Client
	browser *authtest.Browser
	url     string
}

func startHTTP3VPNPanel(t *testing.T, awgDir, certDir string) http3VPNPanel {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "netaro.conf")
	conf := fmt.Sprintf(`TLS_MODE=off
DATA_DIR=%s
AWG_MODE=host
AWG_IFACE=%s
HOST_ROOT=
HOST_AWG_DIR=%s
RECONCILE_INTERVAL=60
`, dir, http3VPNServer, awgDir)
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(filepath.Dir(executable), "panel-fixture.test")
	return startHTTP3VPNCluster(t, path, certDir, bin)
}

func launchHTTP3Panel(t *testing.T, cmd *exec.Cmd, certDir string) {
	t.Helper()
	cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+filepath.Join(certDir, "cert.pem"))
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("panel exited: %v", err)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			err := <-done
			t.Errorf("panel did not shut down, wait after kill: %v", err)
		}
	})
}

func startHTTP3VPNCluster(t *testing.T, configPath, certDir, binary string) http3VPNPanel {
	t.Helper()
	const password = "http3-cluster-test"
	masterDB, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resourcecleanup.Close(masterDB) })
	if _, err := cluster.InitMaster(t.Context(), masterDB, password); err != nil {
		t.Fatal(err)
	}
	master, err := cluster.OpenMaster(t.Context(), masterDB)
	if err != nil {
		t.Fatal(err)
	}
	listener := httptest.NewUnstartedServer(master.Handler())
	listener.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	listener.StartTLS()
	t.Cleanup(listener.Close)
	caPath := filepath.Join(t.TempDir(), "master-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: listener.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	invite, err := master.Invite(t.Context(), "HTTP3 test slave")
	if err != nil {
		t.Fatal(err)
	}
	slaveDir := t.TempDir()
	slave, err := cluster.Open(slaveDir)
	if err != nil {
		t.Fatal(err)
	}
	defer resourcecleanup.Close(slave)
	if err := cluster.SetupNode(t.Context(), slave, listener.URL, caPath, invite); err != nil {
		t.Fatal(err)
	}
	agent, err := cluster.OpenAgent(t.Context(), slave)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSuffix(strings.TrimPrefix(agent.ShareBase(), listener.URL+"/s/"), ".")
	// launchHTTP3Panel sends SIGTERM during cleanup and waits for a graceful exit.
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), binary, "-test.run=^TestHTTP3PanelFixture$")
	cmd.Env = append(os.Environ(), "NETARO_TEST_HTTP3_PANEL_CONFIG="+configPath, "NETARO_TEST_HTTP3_PANEL_CLUSTER="+slaveDir)
	launchHTTP3Panel(t, cmd, certDir)
	client := listener.Client()
	client.Timeout = 12 * time.Second
	client.Jar, _ = cookiejar.New(nil)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	browser := authtest.New(t)
	login, err := browser.Post(client, listener.URL+"/api/v1/session", "application/json",
		strings.NewReader(`{"password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resourcecleanup.ReportClose(login.Body, login.Body.Close())
	if login.StatusCode != http.StatusOK {
		t.Fatalf("master login = %d", login.StatusCode)
	}
	for deadline := time.Now().Add(12 * time.Second); ; {
		res, err := browser.Get(client, listener.URL+"/api/v1/cluster/nodes")
		if err != nil {
			t.Fatal(err)
		}
		var workspace struct {
			Nodes []struct {
				ID     string `json:"id"`
				Online bool   `json:"online"`
			} `json:"nodes"`
		}
		err = json.NewDecoder(res.Body).Decode(&workspace)
		resourcecleanup.ReportClose(res.Body, res.Body.Close())
		if res.StatusCode != http.StatusOK || err != nil {
			t.Fatalf("read workspace nodes: HTTP %d: %v", res.StatusCode, err)
		}
		for _, node := range workspace.Nodes {
			if node.ID == id && node.Online {
				return http3VPNPanel{client: client, browser: browser, url: listener.URL + "/nodes/" + id}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("slave did not check in")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (p http3VPNPanel) request(t *testing.T, method, route string, body data.Object, revision string, status int) data.Object {
	t.Helper()
	var input io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		input = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(t.Context(), method, p.url+"/api/v1/"+route, input)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if revision != "" {
		req.Header.Set("If-Match", revision)
	}
	resp, err := p.browser.Do(p.client, req)
	if err != nil {
		t.Fatalf("%s /api/v1/%s: %v", method, route, err)
	}
	defer func() { resourcecleanup.ReportClose(resp.Body, resp.Body.Close()) }()
	if resp.StatusCode != status {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s /api/v1/%s returned HTTP %d, want %d: %s", method, route, resp.StatusCode, status, raw)
	}
	result, err := data.Decode(resp.Body)
	if err != nil {
		t.Fatalf("decode %s /api/v1/%s: %v", method, route, err)
	}
	if status == http.StatusAccepted {
		id := data.String(result["operationId"])
		prefix := strings.TrimSuffix(req.URL.Path, route)
		if id == "" || resp.Header.Get("Location") != prefix+"operations/"+id {
			t.Fatalf("operation receipt has ID %q and Location %q", id, resp.Header.Get("Location"))
		}
	}
	return result
}

func (p http3VPNPanel) waitForOperation(t *testing.T, id string) data.Object {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		result := p.request(t, http.MethodGet, "operations/"+id, nil, "", http.StatusOK)
		if result["state"] != "queued" && result["state"] != "running" {
			return result
		}
		if time.Now().After(deadline) {
			t.Fatalf("routing operation %s did not finish: %v", id, result)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (p http3VPNPanel) waitForServerConfiguration(t *testing.T) string {
	t.Helper()
	// The agent can check in before the VPN manager has discovered the test interface.
	for deadline := time.Now().Add(10 * time.Second); ; {
		server := p.request(t, http.MethodGet, "server/configuration", nil, "", http.StatusOK)
		if revision := data.String(server["revision"]); server["exists"] == true && server["iface"] == http3VPNServer && revision != "" {
			return revision
		}
		if time.Now().After(deadline) {
			t.Fatalf("server configuration did not become ready: exists=%v, iface=%q, revision=%q",
				server["exists"], data.String(server["iface"]), data.String(server["revision"]))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (p http3VPNPanel) wait(t *testing.T, message string, ready func(data.Object) bool) data.Object {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		state := p.request(t, http.MethodGet, "views/routing", nil, "", http.StatusOK)
		if ready(state) {
			return state
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: engine=%v addresses=%v sni=%v", message, state["engine"], state["addrs"], state["sni"])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type http3TestProcess struct {
	input   io.WriteCloser
	output  *bufio.Scanner
	command *exec.Cmd
}

func startHTTP3Process(t *testing.T, ns, role string, network http3VPNNetwork, version quic.Version, dir string) http3TestProcess {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	timeout := "30s"
	// The origin serves the entire scenario, including administration and
	// multiple client probes. The enclosing test owns its lifetime.
	if role == "origin" {
		timeout = "0"
	}
	cmd := exec.CommandContext(t.Context(), "ip", "netns", "exec", ns, binary, "-test.run=^TestHTTP3VPNProcess$", "-test.timeout="+timeout)
	cmd.Env = append(os.Environ(), http3VPNRole+"="+role, http3VPNFamily+"="+network.name, http3VPNVersion+"="+version.String(), http3VPNCertDir+"="+dir)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return http3TestProcess{input: input, output: bufio.NewScanner(output), command: cmd}
}

func (p http3TestProcess) send(t *testing.T, message string) {
	t.Helper()
	if _, err := fmt.Fprintln(p.input, message); err != nil {
		t.Fatal(err)
	}
}

func (p http3TestProcess) expect(t *testing.T, message string) {
	t.Helper()
	for p.output.Scan() {
		text := p.output.Text()
		if text == message {
			return
		}
		t.Log(text)
	}
	t.Fatalf("expected %q from %s: %v", message, p.command.Path, p.output.Err())
}

func serveHTTP3VPNOrigin(t *testing.T, family string, address netip.AddrPort, dir string) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUDP(family, net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	defer resourcecleanup.Close(listener)
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.ProtoMajor != 3 || err != nil {
				http.Error(w, "expected HTTP/3 POST", http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Source-Address", r.RemoteAddr)
			_, _ = io.WriteString(w, http3VPNResponse(body))
		}),
	}
	// Answer only the public-IP probe from the panel's real source checks.
	// Report the observed TCP address so the marked source path is verified too.
	probeIP := address.Addr()
	if probeIP.Is4() {
		probeIP = netip.MustParseAddr(http3ProbeIPv4)
	}
	probe, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", netip.AddrPortFrom(probeIP, http3VPNPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer resourcecleanup.Close(probe)
	check := &http.Server{
		ReadHeaderTimeout: time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			remote, err := netip.ParseAddrPort(r.RemoteAddr)
			if err != nil || r.Method != http.MethodGet || (r.URL.Path != "/cdn-cgi/trace" && r.URL.Path != "/json") {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(data.Object{"ip": remote.Addr().String()})
		}),
	}
	errs := make(chan error, 2)
	go func() { errs <- check.ServeTLS(probe, "", "") }()
	go func() { errs <- server.Serve(listener) }()
	fmt.Println("READY")
	t.Fatal(<-errs)
}

func runHTTP3VPNClient(t *testing.T, network http3VPNNetwork, version quic.Version, address netip.AddrPort, certDir string) {
	raw, err := os.ReadFile(filepath.Join(certDir, "cert.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		t.Fatalf("load test server certificate: %v", err)
	}
	transport := &http3.Transport{}
	defer resourcecleanup.Close(transport)
	// Reserve a separate port before opening the first connection so the VPN
	// counter can distinguish a new handshake from the old flow's retries.
	freshSocket, err := net.ListenUDP(network.udpNetwork, net.UDPAddrFromAddrPort(netip.AddrPortFrom(network.peer.Addr(), http3FreshPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer resourcecleanup.Close(freshSocket)
	connect := func(name string) (*quic.Conn, *http3.ClientConn) {
		t.Helper()
		socket, err := net.ListenUDP(network.udpNetwork, net.UDPAddrFromAddrPort(netip.AddrPortFrom(network.peer.Addr(), 0)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		job, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := quic.Dial(job, socket, net.UDPAddrFromAddrPort(address),
			&tls.Config{ServerName: name, RootCAs: roots, NextProtos: []string{http3.NextProtoH3}},
			&quic.Config{MaxIdleTimeout: 20 * time.Second, Versions: []quic.Version{version}})
		if err != nil {
			t.Fatalf("dial QUIC to %s: %v", name, err)
		}
		t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
		if network.peer.Addr().Is6() && !conn.ConnectionState().GSO {
			t.Fatalf("IPv6 QUIC to %s did not use GSO", name)
		}
		return conn, transport.NewClientConn(conn)
	}
	payload := strings.Repeat("http3-vpn.", 12000)
	post := func(ctx context.Context, conn http.RoundTripper, name, path string) (*http.Response, error) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+name+"/"+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		return conn.RoundTrip(req)
	}
	verify := func(conn *http3.ClientConn, name string, source netip.Addr) {
		t.Helper()
		job, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		response, err := post(job, conn, name, "check")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { resourcecleanup.ReportClose(response.Body, response.Body.Close()) }()
		body, err := io.ReadAll(response.Body)
		remote, addrErr := netip.ParseAddrPort(response.Header.Get("X-Source-Address"))
		if err != nil || addrErr != nil || response.ProtoMajor != 3 || response.StatusCode != http.StatusOK ||
			remote.Addr() != source || string(body) != http3VPNResponse([]byte(payload)) {
			t.Fatalf("HTTP/3 %s: got %s status=%d source=%s body=%d, want HTTP/3 200 source=%s and complete body: %v", name,
				response.Proto, response.StatusCode, remote, len(body), source, err)
		}
		fmt.Printf("HTTP/3 POST %s via %s: sent %d bytes, received %d bytes and HTTP %d\n", name, remote.Addr(), len(payload), len(body), response.StatusCode)
	}
	wire, selected := connect(http3VPNDomain)
	verify(selected, http3VPNDomain, network.selected.Addr())
	fmt.Println("OPEN")

	input := bufio.NewScanner(os.Stdin)
	wait := func(phase string) {
		t.Helper()
		if !input.Scan() || input.Text() != phase {
			t.Fatalf("expected command %q, got %q: %v", phase, input.Text(), input.Err())
		}
	}
	expectEstablishedBlocked := func(phase string) {
		t.Helper()
		wait(phase)
		if err := wire.Context().Err(); err != nil {
			t.Fatalf("%s: QUIC connection closed before the request: %v", phase, err)
		}
		// ClientConn sends each POST on the original connection without redialing.
		job, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		response, err := post(job, selected, http3VPNDomain, phase)
		cancel()
		if response != nil {
			resourcecleanup.ReportClose(response.Body, response.Body.Close())
			t.Fatalf("%s: unexpected HTTP %d on established connection", phase, response.StatusCode)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: want request timeout, got %v", phase, err)
		}
		fmt.Println("BLOCKED " + phase)
	}
	expectEstablishedBlocked("remove-via-api")

	wait("new-connection")
	fresh := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		QUICConfig:      &quic.Config{Versions: []quic.Version{version}},
		Dial: func(ctx context.Context, _ string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
			return quic.Dial(ctx, freshSocket, net.UDPAddrFromAddrPort(address), tlsConfig, config)
		},
	}
	job, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	response, err := post(job, fresh, http3VPNDomain, "new-connection")
	cancel()
	if response != nil {
		resourcecleanup.ReportClose(response.Body, response.Body.Close())
	}
	if closeErr := fresh.Close(); closeErr != nil {
		t.Fatalf("close fresh HTTP/3 transport: %v", closeErr)
	}
	if response != nil {
		t.Fatalf("unexpected HTTP %d on a new connection after address removal", response.StatusCode)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("new connection after address removal: want request timeout, got %v", err)
	}
	fmt.Println("BLOCKED new-connection")

	expectEstablishedBlocked("remove-from-interface")
	wait("control-system")
	_, system := connect(http3SystemName)
	verify(system, http3SystemName, network.system.Addr())
	fmt.Println("SYSTEM")
}

func http3VPNResponse(payload []byte) string {
	return fmt.Sprintf("%x\n%s", sha256.Sum256(payload), strings.Repeat("http3-response.", 7000))
}

func writeHTTP3VPNCert(t *testing.T, dir string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{http3VPNDomain, http3SystemName, http3ProbeIPv6Name},
		IPAddresses: []net.IP{net.ParseIP(http3ProbeIPv4)},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"cert.pem": {Type: "CERTIFICATE", Bytes: raw},
		"key.pem":  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
