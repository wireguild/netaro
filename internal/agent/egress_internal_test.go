package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

// This fixture installs its own routes to the isolated echo services.
type isolatedExit struct{ *gateway }

func (isolatedExit) route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error { return nil }

func TestEgress(t *testing.T) {
	if os.Getenv("NETARO_EXIT_IMAGE") == "" {
		t.Skip("requires isolated Docker network")
	}
	pinFixture(t, domain.ExitImage, "netaro-egress")
	pinAWGFixture(t)
	for _, kind := range []string{"wg-import", "warp-import", "socks5-import", "wg-exit", "awg-exit", domain.KindAWG15, domain.KindAWG20, "awg3.1", "warp-exit", "socks5-exit"} {
		t.Run(kind, func(t *testing.T) {
			version := kind
			keepalive := "17"
			if version == "awg3.1" {
				keepalive = "25-35"
			}
			imported := strings.HasPrefix(kind, "awg") && kind != domain.ExitAWG
			if imported {
				kind = domain.ExitAWG
			} else if base, ok := strings.CutSuffix(kind, "-import"); ok {
				kind = base + "-exit"
				imported = true
			}
			name := "netaro-eg-" + strings.ToLower(rand.Text())
			t.Setenv("NETARO_GATEWAY_CONTAINER", name)
			docker := func(input string, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "docker", args...)
				cmd.Stdin = strings.NewReader(input)
				out, e := cmd.Output()
				check(t, e)
				return strings.TrimSpace(string(out))
			}
			defer runTool("", "docker", "network", "rm", name)
			docker("", "network", "create", "--internal", "--ipv6", "--subnet", "fd42:11::/64", "--subnet", "198.18.11.0/24", name)
			remote := name + "-remote"
			for j, id := range []string{name, remote} {
				defer runTool("", "docker", "stop", "-t", "1", id)
				docker("", "run", "-d", "--rm", "--network", name, "--ip6", []string{"fd42:11::2", "fd42:11::3"}[j], "--ip", []string{"198.18.11.2", "198.18.11.3"}[j], "--name", id, "--cap-add", "NET_ADMIN", "netaro-egress", "sleep", "90")
			}
			docker("", "exec", remote, "bash", "-ec", "ip addr add 198.18.12.1/32 dev lo; ip -6 addr add 2001:db8:12::1/128 dev lo; dnsmasq --no-resolv --no-hosts --address=/proof.test/198.18.12.9")
			for _, listen := range []string{"TCP4-LISTEN", "UDP4-RECVFROM"} {
				docker("", "exec", "-d", remote, "socat", listen+":9900,bind=198.18.12.1,reuseaddr,fork", "EXEC:cat")
			}
			for _, listen := range []string{"TCP6-LISTEN", "UDP6-RECVFROM"} {
				docker("", "exec", "-d", remote, "socat", listen+":9900,bind=[2001:db8:12::1],ipv6only=1,reuseaddr,fork", "EXEC:cat")
			}
			a := freshAgent(t, nodestore.Invitation{ID: domain.NewID(), Epoch: 1})
			w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
				return runTool(input, "docker", append([]string{"exec", "-i", name, tool}, args...)...)
			}})
			v := domain.Resource{Kind: kind, ID: fixtureOutID, Generation: 1, Address: "10.89.0.2/24", Address6: "fd89::2/64", Port: 51000, Endpoint: "198.18.11.3:51001"}
			if os.Getenv("NETARO_DUAL_STACK") == "yes" {
				v.Endpoint = "[fd42:11::3]:51001"
			}
			defer w.stopContainer(v.ID)
			keyID := v.ID
			if imported {
				keyID = uuid.MustParse("018f0000-0000-7000-8000-357ab1da154a")
			}
			key, e := w.key(entityKey(keyID), 1, true)
			check(t, e)
			peer, e := w.key(namedKey("test-peer"), 1, true)
			check(t, e)
			v.PublicKey = public(peer)
			var profile []byte
			v.ImportedProfile = imported && !v.IsAWG()
			jobKind := syncwire.ActionImportExit

			if v.Kind == "socks5-exit" {
				t.Setenv("NETARO_AWG_IMAGE", "")
				v.Port = 0
				v.PublicKey = ""
				ip := "198.18.11.3"
				if os.Getenv("NETARO_DUAL_STACK") == "yes" {
					ip = "fd42:11::3"
				}
				users := ""
				if imported {
					users = `,"users":[{"username":"fixture","password":"test+password"}]`
					profile = []byte("socks5://fixture:test%2Bpassword@" + v.Endpoint)
				}
				docker(`{"inbounds":[{"type":"socks","listen":"`+ip+`","listen_port":51001`+users+`} ],"outbounds":[{"type":"direct"}]}`, "exec", "-i", remote, "sh", "-ec", "cat >/tmp/config.json")
				docker("", "exec", "-d", remote, "sing-box", "run", "-c", "/tmp/config.json")
			}
			if v.Kind == "warp-exit" {
				t.Setenv("NETARO_AWG_IMAGE", "")
				v.AssignedIP = "10.91.0.2"
				v.AssignedIP6 = "fd91::2"
				v.Reserved = [3]byte{11, 22, 33}
				binary := os.Getenv("NETARO_TEST_BIN")
				if binary == "" {
					binary = "../../bin/netaro-test"
				}
				docker("", "cp", binary, remote+":/check")
				defer startWarpPeer(t, remote)()
				if imported {
					profile = []byte("[Interface]\nAddress=10.91.0.2/32,fd91::2/128\nMTU=1360\nPrivateKey=" + base64.StdEncoding.EncodeToString(key.Bytes()) + "\n[Peer]\nPublicKey=" + v.PublicKey + "\nEndpoint=" + v.Endpoint + "\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=17\nReserved=[11,22,33]\n")
				} else {
					check(t, a.ImportWarp(v.ID, strings.NewReader(base64.StdEncoding.EncodeToString(key.Bytes()))))
				}
				docker(base64.StdEncoding.EncodeToString(peer.Bytes())+"\n", "exec", "-i", remote, "bash", "-ec", "ip link add remote type wireguard; wg set remote private-key /dev/stdin listen-port 51002 peer "+public(key)+" allowed-ips 10.91.0.2/32,fd91::2/128; ip -6 addr add fd91::1/64 dev remote nodad; ip addr add 10.91.0.1/24 dev remote; ip link set remote up")
			}
			if kind == "wg-exit" {
				if imported {
					v.Address, v.Address6 = "10.89.0.2/32", "fd89::2/128"
					psk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("q", 32)))
					profile = []byte("[Interface]\nAddress=10.89.0.2/32,fd89::2/128\nMTU=1360\nPrivateKey=" + base64.StdEncoding.EncodeToString(key.Bytes()) + "\n[Peer]\nPublicKey=" + v.PublicKey + "\nEndpoint=" + v.Endpoint + "\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=17\nPresharedKey=" + psk + "\n")
				}
				docker(base64.StdEncoding.EncodeToString(peer.Bytes())+"\n", "exec", "-i", remote, "bash", "-ec", "ip link add remote type wireguard; wg set remote private-key /dev/stdin listen-port 51001 peer "+public(key)+" allowed-ips 10.89.0.2/32,fd89::2/128; ip -6 addr add fd89::1/64 dev remote nodad; ip addr add 10.89.0.1/24 dev remote; ip link set remote up")
				if imported {
					docker(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("q", 32)))+"\n", "exec", "-i", remote, "wg", "set", "remote", "peer", public(key), "preshared-key", "/dev/stdin")
				}
			}
			if v.IsAWG() {
				id := remote + "-awg"
				defer runTool("", "docker", "stop", "-t", "1", id)
				docker("", "run", "-d", "--rm", "--network", "container:"+remote, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--name", id, "--entrypoint", "sleep", os.Getenv("NETARO_AWG_IMAGE"), "90")
				server := v.Link()
				server.Kind = version
				if imported {
					server.ID = domain.NewID()
				}
				params, e := w.wg.params(server)
				check(t, e)
				psk := ""
				if imported {
					psk = "PresharedKey = " + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("q", 32))) + "\n"
					config := "[Interface]\nAddress=10.89.0.2/32,fd89::2/128\nMTU=1360\nPrivateKey=" + base64.StdEncoding.EncodeToString(key.Bytes()) + "\n" + params + "[Peer]\nPublicKey=" + v.PublicKey + "\nEndpoint=" + v.Endpoint + "\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=" + keepalive + "\n" + psk
					jobKind = syncwire.ActionAWG
					v.ImportedAWG = true
					v.Address = "10.89.0.2/32"
					v.Address6 = "fd89::2/128"
					if version == "awg3.1" {
						encoded, err := json.Marshal(config)
						check(t, err)
						link := "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(`{"containers":[{"container":"amnezia-awg2","awg":{"last_config":{"config":`+string(encoded)+`}}}]}`))
						_, config, err = domain.ParseExitImport(domain.ExitAWG, link)
						check(t, err)
					}
					profile = []byte(config)
				}
				docker("[Interface]\nPrivateKey = "+base64.StdEncoding.EncodeToString(peer.Bytes())+"\nListenPort = 51001\n"+params+"[Peer]\nPublicKey = "+public(key)+"\n"+psk+"AllowedIPs = 10.89.0.2/32,fd89::2/128\n", "exec", "-i", id, "bash", "-ec", "amneziawg-go remote; awg setconf remote /dev/stdin; ip -6 addr add fd89::1/64 dev remote nodad; ip addr add 10.89.0.1/24 dev remote; ip link set remote up")
			}
			s := domain.Snapshot{ID: a.Link.ID, Revision: 1, Epoch: 1, Items: []domain.Resource{v}}
			check(t, a.accept(domain.Pack(s)))
			if imported {
				// Start with an incorrect secret, then replace only that secret.
				// Successful traffic must use the new key or proxy password.
				initial := strings.Replace(string(profile), base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))), 1)
				initial = strings.Replace(initial, "test%2Bpassword", "wrong-password", 1)
				deliver := func(raw []byte) {
					t.Helper()
					receipt, e := a.perform(syncwire.Job{ID: domain.NewID(), Kind: jobKind, Target: v.ID, Generation: v.ProfileVersion(), Input: raw}, w)
					check(t, e)
					if receipt.Result != syncwire.JobDone || receipt.Input != nil {
						t.Fatal("exit import failed")
					}
				}
				deliver([]byte(initial))
				_, e = w.ensure(v, nil)
				check(t, e)
				old := v
				v.Generation++
				v.ExitProfileVersion = v.Generation
				v.ProfileSlot = true
				s.Revision++
				s.Items = []domain.Resource{v}
				check(t, a.accept(domain.Pack(s)))
				if sameListener(v, old) {
					t.Fatal("secret-only update did not retire the previous interface")
				}
				check(t, w.remove(old))
				if _, e = w.ensure(v, nil); !errors.Is(e, errAwaitingExitProfile) {
					t.Fatal("used old secret while awaiting replacement", e)
				}
				deliver(profile)
				check(t, a.VerifySecrets())
				if kind == domain.ExitWG {
					// Establish a working tunnel, then try another key that
					// the peer does not trust. All subsequent traffic must
					// travel over the restored tunnel.
					_, e = w.ensure(v, nil)
					check(t, e)
					if !w.checkHandshake(v, "17") {
						t.Fatal("initial handshake failed")
					}
					check(t, a.ApplyGeneration(v))
					v.PreviousExit = &domain.ExitSettings{Generation: v.Generation, Address: v.Address, Address6: v.Address6, ListenerConfig: v.ListenerConfig, ExitConfig: v.ExitConfig}
					v.Generation++
					v.ExitProfileVersion, v.ProfileSlot = v.Generation, false
					s.Revision++
					s.Items[0] = v
					check(t, a.accept(domain.Pack(s)))
					deliver([]byte(strings.Replace(initial, "0.0.0.0/0", "198.18.12.0/24", 1)))
					report, err := a.reconcile(isolatedExit{w})
					check(t, err)
					if report.Status[0].ExitTrial != domain.ExitRollback || report.Status[0].Applied != v.PreviousExit.Generation {
						t.Fatal(report.Status)
					}
					v = v.RestoreExit()
				}
			}
			_, e = w.ensure(v, nil)
			check(t, e)
			_, e = w.ensure(v, nil)
			check(t, e)
			if v.ImportedTunnel() && !w.checkHandshake(v, keepalive) {
				t.Fatal("failed to verify replacement handshake")
			}
			if version == "wg-import" {
				// Docker's internal network has no default route. Give loose
				// reverse-path validation a route for replies, but sink any
				// unmarked probes so only the tunnel can reach the HTTP server.
				docker("", "exec", name, "ip", "link", "add", "sink0", "type", "dummy")
				docker("", "exec", name, "ip", "link", "set", "sink0", "up")
				docker("", "exec", name, "ip", "route", "add", "198.18.12.1/32", "dev", "sink0")
				binary := os.Getenv("NETARO_TEST_BIN")
				if binary == "" {
					binary = "../../bin/netaro-test"
				}
				docker("", "cp", binary, name+":/check")
				docker("", "exec", remote, "sh", "-ec", `printf 'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n' >/tmp/ok; printf 'HTTP/1.1 302 Found\r\nLocation: http://198.18.12.1:8080/health\r\nContent-Length: 0\r\n\r\n' >/tmp/redirect`)
				for port, file := range map[string]string{"8080": "ok", "8081": "redirect"} {
					docker("", "exec", "-d", remote, "socat", "TCP4-LISTEN:"+port+",bind=198.18.12.1,reuseaddr,fork", "SYSTEM:read request; cat /tmp/"+file)
				}
				docker("", "exec", "-e", "NETARO_BOUND_PROBE=yes", name, "/check", "-test.run", "^TestBoundExitCheck$")
			}
			docker("", "exec", name, "ip", "rule", "add", "to", "198.18.12.1", "lookup", domain.TableID(v.ID))
			docker("", "exec", name, "ip", "-6", "rule", "add", "to", "2001:db8:12::1", "lookup", domain.TableID(v.ID))
			for _, transport := range []string{"+notcp", "+tcp"} {
				got := docker("", "exec", name, "dig", "+short", "+tries=1", "+time=2", transport, "@198.18.12.1", "proof.test")
				if got != "198.18.12.9" {
					t.Fatal(got)
				}
			}
			for _, address := range []string{"198.18.12.1", "2001:db8:12::1"} {
				for _, transport := range []string{"tcp", "udp"} {
					probe := rand.Text()
					t.Log("echo", address, transport)
					got := docker("", "exec", name, "timeout", "4", "bash", "-ec", `
					exec 3<>/dev/$1/$3/9900
					echo "$2" >&3
					if [[ $1 == udp ]]; then
						dd bs=512 count=1 status=none <&3
					else
						read -r reply <&3
						echo "$reply"
					fi`, "_", transport, probe, address)
					if got != probe {
						t.Fatalf("%s echo mismatch", transport)
					}
				}
			}
			if v.IsAWG() {
				group := domain.Resource{Kind: "policy", ID: uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), Groups: map[string][]uuid.UUID{"pool": {fixtureOutID, uuid.MustParse("018f0000-0000-7000-8000-b5c415fee876")}}}
				idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"): group, fixtureOutID: v, uuid.MustParse("018f0000-0000-7000-8000-b5c415fee876"): {ID: uuid.MustParse("018f0000-0000-7000-8000-b5c415fee876"), Kind: "socks5-exit"}}
				_, down := w.prepare(idx, nil, time.Now())
				if down[fixtureOutID] {
					t.Fatal("healthy exit unavailable")
				}
				_, down = w.prepare(idx, nil, time.Now().Add(4*time.Minute))
				if !down[fixtureOutID] || !strings.Contains(group.Action(domain.Rule{Destination: "0.0.0.0/0", Exit: domain.Route("pool")}, uuid.Nil(), idx, down, false), domain.TableID(uuid.MustParse("018f0000-0000-7000-8000-b5c415fee876"))) {
					t.Fatal("fallback not selected")
				}
			}
			if kind != "wg-exit" {
				logs, err := exec.CommandContext(t.Context(), "docker", "logs", w.container(v.ID)).CombinedOutput()
				check(t, err)
				for _, secret := range []string{base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(peer.Bytes()), "PRIVATE KEY", "private_key"} {
					if strings.Contains(string(logs), secret) {
						t.Fatal("credential in exit diagnostics")
					}
				}
			}
			check(t, w.remove(v))
			// dig returns 9 when no server replies.
			if dockerProbe(t, name, "9", "dig", "+short", "+tries=1", "+time=1", "@198.18.12.1", "proof.test") {
				t.Fatal("direct fallback")
			}
		})
	}
}

// Wait for the peer before removing its container so its assertions reach the parent.
func startWarpPeer(t *testing.T, remote string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	peer := exec.CommandContext(ctx, "docker", "exec", "-e", "NETARO_DUAL_STACK="+os.Getenv("NETARO_DUAL_STACK"),
		"-e", "NETARO_WARP_PEER=yes", remote, "sh", "-ec", `echo $$ >/tmp/warp.pid; exec /check -test.v -test.run '^TestWarpPeer$'`)
	peer.Stdout, peer.Stderr = os.Stdout, os.Stderr
	if err := peer.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	return func() {
		defer cancel()
		if _, err := runTool("", "docker", "exec", remote, "sh", "-ec", `kill -INT "$(cat /tmp/warp.pid)"`); err != nil {
			t.Errorf("stop WARP peer: %v", err)
		}
		if err := peer.Wait(); err != nil {
			t.Errorf("WARP peer: %v", err)
		}
	}
}

// A local provider fixture accepts only the configured three reserved bytes.
// Both the reference peer and its DNS service live on the isolated bridge.
func TestWarpPeer(t *testing.T) {
	if os.Getenv("NETARO_WARP_PEER") != "yes" {
		t.Skip("requires disposable peer")
	}
	network := "udp4"
	if os.Getenv("NETARO_DUAL_STACK") == "yes" {
		network = "udp6"
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt)
	defer stop()
	c, e := net.ListenUDP(network, &net.UDPAddr{Port: 51001})
	check(t, e)
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	check(t, c.SetDeadline(time.Now().Add(20*time.Second)))
	gateway := &net.UDPAddr{IP: net.IPv4(198, 18, 11, 2), Port: 51000}
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51002}
	if network == "udp6" {
		gateway.IP = net.ParseIP("fd42:11::2")
		local.IP = net.IPv6loopback
	}
	b := make([]byte, 65535)
	var forwarded, replied bool
	for {
		n, src, e := c.ReadFromUDP(b)
		if errors.Is(e, net.ErrClosed) && ctx.Err() != nil {
			if !forwarded || !replied {
				t.Fatal("missing WARP traffic")
			}
			return
		}
		check(t, e)
		if n < 4 {
			continue
		}
		switch src.String() {
		case gateway.String():
			if [3]byte(b[1:4]) != [3]byte{11, 22, 33} {
				t.Fatal("incorrect reserved bytes")
			}
			clear(b[1:4])
			_, e = c.WriteToUDP(b[:n], local)
			forwarded = true
		case local.String():
			_, e = c.WriteToUDP(b[:n], gateway)
			replied = true
		}
		check(t, e)
	}
}
