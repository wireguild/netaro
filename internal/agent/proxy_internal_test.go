package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestProxies(t *testing.T) {
	name := os.Getenv("NETARO_PROXY_TEST")
	if name == "" {
		t.Skip("requires isolated proxy lab")
	}
	pinFixture(t, domain.ProxyImage, "netaro-phase0")
	gw := name + "-gateway-1"
	client := name + "-client-1"
	t.Setenv("NETARO_GATEWAY_CONTAINER", gw)
	a := freshAgent(t, nodestore.Invitation{ID: domain.NewID(), Epoch: 1})
	endpoint, destination := "198.18.8.2", "198.18.8.4"
	if os.Getenv("NETARO_DUAL_STACK") == "yes" {
		endpoint, destination = "2001:db8:8::2", "2001:db8:8::4"
		for id, ip := range map[string]string{gw: endpoint, client: "2001:db8:8::3", name + "-target-1": destination} {
			_, err := runTool("", "docker", "exec", id, "ip", "-6", "addr", "add", ip+"/64", "dev", "eth0", "nodad")
			check(t, err)
		}
		_, err := runTool("", "docker", "exec", "-d", name+"-target-1", "socat", "UDP6-RECVFROM:9900,ipv6only=1,reuseaddr,fork", "EXEC:cat")
		check(t, err)
	}
	w := newGateway(hostRuntime{labTarget: destination, n: a, execute: func(input, tool string, args ...string) (string, error) {
		return dockerFixtureTool(gw, input, tool, args...)
	}})
	s := domain.Snapshot{ID: a.Link.ID, Revision: 1, Epoch: 1, Items: []domain.Resource{{ID: fixtureDirectID, Kind: "policy", Generation: 1, Direct: true}}}
	// Xray's loopback API ports are derived from the IDs. Use a known
	// non-overlapping pair even when the gateway itself is randomized.
	for i, server := range []domain.Resource{{ID: fixtureFirstID, Kind: "vless"}, {ID: fixtureSsID, Kind: "shadowsocks"}} {
		server.Generation, server.Port, server.Endpoint, server.Listen = 1, 9443+i, endpoint, endpoint
		s.Items = append(s.Items, server)
		if server.Kind == "vless" {
			s.Items[len(s.Items)-1].RealityConfig = domain.RealityConfig{Target: "198.18.8.4:443", SNI: "lab.test", Fallbacks: []domain.XrayFallback{{Dest: "127.0.0.1:18080"}}}
			if domain.IsIPv6(endpoint) {
				s.Items[len(s.Items)-1].Target = "[2001:db8:8::4]:443"
				s.Items[len(s.Items)-1].Fallbacks[0].Dest = "[::1]:18080"
			}
		}
		serverID := s.Items[len(s.Items)-1].ID
		defer w.stopContainer(serverID)
		for range 2 {
			id := domain.NewID()
			s.Items = append(s.Items, domain.Resource{ID: id, Kind: "profile", Generation: 1, Instance: serverID, Policy: fixtureDirectID, KeyGeneration: 1, Device: id, Owner: id})
		}
	}
	var latest *domain.Report
	apply := func() {
		check(t, a.accept(domain.Pack(s)))
		r, e := a.reconcile(w)
		latest = r
		check(t, e)
		if r.Revision != s.Revision || !r.FullyApplied() {
			t.Fatalf("%+v", r)
		}
	}
	apply()
	previous := w.xray.configs[s.Items[1].ID]
	apply()
	if previous.key == "" || w.xray.configs[s.Items[1].ID] != previous {
		t.Fatal("unchanged Xray roster reapplied")
	}
	start := func(base int, ids []int) {
		in := make([]object, 0, len(ids))
		out := make([]object, 0, len(ids))
		rules := make([]object, 0, len(ids))
		for j, i := range ids {
			p := s.Items[i]
			ticket := &syncwire.Ticket{ID: p.ID, Generation: p.Generation}
			file := a.export(ticket, latest).File
			var config struct{ Outbounds []object }
			check(t, json.Unmarshal([]byte(file), &config))
			b := config.Outbounds[0]
			ticket.Format = "uri"
			uri := a.export(ticket, latest).File
			link, err := url.Parse(uri)
			if err != nil || link.Hostname() != endpoint || link.Fragment != p.ID.String() {
				t.Fatal("URI mismatch")
			}
			if link.Scheme == "ss" {
				password, ok := link.User.Password()
				if !ok || link.User.Username() != method || !strings.Contains(file, password) {
					t.Fatal("SS URI credentials")
				}
			} else if link.Scheme != "vless" || !strings.Contains(file, link.User.Username()) || !strings.Contains(file, link.Query().Get("pbk")) {
				t.Fatal("VLESS URI credentials")
			}
			ticket.Format = "qr"
			qr, err := qrcode.Encode(a.export(ticket, latest).File, qrcode.Medium, -6)
			check(t, err)
			if os.Getenv("CHECK_QR") == "1" {
				decoded, err := runTool(string(qr), "docker", "run", "--rm", "--network", "none", "-i", "--tmpfs", "/tmp", "--entrypoint", "sh", "netaro-qr-png", "-ec", "cat >/tmp/code.png; zbarimg -q --raw /tmp/code.png")
				check(t, err)
				if decoded != uri {
					t.Fatal("QR mismatch")
				}
			}
			if _, err = png.Decode(bytes.NewReader(qr)); err != nil {
				t.Fatal(err)
			}
			_, err = runTool(file, "docker", "exec", "-i", client, "bash", "-ec", "cat >/tmp/export.json; xray run -test -c /tmp/export.json")
			check(t, err)
			tag := strconv.Itoa(base + j)
			in = append(in, object{"tag": tag, "listen": "127.0.0.1", "port": base + j, "protocol": "dokodemo-door", "settings": object{"address": destination, "port": 9900, "network": "tcp,udp"}})
			out = append(out, b)
			rules = append(rules, object{"inboundTag": []string{tag}, "outboundTag": p.Email()})
		}
		data, _ := json.Marshal(object{"inbounds": in, "outbounds": out, "routing": object{"rules": rules}})
		_, e := runTool(string(data), "docker", "exec", "-i", client, "bash", "-ec", fmt.Sprintf("cat >/tmp/%d.json", base))
		check(t, e)
		_, e = runTool("", "docker", "exec", "-d", client, "bash", "-ec", fmt.Sprintf("xray run -c /tmp/%d.json >/tmp/%d.log 2>&1", base, base))
		check(t, e)
		time.Sleep(300 * time.Millisecond)
	}
	start(8001, []int{2, 3, 5, 6})
	testFallbackDelivery(t, gw, client, endpoint, a.export(&syncwire.Ticket{ID: s.Items[2].ID, Generation: 1}, latest).File)
	if domain.IsIPv6(endpoint) {
		for _, port := range []string{"8001", "8003"} {
			out, err := exec.CommandContext(t.Context(), "docker", "exec", client, "timeout", "8", "bash", "-ec", `exec 3<>/dev/tcp/127.0.0.1/$1
echo hello >&3
read -r result <&3
echo "$result"
echo hello | socat -T 2 - UDP4:127.0.0.1:$1 | grep hello`, "_", port).CombinedOutput()
			fields := strings.Fields(string(out))
			if err == nil && (len(fields) != 3 || net.ParseIP(strings.Trim(fields[0], "[]")).String() != endpoint || fields[1] != "hello" || fields[2] != "hello") {
				t.Fatalf("IPv6 proxy %s returned %q", port, out)
			}
			check(t, err)
		}
		return
	}
	probe := func(port int, allow bool) {
		t.Helper()
		if !allow {
			_, err := runTool("", "docker", "exec", client, "timeout", "3", "bash", "-eu", "-c", `exec 3<>/dev/tcp/127.0.0.1/$1
 echo hello >&3
 if read -r -t 1 result <&3; then exit 1; fi
 reply=$(echo hello | socat -T 1 - UDP4:127.0.0.1:$1)
 test -z "$reply"`, "_", strconv.Itoa(port))
			if err != nil {
				t.Fatalf("expected TCP and UDP blocked on port %d: %v", port, err)
			}
			return
		}
		cmd := exec.CommandContext(t.Context(), "docker", "exec", client, "timeout", "12", "bash", "-eu", "-c", `exec 3<>/dev/tcp/127.0.0.1/$1
 echo hello >&3
 read -r -t 9 result <&3
 [[ $result == "198.18.8.2 hello" ]]
 echo hello | socat -T 1 - UDP4:127.0.0.1:$1 | grep hello`, "_", strconv.Itoa(port))
		if e := cmd.Run(); e != nil {
			t.Fatalf("expected TCP and UDP allowed on port %d: %v", port, e)
		}
	}
	for j := range 4 {
		probe(8001+j, true)
	}
	for _, port := range []int{8001, 8002, 8003, 8004} {
		_, e := runTool("", "docker", "exec", "-d", client, "timeout", "180", "bash", "-c", fmt.Sprintf(`exec 3<>/dev/tcp/127.0.0.1/%d
for ((i=1; ; i++)); do
 [[ ! -e /tmp/stream-stop ]] || exit 0
 echo "$i" >&3
 read -r -t 2 reply <&3 || exit 1
 [[ $reply == "198.18.8.2 $i" ]] || exit 1
 echo "$i" >/tmp/stream%[2]d-next
 mv /tmp/stream%[2]d-next /tmp/stream%[2]d-live
 sleep .05
done`, port, port))
		check(t, e)
	}
	_, e := runTool("", "docker", "exec", client, "timeout", "3", "bash", "-c", "until [[ -f /tmp/stream8001-live && -f /tmp/stream8003-live && -f /tmp/stream8002-live && -f /tmp/stream8004-live ]]; do sleep .05; done")
	check(t, e)
	for _, idx := range []int{2, 5} {
		s.Items[idx].KeyGeneration++
		s.Items[idx].Generation++
	}
	s.Revision++
	apply()
	for _, i := range []int{2, 5} {
		p := s.Items[i]
		old := p
		old.KeyGeneration--
		server := s.ByID()[p.Instance].XraySettings()
		for _, op := range []string{"lsrules", "lso"} {
			raw, err := w.xray.proxyAPI(server, "", op)
			check(t, err)
			if strings.Contains(raw, old.Email()) || !strings.Contains(raw, p.Email()) {
				t.Fatal(op, "roster mismatch", old.Email(), p.Email())
			}
		}
	}
	start(8011, []int{2, 5})
	s.Revision++
	wg := example().Items[0]
	wg.Endpoint = "198.18.8.2"
	peer := example().Items[2]
	peer.Device = s.Items[2].ID
	peer.Owner = s.Items[2].ID
	peer.Policy = fixtureDirectID
	s.Items = append(s.Items, wg, peer)
	apply()
	if _, e = w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "public-key"); e != nil {
		t.Fatal(e)
	}
	probe(8011, true)
	probe(8012, true)
	probe(8002, true)
	probe(8004, true)
	probe(8001, false)
	probe(8003, false)
	_, e = runTool("", "docker", "exec", client, "bash", "-eu", "-c", `
for i in 8001 8002 8003 8004; do cp /tmp/stream$i-live /tmp/prev$i; done
sleep .4
for i in 8001 8003; do cmp /tmp/prev$i /tmp/stream$i-live; done
for i in 8002 8004; do [[ $(cat /tmp/prev$i) -lt $(cat /tmp/stream$i-live) ]]; done
touch /tmp/stream-stop`)
	check(t, e)
	conf := a.export(&syncwire.Ticket{ID: fixtureClientID, Generation: 1}, latest)
	_, e = runTool(conf.File, "docker", "exec", "-i", client, "bash", "-eu", "-c", `
ip link add wg0 type wireguard
sed '/^Address/d' | wg setconf wg0 /dev/stdin
ip addr add 10.77.0.2/32 dev wg0
ip link set wg0 up
ip route add 198.18.8.4/32 dev wg0
ping -c 1 -W 2 198.18.8.4`)
	check(t, e)
	apply()
	var total int64
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT sum(rx+tx) FROM usage WHERE owner=?", nodestore.IDKey(s.Items[2].ID)).Scan(&total))
	if total <= 168 || w.usage[fixtureClientID].RX != 84 || w.usage[s.Items[2].ID].RX == 0 {
		t.Fatal("mixed accounting", total, w.usage)
	}
	t.Log("combined bytes", total)
	base := t.TempDir()
	key := base + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, a.Backup(key, base+"/node"))
	box, e := nodestore.Vault(key)
	check(t, e)
	recovered, b, e := unpack(box, base+"/node", "agent", base+"/restored")
	check(t, e)
	defer recovered.DB.Close()
	recovered.Storage = b.Storage
	check(t, recovered.VerifySecrets())
	for _, i := range []int{2, 5} {
		p := s.Items[i]
		ticket := &syncwire.Ticket{ID: p.ID, Generation: p.Generation, Format: "uri"}
		old := a.export(ticket, latest).File
		if old == "" || recovered.export(ticket, latest).File != old {
			t.Fatal("restored proxy key mismatch")
		}
	}
	s.Revision++
	s.Items[2].Disabled = true
	s.Items[2].Generation++
	apply()
	probe(8011, false)
	probe(8002, true)
	_, e = runTool("", "docker", "exec", client, "ping", "-c", "1", "-W", "2", "198.18.8.4")
	check(t, e)
	target := name + "-target-1"
	remote, e := runTool("", "docker", "exec", target, "bash", "-eu", "-c", `
 ip link add far type wireguard
 wg genkey | wg set far private-key /dev/stdin listen-port 51116
 ip addr add 10.99.0.1/24 dev far
 ip link set far up
 wg show far public-key`)
	check(t, e)
	s.Revision++
	s.Items = append(s.Items, domain.Resource{ID: fixtureEgressID, Kind: "wg-exit", Address: "10.99.0.2/24", Generation: 1, PublicKey: remote, Endpoint: "198.18.8.4:51116", Port: 51117}, domain.Resource{ID: fixtureRoutedID, Kind: "policy", Generation: 1, Rules: []domain.Rule{{Destination: "198.18.8.4/32", Exit: domain.RouteTarget{ID: fixtureEgressID}}}})
	for _, j := range []int{3, 6} {
		s.Items[j].Policy = fixtureRoutedID
		s.Items[j].Generation++
	}
	apply()
	pub, e := w.wg.control(fixtureEgressID, "show", iface(fixtureEgressID), "public-key")
	check(t, e)
	_, e = runTool("", "docker", "exec", target, "wg", "set", "far", "peer", pub, "allowed-ips", "10.99.0.2/32", "endpoint", "198.18.8.2:51117", "persistent-keepalive", "5")
	check(t, e)
	probeResult, e := runTool("", "docker", "exec", client, "bash", "-eu", "-c", `
 probe(){ exec 3<>/dev/tcp/127.0.0.1/$1; echo check >&3; read -t 3 response <&3; echo "$response"; [[ $response == "$2 check" ]]; }
 probe 8012 198.18.8.2 & a=$!
 probe 8004 10.99.0.2 & b=$!
 probe 8002 10.99.0.2 & c=$!
 wait "$a";wait "$b";wait "$c"`)
	if e != nil {
		t.Log(probeResult)
		for _, tool := range []string{"wg show " + iface(fixtureEgressID) + " transfer", "ip route get 198.18.8.4 mark " + domain.TableID(fixtureEgressID), "nft list chain inet " + iface(s.ID) + " proxy_guard", "nft list chain inet " + iface(s.ID) + " proxy_out"} {
			data, _ := w.local("", "bash", "-c", tool)
			t.Log(data)
		}
	}
	check(t, e)
	_, e = runTool("", "docker", "exec", target, "ip", "link", "set", "far", "down")
	check(t, e)
	_, e = runTool("", "docker", "exec", client, "bash", "-eu", "-c", `exec 3<>/dev/tcp/127.0.0.1/8004;echo hello >&3;if read -t 1 response <&3; then exit 1;fi`)
	check(t, e)
	probe(8012, true)
	nft, e := w.local("", "nft", "list", "table", "inet", iface(s.ID))
	check(t, e)
	if !strings.Contains(nft, "counter packets") {
		t.Fatal("no counters")
	}

	// Port 8012 belongs to the active Shadowsocks profile. Send fresh
	// traffic after the last reconciliation and stop both real processes.
	used := func() int64 {
		t.Helper()
		var bytes int64
		check(t, a.DB.QueryRowContext(t.Context(), "SELECT coalesce(sum(rx+tx),0) FROM usage WHERE owner=?", nodestore.IDKey(s.Items[5].Owner)).Scan(&bytes))
		return bytes
	}
	before := used()
	probe(8012, true)
	check(t, a.shutdown(w))
	if after := used(); after <= before {
		t.Fatalf("shutdown did not settle Shadowsocks traffic: %d -> %d", before, after)
	}
}

// A second application shares the REALITY transport but has no VLESS
// account on this entry. Verify delivery to the explicitly configured backend.
func testFallbackDelivery(t *testing.T, gateway, client, endpoint, file string) {
	var cfg struct{ Outbounds []object }
	check(t, json.Unmarshal([]byte(file), &cfg))
	out := cfg.Outbounds[0]
	server := object{"address": endpoint, "port": 9443}
	out["settings"] = object{"vnext": []object{server}}
	server["users"] = []object{{"id": "b637c049-ef25-4c70-965a-5e30752706bb", "encryption": "none"}}
	in := object{"listen": "127.0.0.1", "port": 8019, "protocol": "dokodemo-door", "settings": object{"address": "198.18.8.4", "port": 9900}}
	data, err := json.Marshal(object{"inbounds": []object{in}, "outbounds": []object{out}})
	check(t, err)
	bind := "TCP4-LISTEN:18080,bind=127.0.0.1"
	if domain.IsIPv6(endpoint) {
		bind = "TCP6-LISTEN:18080,bind=[::1],ipv6only=1"
	}
	_, err = runTool("", "docker", "exec", "-d", gateway, "bash", "-ec", "timeout 15 socat -u "+bind+",reuseaddr,fork - >/tmp/fallback")
	check(t, err)
	_, err = runTool(string(data), "docker", "exec", "-i", client, "timeout", "12", "bash", "-ec", `cat >/tmp/fallback.json
xray run -c /tmp/fallback.json >/tmp/fallback.log 2>&1 &
trap 'kill $!' EXIT
until exec 3<>/dev/tcp/127.0.0.1/8019; do sleep .1; done
echo netaro-delivery >&3
exec 3>&-
sleep 1`)
	check(t, err)
	_, err = runTool("", "docker", "exec", gateway, "timeout", "5", "bash", "-ec", `until [[ $(tail -c 16 /tmp/fallback) == netaro-delivery ]]; do sleep .1; done`)
	check(t, err)
}

func TestProxyRosterRecoveryAfterPartialRemoval(t *testing.T) {
	g := fakeTools(t)
	s := example()
	s.Items[0].Kind = "shadowsocks"
	v := s.Items[0].XraySettings()
	a, b := s.Items[2].Peer(), s.Items[2].Peer()
	b.ID = fixtureOtherID
	profiles := []domain.PeerSpec{a, b}
	dir := os.Getenv("PATH")
	t.Setenv("STATE", dir)
	t.Setenv("OWNER", g.n.Link.ID.String()+":"+v.ID.String())
	roster, err := json.Marshal([]string{a.Email(), b.Email()})
	check(t, err)
	check(t, os.WriteFile(dir+"/roster", roster, 0o600))
	check(t, os.WriteFile(dir+"/docker", []byte(`#!/bin/bash
case "$1" in
ps) echo running ;;
inspect) echo "$FAKE_IMAGE $OWNER true run1" ;;
rm|run) exit 0 ;;
exec)
  case "$*" in
    *"cat /tmp/roster") [[ -f "$STATE/roster" ]] || exit 1
      body=$(<"$STATE/roster")
      printf '%s:%s:' "${#body}" "$body" ;;
    *"rm -f /tmp/roster") /bin/rm -f "$STATE/roster" ;;
    *" rmu "*) echo removed >"$STATE/status" ;;
    *" rmrules "*) exit 1 ;;
    *"cat >/tmp/input"*) [[ ! -f "$STATE/config" ]] || exit 2
      /bin/cat >"$STATE/config" ;;
    *" statsquery "*) printf '2:{}:' ;;
    *"cat >/tmp/roster"*) /bin/cat >"$STATE/roster" ;;
    *) exit 2 ;;
  esac ;;
*) exit 2 ;;
esac
`), 0o700))

	if err := g.xray.syncRoster(v, profiles[1:], true); err == nil {
		t.Fatal("expected removal to fail after removing the user")
	}
	state, err := os.ReadFile(dir + "/status")
	check(t, err)
	if string(state) != "removed\n" {
		t.Fatal("user was not removed")
	}

	// Resume before a retry. The desired emails match the original roster,
	// but the running process no longer has the first user.
	check(t, g.xray.syncRoster(v, profiles, true))
	cfg, err := os.ReadFile(dir + "/config")
	check(t, err)
	for _, p := range profiles {
		if !bytes.Contains(cfg, []byte(`"email":"`+p.Email()+`"`)) {
			t.Fatal("missing user in the rebuilt configuration", p.Email())
		}
	}
	check(t, g.xray.syncRoster(v, profiles, true))
	got, err := os.ReadFile(dir + "/roster")
	check(t, err)
	if !bytes.Equal(got, roster) {
		t.Fatal("roster was not preserved")
	}
}
