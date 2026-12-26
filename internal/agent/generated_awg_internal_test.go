package agent

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Run with NETARO_AWG_IMAGE set to the pinned image and Node with TypeScript support.
func TestGeneratedAWGImport(t *testing.T) {
	if os.Getenv("NETARO_AWG_IMAGE") == "" {
		t.Skip("requires isolated Docker networks")
	}
	pinAWGFixture(t)
	for _, kind := range []string{domain.KindAWG15, domain.KindAWG20, domain.KindAWG31} {
		t.Run(kind, func(t *testing.T) { generatedAWGPair(t, kind) })
	}
}

func generatedAWGPair(t *testing.T, kind string) {
	raw, err := runTool("", "node", "--input-type=module", "-e", `import {generateAWG} from "../../frontend/src/awg-options.ts";
 console.log(JSON.stringify(generateAWG(process.argv[1])))`, kind)
	check(t, err)
	var fields map[string]string
	check(t, json.Unmarshal([]byte(raw), &fields))
	name := "netaro-gen-" + strings.ToLower(rand.Text())
	docker := func(args ...string) string {
		t.Helper()
		out, err := runTool("", "docker", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}
	// The echo service has no network in common with the exit.
	for _, net := range []string{name, name + "-lan"} {
		subnet := "198.18.61.0/24"
		if net != name {
			subnet = "198.18.62.0/24"
		}
		docker("network", "create", "--internal", "--subnet", subnet, net)
		defer removeManagedFixture(t, "network", "rm", net)
	}
	server, exit, target := name+"-srv", name+"-out", name+"-echo"
	docker("run", "-d", "--rm", "--network", name, "--ip", "198.18.61.2", "--sysctl", "net.ipv4.ip_forward=1", "--cap-add", "NET_ADMIN", "--name", server, "netaro-phase0", "sleep", "180")
	defer removeManagedFixture(t, "rm", "-f", server)
	docker("network", "connect", "--ip", "198.18.62.2", name+"-lan", server)
	docker("run", "-d", "--rm", "--network", name, "--ip", "198.18.61.3", "--cap-add", "NET_ADMIN", "--name", exit, "netaro-egress", "sleep", "180")
	defer removeManagedFixture(t, "rm", "-f", exit)
	docker("run", "-d", "--rm", "--network", name+"-lan", "--ip", "198.18.62.3", "--name", target, "netaro-egress", "sleep", "180")
	defer removeManagedFixture(t, "rm", "-f", target)
	for _, proto := range []string{"TCP4-LISTEN", "UDP4-RECVFROM"} {
		docker("exec", "-d", target, "socat", proto+":9900,reuseaddr,fork", "EXEC:cat")
	}
	start := func(id string) *gateway {
		t.Setenv("NETARO_GATEWAY_CONTAINER", id)
		a := freshAgent(t, nodestore.Invitation{ID: domain.NewID(), Epoch: 1})
		return newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
			return dockerFixtureTool(id, input, tool, args...)
		}})
	}
	srv := start(server)
	srv.setPanelEndpoints(syncedPanel(t, "[::]:8443", true), "")
	s := example()
	s.ID = srv.n.Link.ID
	v := &s.Items[0]
	v.Kind, v.Endpoint, v.Disabled = kind, "198.18.61.2", true
	check(t, v.EditObfuscation(func(k string) string { return fields[k] }))
	v.Disabled = false
	defer srv.stopContainer(v.ID)
	check(t, srv.n.accept(domain.Pack(s)))
	report, err := srv.n.reconcile(srv)
	check(t, err)
	if report.Applied != s.Revision {
		t.Fatal("server not applied", report.Status)
	}
	file := srv.n.export(&syncwire.Ticket{ID: fixtureClientID, Generation: 1}, report).File
	if file == "" {
		t.Fatal("empty export")
	}
	params, key := awgFields(file)
	for _, k := range domain.AWGFields() {
		value := fields[strings.ToLower(k)]
		if params[k] != value {
			t.Fatalf("export mismatch for %s", k)
		}
	}
	if kind == domain.KindAWG31 && key == "" {
		t.Fatal("missing header key")
	}
	if kind == domain.KindAWG31 {
		if !strings.Contains(file, "MTU = 1280\n") {
			t.Fatal("missing AWG 3.1 MTU")
		}
		file += "AdvancedSecurity = on\n"
	}
	profile, config, err := domain.ParseExitImport(domain.ExitAWG, file)
	check(t, err)
	out := start(exit)
	x := profile.Exit
	x.ID, x.Generation, x.Port = fixtureOutID, 1, 10000
	defer out.stopContainer(x.ID)
	check(t, out.n.accept(domain.Pack(domain.Snapshot{ID: out.n.Link.ID, Revision: 1, Epoch: 1, Items: []domain.Resource{x}})))
	receipt, err := out.n.perform(syncwire.Job{ID: domain.NewID(), Kind: syncwire.ActionAWG, Target: x.ID, Generation: 1, Input: []byte(config)}, out)
	check(t, err)
	if receipt.Result != syncwire.JobDone {
		t.Fatal("import failed")
	}
	_, err = out.ensure(x, nil)
	check(t, err)
	if !out.checkHandshake(x, profile.Keepalive) {
		t.Fatal("handshake failed")
	}
	t.Log("import and handshake OK")
	// Both ports listen on the same host. Only the panel socket should
	// be reachable over the tunnel, even with a direct routing policy.
	for _, port := range []string{"8443", "8444"} {
		docker("exec", "-d", server, "socat", "TCP4-LISTEN:"+port+",reuseaddr,fork", "EXEC:cat")
	}
	docker("exec", exit, "ip", "rule", "add", "to", "198.18.62.2", "lookup", domain.TableID(x.ID))
	blocked := func() {
		t.Helper()
		if _, err := runTool("", "docker", "exec", exit, "timeout", "1", "bash", "-ec", "exec 3<>/dev/tcp/198.18.62.2/8443"); err == nil {
			t.Fatal("panel accessible without profile permission")
		}
	}
	setAccess := func(allow bool) {
		t.Helper()
		s.Revision++
		s.Items[2].Generation++
		s.Items[2].PanelAccess = allow
		check(t, srv.n.accept(domain.Pack(s)))
		r, err := srv.n.reconcile(srv)
		check(t, err)
		if r.Applied != s.Revision {
			t.Fatal(r.Status)
		}
	}
	docker("exec", server, "bash", "-ec", "exec 3<>/dev/tcp/198.18.62.2/8443")
	blocked()
	setAccess(true)
	docker("exec", exit, "timeout", "3", "bash", "-ec", `exec 3<>/dev/tcp/198.18.62.2/8443
 echo hello >&3
 read -r line <&3
 test "$line" = hello`)
	docker("exec", server, "bash", "-ec", "exec 3<>/dev/tcp/198.18.62.2/8444")
	if _, err := runTool("", "docker", "exec", exit, "timeout", "1", "bash", "-ec", "exec 3<>/dev/tcp/198.18.62.2/8444"); err == nil {
		t.Fatal("unrelated host port accessible")
	}
	setAccess(false)
	blocked()
	t.Log("panel blocked by default, allowed, then blocked again; other port isolated")
	docker("exec", exit, "ip", "rule", "add", "to", "198.18.62.3", "lookup", domain.TableID(x.ID))
	// Switch to a remote master. Ordinary internet forwarding must not
	// bypass the grant, including after it has been revoked.
	docker("exec", "-d", target, "socat", "TCP4-LISTEN:8443,reuseaddr,fork", "EXEC:cat")
	srv.setPanelEndpoints("", "198.18.62.3:8443")
	for _, allow := range []bool{false, true, false} {
		setAccess(allow)
		_, e := runTool("", "docker", "exec", exit, "timeout", "3", "bash", "-ec", `exec 3<>/dev/tcp/198.18.62.3/8443
 echo hello >&3
 read -r line <&3
 test "$line" = hello`)
		if (e == nil) != allow {
			t.Fatalf("remote panel granted=%t: %v", allow, e)
		}
	}
	t.Log("remote panel denied, allowed, revoked")
	route := docker("exec", exit, "ip", "route", "get", "198.18.62.3")
	if !strings.Contains(route, "dev "+iface(x.ID)+" ") {
		t.Fatal("unexpected route", route)
	}
	t.Log(route)
	for _, proto := range []string{"tcp", "udp"} {
		probe := rand.Text()
		got := docker("exec", exit, "timeout", "3", "bash", "-ec", `exec 3<>/dev/$1/198.18.62.3/9900
 echo "$2" >&3
 if [[ $1 == udp ]]; then
   dd bs=512 count=1 status=none <&3
 else
   read -r line <&3
   echo "$line"
 fi`, "_", proto, probe)
		if got != probe {
			t.Fatal(proto, "echo mismatch")
		}
		t.Log(proto, "echo OK")
	}
}
