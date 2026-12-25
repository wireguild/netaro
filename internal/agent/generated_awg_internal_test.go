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
			return runTool(input, "docker", append([]string{"exec", "-i", id, tool}, args...)...)
		}})
	}
	srv := start(server)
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
	docker("exec", exit, "ip", "rule", "add", "to", "198.18.62.3", "lookup", domain.TableID(x.ID))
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
