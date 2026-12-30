package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestResources(t *testing.T) {
	m := freshMaster(t)
	m.PanelPort = 443
	i, e := m.InviteLocal()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=X'01'")
	check(t, e)
	server := example().Items[0]
	server.Endpoint = "198.18.5.2"
	c := master.Change{Gateway: i.ID, Action: "create", Resource: server}
	c.Resource.Kind = "openvpn-tcp"
	c.Resource.Port = 443
	if m.Change(c) == nil {
		t.Fatal("panel collision")
	}

	remote, e := m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=X'02' WHERE id=?", nodestore.IDKey(remote.ID))
	check(t, e)
	remoteChange := c
	remoteChange.Gateway = remote.ID
	remoteChange.Resource.ID = domain.NewID()
	check(t, m.Change(remoteChange))

	c.Resource = server
	results := make(chan error, 2)
	// Competing distinct changes must not both commit. Identical creates are idempotent.
	for _, name := range []uuid.UUID{fixtureWgID, domain.NewID()} {
		op := c
		op.Resource.ID = name
		go func() { results <- m.Change(op) }()
	}
	a1, a2 := <-results, <-results
	if (a1 == nil) == (a2 == nil) {
		t.Fatal("concurrent write")
	}
	c.Revision++
	c.Resource.ID = domain.NewID()
	c.Resource.Address = "10.77.1.1/24"
	if m.Change(c) == nil {
		t.Fatal("duplicate port")
	}
	c.Resource.Port++
	c.Resource.Address = "10.77.0.129/25"
	if m.Change(c) == nil {
		t.Fatal("overlap")
	}
}

func TestManaged(t *testing.T) {
	if os.Getenv("NETARO_AWG_IMAGE") == "" {
		t.Skip("requires local Docker image")
	}
	pinAWGFixture(t)
	for _, kind := range []string{"awg1.5", "awg2.0", "awg3.1"} {
		t.Run(kind, func(t *testing.T) { managedPair(t, kind) })
	}
}

// Emulated Docker may need more time to start or remove a fixture. Engine
// commands inside the gateway still use the production runTool deadline.
func managedDocker(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	err := exec.CommandContext(ctx, "docker", args...).Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Each version reuses the same subnet. Wait for removal before deleting the
// network and starting the next version, even if a test assertion fails.
func removeManagedFixture(t *testing.T, args ...string) {
	t.Helper()
	if err := managedDocker(t.Context(), args...); err != nil {
		t.Errorf("clean up managed fixture %v: %v", args, err)
	}
}

func phaseImage() string {
	if image := os.Getenv("NETARO_FIXTURE_PHASE"); image != "" {
		return image
	}
	return "netaro-phase0"
}

func managedPair(t *testing.T, kind string) {
	name := "netaro-test-" + strings.ToLower(rand.Text())
	t.Setenv("NETARO_GATEWAY_CONTAINER", name)
	// Docker can create the resource even if its client times out.
	defer removeManagedFixture(t, "network", "rm", name)
	check(t, managedDocker(t.Context(), "network", "create", "--internal", "--ipv6", "--subnet", "2001:db8:6::/64", "--subnet", "198.18.6.0/24", name))
	// Under emulation a single version can take over two minutes. The
	// ten-minute limit only guards against a test process that dies.
	defer removeManagedFixture(t, "rm", "-f", name)
	check(t, managedDocker(t.Context(), "run", "-d", "--rm", "--network", name, "--ip6", "2001:db8:6::2", "--sysctl", "net.ipv6.conf.all.forwarding=1", "--ip", "198.18.6.2", "--sysctl", "net.ipv4.ip_forward=1", "--name", name, "--cap-add", "NET_ADMIN", phaseImage(), "sleep", "600"))
	a := freshAgent(t, nodestore.Invitation{ID: domain.NewID(), Epoch: 1})
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		return dockerFixtureTool(name, input, tool, args...)
	}})
	defer w.stopContainer(fixtureAwgID)
	s := example()
	s.ID = a.Link.ID
	s.Items[0].Endpoint = "198.18.6.2"
	s.Items[2].Owner = fixtureAliceID
	s.Items[2].Quota = 700
	s.Items[1].RateKB = 100
	s.Items[1].Direct = false
	s.Items[1].DNS = "2001:db8:6::5"
	s.Items[1].Domains = map[string][]string{"lab.test": {"198.18.6.5", "2001:db8:6::5"}}
	s.Items[1].Rules = []domain.Rule{{Destination: "lab.test", Exit: domain.Route(domain.RouteDirect)}, {Destination: domain.DefaultIPv6, Exit: domain.Route(domain.RouteDeny)}, {Destination: domain.DefaultIPv4, Exit: domain.Route(domain.RouteDeny)}}
	v := s.Items[0]
	v.ID = fixtureWg1ID
	v.Port++
	v.Address = "10.78.0.1/24"
	s.Items = append(s.Items, v)
	v.ID = fixtureAwgID
	v.Kind = kind
	v.Port++
	v.Address = "10.79.0.1/24"
	p := s.Items[2]
	p.Instance = fixtureAwgID
	p.ID = fixtureTabletID
	p.Address = "10.79.0.2"
	s.Items = append(s.Items, v, p)
	s.Items[0].Address6, s.Items[2].Address6 = "fd77::1/64", "fd77::2"
	s.Items[4].Address6, s.Items[5].Address6 = "fd79::1/64", "fd79::2"
	if os.Getenv("NETARO_DUAL_STACK") == "yes" {
		s.Items[0].Endpoint = "2001:db8:6::2"
	}
	s.Items[0].Listen, s.Items[0].LocalPort = s.Items[0].Endpoint, 31001
	apply := func() {
		t.Helper()
		check(t, a.accept(domain.Pack(s)))
		r, e := a.reconcile(w)
		check(t, e)
		if r.Revision != s.Revision || !r.FullyApplied() {
			t.Fatalf("%+v", r)
		}
	}
	apply()
	// The first pass creates nft counters. A metered peer is admitted
	// only after their first successful reading.
	apply()
	for _, id := range []uuid.UUID{fixtureWgID, fixtureWg1ID, fixtureAwgID} {
		out, e := w.wg.control(id, "show", iface(id), "listen-port")
		check(t, e)
		t.Log(id, out)
	}
	key, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
	check(t, e)
	if key == "" || w.usage[fixtureClientID].Measured == 0 {
		t.Fatal("WireGuard peer not ready before AWG restart")
	}
	check(t, w.stopContainer(fixtureAwgID))
	apply()
	after, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
	check(t, e)
	if key != after {
		t.Fatal("WG changed on AWG restart")
	}
	// Inject a transient launch failure on a port edit, then run the real fallback.
	s.Revision++
	s.Items[4].Port++
	s.Items[4].Generation++
	check(t, a.accept(domain.Pack(s)))
	normal := w.execute
	inject := true
	w.execute = func(input, tool string, args ...string) (string, error) {
		if inject && tool == "ip" && strings.HasPrefix(strings.Join(args, " "), "addr replace 10.79.") {
			inject = false
			return "", domain.ErrInvalid
		}
		return normal(input, tool, args...)
	}
	result, e := a.reconcile(w)
	check(t, e)
	w.execute = normal
	if inject || result.Applied == s.Revision {
		t.Fatalf("expected injected port change failure, injected=%t, applied=%d", !inject, result.Applied)
	}
	restored := slices.ContainsFunc(result.Status, func(st domain.Status) bool {
		return st.ID == fixtureAwgID && st.State == domain.StateError && st.Applied == s.Items[4].Generation-1 &&
			st.ActualPort == 51113 && st.Problem == "previous configuration restored"
	})
	if !restored {
		t.Fatalf("missing AWG rollback status: %+v", result.Status)
	}
	port, e := w.wg.control(fixtureAwgID, "show", iface(fixtureAwgID), "listen-port")
	check(t, e)
	if port != "51113" {
		t.Fatal("rollback failed", port)
	}
	s.Revision++
	s.Items[4].Generation++
	// Move AWG onto the same public UDP port as WireGuard on a second address.
	_, e = w.local("", "ip", "addr", "add", "198.18.6.200/32", "dev", "eth0")
	check(t, e)
	s.Items[4].Listen, s.Items[4].Endpoint = "198.18.6.200", "198.18.6.200"
	if domain.IsIPv6(s.Items[0].Endpoint) {
		_, e = w.local("", "ip", "-6", "addr", "add", "2001:db8:6::200/128", "dev", "eth0", "nodad")
		check(t, e)
		s.Items[4].Listen, s.Items[4].Endpoint = "2001:db8:6::200", "2001:db8:6::200"
	}
	s.Items[4].Port, s.Items[4].LocalPort = s.Items[0].Port, 31002
	apply()
	testTwoTunnels(t, w, s, name)
	s.Revision += 2
	s.Items[5].Generation += 2
	s.Items[4].Generation++
	apply()
	if w.usage[fixtureTabletID].RX+w.usage[fixtureTabletID].TX != 376 {
		t.Fatalf("usage lost on retry: %+v", w.usage[fixtureTabletID])
	}
	s.Revision++
	s.Items[2].Quota = 0
	s.Items[2].Generation++
	s.Items = s.Items[:4]
	apply()
	next, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
	check(t, e)
	if key == "" || key != next {
		t.Fatal("sibling disrupted")
	}
	if ok, e := w.owned(fixtureAwgID); e != nil || ok {
		t.Fatal("AWG retained")
	}
}

func testTwoTunnels(t *testing.T, w *gateway, s domain.Snapshot, name string) {
	defer removeManagedFixture(t, "rm", "-f", name+"-target")
	check(t, managedDocker(t.Context(), "run", "-d", "--rm", "--network", name, "--ip6", "2001:db8:6::5", "--ip", "198.18.6.5", "--name", name+"-target", phaseImage(), "sleep", "60"))
	r, e := w.n.reconcile(w)
	check(t, e)
	for i, id := range []uuid.UUID{fixtureClientID, fixtureTabletID} {
		client := name + id.String()
		image, tool := phaseImage(), "wg"
		if i == 1 {
			image, tool = os.Getenv("NETARO_AWG_IMAGE"), "awg"
		}
		defer removeManagedFixture(t, "rm", "-f", client)
		check(t, managedDocker(t.Context(), "run", "-d", "--rm", "--network", name, "--name", client, "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN", "--entrypoint", "sleep", image, "60"))
		file := w.n.export(&syncwire.Ticket{ID: id, Generation: 1}, r)
		if file.File == "" {
			t.Fatal("empty config")
		}
		setup := "ip link add cli type wireguard"
		if i == 1 {
			setup = "amneziawg-go cli"
		}
		_, e = runTool(file.File, "docker", "exec", "-i", client, "bash", "-eu", "-c", setup+`
 addr=$(cat)
 mtu=$(echo "$addr" | awk '/^MTU/ {print $3}')
 if [[ -n "$mtu" ]]; then ip link set cli mtu "$mtu"; fi
 echo "$addr" | sed '/^Address/d; /^MTU/d' | `+tool+` setconf cli /dev/stdin
 IFS=, read -r ip4 ip6 <<<"$(echo "$addr" | awk '/^Address/ {print $3}')"
 ip addr add "$ip4" dev cli
 ip -6 addr add "$ip6" dev cli nodad

 ip link set cli up
 ip -6 route add 2001:db8:6::5/128 dev cli
 ip route add 198.18.6.5/32 dev cli`)
		check(t, e)
	}
	// Starting both client containers can consume the ten-second metered
	// lease. Reconcile as the running gateway would before sending traffic.
	// Keep the probes single-shot so retries cannot inflate the quota.
	r, e = w.n.reconcile(w)
	check(t, e)
	if r.Revision != s.Revision || !r.FullyApplied() {
		t.Fatalf("clients not ready at revision %d: %+v", s.Revision, r.Status)
	}
	done := make(chan error, 2)
	for _, id := range []uuid.UUID{fixtureClientID, fixtureTabletID} {
		go func() {
			_, e := runTool("", "docker", "exec", name+id.String(), "ping", "-c", "1", "-W", "2", "198.18.6.5")
			if e == nil {
				_, e = runTool("", "docker", "exec", name+id.String(), "ping", "-6", "-c", "1", "-W", "3", "2001:db8:6::5")
				if e != nil {
					t.Log("IPv6 ping", id, e)
				}
			} else {
				t.Log("IPv4 ping", id, e)
			}
			done <- e
		}()
	}
	// Join both clients before a failed ping triggers container cleanup.
	check(t, errors.Join(<-done, <-done))
	start := time.Now()
	r, e = w.n.reconcile(w)
	check(t, e)
	var total uint64
	missing := map[uuid.UUID]bool{fixtureClientID: true, fixtureTabletID: true}
	for _, st := range r.Status {
		if missing[st.ID] {
			delete(missing, st.ID)
			if st.RX == 0 || st.TX == 0 || st.Blocked != "monthly limit" {
				t.Fatalf("bad sample %+v", st)
			}
			total += st.RX + st.TX
		}
	}
	if len(missing) != 0 {
		t.Fatalf("missing quota samples for %v", missing)
	}
	t.Log("quota", total, "after", time.Since(start))
	s.Revision++
	// Revoke for this revision only. The caller retries with the profile enabled.
	s.Items = slices.Clone(s.Items)
	s.Items[5].Disabled = true
	s.Items[5].Generation++
	check(t, w.n.accept(domain.Pack(s)))
	_, e = w.n.reconcile(w)
	check(t, e)
	peers, e := w.wg.control(fixtureAwgID, "show", iface(fixtureAwgID), "peers")
	check(t, e)
	if peers != "" {
		t.Fatal("revocation failed")
	}
	for _, id := range []uuid.UUID{fixtureClientID, fixtureTabletID} {
		if dockerProbe(t, name+id.String(), "1", "ping", "-c", "1", "-W", "1", "198.18.6.5") {
			t.Fatal("quota bypass")
		}
		if dockerProbe(t, name+id.String(), "1", "ping", "-6", "-c", "1", "-W", "1", "2001:db8:6::5") {
			t.Fatal("IPv6 quota bypass")
		}
	}
}

func TestKernelCompatibilityScope(t *testing.T) {
	for kind, want := range map[string]bool{
		domain.KindAWG15: true, domain.KindAWG20: true,
		domain.KindWireGuard: false, domain.ExitAWG: false,
	} {
		if kernelCompatible(kind, func(string, string, ...string) (string, error) {
			t.Fatalf("unexpected 3.1 probe for %s", kind)
			return "", domain.ErrInvalid
		}) != want {
			t.Errorf("wrong kernel support for %s", kind)
		}
	}
}

func TestProbeAWG31(t *testing.T) {
	for _, failure := range []string{"", "add", "setconf", "showconf", "ignored", "del"} {
		t.Run("failure="+failure, func(t *testing.T) {
			var name, config string
			deleted := false
			ok := kernelCompatible(domain.KindAWG31, func(input, tool string, args ...string) (string, error) {
				switch tool {
				case "ip":
					switch {
					case args[1] == "add":
						name = args[3]
						if name == "" || len(name) > 15 || args[5] != "amneziawg" {
							t.Fatal(args)
						}
					case args[1] == "del" && args[3] == name:
						deleted = true
					default:
						t.Fatal(args)
					}
					if failure == args[1] {
						return "", domain.ErrInvalid
					}
				case "awg":
					if args[1] != name || name == "" {
						t.Fatal(args)
					}
					if failure == args[0] {
						return "", domain.ErrInvalid
					}
					switch args[0] {
					case "setconf":
						config = input
						if !strings.Contains(config, "HeaderProtectionKey = ") || !strings.Contains(config, "RandomTrailers = on") || strings.Contains(config, "[Peer]") {
							t.Fatal("wrong probe configuration")
						}
					case "showconf":
						if failure == "ignored" {
							return "[Interface]", nil
						}
						return config, nil
					default:
						t.Fatal(args)
					}
				default:
					t.Fatal(tool)
				}
				return "", nil
			})
			if ok != (failure == "") || deleted != (failure != "add") {
				t.Fatalf("compatible=%t, attempted cleanup=%t", ok, deleted)
			}
		})
	}
}
