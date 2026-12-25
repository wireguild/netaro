package agent

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/wireguild/netaro/internal/nodestore"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
)

// The test driver deliberately withholds reports while the two Linux gateways
// keep renewing their local nftables sets and forwarding real client packets.
func TestTwoGateways(t *testing.T) {
	runTwoGateways(t, -1)
}

func TestTwoGatewaysSharedLimit(t *testing.T) {
	for _, second := range []int{0, 1} {
		t.Run(fmt.Sprintf("secondEchoes%d", second), func(t *testing.T) {
			runTwoGateways(t, second)
		})
	}
}

func runTwoGateways(t *testing.T, second int) {
	t.Helper()
	if os.Getenv("NETARO_TWO_GATEWAYS") != "yes" {
		t.Skip("requires disposable Docker network")
	}
	name := "netaro-dual-" + strings.ToLower(rand.Text())
	docker := func(input string, args ...string) string {
		t.Helper()
		out, e := runTool(input, "docker", args...)
		check(t, e)
		return out
	}
	docker("", "network", "create", "--internal", "--subnet", "198.18.15.0/24", name)
	defer runTool("", "docker", "network", "rm", name)
	const echoBytes = 2 * (20 + 8 + 56)
	limitBytes := int64(1 << 30)
	if second >= 0 {
		limitBytes = 10 * echoBytes
	}
	m, agents := pair(t, limitBytes)
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	send := func(a *Agent, totals []syncwire.Total) syncwire.Reply {
		c, e := a.client()
		check(t, e)
		defer c.CloseIdleConnections()
		ans, e := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Totals: totals})
		check(t, e)
		if ans.AccountingFailed {
			t.Fatal("accounting failed")
		}
		return ans
	}
	hosts := make([]*gateway, 0, len(agents))
	configs := make([]map[uuid.UUID]domain.Resource, 0, len(agents))
	var clients []string
	var gateways []string
	for j := range 5 {
		id := fmt.Sprintf("%s-%d", name, j)
		docker("", "run", "-d", "--rm", "--network", name, "--ip", fmt.Sprintf("198.18.15.%d", j+2), "--name", id, "--sysctl", "net.ipv4.ip_forward=1", "--cap-add", "NET_ADMIN", "netaro-phase0", "sleep", "200")
		defer runTool("", "docker", "stop", "-t", "1", id)
		if j < 2 {
			gateways = append(gateways, id)
		} else if j < 4 {
			clients = append(clients, id)
		}
	}
	load := func(j int) {
		s, _, e := agents[j].Target()
		check(t, e)
		idx := map[uuid.UUID]domain.Resource{}
		for _, p := range s.Items {
			idx[p.ID] = p
		}
		configs[j] = idx
	}
	sync := func(j int) {
		a := agents[j]
		now := time.Now()
		r, e := a.outgoing(now)
		check(t, e)
		a.applyGrants(send(a, r), len(r) > 0, now, time.Now())
	}
	for j, a := range agents {
		configs = append(configs, nil)
		load(j)
		sync(j)
		w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
			return runTool(input, "docker", append([]string{"exec", "-i", gateways[j], tool}, args...)...)
		}})
		hosts = append(hosts, w)
		report, e := a.reconcile(w)
		check(t, e)
		if report.Applied != 2 {
			t.Fatal(report)
		}
		// The first pass creates nft counters. A limited peer must wait for a real sample.
		id := []uuid.UUID{fixtureP0ID, fixtureP1ID}[j]
		if w.usage[id].Blocked != "measurement required" {
			t.Fatal("unmeasured peer", w.usage[id])
		}
		_, e = a.reconcile(w)
		check(t, e)
		if st := w.usage[id]; st.Measured == 0 || st.Blocked != "" {
			t.Fatal("missing initial measurement", st)
		}
		peer, e := w.key(entityKey([]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]), 1, false)
		check(t, e)
		server, e := w.key(entityKey([]uuid.UUID{fixtureWg0ID, fixtureWg1ID}[j]), 1, false)
		check(t, e)
		docker(base64.StdEncoding.EncodeToString(peer.Bytes())+"\n", "exec", "-i", clients[j], "bash", "-ec", fmt.Sprintf("ip link add cli type wireguard; wg set cli private-key /dev/stdin peer %s endpoint 198.18.15.%d:51000 allowed-ips 198.18.15.6/32; ip addr add 10.77.0.2/32 dev cli; ip link set cli up; ip route add 198.18.15.6/32 dev cli", public(server), j+2))
	}
	ping := func(want bool) {
		for _, client := range clients {
			_, e := runTool("", "docker", "exec", client, "ping", "-c", "1", "-W", "1", "198.18.15.6")
			if (e == nil) != want {
				t.Fatal(client, want, e)
			}
		}
	}
	sample := func() int64 {
		var total int64
		for j, w := range hosts {
			check(t, w.route(configs[j], nil))
			s := w.usage[[]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]]
			total += int64(s.RX + s.TX)
		}
		return total
	}
	if second >= 0 {
		// Report above half the budget before spending the rest.
		echo := func(j, count int) {
			out := docker("", "exec", clients[j], "ping", "-s", "56", "-c", strconv.Itoa(count), "-i", "0.1", "-W", "1", "198.18.15.6")
			if !strings.Contains(out, ", 0% packet loss") {
				t.Fatal(out)
			}
		}
		echo(0, 7)
		if second > 0 {
			echo(1, second)
		}
		report := func(want int64) {
			for time.Now().Before(agents[0].nextReport) || time.Now().Before(agents[1].nextReport) {
				sample()
				time.Sleep(time.Second)
			}
			if got := sample(); got != want {
				t.Fatal("local", got, want)
			}
			sync(0)
			sync(1)
			var firstBytes, secondBytes int64
			check(t, m.DB.QueryRowContext(t.Context(), "SELECT sum(CASE WHEN gateway=? THEN bytes ELSE 0 END),sum(CASE WHEN gateway=? THEN bytes ELSE 0 END) FROM totals WHERE owner=x'018f0000000070008000616c69636500'", nodestore.IDKey(agents[0].Link.ID), nodestore.IDKey(agents[1].Link.ID)).Scan(&firstBytes, &secondBytes))
			t.Logf("master bytes %d + %d / %d", firstBytes, secondBytes, limitBytes)
			if secondBytes != int64(second*echoBytes) || firstBytes+secondBytes != want {
				t.Fatal("wrong gateway totals")
			}
		}
		report(int64((7 + second) * echoBytes))
		sample()
		for j, a := range agents {
			if len(a.leases) != 1 || hosts[j].usage[[]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]].Blocked != "" {
				t.Fatal("blocked early", j)
			}
		}
		echo(0, 3-second)
		report(limitBytes)
		for j, a := range agents {
			if len(a.leases) != 0 {
				t.Fatal("still authorized", j)
			}
			_, err := a.reconcile(hosts[j])
			check(t, err)
			if st := hosts[j].usage[[]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]]; st.Blocked != domain.BlockedGlobalConfirmation {
				t.Fatal(j, st)
			}
		}
		ping(false)
		if got := sample(); got != limitBytes {
			t.Fatal("traffic after denial", got)
		}
		docker("", "exec", gateways[0], "ping", "-c", "1", "-W", "1", "198.18.15.6")
		t.Log("both clients blocked, destination reachable")
		return
	}
	traffic := func(size, duration int) {
		for _, client := range clients {
			docker("", "exec", "-d", client, "timeout", strconv.Itoa(duration), "ping", "-i", "0.1", "-s", strconv.Itoa(size), "198.18.15.6")
		}
	}
	// Each tunnel carries one 56-byte ICMP echo and its reply. Account at
	// the inner IP boundary, excluding link-layer and WireGuard overhead.
	base := sample()
	ping(true)
	const packet = 20 + 8 + 56
	for pass := range 2 {
		if got := sample() - base; got != 2*packet*int64(len(clients)) {
			t.Fatalf("pass %d: charged %d bytes for %d echo pairs", pass, got, len(clients))
		}
		for j, w := range hosts {
			st := w.usage[[]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]]
			if st.RX != packet || st.TX != packet {
				t.Fatalf("gateway %d pass %d: rx=%d tx=%d", j, pass, st.RX, st.TX)
			}
		}
	}
	traffic(56, 62)
	start := time.Now()
	for time.Since(start) < 60*time.Second {
		sample()
		if elapsed := time.Since(start); elapsed > 40*time.Second && elapsed < 43*time.Second {
			ping(true)
		}
		time.Sleep(time.Second)
	}
	ping(false)
	t.Log("offline", time.Since(start), sample())
	for j := range agents {
		sync(j)
	}
	sample()
	ping(true)
	for k, size := range []int{56, 512} {
		base := sample()
		limit := base + int64(4*(size+28)*60)
		check(t, m.Change(master.Change{Gateway: agents[0].Link.ID, Revision: k + 2, Action: "global", Resource: domain.Resource{ID: fixtureAliceID, ProfileConfig: domain.ProfileConfig{Global: limit}}}))
		for j, a := range agents {
			check(t, a.accept(send(a, nil).Snapshot))
			load(j)
			sync(j)
		}
		sample()
		ping(true)
		traffic(size, 19)
		start = time.Now()
		var reached time.Duration
		for time.Since(start) < 18*time.Second {
			total := sample()
			if total >= limit && reached == 0 {
				reached = time.Since(start)
			}
			for j := range agents {
				sync(j)
			}
			if len(agents[0].leases)+len(agents[1].leases) == 0 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		final := sample()
		elapsed := time.Since(start)
		ping(false)
		if reached == 0 || final < limit {
			t.Fatal("insufficient load", base, final, limit)
		}
		t.Logf("payload=%d base=%d limit=%d charged=%d excess=%d reached=%s blocked=%s", size, base, limit, final, final-limit, reached, elapsed)
		time.Sleep(max(0, 20*time.Second-time.Since(start)))
	}
}
