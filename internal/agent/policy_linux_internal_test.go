//go:build linux

package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"

	"golang.org/x/sys/unix"
)

func TestGuestPolicy(t *testing.T) {
	if os.Getenv("XFRM_GUEST") != "1" {
		t.Skip("guest only")
	}
	dir := "/tmp/account"
	first := os.Getenv("INITIAL") == "1"
	if first {
		check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-874a9ce4bb06"), Epoch: 1}))
	}
	a, e := openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	w := newGateway(hostRuntime{n: a, localXray: true})
	index := map[uuid.UUID]domain.Resource{fixtureAllowID: {ID: fixtureAllowID, Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}
	for j, kind := range []string{"wireguard", "awg3.1", "openvpn-udp", "vless", "shadowsocks", "ikev2"} {
		v := domain.Resource{ID: domain.LookupID(fmt.Sprintf("018f0001-0000-7000-8000-%012x", j)), Kind: kind}
		p := domain.Resource{ID: guestProfileID(j), Kind: "profile", Address: fmt.Sprintf("10.%d.0.2", 90+j), Owner: fixtureOwnerID, Instance: v.ID, Policy: fixtureAllowID, KeyGeneration: 1}
		if v.IsIKE() {
			p.Address = "10.80.0.3"
		}
		if !v.IsProxy() {
			if first {
				_, e = runTool("", "ip", "link", "set", iface(v.ID), "alias", "netaro:"+a.Link.ID.String()+":"+v.ID.String())
				check(t, e)
			}
		} else {
			p.Address = ""
		}
		if os.Getenv("LEASE") == "1" && j != 5 {
			p.Quota = 1 << 30
		}
		index[p.ID] = p
		index[v.ID] = v
	}
	apply := func() {
		check(t, w.route(index, map[uuid.UUID]bool{}))
		if !first {
			checkGuestUsage(t, w)
		}
	}
	apply()
	if os.Getenv("STRICT") == "1" {
		checkEstablishedFlow(t, func() {
			index[fixtureAllowID] = domain.Resource{ID: fixtureAllowID, Kind: "policy", Direct: true, RequireDomain: true, RateKB: 4, DNS: "198.18.14.10", Domains: map[string][]string{"known.test": {"198.18.14.10"}}, Rules: []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("direct")}, {Destination: "known.test", Exit: domain.Route("direct")}}}
			apply()
		})
	}
}

// Create only the client socket in apps. The agent must stay in the gateway
// namespace while it applies the policy to this established connection.
func dialGuestApp(t *testing.T, deadline time.Time) net.Conn {
	t.Helper()
	ns, err := os.Open("/var/run/netns/apps")
	check(t, err)
	defer ns.Close()

	var conn net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Let the runtime retire this thread on exit. Never return a thread
		// in the apps namespace to the scheduler.
		runtime.LockOSThread()
		if err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
			return
		}
		d := net.Dialer{Deadline: deadline}
		conn, err = d.DialContext(t.Context(), "tcp4", "127.0.0.1:8003")
	}()
	<-done
	check(t, err)
	return conn
}

func checkEstablishedFlow(t *testing.T, tighten func()) {
	t.Helper()
	start := time.Now()
	ready := start.Add(6 * time.Second)
	end := start.Add(12 * time.Second)
	conn := dialGuestApp(t, ready)
	defer conn.Close()
	check(t, conn.SetDeadline(ready))
	_, err := io.WriteString(conn, "before\n")
	check(t, err)
	var echo [len("before\n")]byte
	_, err = io.ReadFull(conn, echo[:])
	check(t, err)
	if string(echo[:]) != "before\n" || !time.Now().Before(ready) {
		t.Fatal("TCP probe failed before policy update")
	}

	check(t, conn.SetDeadline(end))
	begin := time.Now()
	tighten()
	fmt.Printf("BENCH tighten %d us\n", time.Since(begin).Microseconds())
	_, err = io.WriteString(conn, "after\n")
	check(t, err)
	if readEnd := time.Now().Add(2 * time.Second); readEnd.Before(end) {
		check(t, conn.SetReadDeadline(readEnd))
	}
	n, err := conn.Read(echo[:1])
	blocked := errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET)
	if n != 0 || !time.Now().Before(end) || !blocked {
		t.Fatalf("TCP probe after policy update: bytes=%d, elapsed %s, error %v", n, time.Since(start), err)
	}
}

func checkGuestUsage(t *testing.T, w *gateway) {
	t.Helper()
	for id, r := range w.usage {
		t.Log(id, r.RX, r.TX)
		if r.Missing {
			t.Fatalf("missing current counter sample for %s", id)
		}
		if r.RX == 0 || r.TX == 0 {
			t.Fatal(id)
		}
	}
	if os.Getenv("LEASE") == "1" {
		ref, e := os.ReadFile("/tmp/reference")
		check(t, e)
		values := strings.NewReader(string(ref))
		for _, j := range []int{0, 1, 2, 5} {
			id := guestProfileID(j)
			var rx, tx uint64
			_, e = fmt.Fscan(values, &rx, &tx)
			check(t, e)
			st := w.usage[id]
			if st.RX != rx || st.TX != tx {
				t.Fatal(id, rx, tx, st.RX, st.TX)
			}
		}
		for _, j := range []int{3, 4} {
			id := guestProfileID(j)
			st := w.usage[id]
			if st.RX != 2*210*128+6 || st.TX != st.RX {
				t.Fatal(id, st)
			}
		}
		t.Log("reference counters match")
		for _, st := range w.usage {
			if st.Blocked != "" || st.RX < 210*128 || st.TX < 210*128 {
				t.Fatal("missing benchmark payload", st)
			}
		}
		check(t, os.WriteFile("/tmp/leased", []byte("ok"), 0600))
		time.Sleep(time.Minute)
	}
	if len(w.usage) != 6 {
		t.Fatal("missing counters")
	}
}
