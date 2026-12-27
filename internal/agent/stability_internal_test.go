package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestImportedPolicyClosedOnDNSFailure(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		idx := importedIndex(t)
		p := idx[fixtureAllowID]
		if !conflict {
			p.Domains = map[string][]string{"expired.test": nil}
			p.Rules = append(p.Rules, domain.Rule{Destination: "expired.test", Exit: domain.Route(domain.RouteDirect)})
			idx[p.ID] = p
		}
		compileNetworks(idx)
		w := newGateway(hostRuntime{n: &Agent{}, lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, domain.ErrInvalid }})
		now := time.Now()
		w.collectChanges(idx, now)
		if conflict {
			l := w.live[p.ID]
			answer := storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr("9.9.9.9")}, now.Unix() + 60})
			for _, name := range []string{"a.example.org", "b.other.org"} {
				l.stage(l.scope.Question(1, name), answer)
			}
		}
		ready, down := w.prepare(idx, nil, now)
		if !down[p.ID] || !ready[p.ID].Disabled {
			t.Fatalf("policy still active, conflict=%v", conflict)
		}
		var rules strings.Builder
		w.prepareWriters(ready)[p.ID].WritePolicy(&rules, "iifname test ip saddr 10.77.0.2", fixtureClientID, ready, down, false, false, nil)
		if !strings.Contains(rules.String(), "drop") || strings.Contains(rules.String(), "8.0.0.0/8") || strings.Contains(rules.String(), "accept") {
			t.Fatal(rules.String())
		}
	}
}

func TestSingleAWGHandshakeRecovery(t *testing.T) {
	stamp := "peer 100"
	w := router{linkCommand: func(uuid.UUID, ...string) (string, error) { return stamp, nil }}
	idx := map[uuid.UUID]domain.Resource{fixtureOutID: {ID: fixtureOutID, Generation: 1, Kind: domain.ExitAWG, PublicKey: "peer"}}
	for _, at := range []int64{100, 281, 287} {
		if at == 287 {
			stamp = "peer 287"
		}
		down := map[uuid.UUID]bool{}
		w.checkExits(idx, down, time.Unix(at, 0))
		if down[fixtureOutID] != (at == 281) {
			t.Fatalf("time %d: %v", at, down)
		}
	}
}

func TestVPNPanelLease(t *testing.T) {
	for _, invalid := range []string{"", "[::1]:443", "127.0.0.1:443", "192.0.2.1:0", "example.org:443", "192.0.2.1:443 accept"} {
		if panelRule(invalid) != "" {
			t.Fatal(invalid)
		}
	}
	for endpoint, match := range map[string]string{"192.0.2.1:443": "ip daddr 192.0.2.1 fib daddr type local tcp dport 443 iifname . ip saddr @direct iifname . ip saddr @panel_ip ", "[2001:db8::1]:8443": "ip6 daddr 2001:db8::1 fib daddr type local tcp dport 8443 iifname . ip6 saddr @direct6 iifname . ip6 saddr @panel_ip6 "} {
		if panelRule(endpoint) != match+"counter accept\n" {
			t.Fatal(endpoint)
		}
	}
}

func TestSyncHandlesInspectionWake(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	incoming := make(chan syncResult, 1)
	g := newGateway(hostRuntime{n: a, execute: func(_, tool string, args ...string) (string, error) {
		if tool == "nft" && args[len(args)-1] == "active_proxies" {
			incoming <- syncResult{}
		}
		return "", nil
	}})
	// No snapshot yet. A reconcile must fence the gateway immediately,
	// before either the periodic tick or the master's response.
	g.inspection.wake <- struct{}{}
	timer := time.AfterFunc(750*time.Millisecond, func() { incoming <- syncResult{err: context.DeadlineExceeded} })
	defer timer.Stop()
	var last *domain.Report
	check(t, a.waitForSync(t.Context(), incoming, nodestore.RoleAgent, g, &last).err)
}

func TestAWGTransientImageInspection(t *testing.T) {
	fakeTools(t)
	image := "sha256:" + strings.Repeat("a", 64)
	check(t, os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte("#!/bin/bash\nexit 1\n"), 0700))
	err := inspectBuild(image)
	if err == nil {
		t.Fatal("missing image accepted")
	}
	var l lifecycle
	var timer launchTimer
	now := time.Now()
	l.recordFailure(&timer, now, err)
	if l.Locked || !l.waiting(&timer, now) || l.waiting(&timer, now.Add(5*time.Second)) {
		t.Fatal("transient error did not schedule retry")
	}
}

func TestAWGWaitsForControlBeforeConfiguring(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	for _, tc := range []struct {
		mode, want string
	}{
		{"late", "show show alias setconf"},
		{"failed-write", "show show alias setconf remove"},
		{"alias-error", "show show alias remove"},
		{"foreign", "show remove"},
		{"lost-output", "show show remove"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			g := fakeTools(t)
			t.Setenv(domain.AwgImage, domain.ReleaseImages[runtime.GOARCH][domain.AwgImage].Config)
			t.Setenv("MODE", tc.mode)
			log := filepath.Join(t.TempDir(), "calls")
			t.Setenv("CALLS", log)
			// The first probe runs before the interface is ready. Both
			// writes must follow a successful probe and run only once.
			g.execute = func(_, tool string, args ...string) (string, error) {
				if tool != "ip" || len(args) != 5 || args[0] != "link" || args[1] != "set" || args[3] != "alias" {
					t.Fatalf("unexpected local command: %s %v", tool, args)
				}
				f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				check(t, err)
				_, err = f.WriteString("alias\n")
				check(t, err)
				check(t, f.Close())
				if tc.mode == "alias-error" {
					return "", domain.ErrInvalid
				}
				return "", nil
			}
			check(t, os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte(`#!/bin/bash
case "$1" in
  ps) if [[ -e "$CALLS" ]]; then echo owned; fi ;;
  run|inspect) ;;
  rm) echo remove >> "$CALLS" ;;
  exec)
    if [[ $8 == show && ${10} == public-key ]]; then
      echo show >> "$CALLS"
      if [[ $MODE == lost-output ]]; then exit 0; fi
      if [[ $MODE == foreign ]]; then echo 7:foreign:; exit 0; fi
      if [[ ! -e "$CALLS.wait" ]]; then : > "$CALLS.wait"; exit 1; fi
      echo '6:(none):'
    elif [[ $5 == setconf ]]; then
      echo setconf >> "$CALLS"
      [[ -e "$CALLS.wait" && $MODE != failed-write ]] || exit 1
      while read -r line; do :; done
    else exit 2; fi ;;
  *) exit 2 ;;
esac
`), 0o700))
			v := domain.LinkSpec{ID: fixtureAwgID, Kind: domain.KindAWG20, Port: 51111}
			err := g.wg.startAWG(v, key, false)
			calls, readErr := os.ReadFile(log)
			check(t, readErr)
			if (err == nil) != (tc.mode == "late") || strings.Join(strings.Fields(string(calls)), " ") != tc.want {
				t.Fatalf("calls=%q err=%v, want %s", calls, err, tc.want)
			}
		})
	}
}

func TestAWGRepairsMissingKey(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	v := domain.LinkSpec{ID: fixtureAwgID, Kind: domain.KindAWG20, KernelAWG: true, Port: 51111}
	pk := unsetAWGKey
	writes := 0
	g := newGateway(hostRuntime{execute: func(input, tool string, args ...string) (string, error) {
		if tool != "awg" {
			t.Fatal(tool)
		}
		if args[0] == "show" {
			return pk, nil
		}
		if args[0] != "setconf" || !strings.Contains(input, "ListenPort = 51111") || !strings.Contains(input, "PrivateKey = ") {
			t.Fatal("missing configuration")
		}
		writes++
		pk = public(key)
		return "", nil
	}})
	for range 2 {
		check(t, g.wg.startAWG(v, key, true))
	}
	pk = "foreign"
	if g.wg.startAWG(v, key, true) == nil || writes != 1 {
		t.Fatal("unexpected key replacement", writes)
	}
}

func TestBoxWaitsForLinkUp(t *testing.T) {
	checks, routes := 0, 0
	g := newGateway(hostRuntime{execute: func(_, tool string, args ...string) (string, error) {
		if tool != "ip" {
			t.Fatal(tool)
		}
		cmd := strings.Join(args, " ")
		if cmd == "-j link show dev "+iface(fixtureOutID) {
			checks++
			if checks == 1 {
				return `[{"flags":["POINTOPOINT","LOWER_UP"]}]`, nil
			}
			return `[{"flags":["POINTOPOINT","UP"]}]`, nil
		}
		if checks != 2 {
			t.Fatal("routing before TUN was up", cmd)
		}
		if strings.Contains(cmd, "route add default") {
			routes++
		}
		return "", nil
	}})
	check(t, g.bindBoxExit(domain.EgressSpec{ID: fixtureOutID, Address: "10.89.0.2/24"}))
	if checks != 2 || routes != 1 {
		t.Fatal(checks, routes)
	}
}

func TestExitReversePathScope(t *testing.T) {
	for _, test := range []struct {
		local, all string
		change     bool
	}{{"0", "0", false}, {"0", "1", true}, {"1", "0", true}, {"2", "1", false}} {
		changed := false
		key := "net.ipv4.conf." + iface(fixtureOutID) + ".rp_filter"
		g := newGateway(hostRuntime{execute: func(_, tool string, args ...string) (string, error) {
			if tool != "sysctl" {
				t.Fatal(tool)
			}
			switch strings.Join(args, " ") {
			case "-n " + key:
				return test.local, nil
			case "-n net.ipv4.conf.all.rp_filter":
				return test.all, nil
			case "-w " + key + "=2":
				changed = true
			default:
				t.Fatal(args)
			}
			return "", nil
		}})
		check(t, g.reversePath(fixtureOutID))
		if changed != test.change {
			t.Fatal(test)
		}
	}
}

func syncedPanel(t *testing.T, addr string, local bool) string {
	t.Helper()
	m := freshMaster(t)
	srv := m.Server(addr)
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	invite := m.Invite
	if local {
		invite = m.InviteLocal
	}
	link, err := invite()
	check(t, err)
	client, err := freshAgent(t, link).client()
	check(t, err)
	defer client.CloseIdleConnections()
	h := syncwire.Hello{ID: link.ID, Epoch: link.Epoch, Version: syncwire.Contract, Token: link.Token}
	var reply syncwire.Reply
	for range 2 {
		reply, err = exchange(t.Context(), client, strings.TrimPrefix(ts.URL, "https://"), h)
		check(t, err)
		h.Token = ""
	}
	if local && reply.RemotePanel != "" || !local && strings.Split(reply.RemotePanel, ",")[0] != strings.TrimPrefix(ts.URL, "https://") {
		t.Fatalf("unexpected sync peer %q", reply.RemotePanel)
	}
	return reply.LocalPanel
}

func TestAutomaticLocalPanel(t *testing.T) {
	var r router
	endpoint := syncedPanel(t, "[::]:8443", true)
	if !r.setPanelEndpoints(endpoint, "") || r.setPanelEndpoints(endpoint, "") || strings.Count(r.panel, "fib daddr type local tcp dport 8443") != 2 || !strings.Contains(r.panel, "ip6 saddr @direct6") || !strings.Contains(r.panel, "ip saddr @direct ") {
		t.Fatal("dual-stack listener", r.panel)
	}
	if !r.setPanelEndpoints(syncedPanel(t, "0.0.0.0:443", true), "") || strings.Contains(r.panel, "ip6") || !strings.Contains(r.panel, "tcp dport 443") {
		t.Fatal("IPv4 listener", r.panel)
	}
	if !r.setPanelEndpoints(syncedPanel(t, "[::]:8443", false), "") || r.panel != "" {
		t.Fatal("remote gateway received panel access")
	}
}

func TestPanelSetsSeparateTunnelProfiles(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureClientID]
	p.Address6 = "fd77::2"
	p.PanelAccess = true
	idx[p.ID] = p
	other := p
	other.ID, other.Address, other.Address6, other.PanelAccess = fixtureTabletID, "10.77.0.3", "fd77::3", false
	idx[other.ID] = other
	var b strings.Builder
	w := router{panel: panelRule("[::]:443")}
	w.writePanelSets(&b, idx)
	if !strings.Contains(b.String(), iface(p.Instance)+`" . 10.77.0.2`) || !strings.Contains(b.String(), "fd77::2") || strings.Contains(b.String(), other.Address) || strings.Contains(b.String(), other.Address6) {
		t.Fatal(b.String())
	}
	p.Disabled = true
	idx[p.ID] = p
	b.Reset()
	w.writePanelSets(&b, idx)
	if strings.Contains(b.String(), "elements") {
		t.Fatal(b.String())
	}
}

func TestRemotePanelRules(t *testing.T) {
	var r router
	const sockets = "10.1.1.2:8443,[2001:db8::2]:443,10.1.1.2:8443"
	if !r.setPanelEndpoints("", sockets) || r.setPanelEndpoints("", sockets) || r.panel != "" {
		t.Fatal("unstable remote rules")
	}
	for _, rule := range []string{r.remotePanel.outbound, r.remotePanel.inbound} {
		for _, token := range []string{"10.1.1.2 tcp", "2001:db8::2 tcp", "@direct ", "@panel_ip ", "@direct6 ", "@panel_ip6 ", "counter drop"} {
			if !strings.Contains(rule, token) {
				t.Fatalf("missing %q: %s", token, rule)
			}
		}
		if strings.Count(rule, "counter accept") != 2 {
			t.Fatal(rule)
		}
	}
	if !r.setPanelEndpoints("", "[::]:443,127.0.0.1:443,10.1.1.2:0,10.1.1.2:443 accept") || r.remotePanel != (panelForward{}) {
		t.Fatal("failed to withdraw remote rule")
	}
}

func TestInspectionWakeInvalidatesExport(t *testing.T) {
	s := example()
	s.Items[0].Endpoint = "198.18.6.2"
	a := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: s.Epoch})
	check(t, a.accept(domain.Pack(s)))
	last, err := a.reconcile(recorded{})
	check(t, err)

	ticket := &syncwire.Ticket{ID: fixtureClientID, Generation: 1, Nonce: "request"}
	incoming := make(chan syncResult, 1)
	g := newGateway(hostRuntime{n: a, execute: func(_, _ string, _ ...string) (string, error) {
		// The outstanding request returns while the new route fails.
		select {
		case incoming <- syncResult{answer: syncwire.Reply{Ticket: ticket}}:
		default:
		}
		return "", domain.ErrInvalid
	}})
	for _, id := range []uuid.UUID{fixtureWgID, fixtureClientID} {
		_, err := g.key(entityKey(id), 1, true)
		check(t, err)
	}
	ready := last
	if a.confirmedExport(ticket, ready, ready).File == "" {
		t.Fatal("profile was not ready before the routing failure")
	}
	blocked := &domain.Report{Revision: ready.Revision, Status: []domain.Status{{
		ID: ticket.ID, Generation: 1, Applied: 1, State: domain.StateStopped, Blocked: "monthly limit",
	}}}
	for _, current := range []*domain.Report{blocked, nil} {
		if got := a.confirmedExport(ticket, ready, current); got.File != "" || got.Nonce != ticket.Nonce {
			t.Fatal("transfer ignored a failed or blocked follow-up report")
		}
	}

	g.inspection.wake <- struct{}{}
	timer := time.AfterFunc(750*time.Millisecond, func() {
		select {
		case incoming <- syncResult{err: context.DeadlineExceeded}:
		default:
		}
	})
	defer timer.Stop()
	sent := time.Now()
	response := a.waitForSync(t.Context(), incoming, nodestore.RoleAgent, g, &last)
	check(t, response.err)
	last, err = a.applyReply(g, nodestore.RoleAgent, response.answer, false, sent, last)
	check(t, err)
	if a.confirmedExport(response.answer.Ticket, last, ready).File != "" {
		t.Fatal("export used the previous running status after routing failed")
	}
}
