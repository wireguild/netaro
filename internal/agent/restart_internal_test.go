package agent

import (
	"os"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestGuestRestart(t *testing.T) {
	phase := os.Getenv("NETARO_RESTART")
	if phase == "" {
		t.Skip("isolated cold boot only")
	}
	dir := "/tmp/restart"
	s := example()
	if phase == "before" {
		check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: s.ID, Epoch: 1}))
	}
	a, e := openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	w := newGateway(hostRuntime{n: a})
	if phase == "before" {
		check(t, a.accept(domain.Pack(s)))
		r, e := a.reconcile(w)
		check(t, e)
		if r.Applied != 1 {
			t.Fatal(r)
		}
		peers, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
		check(t, e)
		if peers == "" {
			t.Fatal("missing initial peer")
		}
		s.Revision++
		s.Items[2].Generation++
		s.Items[2].Disabled = true
		check(t, a.accept(domain.Pack(s)))
		return
	}
	if live, e := w.owned(fixtureWgID); e != nil || live {
		t.Fatal("not a cold start")
	}
	var denied bool
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT denied FROM local WHERE id=x'018f0000000070008000636c69656e74'").Scan(&denied))
	if !denied {
		t.Fatal("lost deny")
	}
	r, e := a.reconcile(w)
	check(t, e)
	if r.Applied != 2 {
		t.Fatal(r)
	}
	peers, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
	check(t, e)
	if peers != "" {
		t.Fatal("old peer")
	}
	rules, e := w.local("", "nft", "list", "set", "inet", iface(s.ID), "direct")
	check(t, e)
	if strings.Contains(rules, "10.77.0.2") {
		t.Fatal("stale authorization")
	}
}

func TestNested(t *testing.T) {
	phase := os.Getenv("NETARO_NESTED")
	if phase == "" {
		t.Skip("requires nested Docker")
	}
	dir := "/tmp/agent"
	s := example()
	s.Items[0].Kind = "awg3.1"
	if phase == "before" {
		check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: s.ID, Epoch: 1}))
	}
	a, e := openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		return runTool(input, "docker", append([]string{"exec", "-i", "gw", tool}, args...)...)
	}})
	switch phase {
	case "before":
		check(t, a.accept(domain.Pack(s)))
	case "after":
		// The engine uses the guest's host network. Removing gw alone leaves
		// the AWG interface and its subnet in place for the next test.
		defer func() {
			if err := w.stopContainer(fixtureWgID); err != nil {
				t.Errorf("remove nested AWG engine: %v", err)
			}
		}()
	}
	r, e := a.reconcile(w)
	check(t, e)
	if r.Applied != 1 || r.Status[0].Problem != "" {
		t.Fatal(r)
	}
	peers, e := w.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
	check(t, e)
	k, e := w.key(entityKey(fixtureClientID), 1, false)
	check(t, e)
	if peers != public(k) {
		t.Fatal("missing peer")
	}
	_, e = runTool("", "docker", "exec", w.container(fixtureWgID), "test", "!", "-S", "/var/run/docker.sock")
	check(t, e)
	t.Setenv("NETARO_AWG_IMAGE", "sha256:"+strings.Repeat("0", 64))
	if _, e = w.ensure(s.Items[0], nil); e == nil {
		t.Fatal("wrong digest accepted")
	}
}
