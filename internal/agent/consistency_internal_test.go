package agent

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type cEngine struct {
	recorded
	g      *gateway
	fail   bool
	routes int
}

func (h *cEngine) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if h.fail && v.IsProxy() {
		return domain.Status{}, errors.New("roster unavailable")
	}
	return h.recorded.ensure(v, index)
}

func (h *cEngine) remove(v domain.Resource) error {
	if h.g == nil {
		return h.recorded.remove(v)
	}
	return h.g.remove(v)
}

func (h *cEngine) route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error {
	h.routes++
	return nil
}

func TestCProxyDelete(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Kind = "shadowsocks"
	s.Items[0].Address = ""
	s.Items[2].Address = ""
	other := s.Items[2]
	other.ID = fixtureOtherID
	other.Device = fixtureLaptopID
	s.Items = append(s.Items, other)
	h := &cEngine{recorded: recorded{}, g: newGateway(hostRuntime{n: a})}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	h.fail = true
	s.Items = s.Items[:3]
	s.Revision++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(h)
	check(t, e)
	if r.Status[0].Problem == "" {
		t.Fatal("precondition")
	}
	if len(r.FailedDeletes) != 1 || r.FailedDeletes[0] != other.ID {
		t.Error("removed from local before Xray accepted roster")
	}
	h.fail = false
	a.timers[fixtureWgID].next = time.Time{}
	r, e = a.reconcile(h)
	check(t, e)
	pending, e := a.localResources(true)
	check(t, e)
	if len(r.FailedDeletes) != 0 || r.Applied != s.Revision || len(pending) != 0 {
		t.Fatal("roster cleanup did not recover", r)
	}
}

func TestCMissingLocal(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	h := recorded{}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "DELETE FROM local WHERE id=x'018f0000000070008000636c69656e74'")
	check(t, e)
	s.Items = s.Items[:2]
	s.Revision++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(h)
	check(t, e)
	if r.Applied != 2 || h[fixtureClientID].ID != uuid.Nil() {
		t.Error("reported successful deletion without remove")
	}
}

func TestCAccountReadError(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	r, e := a.reconcile(recorded{})
	check(t, e)
	totals, e := a.outgoing(now)
	check(t, e)
	tx, e := m.DB.BeginTx(t.Context(), nil)
	check(t, e)
	defer tx.Rollback()
	_, e = tx.ExecContext(t.Context(), "ALTER TABLE users RENAME COLUMN global_limit TO unavailable")
	check(t, e)
	ans, e := master.SyncReply(tx, syncwire.Hello{ID: a.Link.ID, Epoch: 1, Report: r, Totals: totals}, now)
	check(t, e)
	if !ans.AccountingFailed {
		t.Error("accounting read error ignored")
	}
}

func TestCDenialRejected(t *testing.T) {
	_, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	a.confirmTotals([]syncwire.Grant{{Owner: syncwire.OwnerID(fixtureAliceID), Month: now.UTC().Format("2006-01"), Limit: 100, At: now.Unix(), Revision: 2}}, now, now)
	if len(a.leases) == 0 {
		t.Fatal("precondition")
	}
	h := &cEngine{recorded: recorded{}}
	_, e := a.applyReply(h, "agent", syncwire.Reply{Denied: []syncwire.OwnerID{syncwire.OwnerID(fixtureAliceID)}, Snapshot: &domain.Envelope{}}, false, now, nil)
	if e == nil {
		t.Fatal("bad snapshot accepted")
	}
	if h.routes == 0 || len(a.leases) != 0 {
		t.Error("explicit denial cleared in memory only")
	}
}

func TestCIncompleteStatuses(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	r, e := a.reconcile(recorded{})
	check(t, e)
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Report: r}
	check(t, m.Change(master.Change{Gateway: h.ID, Action: "restart", Revision: 2, Resource: domain.Resource{ID: fixtureWg0ID}, RequestID: fixtureStartID}))
	for i := range r.Status {
		r.Status[i] = domain.Status{ID: r.Status[i].ID, Generation: r.Status[i].Generation}
	}
	j, e := m.nextJob(h)
	if e == nil && j != nil {
		t.Error("no status states but job dispatched")
	}
}

func TestCFirstMiss(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	idx := example().ByID()
	p := idx[fixtureClientID]
	p.Quota = 100
	p.Owner = fixtureAID
	idx[p.ID] = p
	now := time.Now()
	for i, missing := range []bool{true, true, false, true, false} {
		st, e := a.charge(idx, map[uuid.UUID]reading{fixtureClientID: {missing: missing}}, now.Add(time.Duration(i)*time.Second))
		check(t, e)
		if (st[fixtureClientID].Blocked == "") != (i == 2) {
			t.Fatal("unexpected access at sample", i, st[fixtureClientID].Blocked)
		}
	}
}

type cPause struct {
	recorded
	before func()
}

func (h *cPause) route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error {
	if h.before != nil {
		h.before()
	}
	return nil
}

func TestCOverlap(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	lock, err := filelock.TryAcquire(t.Context(), filepath.Join(a.Dir, "agent.lock"))
	check(t, err)
	if err = Serve(t.Context(), a.Dir, "localhost:1"); !errors.Is(err, filelock.ErrBusy) {
		t.Fatal("second agent not rejected", err)
	}
	check(t, lock.Close())
	s := example()
	h := recorded{}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	b, e := openAgent(a.Dir)
	check(t, e)
	defer b.DB.Close()
	first := &cPause{h, func() {
		s.Revision++
		s.Items[2].Generation++
		s.Items[2].Disabled = true
		check(t, b.accept(domain.Pack(s)))
		r, e := b.reconcile(h)
		check(t, e)
		if r.Applied != 2 || h[fixtureClientID].ID != uuid.Nil() {
			t.Fatal("precondition")
		}
	}}
	_, e = a.reconcile(first)
	if e == nil || h[fixtureClientID].ID != uuid.Nil() {
		t.Error("older agent reapplied previously revoked profile")
	}
	if a.recordResult(&domain.Report{Revision: 1}) == nil {
		t.Fatal("accepted a stale result")
	}
}

func TestCDiagnostics(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(&broken{recorded: recorded{}})
	check(t, e)
	var info strings.Builder
	check(t, a.RecoveryDiagnostics(&info, s))
	if info.Len() == 0 {
		t.Fatal("precondition")
	}
	s.Revision++
	s.Items = append(s.Items, domain.Resource{Kind: "policy", ID: fixtureOtherID, Generation: 1})
	check(t, a.accept(domain.Pack(s)))
	info.Reset()
	check(t, a.RecoveryDiagnostics(&info, s))
	l, e := a.life(fixtureWgID)
	check(t, e)
	if l.Reason != "" && !strings.Contains(info.String(), l.Reason) {
		t.Error("missing reason", l.Reason)
	}
}

func TestCOpenVPN(t *testing.T) {
	g := fakeTools(t)
	path := os.Getenv("PATH")
	t.Setenv("CONFIGURED", path+"/configured")
	check(t, os.WriteFile(path+"/docker", []byte("#!/bin/bash\ncase $1 in ps) echo running;; exec) if [[ $* == *server.conf* ]];then : >$CONFIGURED;fi;; esac\n"), 0700))
	g.execute = func(_, _ string, args ...string) (string, error) {
		_, e := os.Stat(os.Getenv("CONFIGURED"))
		return "", e
	}
	v := domain.LinkSpec{ID: fixtureVpnID, Kind: "openvpn-tcp", Address: "10.80.0.1/24", Port: 443, Endpoint: "198.18.6.1"}
	if err := g.vpn.ensureOpenVPN(v, nil); err != nil {
		t.Error("running container waiting for server.conf stays unconfigured", err)
	}
}

func TestCLiveMissing(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip()
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	h := newGateway(hostRuntime{n: a})
	defer cleanupGuest(a)
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	peers := func() string {
		out, e := runTool("", "wg", "show", iface(fixtureWgID), "peers")
		check(t, e)
		return out
	}
	if peers() == "" {
		t.Fatal("precondition")
	}
	_, e = a.DB.ExecContext(t.Context(), "DELETE FROM local WHERE id=x'018f0000000070008000636c69656e74'")
	check(t, e)
	s.Items = s.Items[:2]
	s.Revision++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(h)
	check(t, e)
	if r.Applied != 2 || peers() != "" {
		t.Error("kernel peer still installed after reported successful deletion")
	}
}

func TestCContainerOOM(t *testing.T) {
	g := fakeTools(t)
	t.Setenv(domain.AwgImage, domain.ReleaseImages[runtime.GOARCH][domain.AwgImage].Config)
	t.Setenv("ARCH", runtime.GOARCH)
	t.Setenv("TRACE", filepath.Join(t.TempDir(), "trace"))
	check(t, os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte(`#!/bin/bash
echo "$1" >>"$TRACE"
case "$1" in
image) echo "$NETARO_AWG_IMAGE linux/$ARCH";;
ps) if [[ -f "$TRACE.started" ]]; then echo container; fi;;
run) : >"$TRACE.started";;
exec) exit 1;;
inspect) echo "018f0000-0000-7000-8000-677700000000:018f0000-0000-7000-8000-776700000000 true";;
esac
`), 0700))
	g.execute = func(_, _ string, _ ...string) (string, error) { return "[]", nil }
	v := example().Items[0]
	v.Kind = domain.KindAWG20
	_, err := g.n.start(g, v, nil, time.Now())
	check(t, err)
	l, err := g.n.life(v.ID)
	check(t, err)
	trace, err := os.ReadFile(os.Getenv("TRACE"))
	check(t, err)
	if !l.Locked || l.Attempts != 1 || l.Next != 0 || !strings.Contains(string(trace), "exec\ninspect\nps\nrm\n") {
		t.Fatal(l, string(trace))
	}
}

func TestCControlFamily(t *testing.T) {
	g := fakeTools(t)
	t.Setenv("REPLY_STATS", "container")
	g.execute = func(_, tool string, _ ...string) (string, error) { return tool, nil }
	s := example()
	check(t, g.n.accept(domain.Pack(s)))
	for kind, want := range map[string]string{domain.KindWireGuard: "wg", "wg-exit": "wg", "awg1.5": "container", domain.KindAWG20: "container", "awg3.1": "container", domain.ExitAWG: "container"} {
		_, err := g.n.DB.ExecContext(t.Context(), "UPDATE local SET kind=? WHERE id=x'018f0000000070008000776700000000'", kind)
		check(t, err)
		got, err := g.wg.control(fixtureWgID, "show")
		check(t, err)
		if got != want {
			t.Fatal(kind, got)
		}
	}
}

func TestCExportFormats(t *testing.T) {
	m, agents := pair(t, 100)
	views, err := m.Views()
	check(t, err)
	count := 0
	for _, view := range views {
		for _, item := range view.Items {
			if item.Kind != domain.KindProfile {
				continue
			}
			count++
			formats := view.Formats(item)
			if len(formats) != 4 || formats[0].ID != domain.FormatFile || formats[1].ID != domain.FormatQR ||
				formats[2].ID != domain.FormatVPN || formats[3].ID != domain.FormatVPNQR {
				t.Fatal("unexpected WireGuard formats", formats)
			}
		}
	}
	if count != 2 {
		t.Fatal("expected two profiles", count)
	}
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/export", nil)
	req.PostForm = url.Values{"id": {fixtureP0ID.String()}, "gateway": {agents[0].Link.ID.String()}, "format": {domain.FormatURI}}
	res := httptest.NewRecorder()
	m.Download(res, req)
	if res.Code != 400 {
		t.Fatal("incompatible export was not rejected by master", res.Code)
	}
}

func TestCLiveDenial(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	s := example()
	s.Items[2].Owner = fixtureAliceID
	s.Items[2].Global = 10000
	a := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: s.Epoch})
	check(t, a.accept(domain.Pack(s)))
	h := newGateway(hostRuntime{n: a})
	defer cleanupGuest(a)
	now := time.Now()
	a.confirmTotals([]syncwire.Grant{{Owner: syncwire.OwnerID(fixtureAliceID), Month: now.UTC().Format("2006-01"), Limit: 10000, At: now.Unix(), Revision: s.Revision}}, now, now)
	for range 3 {
		_, err := a.reconcile(h)
		check(t, err)
	}
	active := func() bool {
		out, err := h.local("", "nft", "list", "set", "inet", iface(s.ID), "direct")
		check(t, err)
		return strings.Contains(out, s.Items[2].Address)
	}
	if !active() {
		t.Fatal("expected an active grant")
	}
	_, err := a.applyReply(h, nodestore.RoleAgent, syncwire.Reply{Denied: []syncwire.OwnerID{syncwire.OwnerID(fixtureAliceID)}, Snapshot: &domain.Envelope{}}, false, now, nil)
	if !errors.Is(err, domain.ErrInvalid) || active() {
		t.Fatal("denial not enforced on host", err)
	}
}
