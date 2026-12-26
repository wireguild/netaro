package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestCycleDeniedAfterDelete(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	archiveAndDeleteFirstProfile(t, m, a)
	tx, err := m.DB.BeginTx(t.Context(), nil)
	check(t, err)
	defer tx.Rollback()
	now := time.Now()
	_, _, err = master.Aggregate(tx, syncwire.Hello{ID: agents[1].Link.ID, Epoch: 1, Totals: []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAliceID), Month: now.UTC().Format("2006-01"), Seq: 1, Bytes: 100, At: now.Unix(), Revision: 2}}}, now)
	check(t, err)
	ans, err := master.SyncReply(tx, syncwire.Hello{ID: a.Link.ID, Epoch: 1}, now)
	check(t, err)
	if ans.Snapshot == nil || len(ans.Denied) != 1 || ans.Denied[0] != syncwire.OwnerID(fixtureAliceID) {
		t.Fatal("missing denial alongside deletion", ans.Denied)
	}
}

func TestCycleNestedBatch(t *testing.T) {
	m, agents := pair(t, 100)
	c := master.Change{Gateway: agents[0].Link.ID, Revision: 2, Action: "stop", Resource: domain.Resource{ID: fixtureWg0ID}, Batch: []master.Change{{Action: "start", Resource: domain.Resource{ID: fixtureWg0ID}, Batch: []master.Change{{Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}}}}}
	if m.Change(c) == nil {
		t.Fatal("nested revocation silently discarded")
	}
}

func TestCycleForeign(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	idx := example().ByID()
	v := idx[fixtureWgID]
	v.ID = fixtureOtherID
	idx[v.ID] = v
	p := idx[fixtureClientID]
	p.ID = uuid.MustParse("018f0000-0000-7000-8000-a6327a92bc81")
	p.Instance = v.ID
	idx[p.ID] = p
	var applied string
	g := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return fmt.Sprintf(`[{"ifname":%q,"ifalias":"foreign"}]`, iface(v.ID)), nil
		}
		if input != "" {
			applied += input
		}
		return "{}", nil
	}})
	failed := map[uuid.UUID]bool{}
	check(t, g.route(idx, failed))
	if !failed[v.ID] || strings.Contains(applied, iface(v.ID)) || !strings.Contains(applied, iface(fixtureWgID)) {
		t.Fatal("conflict not isolated", failed)
	}
}

func TestCycleLostSecret(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	h := newGateway(hostRuntime{n: a, execute: func(_, tool string, _ ...string) (string, error) {
		if tool == "ip" {
			return fmt.Sprintf(`[{"ifname":%q,"ifalias":"netaro:018f0000-0000-7000-8000-677700000000:018f0000-0000-7000-8000-776700000000"}]`, iface(fixtureWgID)), nil
		}
		return "still-present", nil
	}})
	p := s.Items[2].Peer()
	check(t, h.wg.removePeer(p))
	_, err := h.key(entityKey(p.ID), 1, true)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "DELETE FROM secrets WHERE id=?", nodestore.IDKey(p.ID))
	check(t, err)
	if h.wg.removePeer(p) == nil {
		t.Fatal("confirmed removal after losing issued key")
	}
}

func TestCyclePreviousOOM(t *testing.T) {
	g := fakeTools(t)
	t.Setenv(domain.AwgImage, domain.ReleaseImages[runtime.GOARCH][domain.AwgImage].Config)
	t.Setenv("ARCH", runtime.GOARCH)
	t.Setenv("STARTED", filepath.Join(t.TempDir(), "started"))
	check(t, os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte(`#!/bin/bash
case "$1" in
image) echo "$NETARO_AWG_IMAGE linux/$ARCH";;
ps) echo container;;
inspect) echo "018f0000-0000-7000-8000-677700000000:018f0000-0000-7000-8000-776700000000 true";;
run) : >"$STARTED";;
esac
`), 0700))
	g.execute = func(_, _ string, _ ...string) (string, error) { return "[]", nil }
	v := example().Items[0]
	v.Kind = domain.KindAWG20
	_, e := g.n.start(g, v, nil, time.Now())
	check(t, e)
	l, e := g.n.life(v.ID)
	check(t, e)
	if _, e = os.Stat(os.Getenv("STARTED")); !os.IsNotExist(e) || !l.Locked {
		t.Fatal("restarted after OOM", l)
	}
}

func TestCycleOwnerUsage(t *testing.T) {
	m, agents := pair(t, 0)
	now := time.Now()
	for j, a := range agents {
		s, _, e := a.Target()
		check(t, e)
		_, e = a.charge(s.ByID(), map[uuid.UUID]reading{[]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]: {rx: 10, tx: 15}}, now)
		check(t, e)
		totals, e := a.outgoing(now)
		check(t, e)
		_, _, e = m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: totals}, now)
		check(t, e)
	}
	text, err := m.OwnedStatus(fixtureAliceID)
	check(t, err)
	if !strings.Contains(text, "50 Б") {
		t.Fatal(text)
	}
}

func TestCycleMissingMeter(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	h := newGateway(hostRuntime{n: a})
	now := time.Now()
	_, e := a.charge(s.ByID(), map[uuid.UUID]reading{fixtureClientID: {rx: 5, tx: 7}}, now)
	check(t, e)
	h.usage, e = a.charge(s.ByID(), map[uuid.UUID]reading{fixtureClientID: {missing: true}}, now.Add(time.Second))
	check(t, e)
	key, e := h.key(entityKey(fixtureClientID), 1, true)
	check(t, e)
	h.execute = func(_, _ string, args ...string) (string, error) { return public(key) + " 100 200", nil }
	st, e := h.wg.ensurePeer(s.Items[2].Peer(), true)
	check(t, e)
	if st.RX != 5 || st.TX != 7 || st.Blocked != "" {
		t.Fatal(st)
	}
	if !st.Missing || st.LastObserved != now.Unix() {
		t.Fatal("missing last measurement", st)
	}
}

func TestCycleMalformedBatch(t *testing.T) {
	for _, extra := range []string{" {}", "foreign", "bad-revision"} {
		m, a := pair(t, 100)
		c := master.Change{Gateway: a[0].Link.ID, Action: "stop", Revision: 2, Resource: domain.Resource{ID: fixtureWg0ID}}
		if extra == "foreign" || extra == "bad-revision" {
			op := master.Change{Gateway: a[1].Link.ID, Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}
			if extra == "bad-revision" {
				op.Gateway = c.Gateway
				op.Revision = 1
			}
			c.Batch = []master.Change{op}
			extra = ""
		}
		body, e := json.Marshal(c)
		check(t, e)
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api", strings.NewReader(string(body)+extra))
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		m.ServeAdmin(res, req)
		var rev int
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT revision FROM gateways WHERE id=?", nodestore.IDKey(c.Gateway)).Scan(&rev))
		if res.Code < 400 || rev != 2 {
			t.Error("accepted incomplete or conflicting operation", res.Code, rev)
		}
	}
}

func TestCycleReplyBoundary(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(syncwire.Reply{Version: syncwire.Contract})
		_, _ = w.Write([]byte("{"))
	}))
	defer srv.Close()
	if _, err := exchange(t.Context(), srv.Client(), strings.TrimPrefix(srv.URL, "https://"), syncwire.Hello{Version: syncwire.Contract}); err == nil {
		t.Fatal("accepted a damaged response")
	}
}

func TestCycleUnknownFields(t *testing.T) {
	var c master.Change
	body := `{"Action":"stop","Resource":{"ID":"` + fixtureWgID.String() + `"},"Batch":[{"Action":"revoke"}]}`
	check(t, json.Unmarshal([]byte(body), &c))
	if json.Unmarshal([]byte(strings.Replace(body, "Batch", "Bath", 1)), &c) == nil {
		t.Error("misspelled batch accepted")
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	env := domain.Pack(example())
	env.Body = append(env.Body[:len(env.Body)-1], []byte(`,"Unexpected":1}`)...)
	env.Hash = domain.Digest(env.Body)
	if a.accept(env) == nil {
		t.Error("unsupported snapshot field ignored")
	}
}

func TestCycleBadFormRevision(t *testing.T) {
	m := freshMaster(t)
	i, err := m.Invite()
	check(t, err)
	_, err = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=? WHERE id=?", domain.Digest(m.Cert), nodestore.IDKey(i.ID))
	check(t, err)
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/change", strings.NewReader("gateway="+i.ID.String()+"&action=user&id="+fixtureAliceID.String()+"&revision=oops"))
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	m.ServeAdmin(res, req)
	if res.Code != 400 {
		t.Fatal("invalid revision treated as zero", res.Code)
	}
}
