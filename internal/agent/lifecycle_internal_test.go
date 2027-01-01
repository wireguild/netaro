package agent

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

type broken struct {
	recorded
	attempts int
}

func (b *broken) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	b.attempts++
	return domain.Status{}, syscall.EAGAIN
}

func TestLockout(t *testing.T) {
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: fixtureGwID, Epoch: 1}))
	a, e := openAgent(dir)
	check(t, e)
	host := &broken{recorded: recorded{}}
	s := example()
	check(t, a.accept(domain.Pack(s)))
	v := s.Items[0]
	for _, now := range []int64{100, 101, 105, 110, 120, 155, 180, 360} {
		st, e := a.start(host, v, nil, time.Unix(now, 0))
		check(t, e)
		if now >= 180 && (st.Problem != "retries exhausted" || st.LastAttempt != 180) {
			t.Fatal(st)
		}
	}
	if host.attempts != 4 {
		t.Fatal(host.attempts)
	}
	check(t, a.DB.Close())
	a, e = openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	s.Revision++
	s.Items[1].Generation++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(host)
	check(t, e)
	if r.Status[0].Problem != "retries exhausted" || host.attempts != 5 {
		t.Fatal(r, host.attempts)
	}
}

func TestLivePort(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires isolated Linux")
	}
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=X'01',capabilities=x'80',seen=1")
	check(t, e)
	s := example()
	s.ID = i.ID
	v := s.Items[0]
	v.Endpoint = "198.18.6.2"
	check(t, m.Change(master.Change{Gateway: i.ID, Action: "create", Resource: v}))
	a := freshAgent(t, i)
	w := newGateway(hostRuntime{n: a})
	defer cleanupGuest(a)
	env, e := m.delivery(syncwire.Hello{ID: i.ID, Epoch: 1})
	check(t, e)
	check(t, a.accept(env))
	k, e := w.key(entityKey(v.ID), 1, true)
	check(t, e)
	l, e := net.ListenUDP("udp4", &net.UDPAddr{Port: v.Port})
	check(t, e)
	_, e = a.reconcile(w)
	check(t, e)
	check(t, l.Close())
	r, e := a.reconcile(w)
	check(t, e)
	if r.Status[0].Problem != "port occupied" || r.Applied != 0 {
		t.Fatal(r)
	}
	_, e = m.delivery(syncwire.Hello{ID: i.ID, Epoch: 1, Report: r})
	check(t, e)
	srv := m.Server("")
	get := httptest.NewRequestWithContext(t.Context(), "GET", "https://netaro.internal/console/state", nil)
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, get)
	resp := httptest.NewRecorder()
	srv.Handler.ServeHTTP(resp, get)
	for _, label := range []string{"port occupied", "LastAttempt"} {
		if !strings.Contains(resp.Body.String(), label) {
			t.Fatal(label)
		}
	}
	data := url.Values{"action": {"retry"}, "gateway": {i.ID.String()}, "id": {v.ID.String()}, "revision": {"1"}}
	req := httptest.NewRequestWithContext(t.Context(), "POST", "https://netaro.internal/change", strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
	resp = httptest.NewRecorder()
	srv.Handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusSeeOther {
		t.Fatal(resp.Code)
	}
	env, e = m.delivery(syncwire.Hello{ID: i.ID, Epoch: 1, Report: r})
	check(t, e)
	check(t, a.accept(env))
	r, e = a.reconcile(w)
	check(t, e)
	if r.Applied != 2 || r.Status[0].PublicKey != public(k) {
		b, _ := json.Marshal(r)
		t.Fatal(string(b))
	}
}

func TestUnavailableHost(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a, execute: func(string, string, ...string) (string, error) { return "", syscall.ENOMEM }})
	if _, e := a.reconcile(w); e == nil {
		t.Fatal("host memory failure ignored")
	}
	_, applied, e := a.Target()
	check(t, e)
	if applied != 0 {
		t.Fatal(applied)
	}
	t.Setenv("NETARO_AWG_IMAGE", "latest")
	if w.wg.startAWG(domain.LinkSpec{ID: fixtureAwgID}, nil, false) == nil {
		t.Fatal("unpinned image")
	}
}

type lockedListener struct {
	recorded
	attempts int
}

func (h *lockedListener) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if v.IsInstance() {
		h.attempts++
		return domain.Status{}, syscall.ENOMEM
	}

	return h.recorded.ensure(v, index)
}

func TestListenerReplacementRetainsLockout(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(recorded{})
	check(t, err)

	s.Revision++
	s.Items[0].Generation++
	s.Items[0].Endpoint = "198.18.6.2"
	check(t, a.accept(domain.Pack(s)))

	h := &lockedListener{recorded: recorded{}}
	for range 2 {
		r, err := a.reconcile(h)
		check(t, err)
		if r.Status[0].Problem == "" || r.Applied == s.Revision {
			t.Fatal(r)
		}
	}

	if h.attempts != 1 {
		t.Fatalf("locked replacement attempted %d times", h.attempts)
	}
}

func TestFailedLifecycleWriteDoesNotSuppressRetry(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	v := example().Items[0]
	now := time.Now()
	_, err := a.DB.ExecContext(t.Context(), "CREATE TRIGGER fail_launch BEFORE INSERT ON lifecycle BEGIN SELECT RAISE(ABORT,'launch unavailable'); END")
	check(t, err)
	if _, err = a.start(&broken{}, v, nil, now); err == nil || !strings.Contains(err.Error(), "launch unavailable") {
		t.Fatalf("expected lifecycle write failure, got %v", err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER fail_launch")
	check(t, err)
	host := recorded{}
	st, err := a.start(host, v, nil, now.Add(time.Second))
	check(t, err)
	if st.Problem != "" || host[v.ID].Generation != v.Generation {
		t.Fatalf("retry skipped after failed lifecycle write: status %+v, host %+v", st, host)
	}
}

func TestFailedContainerConfiguration(t *testing.T) {
	for _, kind := range []string{domain.ExitSOCKS, "shadowsocks", "openvpn-udp", "ikev2"} {
		t.Run(kind, func(t *testing.T) {
			g := fakeTools(t)
			s := example()
			v := &s.Items[0]
			v.Kind, v.Endpoint = kind, "198.18.6.1"
			switch kind {
			case domain.ExitSOCKS:
				v.Endpoint, v.Port = "198.18.6.1:1080", 0
			case "shadowsocks":
				v.Address, s.Items[2].Address = "", ""
			case "ikev2":
				v.Port = 500
			}
			image := v.ImageVar()
			t.Setenv(image, domain.ReleaseImages[runtime.GOARCH][image].Config)
			t.Setenv("IMAGE", os.Getenv(image)+" linux/"+runtime.GOARCH)
			t.Setenv("TRACE", t.TempDir()+"/trace")
			check(t, os.WriteFile(os.Getenv("PATH")+"/docker", []byte(`#!/bin/bash
case $1 in
 image) echo "$IMAGE";;
 ps) if [[ -f $TRACE && $(<"$TRACE") == waiting ]]; then echo owned; fi;;
 run) echo waiting >"$TRACE";;
 exec) exit 1;;
 rm) [[ $3 == owned ]] && echo removed >"$TRACE";;
esac
`), 0700))
			g.execute = func(_, _ string, _ ...string) (string, error) { return "[]", nil }
			if _, err := g.ensure(*v, s.ByID()); err == nil {
				t.Fatal("configuration failure ignored")
			}
			state, err := os.ReadFile(os.Getenv("TRACE"))
			check(t, err)
			if string(state) != "removed\n" {
				t.Fatal("new container still running after configuration failed")
			}
		})
	}
}
