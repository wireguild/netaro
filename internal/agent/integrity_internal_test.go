package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestIntegrityArchiveSchema(t *testing.T) {
	dir := t.TempDir()
	key, file, out := dir+"/key", dir+"/archive", dir+"/out"
	check(t, nodestore.CreateBackupKey(key))
	m := freshMaster(t)
	check(t, m.Backup(key, file))
	box, err := nodestore.Vault(key)
	check(t, err)
	raw, err := os.ReadFile(file)
	check(t, err)
	data, err := box.Open(nil, nil, raw, []byte(nodestore.BackupFormat))
	check(t, err)
	var old nodestore.Archive
	check(t, json.Unmarshal(data, &old))
	old.Format = "netaro/2"
	data, err = json.Marshal(old)
	check(t, err)
	check(t, os.WriteFile(file, box.Seal(nil, nil, data, []byte(old.Format)), 0600))
	if _, _, err = unpack(box, file, "master", out); err == nil {
		t.Fatal("accepted archive from incompatible schema")
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("restore touched destination", err)
	}
}

func TestIntegrityInFlightExport(t *testing.T) {
	for _, action := range []string{"stop", "port", "policy"} {
		t.Run(action, func(t *testing.T) {
			m, a := pair(t, 100)
			gw := a[0].Link.ID
			r := httptest.NewRequestWithContext(t.Context(), "POST", "/export", nil)
			r.PostForm = url.Values{"gateway": {gw}, "id": {"p0"}}
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); m.Download(w, r) }()
			var req *syncwire.Ticket
			for range 1000 {
				if req = m.Pending(syncwire.Hello{ID: gw}); req != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if req == nil {
				t.Fatal("no request")
			}
			v := domain.Resource{ID: "wg0", Port: 51007}
			if action == "policy" {
				v = domain.Resource{ID: "allow0", Kind: domain.KindPolicy}
			}
			check(t, m.Change(master.Change{Gateway: gw, Revision: 2, Action: action, Resource: v}))
			m.Pending(syncwire.Hello{ID: gw, Transfer: &syncwire.Transfer{Nonce: req.Nonce, File: "obsolete"}})
			<-done
			if w.Code != 403 {
				t.Fatal("obsolete export returned", w.Code)
			}
		})
	}
}

func TestIntegrityUsageAge(t *testing.T) {
	m, agents := pair(t, 0)
	now := time.Now()
	_, err := m.DB.ExecContext(t.Context(), "INSERT INTO totals VALUES(?,?,?,1,50,?,0,50)", "alice", agents[0].Link.ID, now.UTC().Format("2006-01"), now.Unix()-1000)
	check(t, err)
	views, err := m.Views()
	check(t, err)
	for _, v := range views {
		if v.UsageAge != nil {
			t.Error("unlimited traffic counted as global quota heartbeat")
		}
	}
}

func TestIntegritySnapshotEncoding(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	h := recorded{}
	_, err := a.reconcile(h)
	check(t, err)
	s.Revision++
	s.Items = s.Items[:2]
	for _, field := range []string{`"id":"wg"`, `"ID":"extra","ID":"wg"`} {
		env := domain.Pack(s)
		env.Body = bytes.Replace(env.Body, []byte(`"ID":"wg"`), []byte(field), 1)
		env.Hash = domain.Digest(env.Body)
		if a.accept(env) == nil {
			t.Error("ambiguous SQL identity accepted", field)
		}
	}
	check(t, a.accept(domain.Pack(s)))
	r, err := a.reconcile(h)
	check(t, err)
	if r.Applied != 2 || h["client"].ID != "" {
		t.Fatal("unconfirmed cleanup")
	}
}

func TestIntegrityProfiles(t *testing.T) {
	for _, test := range []string{"owner", "pair", "global", "local", "device-owner"} {
		s := example()
		s.Items[2].Owner = "alice"
		p := s.Items[2]
		p.ID = "second"
		p.Address = "10.77.0.3"
		p.Device = "other"
		switch test {
		case "owner":
			p.Owner = ""
		case "pair":
			p.Device = s.Items[2].Device
		case "global":
			p.Global = 1
		case "local":
			p.Quota = 1
		case "device-owner":
			v := s.Items[0]
			v.ID = "alt"
			v.Address = "10.88.0.1/24"
			v.Port++
			s.Items = append(s.Items, v)
			p.Device = s.Items[2].Device
			p.Instance = v.ID
			p.Address = "10.88.0.2"
			p.Owner = "bob"
		}
		s.Items = append(s.Items, p)
		if s.Validate() == nil {
			t.Error("invalid profile", test)
		}
	}
}

func TestIntegrityShape(t *testing.T) {
	m, aa := pair(t, 100)
	c := master.Change{Gateway: aa[0].Link.ID, Revision: 2, Action: "create", Resource: domain.Resource{ID: "pol", Kind: domain.KindPolicy, ProfileConfig: domain.ProfileConfig{KeyGeneration: 3}}}
	if m.Change(c) == nil {
		t.Error("policy accepted profile fields")
	}
	var v master.Change
	check(t, json.Unmarshal([]byte(`{"Action":"user","Batch":[{"Action":"device","Batch":[]}]}`), &v))
	if v.ValidBatch() {
		t.Error("empty nested batch")
	}
}

func TestIntegrityBatchGeneration(t *testing.T) {
	for _, reset := range []bool{false, true} {
		m, aa := pair(t, 100)
		c := master.Change{Gateway: aa[0].Link.ID, Revision: 2, Action: syncwire.ActionGlobal, Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Global: 200}}}
		op := master.Change{Action: "expire-user", Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Expires: time.Now().Unix() + 1000}}}
		if reset {
			op = master.Change{Action: syncwire.ActionGlobal, Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Global: 100}}}
		}
		c.Batch = []master.Change{op}
		check(t, m.Change(c))
		for _, a := range aa {
			prior, _, err := a.Target()
			check(t, err)
			env, err := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
			check(t, err)
			next, err := a.unpackSnapshot(env)
			check(t, err)
			if next.Revision > prior.Revision+1 {
				t.Error("one commit advanced gateway twice", next.Revision)
			}
			for _, p := range next.Items {
				if p.Kind != domain.KindProfile {
					continue
				}
				want := prior.ByID()[p.ID].Generation
				if !reset {
					want++
				}
				if p.Generation != want {
					t.Error("intermediate generation published", p.Generation, want)
				}
			}
		}
	}
}

type stoppedEngine struct{ recorded }

func (h stoppedEngine) preflight(domain.Resource, domain.Resource) error { return errBusyPort }

func (h stoppedEngine) ensure(v domain.Resource, idx map[string]domain.Resource) (domain.Status, error) {
	if v.Port == 51112 {
		return domain.Status{}, errBusyPort
	}
	return h.recorded.ensure(v, idx)
}

func TestIntegrityStopPortStart(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	h := stoppedEngine{recorded{}}
	s := example()
	for i := range 4 {
		v := &s.Items[0]
		v.Generation = i + 1
		s.Revision = i + 1
		v.Disabled = i == 1 || i == 2
		if i >= 2 {
			v.Port = 51112
		}
		check(t, a.accept(domain.Pack(s)))
		r, err := a.reconcile(h)
		check(t, err)
		if i == 3 && (h.recorded["wg"].ID != "" || r.Status[0].Applied != 0 || r.Status[0].Problem == "") {
			t.Fatal("old listener reopened", r.Status[0])
		}
	}
}

func TestIntegritySubnet(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	routes := `[{"dst":"default","dev":"eth0"},{"dst":"10.77.0.0/16","dev":"eth0"}]`
	var modified bool
	g := newGateway(hostRuntime{n: a, execute: func(_, tool string, args ...string) (string, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "route show") {
			return routes, nil
		}
		if tool == "ip" && (strings.Contains(cmd, " add ") || strings.Contains(cmd, " replace ")) {
			modified = true
		}
		return "[]", nil
	}})
	v := example().Items[0].Link()
	if _, err := g.wg.ensureLink(v); err == nil || modified {
		t.Error("overlapping route admitted", modified)
	}
	routes = `[{"dst":"10.77.0.8","dev":"eth0"}]`
	if g.checkLink(v, domain.LinkSpec{}) == nil {
		t.Error("existing host route ignored")
	}
	routes = `[{"dst":"default","dev":"eth0"},{"dst":"10.78.0.0/24","dev":"eth0"}]`
	check(t, g.checkLink(v, domain.LinkSpec{}))
}

func TestIntegrityDNSBudget(t *testing.T) {
	h := newGateway(hostRuntime{lookup: func(ctx context.Context, _, name string) ([]netip.Addr, error) {
		if name == "fast.test" {
			return []netip.Addr{netip.MustParseAddr("198.18.11.3")}, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	idx := example().ByID()
	for _, name := range []string{"a.test", "b.test", "c.test", "fast.test"} {
		idx[name] = domain.Resource{ID: name, Kind: domain.KindPolicy, DNS: "198.18.11.2", Domains: map[string][]string{name: nil}}
	}
	start := time.Now()
	_, down := h.prepare(idx, nil, start)
	if time.Since(start) > 2*time.Second || len(down) != 3 || down["fast.test"] || down["allow"] {
		t.Fatal("DNS stalled healthy policies", time.Since(start), down)
	}
}

func TestIntegrityAWGPort(t *testing.T) {
	g := fakeTools(t)
	s := example()
	v := &s.Items[0]
	v.Kind = domain.KindAWG20
	check(t, g.n.accept(domain.Pack(s)))
	t.Setenv(domain.AwgImage, domain.ReleaseImages[runtime.GOARCH][domain.AwgImage].Config)
	port := filepath.Join(t.TempDir(), "port")
	t.Setenv("PORT_FILE", port)
	check(t, os.WriteFile(port, []byte("37098"), 0600))
	check(t, os.WriteFile(filepath.Join(os.Getenv("PATH"), "docker"), []byte(`#!/bin/bash
case $1 in
inspect) echo "$NETARO_AWG_IMAGE gw:wg true running";;
exec) case "$4" in
 show) echo "$(<"$PORT_FILE")";;
 set) if [[ -z "$IGNORE" ]]; then echo "$7" >"$PORT_FILE"; fi;;
 esac;;
esac
`), 0700))
	g.execute = func(_, _ string, args ...string) (string, error) {
		if strings.Join(args, " ") == "-j link show" {
			return `[{"ifname":"` + iface(v.ID) + `","ifalias":"netaro:gw:wg"}]`, nil
		}
		return `[{"flags":["UP"],"addr_info":[{"local":"10.77.0.1","prefixlen":24}]}]`, nil
	}
	_, err := g.wg.ensureLink(v.Link())
	check(t, err)
	b, err := os.ReadFile(port)
	check(t, err)
	if strings.TrimSpace(string(b)) != "51111" {
		t.Error("wrong port retained")
	}
	t.Setenv("IGNORE", "1")
	v.Port++
	if _, err = g.wg.ensureLink(v.Link()); err == nil {
		t.Error("unverified rebind acknowledged")
	}
}

func TestIntegrityLiveSubnet(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	defer cleanupGuest(a)
	_, err := runTool("", "ip", "route", "add", "10.77.0.0/16", "dev", "lo")
	check(t, err)
	defer runTool("", "ip", "route", "del", "10.77.0.0/16", "dev", "lo")
	h := newGateway(hostRuntime{n: a})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	r, err := a.reconcile(h)
	check(t, err)
	if r.Applied != 0 || r.Status[0].Problem == "" {
		t.Fatal("overlap accepted", r)
	}
	if _, err = runTool("", "ip", "link", "show", iface("wg")); err == nil {
		t.Fatal("created conflicting link")
	}
}

func TestIntegrityStoredSnapshot(t *testing.T) {
	for _, field := range []string{"revision", "applied", "snapshot"} {
		t.Run(field, func(t *testing.T) {
			a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
			s := example()
			s.Items[2].Disabled = true
			check(t, a.accept(domain.Pack(s)))
			h := &repeatFence{recorded: recorded{}}
			_, err := a.reconcile(h)
			check(t, err)
			s.Items[2].Disabled = false
			switch field {
			case "revision":
				_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET revision=2")
			case "applied":
				_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET applied=2")
			case "snapshot":
				_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=?", []byte(domain.Pack(s).Body))
			}
			check(t, err)
			h.holds = 0
			_, err = a.reconcile(h)
			if err == nil || h.holds == 0 || h.recorded["client"].ID != "" {
				t.Fatal("inconsistent durable target reached host", err, h.holds)
			}
		})
	}
}

func TestValidatedTargetRefresh(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	host := recorded{}
	_, err := a.reconcile(host)
	check(t, err)
	copyOfTarget, _, err := a.Target()
	check(t, err)
	copyOfTarget.Items[2].Disabled = true
	delete(host, "client")
	_, err = a.reconcile(host)
	check(t, err)
	if host["client"].ID != "client" {
		t.Fatal("independent read mutated target or host repair skipped")
	}
	s.Items[2].Address = "10.77.0.3"
	env := domain.Pack(s)
	_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=?,checksum=?,applied=0", env.Body, env.Hash)
	check(t, err)
	got, applied, err := a.loopTarget()
	check(t, err)
	if applied != 0 || got.Items[2].Address != "10.77.0.3" {
		t.Fatal("stale target at identical revision")
	}
	_, err = a.reconcile(host)
	check(t, err)
	if a.targetCache.index["client"].Address != "10.77.0.3" {
		t.Fatal("stale index")
	}
	s.Items[2].Address = "invalid"
	env = domain.Pack(s)
	_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=?,checksum=?", env.Body, env.Hash)
	check(t, err)
	if _, err = a.reconcile(host); err == nil {
		t.Fatal("invalid snapshot accepted")
	}
}
