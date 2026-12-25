package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestLivePartial(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	masterDir := t.TempDir()
	check(t, nodestore.Init(masterDir, "master", nodestore.Invitation{}))
	m, e := openMaster(masterDir)
	check(t, e)
	defer m.DB.Close()
	i, e := m.Invite()
	check(t, e)
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", i))
	a, e := openAgent(dir)
	check(t, e)
	defer cleanupGuest(a)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=?,capabilities=x'80',seen=1", domain.Digest(a.Cert))
	check(t, e)
	s := example()
	s.Items[0].Endpoint = "198.18.6.2"
	other := s.Items[2]
	other.ID = fixtureOtherID
	other.Address = "10.77.0.3"
	other.Device = fixtureTabletID
	check(t, m.Change(master.Change{Gateway: i.ID, Action: "user", Resource: domain.Resource{ID: fixtureAliceID}, Batch: []master.Change{
		{Action: "device", Owner: fixtureAliceID, Resource: domain.Resource{ID: fixtureMobileID}},
		{Action: "device", Owner: fixtureAliceID, Resource: domain.Resource{ID: fixtureTabletID}},
		{Action: "create", Resource: s.Items[0]}, {Action: "create", Resource: s.Items[1]}, {Action: "create", Resource: s.Items[2]}, {Action: "create", Resource: other},
	}}))
	_, e = m.DB.ExecContext(t.Context(), "INSERT INTO gateway_features SELECT id,epoch,? FROM gateways", syncwire.AgentFeatures)
	check(t, e)
	h := syncwire.Hello{ID: i.ID, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)}
	sync := func() {
		env, e := m.delivery(h)
		check(t, e)
		check(t, a.accept(env))
		h.Report, e = a.reconcile(newGateway(hostRuntime{n: a}))
		check(t, e)
		_, e = m.delivery(h)
		check(t, e)
	}
	sync()
	base := t.TempDir()
	key := filepath.Join(base, "key")
	check(t, nodestore.CreateBackupKey(key))
	save := func(tag string) {
		check(t, m.Backup(key, base+"/master"+tag))
		check(t, a.Backup(key, base+"/agent"+tag))
	}
	save("before")
	w := newGateway(hostRuntime{n: a})
	old, e := w.key(entityKey(fixtureClientID), 1, false)
	check(t, e)
	good, e := w.key(entityKey(fixtureOtherID), 1, false)
	check(t, e)
	l, e := net.ListenUDP("udp4", &net.UDPAddr{Port: 53333})
	check(t, e)
	check(t, m.Change(master.Change{Gateway: i.ID, Revision: 1, Action: "revoke", Resource: domain.Resource{ID: fixtureClientID}, Batch: []master.Change{
		{Action: "create", Resource: domain.Resource{ID: fixtureAwgID, Kind: "awg3.1", Address: "10.88.0.1/24", ListenerConfig: domain.ListenerConfig{Port: 53333, Endpoint: "198.18.6.2"}}},
	}}))
	sync()
	check(t, l.Close())
	views, e := m.Views()
	check(t, e)
	r := views[0].Report
	if r.Applied != 1 || r.Revision != 2 {
		t.Fatal(r)
	}
	current := map[uuid.UUID]domain.Status{}
	for _, st := range r.Status {
		current[st.ID] = st
	}
	if current[fixtureClientID].Applied != 2 || current[fixtureAwgID].Problem != "port occupied" {
		t.Fatal(r)
	}
	save("after")
	check(t, a.DB.Close())
	check(t, m.DB.Close())
	_, e = runTool("", "ip", "link", "del", iface(fixtureWgID))
	check(t, e)
	a, e = openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	last, e := a.reconcile(newGateway(hostRuntime{n: a}))
	check(t, e)
	if last.Applied != 1 {
		t.Fatal(last)
	}
	out, e := runTool("", "wg", "show", iface(fixtureWgID), "peers")
	check(t, e)
	if strings.Contains(out, public(old)) || out != public(good) {
		t.Fatal("offline access incorrect")
	}
	info, e := recoverSet(base+"/partial", key, base+"/masterafter", nil)
	check(t, e)
	if !strings.Contains(info, "complete=false") {
		t.Fatal(info)
	}
	check(t, nodestore.CreateBackupKey(base+"/wrong"))
	if _, e = recoverSet(base+"/bad", base+"/wrong", base+"/masterafter", nil); e == nil {
		t.Fatal("wrong key")
	}
	info, e = recoverSet(base+"/conflict", key, base+"/masterafter", []string{base + "/agentbefore"})
	check(t, e)
	if !strings.Contains(info, "isolated") {
		t.Fatal(info)
	}
	for _, tag := range []string{"after", "before"} {
		dest := base + "/restore" + tag
		info, e = recoverSet(dest, key, base+"/master"+tag, []string{base + "/agent" + tag})
		check(t, e)
		t.Log(info)
		if !strings.Contains(info, "complete=true") {
			t.Fatal(info)
		}
		if tag == "after" && (!strings.Contains(info, "port occupied") || !strings.Contains(info, "received=2 applied=1")) {
			t.Fatal(info)
		}
		path := dest + "/" + i.ID.String()
		ctx, stop := context.WithCancel(t.Context())
		stop()
		if Serve(ctx, path, "127.0.0.1:1") == nil {
			t.Fatal("automatic activation")
		}
		rev := "2"
		if tag == "before" {
			rev = "1"
		}
		check(t, recovery.Confirm(path, i.ID.String()+"/"+rev))
		restored, e := openAgent(path)
		check(t, e)
		if restored.Link.Epoch != 2 {
			t.Fatal("epoch")
		}
		_, e = runTool("", "ip", "link", "del", iface(fixtureWgID))
		check(t, e)
		restoredReport, e := restored.reconcile(newGateway(hostRuntime{n: restored}))
		check(t, e)
		check(t, restored.DB.Close())
		out, e = runTool("", "wg", "show", iface(fixtureWgID), "peers")
		check(t, e)
		if tag == "after" && (out != public(good) || restoredReport.Applied != 1) {
			t.Fatal("restored revocation lost")
		}
		if tag == "before" && !strings.Contains(out, public(old)) {
			t.Fatal("older backup missing original key")
		}
	}
}
