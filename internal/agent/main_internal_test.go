package agent

import (
	"crypto/cipher"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/recovery"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func freshAgent(t *testing.T, i nodestore.Invitation) *Agent {
	const role = nodestore.RoleAgent
	t.Helper()
	dir := filepath.Join(t.TempDir(), role)
	check(t, nodestore.Init(dir, role, i))
	if nodestore.Init(dir, role, i) == nil {
		t.Fatal("occupied directory accepted")
	}
	n, e := openAgent(dir)
	check(t, e)
	t.Cleanup(func() { n.DB.Close() })
	for _, path := range []string{dir, filepath.Join(dir, "identity")} {
		fi, e := os.Stat(path)
		check(t, e)
		if fi.Mode().Perm()&077 != 0 {
			t.Fatal("public state")
		}
	}
	return n
}

func TestRegistration(t *testing.T) {
	m := freshMaster(t)
	s := m.Server("")
	ts := httptest.NewUnstartedServer(s.Handler)
	ts.TLS = s.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	i, e := m.Invite()
	check(t, e)
	a := freshAgent(t, i)
	if a.Link.Token != "" {
		t.Fatal("invitation stored")
	}
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	h := syncwire.Hello{ID: i.ID, Token: i.Token, Epoch: 1, Version: syncwire.Contract}
	addr := strings.TrimPrefix(ts.URL, "https://")
	send := func(success bool) {
		t.Helper()
		_, err := exchange(t.Context(), c, addr, h)
		if (err == nil) != success {
			t.Fatalf("expected success %v, got %v", success, err)
		}
	}
	h.Version++
	send(false)
	h.Version--
	send(true)
	send(false)
	h.Token = ""
	send(true)

	// Each agent needs its own connection pool: TLS authenticates the
	// connection, so changing a certificate cannot switch an existing peer.
	c.CloseIdleConnections()
	other, e := freshAgent(t, i).client()
	check(t, e)
	defer other.CloseIdleConnections()
	if _, err := exchange(t.Context(), other, addr, h); err == nil || err.Error() != "sync refused (403)" {
		t.Fatalf("unregistered certificate: expected HTTP 403, got %v", err)
	}

	t.Setenv("PATH", t.TempDir())
	h.Capabilities = detect()
	send(true)
	var raw []byte
	var seen int64
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT capabilities,seen FROM gateways WHERE id=?", nodestore.IDKey(i.ID)).Scan(&raw, &seen))
	if !strings.Contains(string(raw), "unavailable") || seen == 0 {
		t.Fatal(string(raw))
	}
	check(t, m.Change(master.Change{Gateway: i.ID, Action: "exclude", Resource: domain.Resource{ID: i.ID}}))
	send(false)
	i, e = m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET expires=?", time.Now().Unix()-1)
	check(t, e)
	h.ID = i.ID
	h.Token = i.Token
	send(false)
}

func TestMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{}))
	check(t, os.Remove(filepath.Join(dir, "gateway.sqlite")))
	if n, e := openAgent(dir); e == nil {
		n.DB.Close()
		t.Fatal("created replacement database")
	}
}

type testMaster struct{ *master.Master }

func openMaster(dir string) (*testMaster, error) {
	db, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		return nil, err
	}
	return &testMaster{&master.Master{Store: db}}, nil
}

func freshMaster(t *testing.T) *testMaster {
	t.Helper()
	dir := filepath.Join(t.TempDir(), nodestore.RoleMaster)
	password, err := nodestore.InitMaster(dir)
	check(t, err)
	m, err := openMaster(dir)
	check(t, err)
	m.Admin = password
	t.Cleanup(func() { m.DB.Close() })
	return m
}

func offlineGateway(s *nodestore.Store) recovery.Gateway { return &Agent{Store: s} }
func recoverReport(out, key, primary string, agents []string) (recovery.Report, error) {
	return recovery.Attach(offlineGateway).Recover(out, key, primary, agents)
}
func recoverSet(out, key, primary string, agents []string) (string, error) {
	report, err := recoverReport(out, key, primary, agents)
	return report.Text, err
}
func unpack(box cipher.AEAD, path, role, out string) (*Agent, nodestore.Archive, error) {
	store, b, err := nodestore.Unpack(box, path, role, out)
	if err != nil {
		return nil, b, err
	}
	return &Agent{Store: store}, b, nil
}
