package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestSetMasterAddress(t *testing.T) {
	ctx := t.Context()
	masterDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	if _, err := InitMaster(ctx, masterDB, "test master address password"); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}

	startServer := func(handler http.Handler, cert tls.Certificate) string {
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{
			MinVersion:       tls.VersionTLS13,
			ClientAuth:       tls.RequestClientCert,
			Certificates:     []tls.Certificate{cert},
			CurvePreferences: masterKeyExchanges(),
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server.URL
	}
	writeCA := func(cert tls.Certificate) string {
		path := filepath.Join(t.TempDir(), "master.pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	oldCert, newCert := pqMasterCertificate(t), pqMasterCertificate(t)
	oldURL := startServer(master.Handler(), oldCert)
	newURL := startServer(master.Handler(), newCert)
	wrongClusterURL := startServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, response{Cluster: "another-cluster", Epoch: 1})
	}), newCert)
	newCA := writeCA(newCert)
	nodeDir := t.TempDir()
	nodeDB, err := Open(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(nodeDB)
	code, err := master.Invite(ctx, "Gateway")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, nodeDB, oldURL, writeCA(oldCert), code); err != nil {
		t.Fatal(err)
	}
	before, err := store.Read[nodeState](ctx, nodeDB, nodeDocument)
	if err != nil {
		t.Fatal(err)
	}

	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	started := make(chan *Agent, 2)
	go func() {
		done <- WatchVPNRole(watchCtx, nodeDB, nodeDir, "", func(ctx context.Context, agent *Agent) error {
			defer agent.http.CloseIdleConnections()
			select {
			case started <- agent:
			case <-ctx.Done():
				return ctx.Err()
			}
			<-ctx.Done()
			return ctx.Err()
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitForAgent := func(origin string) *Agent {
		t.Helper()
		select {
		case agent := <-started:
			base := agent.ShareBase()
			if want := origin + "/s/"; !strings.HasPrefix(base, want) {
				t.Fatalf("agent started with %q, want prefix %q", base, want)
			}
			return agent
		case <-time.After(5 * time.Second):
			t.Fatal("agent did not start")
			return nil
		}
	}
	waitForAgent(oldURL)

	if err := SetMasterAddress(ctx, nodeDB, nodeDir, newURL, ""); err == nil {
		t.Fatal("address change accepted an untrusted certificate")
	}
	if err := SetMasterAddress(ctx, nodeDB, nodeDir, wrongClusterURL, newCA); err == nil {
		t.Fatal("address change accepted a different cluster")
	}
	afterFailure, err := store.Read[nodeState](ctx, nodeDB, nodeDocument)
	if err != nil {
		t.Fatal(err)
	}
	if afterFailure.Master != oldURL || !bytes.Equal(afterFailure.CA, before.CA) {
		t.Fatal("failed address change changed the stored connection")
	}

	if err := SetMasterAddress(ctx, nodeDB, nodeDir, newURL+"/", newCA); err != nil {
		t.Fatal(err)
	}
	agent := waitForAgent(newURL)
	after, err := store.Read[nodeState](ctx, nodeDB, nodeDocument)
	if err != nil {
		t.Fatal(err)
	}
	if after.Master != newURL || after.Cluster != before.Cluster || after.Epoch != before.Epoch || !bytes.Equal(after.Key, before.Key) {
		t.Fatal("address change did not preserve the node identity")
	}
	if _, err := agent.exchange(ctx, newURL+"/cluster/v1/sync", Report{Epoch: after.Epoch}); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkRoleProbe(b *testing.B) {
	dir := b.TempDir()
	b.ReportAllocs()
	for b.Loop() {
		lock, err := probeRoleLock(b.Context(), dir, promotionLock)
		if err != nil {
			b.Fatal(err)
		}
		if err := lock.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
