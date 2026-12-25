package master

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestArchiveRedelivery(t *testing.T) {
	n := testPanel(t)
	peer := testPanel(t)
	cert, err := x509.ParseCertificate(peer.Cert)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "key")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(nodestore.BackupKeyEnv, key)
	box, err := nodestore.Vault(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,epoch,revision) VALUES(x'018f0000000070008000677700000000',0,?,1,2)", domain.Digest(peer.Cert)); err != nil {
		t.Fatal(err)
	}
	archive := func(at time.Time) []byte {
		data := []byte(at.String())
		a := nodestore.Archive{Format: nodestore.BackupFormat, Release: "test", Role: nodestore.RoleAgent, At: at, Cert: peer.Cert, Storage: make([]byte, 32), Database: data, Checksum: domain.Digest(data), Revision: 2, Link: nodestore.Invitation{ID: fixtureGwID, Epoch: 1, Server: n.Cert}}
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return box.Seal(nil, nil, raw, []byte(nodestore.BackupFormat))
	}
	post := func(raw []byte, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(raw))
		r.SetPathValue("gateway", fixtureGwID.String())
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, CurveID: syncwire.AgentGroups()[0]}
		w := httptest.NewRecorder()
		n.receiveArchive(w, r)
		if w.Code != want {
			t.Errorf("status=%d want %d", w.Code, want)
		}
	}
	now := time.Now()
	old, current := archive(now.Add(-time.Minute)), archive(now)
	post(old, 204)
	post(current, 204)
	post(current, 204)
	post(old, 409)
	files, err := n.members(t.Context())
	if err != nil || !bytes.Equal(files["gateway-"+fixtureGwID.String()+".bin"], current) {
		t.Fatalf("newest backup lost: %v", err)
	}
}
