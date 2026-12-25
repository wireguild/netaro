package master

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestReceiptRequiresMatchingTransition(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000677700000000',0,?,unixepoch())", domain.Digest(n.Cert)); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO jobs(id,gateway,kind,target,generation,result) VALUES(x'018f00000000700080006a6f62000000',x'018f0000000070008000677700000000','network-diagnostics',x'018f0000000070008000677700000000',0,'pending')"); err != nil {
		t.Fatal(err)
	}
	results := make(chan *syncwire.Diagnostics, 2)
	input := jobInput{gateway: fixtureGwID, expires: time.Now().Add(time.Minute).Unix(), data: []byte("network-diagnostics"), result: results}
	n.inputs.Store(fixtureJobID, input)
	send := func(receipt syncwire.Job, want string, kept bool) {
		t.Helper()
		raw, err := json.Marshal(syncwire.Hello{Version: syncwire.Contract, ID: fixtureGwID, Epoch: 1, Receipt: &receipt})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, "POST", "/sync", bytes.NewReader(raw))
		r.TLS = &tls.ConnectionState{CurveID: syncwire.AgentGroups()[0], PeerCertificates: []*x509.Certificate{n.TLS.Leaf}}
		w := httptest.NewRecorder()
		n.syncHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("sync: %d %s", w.Code, w.Body.String())
		}
		var got string
		if err := n.DB.QueryRowContext(ctx, "SELECT result FROM jobs WHERE id=x'018f00000000700080006a6f62000000'").Scan(&got); err != nil || got != want {
			t.Fatalf("result %q, want %q, err %v", got, want, err)
		}
		if _, ok := n.inputs.Load(fixtureJobID); ok != kept {
			t.Errorf("input retained=%t, want %t", ok, kept)
		}
	}
	j := syncwire.Job{ID: fixtureJobID, Kind: "network-diagnostics", Target: fixtureGwID, Result: "done", Output: &syncwire.Diagnostics{Routes: "expected"}}
	for _, bad := range []syncwire.Job{{ID: fixtureJobID, Kind: j.Kind, Target: j.Target, Generation: 1, Result: "done"}, {ID: fixtureJobID, Kind: j.Kind, Target: fixtureOtherID, Result: "done"}, {ID: fixtureJobID, Kind: "journal-archive", Target: j.Target, Result: "done"}} {
		send(bad, "pending", true)
		if len(results) != 0 {
			t.Fatal("unmatched receipt delivered output")
		}
	}
	send(j, "done", false)
	select {
	case out := <-results:
		if out == nil || out.Routes != "expected" {
			t.Fatalf("output %v", out)
		}
	default:
		t.Fatal("missing diagnostics")
	}
	send(j, "done", false)
	if len(results) != 0 {
		t.Fatal("duplicate delivery")
	}
}

func TestLogChangesLeavesTransactionOpen(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := logChanges(tx, fixtureGwID, []Change{{Action: "test.rollback"}}); err != nil {
		t.Fatal(err)
	}
	var count int
	const q = "SELECT count(*) FROM activity WHERE action='test.rollback'"
	if err := tx.QueryRowContext(t.Context(), q).Scan(&count); err != nil || count != 1 {
		t.Fatalf("inside: %d, %v", count, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := n.DB.QueryRowContext(t.Context(), q).Scan(&count); err != nil || count != 0 {
		t.Fatalf("after rollback: %d, %v", count, err)
	}
}
