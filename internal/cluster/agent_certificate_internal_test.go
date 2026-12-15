package cluster

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"
)

func TestAgentRefreshesClientCertificateWithoutChangingNodeIdentity(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	agent, err := agentFor(nil, nodeState{Key: key.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testAgentTLS(t, agent)
	certificate := func() *x509.Certificate {
		t.Helper()
		var pair *tls.Certificate
		if cfg.GetClientCertificate == nil {
			pair = &cfg.Certificates[0]
		} else {
			var err error
			pair, err = cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
			if err != nil {
				t.Fatal(err)
			}
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	initial := certificate()
	now := initial.NotAfter.Add(time.Hour)
	cfg.Time = func() time.Time { return now }
	refreshed := certificate()
	if refreshed.NotAfter.Before(now) || refreshed.NotBefore.After(now) ||
		nodeKeyID(refreshed.PublicKey) != nodeKeyID(initial.PublicKey) {
		t.Fatalf("refreshed certificate has invalid dates or a different node identity")
	}
}

func testAgentTLS(t *testing.T, agent *Agent) *tls.Config {
	t.Helper()
	transport, ok := agent.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected agent transport %T", agent.http.Transport)
	}
	return transport.TLSClientConfig
}
