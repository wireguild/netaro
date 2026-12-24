package agent

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestNodeTLS(t *testing.T) {
	m := freshMaster(t)
	s := m.Server("")
	ts := httptest.NewUnstartedServer(s.Handler)
	ts.TLS = s.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()

	invitation, err := m.Invite()
	check(t, err)
	a := freshAgent(t, invitation)
	client, err := a.client()
	check(t, err)
	defer client.CloseIdleConnections()

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("missing TLS transport")
	}
	addr := strings.TrimPrefix(ts.URL, "https://")
	for _, group := range []tls.CurveID{tls.X25519, tls.CurveP384, tls.CurveP256, tls.SecP256r1MLKEM768} {
		cfg := transport.TLSClientConfig.Clone()
		cfg.CurvePreferences = []tls.CurveID{group}
		conn, err := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", addr)
		if conn != nil {
			conn.Close()
		}
		allowed := group == tls.X25519 || group == tls.CurveP384
		if (err == nil) != allowed {
			t.Fatalf("group %v, allowed %t, error %v", group, allowed, err)
		}
	}

	h := syncwire.Hello{ID: invitation.ID, Token: invitation.Token, Epoch: 1, Version: syncwire.Contract}
	classical := transport.Clone()
	defer classical.CloseIdleConnections()
	classical.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, err := exchange(t.Context(), &http.Client{Transport: classical}, addr, h); err == nil {
		t.Fatal("agent registration accepted classical key exchange")
	}
	_, err = exchange(t.Context(), client, addr, h)
	check(t, err)
}
