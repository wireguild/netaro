package master

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestPublicIPTLSKeepsClusterCertificate(t *testing.T) {
	m := testPanel(t)
	m.panelBase = "/0123456789"
	const publicIP = "8.8.8.8"

	chain, key, publicLeaf := browserPair(t, publicIP)
	if err := storeIPTLS(m.Dir, []byte(chain+key)); err != nil {
		t.Fatal(err)
	}

	m.configureDirectHTTPS(net.JoinHostPort(publicIP, "443"))

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := m.Server(listener.Addr().String())
	t.Cleanup(func() { _ = server.Close() })

	go func() { _ = server.Serve(tls.NewListener(listener, server.TLSConfig)) }()

	for name, want := range map[string]*x509.Certificate{publicIP: publicLeaf, clusterHost: m.TLS.Leaf} {
		roots := x509.NewCertPool()
		roots.AddCert(want)
		dialer := tls.Dialer{Config: &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13}}

		conn, err := dialer.DialContext(t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		secure, ok := conn.(*tls.Conn)
		if !ok {
			_ = conn.Close()
			t.Fatalf("%s did not negotiate TLS", name)
		}

		leaf := secure.ConnectionState().PeerCertificates[0]
		_ = conn.Close()

		if !bytes.Equal(leaf.Raw, want.Raw) {
			t.Fatalf("%s received the wrong certificate", name)
		}
	}
}

func browserPair(t *testing.T, host string) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cr := &x509.Certificate{SerialNumber: big.NewInt(17), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, SignatureAlgorithm: x509.ECDSAWithSHA384}

	if ip := net.ParseIP(host); ip != nil {
		cr.DNSNames = nil
		cr.IPAddresses = []net.IP{ip}
	}

	raw, err := x509.CreateCertificate(rand.Reader, cr, cr, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})), parsed
}

func TestBrowserIdentity(t *testing.T) {
	n := testPanel(t)
	server := n.Server("127.0.0.1:0")
	ts := httptest.NewUnstartedServer(server.Handler)
	ts.TLS = server.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	verify := func(host string, want *x509.Certificate) {
		t.Helper()
		cfg := syncwire.HTTPSConfig()
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(want)
		cfg.ServerName = host
		raw, e := (&tls.Dialer{Config: cfg}).DialContext(t.Context(), "tcp", ts.Listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer raw.Close()
		conn, ok := raw.(*tls.Conn)
		if !ok || !conn.ConnectionState().PeerCertificates[0].Equal(want) {
			t.Fatal("unexpected leaf")
		}
	}
	submit := func(f url.Values, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", httpsPath, strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatalf("HTTP %d, want %d", w.Code, want)
		}
	}
	host := "admin.example.org"
	chain, key, leaf := browserPair(t, host)
	f := url.Values{"action": {"install"}, "host": {host}, "chain": {chain}, "key": {key}}
	submit(f, 204)
	verify(host, leaf)
	verify(clusterHost, n.TLS.Leaf)
	chain2, key2, leaf2 := browserPair(t, host)
	f.Set("chain", chain2)
	submit(f, 400)
	f.Set("key", key2)
	f.Set("host", "other.example.org")
	submit(f, 400)
	verify(host, leaf)
	f.Set("host", host)
	submit(f, 204)
	verify(host, leaf2)
	var encrypted []byte
	if err := n.DB.QueryRowContext(t.Context(), "SELECT encrypted FROM web_identity").Scan(&encrypted); err != nil || bytes.Contains(encrypted, []byte("PRIVATE KEY")) {
		t.Fatal("certificate storage")
	}
	n.web.identity.Store(nil)
	if err := n.loadWebIdentity(); err != nil {
		t.Fatal(err)
	}
	verify(host, leaf2)
	submit(url.Values{"action": {"remove"}}, 204)
	if n.web.identity.Load() != nil {
		t.Fatal("identity still active")
	}
	verify(clusterHost, n.TLS.Leaf)
	submit(url.Values{"action": {"address"}, "address": {"https://vpn.example.org:8443/"}}, 204)
	if n.publicAddress(t.Context()) != "https://vpn.example.org:8443" {
		t.Fatal("address")
	}
	for _, bad := range []string{"http://test.example", "https://bad.example:0", "https://user@bad.example", "https://ok.example/path", "https://ok.example?x=1"} {
		if validAddress(bad) {
			t.Fatal(bad)
		}
	}
}

func TestHostMetricsHistory(t *testing.T) {
	n := testPanel(t)
	now := time.Now().Unix()
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range 10082 {
		if err = saveMetrics(tx, fixtureGatewayID, &syncwire.HostMetrics{Total: 100, Used: int64(i % 100)}, now-int64(i)*60); err != nil {
			t.Fatal(err)
		}
	}
	if err = saveMetrics(tx, fixtureGatewayID, &syncwire.HostMetrics{Total: 100, Used: 99}, now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for period, limit := range map[string]int{"1h": 61, "3h": 181, "24h": 289, "7d": 337} {
		points, e := n.metrics(t.Context(), fixtureGatewayID, period)
		if e != nil || len(points) > limit || len(points) < limit-1 || points[len(points)-1].Used != 99 {
			t.Fatalf("%s %d %v", period, len(points), e)
		}
	}
}

func TestScheduledIdentity(t *testing.T) {
	n := testPanel(t)
	const host = "panel.example.org"
	t.Setenv("NETARO_ACME_HOST", host)
	t.Setenv("NETARO_ACME_HELPER", "/opt/netaro/helper")
	t.Setenv("NETARO_ACME_TERMS", "accepted")
	req := httptest.NewRequestWithContext(t.Context(), "POST", httpsPath, nil)
	req.PostForm = url.Values{"action": {autoWeb}, "method": {"dns-01"}, "host": {"wrong.example"}}
	if n.changeWeb(req) == nil {
		t.Fatal("unapproved host")
	}
	req.PostForm.Set("host", host)
	if err := n.changeWeb(req); err != nil {
		t.Fatal(err)
	}
	if info, err := n.webInfo(t.Context()); err != nil || info.Automatic.Status != "pending" {
		t.Fatal("not scheduled")
	}
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE web_auto SET next=17,status='running'"); err != nil {
		t.Fatal(err)
	}
	chain, key, _ := browserPair(t, host)
	req.PostForm = url.Values{"action": {installAction}, "host": {host}, "chain": {chain}, "key": {key}}
	if err := n.storeWeb(req, 17); err != nil {
		t.Fatal(err)
	}
	if info, err := n.webInfo(t.Context()); err != nil || info.Automatic.Status != "valid" || info.Host != host {
		t.Fatal("not installed")
	}
	req.PostForm.Set("action", manualWeb)
	if err := n.changeWeb(req); err != nil {
		t.Fatal(err)
	}
	req.PostForm.Set("action", installAction)
	if n.storeWeb(req, 17) == nil {
		t.Fatal("stale renewal accepted")
	}
	if info, err := n.webInfo(t.Context()); err != nil || info.Host != host || info.Automatic.Host != "" {
		t.Fatal("stale renewal")
	}
}

func TestWebIdentityStoresOnlyCertificates(t *testing.T) {
	n := testPanel(t)
	const host = "admin.example.org"
	chain, key, leaf := browserPair(t, host)
	extra, _, _ := browserPair(t, "other.example.org")
	mixed := chain + key + extra
	req := httptest.NewRequestWithContext(t.Context(), "POST", httpsPath, nil)
	req.PostForm = url.Values{"action": {installAction}, "host": {host}, "chain": {mixed}, "key": {key}}
	if err := n.storeWeb(req, 0); err != nil {
		t.Fatal(err)
	}
	stored, err := n.WebIdentity(t.Context())
	if err != nil || string(stored.Chain) != chain+extra || bytes.Contains(stored.Encrypted, []byte(key)) {
		t.Fatalf("expected only certificates in the original order and a sealed key: %v", err)
	}

	// Older installations may have preserved the original PEM bundle.
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE web_identity SET chain=? WHERE id=1", []byte(mixed)); err != nil {
		t.Fatal(err)
	}
	n.web.identity.Store(nil)
	if err := n.loadWebIdentity(); err != nil {
		t.Fatal(err)
	}
	if v := n.web.identity.Load(); v == nil || !v.cert.Leaf.Equal(leaf) || len(v.cert.Certificate) != 2 {
		t.Fatal("cannot load a legacy PEM bundle")
	}
	for _, path := range []string{httpsPath, "/console/certificate"} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", path, nil)
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != 200 || w.Body.Len() == 0 || bytes.Contains(w.Body.Bytes(), []byte("PRIVATE KEY")) {
			t.Fatalf("unexpected public response from %s (status %d)", path, w.Code)
		}
	}

	// X509KeyPair parses only the leaf. An invalid intermediate must not be stored.
	req.PostForm.Set("chain", chain+strings.ReplaceAll(key, "PRIVATE KEY", "CERTIFICATE"))
	if n.storeWeb(req, 0) == nil {
		t.Fatal("invalid intermediate accepted")
	}
}
