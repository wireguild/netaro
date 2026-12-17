package webruntime

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func TestWebCertificateCacheHonorsWithdrawal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, CertificateName)
	if err := os.WriteFile(path, fixtureBundle(t, "panel.example.test", time.Now().Add(time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := webCertificateCache{path: path}
	if _, err := cache.load(nil); err != nil {
		t.Fatal(err)
	}
	if err := PublishCertificates(dir, Certificates{}); err != nil {
		t.Fatal(err)
	}
	if pair, err := cache.load(nil); pair != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the withdrawn certificate remained available: %v", err)
	}
}

func TestReloadKeepsNewPublicationAndCommitsBase(t *testing.T) {
	dir := t.TempDir()
	expiry := time.Now().Add(time.Hour)
	old, err := parseKeyPair(fixtureBundle(t, "previous.example.test", expiry))
	if err != nil {
		t.Fatal(err)
	}
	next := Config{Base: "/updated"}
	staged, err := StageReload(dir, &next, &Certificates{Primary: old})
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Discard()
	latest, err := parseKeyPair(fixtureBundle(t, "new.example.test", expiry))
	if err != nil {
		t.Fatal(err)
	}
	current := Certificates{Primary: latest}
	if err := PublishCertificates(dir, current); err != nil {
		t.Fatal(err)
	}
	if !staged.DiscardStaleCertificates(current) || staged.DiscardStaleCertificates(current) {
		t.Fatal("expected to discard exactly one stale certificate")
	}
	if err := staged.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadConfig(dir); err != nil || got != next {
		t.Fatalf("listener settings after commit = %+v, %v", got, err)
	}
	cache := webCertificateCache{path: filepath.Join(dir, CertificateName)}
	if got, err := cache.load(nil); err != nil || !got.Leaf.Equal(latest.Leaf) {
		t.Fatalf("staging overwrote a newer publication: %v", err)
	}
}

func TestWebCertificateCacheReadsOnePublication(t *testing.T) {
	first := fixtureBundle(t, "first.example.test", time.Now().Add(time.Hour))
	second := fixtureBundle(t, "next.example.test", time.Now().Add(time.Hour))
	dir := t.TempDir()
	path, next := filepath.Join(dir, CertificateName), filepath.Join(dir, "next.pem")
	publish := func(bundle []byte) error {
		if err := os.WriteFile(next, bundle, 0o600); err != nil {
			return err
		}
		return os.Rename(next, path)
	}
	if err := publish(first); err != nil {
		t.Fatal(err)
	}
	cache := webCertificateCache{path: path}
	done := make(chan error, 1)
	go func() {
		for range 250 {
			for _, bundle := range [][]byte{first, second} {
				if err := publish(bundle); err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	defer func() {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for range 800 {
		pair, err := cache.load(nil)
		if err != nil {
			t.Fatalf("read a complete certificate and key during rotation: %v", err)
		}
		if leaf := pair.Leaf; leaf.VerifyHostname("first.example.test") != nil && leaf.VerifyHostname("next.example.test") != nil {
			t.Fatalf("certificate from an unknown publication: %v", leaf.DNSNames)
		}
	}
}

func TestWebCertificateCacheSelectsFallbackAtExpiryAndHonorsRevocation(t *testing.T) {
	expires := time.Now().Truncate(time.Second).Add(-time.Second)
	primary, err := parseKeyPair(fixtureBundle(t, "primary.example.test", expires))
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := parseKeyPair(fixtureBundle(t, "fallback.example.test", expires.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cache := webCertificateCache{path: filepath.Join(dir, CertificateName)}
	if err := PublishCertificates(dir, Certificates{Primary: primary, Fallback: fallback}); err != nil {
		t.Fatal(err)
	}
	pairs, err := cache.read()
	if err != nil {
		t.Fatal(err)
	}
	if pair := pairs.selectAt(expires.Add(-time.Nanosecond)); pair == nil || !pair.Leaf.Equal(primary.Leaf) {
		t.Fatal("primary was not selected before expiration")
	}
	if pair := pairs.selectAt(expires); pair == nil || !pair.Leaf.Equal(fallback.Leaf) {
		t.Fatal("fallback was not selected at expiration")
	}
	if pair, err := cache.load(nil); err != nil || !pair.Leaf.Equal(fallback.Leaf) {
		t.Fatalf("handshake after expiration did not use the published fallback: %v", err)
	}
	if err := PublishCertificates(dir, Certificates{Primary: primary}); err != nil {
		t.Fatal(err)
	}
	if pair, err := cache.load(nil); pair != nil || !errors.Is(err, errNoUsableCertificate) {
		t.Fatalf("handshake selected a revoked or expired certificate: %v", err)
	}
}

func TestHealthPinsOnlyUsableCertificateLeaves(t *testing.T) {
	now := time.Now()
	primary, err := parseKeyPair(fixtureBundle(t, "panel.example.test", now.Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := parseKeyPair(fixtureBundle(t, "panel.example.test", now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	pairs := Certificates{Primary: primary, Fallback: fallback}
	if pairs.containsLeaf(primary.Leaf.Raw) {
		t.Error("health accepted an expired published certificate")
	}
	if !pairs.containsLeaf(fallback.Leaf.Raw) {
		t.Error("health rejected a valid published fallback certificate")
	}
}

func TestTLSResumptionUsesCurrentCertificate(t *testing.T) {
	const hostname = "panel.example.test"
	expires := time.Now().Add(time.Hour)
	fallback, err := parseKeyPair(fixtureBundle(t, hostname, expires))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := parseKeyPair(fixtureBundle(t, hostname, expires))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := PublishCertificates(dir, Certificates{Primary: fallback}); err != nil {
		t.Fatal(err)
	}
	cache := webCertificateCache{path: filepath.Join(dir, CertificateName)}
	server := httpserver.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	ConfigureTLS(server, cache.load)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve TLS: %v", err)
		}
	})
	roots := x509.NewCertPool()
	roots.AddCert(fallback.Leaf)
	roots.AddCert(primary.Leaf)
	client := func(version uint16) *http.Client {
		transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			ServerName: hostname, RootCAs: roots, MinVersion: version, MaxVersion: version,
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 3 * time.Second}
	}
	assertConnection := func(client *http.Client, pair *tls.Certificate, resumed bool) {
		t.Helper()
		responseRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+listener.Addr().String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(responseRequest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(response.Body, response.Body.Close()) }()
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		state := response.TLS
		if response.StatusCode != http.StatusNoContent || !state.PeerCertificates[0].Equal(pair.Leaf) || state.DidResume != resumed {
			t.Fatalf("TLS %x status=%d correct certificate=%t resumed=%t, want resumed=%t",
				state.Version, response.StatusCode, state.PeerCertificates[0].Equal(pair.Leaf), state.DidResume, resumed)
		}
	}
	clients := []*http.Client{client(tls.VersionTLS12), client(tls.VersionTLS13)}
	for _, client := range clients {
		assertConnection(client, fallback, false)
		assertConnection(client, fallback, true)
	}
	if err := PublishCertificates(dir, Certificates{Primary: primary, Fallback: fallback}); err != nil {
		t.Fatal(err)
	}
	for _, client := range clients {
		assertConnection(client, primary, false)
		assertConnection(client, primary, true)
	}
}

func fixtureBundle(t *testing.T, name string, expires time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: expires.Add(-48 * time.Hour), NotAfter: expires}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})...)
}
