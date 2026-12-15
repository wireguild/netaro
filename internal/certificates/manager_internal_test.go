package certificates

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type certificateFixture struct {
	cfg          Config
	activeConfig atomic.Pointer[Config]
	hosts        Hosts
	tls          *Manager
}

func TestRequestedRenewalReportsUnavailableACME(t *testing.T) {
	fixture := openCertificateFixture(t)
	fixture.cfg.Mode = LetsEncrypt
	fixture.cfg.Demo = true
	if err := fixture.tls.RenewRequested(t.Context()); !errors.Is(err, ErrACMENotConfigured) {
		t.Fatalf("manual ACME request in demo mode = %v", err)
	}
	fixture.cfg.Demo = false
	fixture.cfg.Mode = SelfSignedMode
	if err := fixture.tls.RenewRequested(t.Context()); !errors.Is(err, ErrACMENotConfigured) {
		t.Fatalf("manual ACME request in self-signed mode = %v", err)
	}
}

func TestCertificatePairChecksLeafValidityAndServerUsage(t *testing.T) {
	const hostname = "panel.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	for _, row := range []struct {
		name   string
		start  time.Duration
		usages []x509.ExtKeyUsage
		ok     bool
	}{
		{"valid server", -time.Hour, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true},
		{"future start", time.Hour, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"client only", -time.Hour, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false},
		{"unrestricted", -time.Hour, nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			now := time.Now()
			leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{hostname},
				NotBefore: now.Add(row.start), NotAfter: now.Add(2 * time.Hour), ExtKeyUsage: row.usages}
			der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			if _, err := certificatePair(string(cert), string(keyPEM), hostname); (err == nil) != row.ok {
				t.Errorf("validation error = %v, want valid=%t", err, row.ok)
			}
		})
	}
}

func TestACMEFallbackRequiresConsentAndStopsWhenRevoked(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg.PublicHost, p.cfg.Mode = "198.51.100.5", LetsEncrypt
	serving, err := p.tls.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serving.GetCertificate(nil); !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("started without ACME or consent: %v", err)
	}
	next := p.config()
	next.ACMEFallbackSelfSigned = true
	candidate, err := p.tls.PrepareReload(next, p.hosts)
	if err != nil {
		t.Fatal(err)
	}
	certFile, _ := p.tls.paths()
	if _, err := os.Stat(certFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preparing fallback changed the live certificate file: %v", err)
	}
	p.activeConfig.Store(&next)
	p.tls.CommitReload(candidate)
	pair, err := serving.GetCertificate(nil)
	if err != nil || pair.Leaf.VerifyHostname(next.PublicHost) != nil {
		t.Fatalf("approved self-signed certificate was unavailable: %v", err)
	}
	restarted, err := New(p.tls.options).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cached, err := restarted.GetCertificate(nil); err != nil || !cached.Leaf.Equal(pair.Leaf) {
		t.Fatalf("approved self-signed certificate changed after restart: %v", err)
	}
	if status := p.tls.Status(); status["active"] != SelfSignedMode || status["available"] != true {
		t.Fatalf("unexpected TLS status after approval: %v", status)
	}
	revoked := next
	revoked.ACMEFallbackSelfSigned = false
	p.activeConfig.Store(&revoked)
	if _, err := serving.GetCertificate(nil); !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("certificate remained available after consent was revoked: %v", err)
	}
}

func TestSelfSignedCertificateRefreshesAfterHostChangeAndExpiry(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg.PublicHost, p.cfg.Mode = "original.example.test", SelfSignedMode
	serving, err := p.tls.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	assertHost := func(host string) *tls.Certificate {
		t.Helper()
		pair, err := serving.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pair.Leaf.VerifyHostname(host); err != nil {
			t.Fatal(err)
		}
		return pair
	}
	assertHost(p.cfg.PublicHost)
	const nextHost = "changed.example.test"
	p.hosts.Public = nextHost
	pair := assertHost(nextHost)
	if unchanged := assertHost(nextHost); unchanged != pair {
		t.Fatal("unchanged state replaced the self-signed certificate")
	}

	certFile, _ := p.tls.paths()
	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	pair.Leaf.NotAfter = time.Now().Add(-time.Second)
	replacement := assertHost(nextHost)
	if replacement.Leaf.Equal(pair.Leaf) || !replacement.Leaf.NotAfter.After(time.Now()) {
		t.Fatal("expired self-signed certificate was not replaced")
	}
}

func TestACMERenewalFailurePreservesUnexpiredCertificate(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg.Mode, p.cfg.ACMEFallbackSelfSigned = LetsEncrypt, true
	host := "198.51.100.5"
	p.cfg.PublicHost = host
	crt, key, err := SelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := certificatePair(string(crt), string(key), host)
	if err != nil {
		t.Fatal(err)
	}
	pair.Leaf.NotAfter = time.Now().Add(2 * time.Minute)
	p.tls.pair, p.tls.active = pair, LetsEncrypt
	refused := errors.New("ACME connection refused")
	if err := p.tls.finishRenewal(p.config(), host, p.tls.Settings(), refused, false, nil); !errors.Is(err, refused) {
		t.Fatalf("renewal returned %v, want the ACME error", err)
	}
	if p.tls.pair != pair || p.tls.active != LetsEncrypt {
		t.Fatalf("failed renewal replaced the still-valid certificate")
	}
	pair.Leaf.NotAfter = time.Now().Add(-time.Second)
	replacement, err := p.tls.ServingCertificate(nil)
	if err != nil || replacement == pair || p.tls.active != SelfSignedMode {
		t.Fatalf("approved fallback did not take over after expiry: %v", err)
	}
}

func TestServingCertificateChecksNotBeforeOnEachSelection(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg.Mode = LetsEncrypt
	p.tls.active = LetsEncrypt
	now := time.Now()
	p.tls.pair = &tls.Certificate{Leaf: &x509.Certificate{
		NotBefore: now.Add(time.Hour), NotAfter: now.Add(24 * time.Hour),
	}}
	if pair, err := p.tls.ServingCertificate(nil); pair != nil || !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("selected a certificate outside its validity period, error = %v", err)
	}
	if p.tls.Status()["available"] != false {
		t.Fatal("status marked a certificate as available before its validity period")
	}
}

func TestReloadSelectsApprovedFallbackWhenACMEUsesPreviousHostname(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg = Config{Mode: LetsEncrypt, PublicHost: "previous.example.test", ACMEFallbackSelfSigned: true}
	cert, key, err := SelfSigned(p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := certificatePair(string(cert), string(key), p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	p.tls.pair, p.tls.active = pair, LetsEncrypt
	next := p.config()
	next.PublicHost = "current.example.test"
	prepared, err := p.tls.PrepareReload(next, p.hosts)
	if err != nil {
		t.Fatal(err)
	}
	if primary := prepared.Certificates.Primary; primary == nil || primary.Leaf.VerifyHostname(next.PublicHost) != nil {
		t.Fatal("reload did not prepare a certificate for the new host")
	}
	p.activeConfig.Store(&next)
	p.tls.CommitReload(prepared)
	pair, err = p.tls.ServingCertificate(nil)
	if err != nil || pair.Leaf.VerifyHostname(next.PublicHost) != nil {
		t.Fatalf("serving certificate did not follow the host change, error = %v", err)
	}
}

func TestReloadPublishesStandbyWhileACMERemainsValid(t *testing.T) {
	p := openCertificateFixture(t)
	p.cfg.PublicHost, p.cfg.Mode = "198.51.100.5", LetsEncrypt
	crt, key, err := SelfSigned(p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := certificatePair(string(crt), string(key), p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	p.tls.pair, p.tls.active = primary, LetsEncrypt
	next := p.config()
	next.ACMEFallbackSelfSigned = true
	candidate, err := p.tls.PrepareReload(next, p.hosts)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Certificates.Primary != primary || candidate.Certificates.Fallback == nil || candidate.Certificates.Fallback == primary {
		t.Fatal("approval did not stage a standby alongside the active ACME certificate")
	}
	if p.tls.selectedCertificatesLocked().Fallback != nil {
		t.Fatal("prepared approval exposed a standby before commit")
	}
	p.activeConfig.Store(&next)
	p.tls.CommitReload(candidate)
	if p.tls.selectedCertificatesLocked() != candidate.Certificates {
		t.Fatal("the committed publication differs from the prepared keypairs")
	}
	revoked := next
	revoked.ACMEFallbackSelfSigned = false
	candidate, err = p.tls.PrepareReload(revoked, p.hosts)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Certificates.Primary != primary || candidate.Certificates.Fallback != nil {
		t.Fatal("revocation must withdraw the standby and retain the active ACME certificate")
	}
}

func TestACMEDiagnosticPreservesUTF8(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const script = "#!/bin/sh\nprintf '%s\\n' 'previous' \"$1\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "lego"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	prefix := strings.Repeat("x", 499)
	err := runACME(t.Context(), []string{prefix + "Ошибка"}, nil, "")
	if err == nil || !strings.HasSuffix(err.Error(), ": "+prefix) || strings.Contains(err.Error(), "previous") {
		t.Fatalf("unexpected ACME diagnostic: %q", err)
	}
}

func openCertificateFixture(t *testing.T) *certificateFixture {
	t.Helper()
	dir := t.TempDir()
	f := &certificateFixture{}
	f.tls = New(Options{
		DataDir: dir, Hosts: func() Hosts { return f.hosts }, Job: new(sync.Mutex), Config: f.config,
		ValidHost:     func(host string) bool { return host == f.cfg.PublicHost },
		PublishStatus: func() error { return nil }, WarnExpiry: func(time.Time) {}, RequestRenewal: func() {},
	})
	return f
}

func (f *certificateFixture) config() Config {
	if active := f.activeConfig.Load(); active != nil {
		return *active
	}
	return f.cfg
}
