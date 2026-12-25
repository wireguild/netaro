package master

import (
	"bytes"
	"crypto/x509"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestPanelDNSMatchesEveryAnswer(t *testing.T) {
	ip := netip.MustParseAddr
	v4, v6 := ip("8.8.8.8"), ip("2606:4700:4700::1111")
	local := []netip.Addr{v4, v6, ip("10.0.0.2"), ip("127.0.0.1")}
	for _, test := range []struct {
		bind    string
		answers []netip.Addr
		ok      bool
	}{
		{"::", []netip.Addr{v4, v6}, true},
		{"::", []netip.Addr{v4, ip("2606:4700:4700::1001")}, false},
		{"::", []netip.Addr{ip("1.1.1.1"), v6}, false},
		{"::", []netip.Addr{ip("10.0.0.2")}, false},
		{"::", nil, false},
		{"0.0.0.0", []netip.Addr{v4}, true},
		{"0.0.0.0", []netip.Addr{v4, v6}, false},
		{"8.8.8.8", []netip.Addr{v6}, false},
		{"8.8.8.8", []netip.Addr{v4}, true},
		{"127.0.0.1", []netip.Addr{v4}, false},
	} {
		err := matchPanelDNS("panel.example.org", ip(test.bind), local, test.answers, nil)
		if (err == nil) != test.ok {
			t.Errorf("bind=%s answers=%v: %v", test.bind, test.answers, err)
		}
	}
}

func TestPanelDNSReport(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700:4700::1111")}
	for _, test := range []struct {
		answers []netip.Addr
		err     error
		want    string
	}{
		{local, nil, "ok"},
		{nil, &net.DNSError{IsNotFound: true}, "missing 8.8.8.8,2606:4700:4700::1111"},
		{nil, &net.DNSError{IsTimeout: true}, "unavailable 8.8.8.8,2606:4700:4700::1111"},
		{[]netip.Addr{local[0], netip.MustParseAddr("::1")}, nil, "mismatch 8.8.8.8,2606:4700:4700::1111 8.8.8.8,::1"},
	} {
		err := matchPanelDNS("panel.example.org", netip.IPv6Unspecified(), local, test.answers, test.err)
		if got := PanelDNSReport(err); got != test.want {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}

func TestPanelCertificateImportChecks(t *testing.T) {
	const host = "panel.example.org"
	chain, key, leaf := browserPair(t, host)
	_, other, _ := browserPair(t, host)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cert, err := readPanelCertificate(host, strings.NewReader(chain+key), roots)
	if err != nil || !bytes.Equal(cert.chain, []byte(chain)) || !bytes.Equal(cert.key, []byte(key)) {
		t.Fatalf("valid bundle rejected or not separated: %v", err)
	}
	n := testPanel(t)
	if _, status, err := n.configurePanelHTTPS(t.Context(), host, cert, false); err != nil || status != "valid" {
		t.Fatalf("import status = %s, error = %v", status, err)
	}
	stored, err := n.WebIdentity(t.Context())
	if err != nil || !bytes.Equal(stored.Chain, cert.chain) || bytes.Contains(stored.Encrypted, cert.key) {
		t.Fatal("expected a separate encrypted key")
	}
	if err := n.loadWebIdentity(); err != nil || n.web.identity.Load() == nil {
		t.Fatalf("cannot reload imported certificate: %v", err)
	}
	for _, bad := range []string{chain, key, chain + other, chain + key + other, strings.Repeat("x", 129<<10)} {
		if _, err := readPanelCertificate(host, strings.NewReader(bad), roots); err == nil {
			t.Fatal("invalid PEM bundle accepted")
		}
	}
	if _, err := readPanelCertificate("other.example.org", strings.NewReader(chain+key), roots); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	if _, err := readPanelCertificate(host, strings.NewReader(chain+key), x509.NewCertPool()); err == nil {
		t.Fatal("untrusted chain accepted")
	}
}
