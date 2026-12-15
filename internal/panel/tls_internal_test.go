package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/panel/webruntime"
)

func TestACMEIssuanceSupersedesStagedFallback(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.PublicHost, p.cfg.TLSMode = "198.51.100.5", certificates.LetsEncrypt
	p.webRuntimeDir = t.TempDir()
	next := p.config()
	next.ACMEFallbackSelfSigned = true
	candidate, err := p.tls.PrepareReload(next.certificateConfig(), certificateHosts(p.store.Snapshot()))
	if err != nil || candidate.Certificates.Primary == nil {
		t.Fatalf("stage fallback: %v", err)
	}
	pairs := webruntime.Certificates(candidate.Certificates)
	p.webPending, err = webruntime.StageReload(p.webRuntimeDir, nil, &pairs)
	if err != nil {
		t.Fatal(err)
	}
	defer p.webPending.Discard()
	crt, key, err := certificates.SelfSigned(next.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(p.tls.ACMEDir(certificates.DefaultACMEServer), "certificates")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for suffix, raw := range map[string][]byte{".crt": crt, ".key": key} {
		if err := os.WriteFile(filepath.Join(certDir, next.PublicHost+suffix), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	serving, err := p.tls.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := serving.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := webruntime.PublishCertificates(p.webRuntimeDir, webruntime.Certificates{Primary: pair}); err != nil {
		t.Fatal(err)
	}
	p.activeConfig.Store(&next)
	p.tls.CommitReload(candidate)
	p.publishCommittedWeb()
	if got, err := p.tls.ServingCertificate(nil); err != nil || got != pair || p.tls.Status()["active"] != certificates.LetsEncrypt {
		t.Fatal("fallback replaced the certificate issued during preparation")
	}
	bundle, err := os.ReadFile(filepath.Join(p.webRuntimeDir, webruntime.CertificateName))
	if err != nil {
		t.Fatal(err)
	}
	published, err := tls.X509KeyPair(bundle, bundle)
	if err != nil || !published.Leaf.Equal(pair.Leaf) {
		t.Fatalf("front did not keep the issued certificate: %v", err)
	}
}

func TestACMEDualStackFallsBackToPrimaryAndRenewsWithLegoRun(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.PublicHost, p.cfg.ACMEPort, p.cfg.TLSMode, p.cfg.Discovery.Demo = "198.51.100.5", "5002", certificates.LetsEncrypt, false
	p.cfg.ACMEFallbackSelfSigned = true
	const ipv6 = "2001:db8::5"
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["settings"])["client_host"] = ipv6
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.tls.TLSConfig(); err != nil {
		t.Fatal(err)
	}
	fallback, err := p.tls.ServingCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := fallback.Leaf.VerifyHostname(ipv6); err != nil {
		t.Fatal("self-signed fallback does not cover IPv6:", err)
	}

	jobDir := t.TempDir()
	t.Setenv("PATH", jobDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_LEGO_CALLS", filepath.Join(jobDir, "calls"))
	t.Setenv("NETARO_LEGO_FIXTURE", jobDir)
	crt, key, err := certificates.SelfSigned(p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"fixture.crt": crt, "fixture.key": key} {
		if err := os.WriteFile(filepath.Join(jobDir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const fakeLego = `#!/bin/sh
printf '%s\n' "$*" >>"$NETARO_LEGO_CALLS"
[ "$1" = run ] || exit 81
shift
while [ "$#" -gt 0 ]; do
    case "$1" in
        --path) output=$2; shift ;;
        --domains) [ "$2" != "2001:db8::5" ] || exit 83; shift ;;
    esac
    shift
done
mkdir -p "$output/certificates"
cp "$NETARO_LEGO_FIXTURE/fixture.crt" "$output/certificates/198.51.100.5.crt"
cp "$NETARO_LEGO_FIXTURE/fixture.key" "$output/certificates/198.51.100.5.key"
`
	if err := os.WriteFile(filepath.Join(jobDir, "lego"), []byte(fakeLego), 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := p.tls.Renew(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	calls := strings.Split(datafile.ReadTrimmed(filepath.Join(jobDir, "calls")), "\n")
	if len(calls) != 3 || !strings.Contains(calls[0], "--domains "+ipv6+" --force-cert-domains") ||
		strings.Contains(calls[1]+calls[2], ipv6) {
		t.Fatalf("unexpected lego calls: %q", calls)
	}
	if status := p.tls.Status(); status["active"] != certificates.LetsEncrypt || status["busy"] != false {
		t.Fatalf("unexpected TLS status: %v", status)
	}
	published, err := datafile.Read(filepath.Join(p.cfg.DataDir, statusFile))
	if err != nil || data.Map(published["tls"])["busy"] != false {
		t.Fatalf("published TLS status still shows an active renewal: %v, %v", published, err)
	}
}

func TestRenewalDoesNotReplaceNewlySelectedCustomCertificate(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	p := client.panel
	p.cfg.TLSMode = "letsencrypt"
	p.cfg.Discovery.Demo = false

	const host = "vpn.example.test"
	autoCert, autoKey, err := certificates.SelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(p.tls.ACMEDir(certificates.DefaultACMEServer), "certificates")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{host + ".crt": autoCert, host + ".key": autoKey} {
		if err := os.WriteFile(filepath.Join(certDir, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	jobDir := t.TempDir()
	ready, release := filepath.Join(jobDir, "ready"), filepath.Join(jobDir, "release")
	t.Setenv("NETARO_TEST_LEGO_READY", ready)
	t.Setenv("NETARO_TEST_LEGO_RELEASE", release)
	t.Setenv("PATH", jobDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const fakeLego = `#!/bin/sh
: >"$NETARO_TEST_LEGO_READY"
while [ ! -f "$NETARO_TEST_LEGO_RELEASE" ]; do sleep 0.02; done
`
	if err := os.WriteFile(filepath.Join(jobDir, "lego"), []byte(fakeLego), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	var renewErr error
	go func() {
		defer close(done)
		renewErr = p.tls.Renew(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
wait:
	for {
		if _, err := os.Stat(ready); err == nil {
			break wait
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("observe fake lego: %v", err)
		}
		select {
		case <-done:
			t.Fatalf("renewal returned before lego started: %v", renewErr)
		case <-ctx.Done():
			t.Fatal("waiting for lego to start")
		case <-ticker.C:
		}
	}

	customCert, customKey, err := certificates.SelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	client.do(t, http.MethodPut, "/secret/api/v1/system/tls/configuration", data.Object{
		"source": "custom", "domain": host, "cert": string(customCert), "key": string(customKey), "force": true,
	}, http.StatusOK)
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("waiting for renewal to return")
	}
	if renewErr != nil {
		t.Fatalf("renewal returned an error: %v", renewErr)
	}
	status := p.tls.Status()
	if status["source"] != "custom" || status["active"] != "custom" {
		t.Errorf("TLS after older renewal completed: source=%v active=%v, want custom for both", status["source"], status["active"])
	}
}
