package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

func TestTLSSettingsRejectReusingTokenRotatedDuringValidation(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.Discovery.Demo = false
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const old = "fixture_old_cloudflare_token"
	const next = "fixture_new_cloudflare_token"
	const host = "new.example.test"
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, certificates.SettingsFile), data.Object{"domain": host, "cf_token": old}); err != nil {
		t.Fatal(err)
	}
	validating, release := make(chan struct{}), make(chan struct{})
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/client/v4/zones" {
			close(validating)
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-release:
			}
			return testHTTPResponse(http.StatusOK, `{"success":true,"result":[{"id":"fixture","name":"new.example.test"}]}`), nil
		}
		return testHTTPResponse(http.StatusOK, `{"success":true,"result":[]}`), nil
	})
	done := make(chan error, 1)
	go func() {
		_, err := p.configureTLS(ctx, data.Object{
			"domain": host, "challenge": certificates.DNSChallenge, "force": true,
		})
		done <- err
	}()
	select {
	case <-validating:
	case <-ctx.Done():
		t.Fatal("request did not reach token validation")
	}
	if err := p.tls.UpdateSettings(ctx, func(settings data.Object) error {
		settings["cf_token"] = next
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	var api apiError
	if err := <-done; !errors.As(err, &api) || api.status != http.StatusConflict || api.field != "cf_token" {
		t.Errorf("stale token update returned %v, want token conflict", err)
	}
	if p.tls.Settings()["cf_token"] != next {
		t.Error("TLS request replaced the rotated token")
	}
}

func TestCloudflareTokenChecksParentZoneAndDNSAccess(t *testing.T) {
	p := openDemoPanel(t)
	const token = "fixture-not-a-real-token"
	var requests []string
	allowDNS := true
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.cloudflare.com" || req.Header.Get("Authorization") != "Bearer "+token {
			return nil, errors.New("unexpected provider request")
		}
		requests = append(requests, req.URL.RequestURI())
		switch req.URL.RequestURI() {
		case "/client/v4/zones?name=vpn.example.test":
			return testHTTPResponse(http.StatusOK, `{"success":true,"result":[]}`), nil
		case "/client/v4/zones?name=example.test":
			return testHTTPResponse(http.StatusOK, `{"success":true,"result":[{"id":"fixture","name":"example.test"}]}`), nil
		case "/client/v4/zones/fixture/dns_records?per_page=1":
			if allowDNS {
				return testHTTPResponse(http.StatusOK, `{"success":true,"result":[]}`), nil
			}
			return testHTTPResponse(http.StatusForbidden, `{"success":false}`), nil
		}
		return nil, fmt.Errorf("unexpected path %s", req.URL)
	})
	if err := p.checkCloudflareToken(t.Context(), "vpn.example.test", token); err != nil || len(requests) != 3 {
		t.Fatalf("provider validation err=%v requests=%v", err, requests)
	}
	allowDNS = false
	var api apiError
	if err := p.checkCloudflareToken(t.Context(), "vpn.example.test", token); !errors.As(err, &api) || api.label != "tls.cf_no_dns" {
		t.Errorf("DNS record permission error = %v", err)
	}
}

func TestTLSSettingsUseHostFilesAndReloadRotatedCertificate(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	writePair := func() {
		t.Helper()
		cert, key, err := certificates.SelfSigned("vpn.example.test")
		if err != nil {
			t.Fatal(err)
		}
		for file, input := range map[string][]byte{certFile: cert, keyFile: key} {
			if err := os.WriteFile(file, input, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	writePair()
	res := decodePanelResponse(t, client.do(t, http.MethodPut, "/secret/api/v1/system/tls/configuration", data.Object{
		"source": "custom", "domain": "VPN.Example.Test.", "cert": certFile, "key": keyFile, "force": true,
	}, http.StatusOK))
	status := data.Map(res["tls"])
	if status["active"] != "custom" || status["cert"] != certFile || status["key"] != keyFile || status["host"] != "vpn.example.test" {
		t.Fatalf("TLS status = %v", status)
	}
	old, err := p.tls.ServingCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	writePair()
	if err := p.tls.ReloadCustom(); err != nil {
		t.Fatal(err)
	}
	got, err := p.tls.ServingCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Leaf.SerialNumber.Cmp(old.Leaf.SerialNumber) == 0 {
		t.Error("the rotated certificate was not loaded")
	}
}

func TestTLSSettingsValidateCertificateAgainstNewEffectiveHost(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	p := client.panel
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, "tls.json"), data.Object{
		"domain": "old.example.test",
		"web":    data.Object{"host": "old.example.test", "webroot": "/old/acme"},
	}); err != nil {
		t.Fatal(err)
	}
	cert, key, err := certificates.SelfSigned("vpn.example.test")
	if err != nil {
		t.Fatal(err)
	}
	resp := decodePanelResponse(t, client.do(t, http.MethodPut, "/secret/api/v1/system/tls/configuration", data.Object{
		"source": "custom", "domain": "", "cert": string(cert), "key": string(key),
	}, http.StatusOK))
	state := data.Map(resp["tls"])
	if state["host"] != "vpn.example.test" || state["active"] != "custom" || state["web"] != nil {
		t.Errorf("effective TLS host=%v active=%v web=%v, want vpn.example.test with custom certificate and cleared webroot", state["host"], state["active"], state["web"])
	}
}
