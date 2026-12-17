package cluster

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestMasterCertificatesDoNotLoadPanelSettings(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)

	m := &Master{db: db}
	cfg := certificates.Config{Mode: certificates.LetsEncrypt, Domain: "master.example.test"}
	for _, name := range []string{"absent", "invalid"} {
		t.Run(name, func(t *testing.T) {
			if name == "invalid" {
				if err := store.Write(t.Context(), db, "panel/state", []string{"invalid panel document"}); err != nil {
					t.Fatal(err)
				}
			}

			if _, err := m.prepareCertificates(dir, "", cfg).TLSConfig(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPublicOriginValidation(t *testing.T) {
	for in, want := range map[string]string{
		"https://Panel.Example:443/":   "https://panel.example",
		"https://192.0.2.1:9443":       "https://192.0.2.1:9443",
		"https://[2001:db8:0::1]:8443": "https://[2001:db8::1]:8443",
		"":                             "",
	} {
		if got, err := ParsePublicURL(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, raw := range []string{"http://example.org", "https://user@example.com", "https://example.com:0", "https://example.com:65536", "https://example.com/path", "https://example.org?", "https://example.org#fragment", "https://*.test", "https://999.1.1.1", "https://[fe80::1%25en0]", "https://2001:db8::1", "https://[example.com]"} {
		if _, err := ParsePublicURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestMasterACMEHosts(t *testing.T) {
	for _, host := range []string{"master.example.org", "8.8.8.8", "2606:4700:4700::1111"} {
		if got, err := ACMEHost(host, false); err != nil || got != host {
			t.Errorf("%q: %q %v", host, got, err)
		}
	}
	for _, host := range []string{"192.0.2.1", "198.51.100.5", "203.0.113.255", "198.19.255.255", "2001:2::1", "2001:db8::5", "3fff:fff::1",
		"::ffff:8.8.8.8", "127.0.0.1", "::1", "10.0.0.5", "100.64.0.1", "fe80::1%en0", "[2001:db8::1]", "master.example:8443", "localhost", "*.example.org", "bad..example"} {
		if _, err := ACMEHost(host, false); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	if _, err := ACMEHost("2606:4700::1", true); err == nil {
		t.Fatal("DNS-01 accepted for IP")
	}
}

func TestPublicAddressIsIndependentOfAdminAndSyncHosts(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	c := newControl()
	c.Users["u"] = User{Devices: map[string]Device{"d": {Profiles: map[string]Profile{"n": {Node: "n"}}}}}
	if err = store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	const installed = "https://master.example:8443"
	const external = "https://[2001:db8::2]:9443"
	m := &Master{db: db}
	if err = m.SetPublicURL(installed); err != nil {
		t.Fatal(err)
	}
	agent := &Agent{shareBase: "https://internal.example/s/node."}
	for _, override := range []string{external, ""} {
		r := httptest.NewRequestWithContext(t.Context(), "PUT", "http://localhost:18089/api", strings.NewReader(`{"url":"`+override+`"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		m.setPublicURL(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		saved, err := readControl(ctx, db)
		if err != nil || saved.PublicURL != override {
			t.Fatal(saved.PublicURL, err)
		}
		want := override
		if want == "" {
			want = installed
		}
		view := httptest.NewRecorder()
		m.getPublicURL(view, httptest.NewRequestWithContext(ctx, "GET", "http://localhost:18089/api/v1/cluster/public-url", nil))
		var panel struct{ PublicURL, PublicOverride string }
		if err := json.Unmarshal(view.Body.Bytes(), &panel); err != nil || panel.PublicURL != want || panel.PublicOverride != override {
			t.Fatalf("public URL settings: %+v, %v", panel, err)
		}
		agent.updateShareBase(m.publicOrigin(saved, r))
		if agent.ShareBase() != want+"/s/node." {
			t.Fatal(agent.ShareBase())
		}
		r = httptest.NewRequestWithContext(t.Context(), "POST", "http://localhost:18089/api", strings.NewReader(`{"device":"d"}`))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", "u")
		w = httptest.NewRecorder()
		m.shareProfiles(w, r)
		var result struct{ URL string }
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &result) != nil || !strings.HasPrefix(result.URL, want+"/profiles/") {
			t.Fatal("wrong origin for profile link", w.Code)
		}
	}
	agent.updateShareBase("")
	if agent.ShareBase() != agent.shareBase {
		t.Fatal("failed to restore enrolled address")
	}
}

func TestMasterIPRenewal(t *testing.T) {
	for _, row := range []struct{ host, challenge string }{
		{"8.8.8.8", certificates.HTTPChallenge},
		{"2606:4700:4700::1111", certificates.HTTPChallenge},
		{"8.8.8.8", certificates.ALPNChallenge},
		{"2606:4700:4700::1111", certificates.ALPNChallenge},
	} {
		t.Run(row.host+"/"+row.challenge, func(t *testing.T) {
			host := row.host
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(db)
			m := &Master{db: db}
			cfg := certificates.Config{Mode: certificates.LetsEncrypt, Domain: host, ACMEPort: "8080", ACMEChallenge: row.challenge}
			manager := m.prepareCertificates(dir, "", cfg)
			if _, err = manager.TLSConfig(); err != nil {
				t.Fatal(err)
			}
			crt, key, err := certificates.SelfSigned(host)
			if err != nil {
				t.Fatal(err)
			}
			const stub = `#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
 case "$1" in
 --domains) domain=$2; shift ;;
 --profile) profile=$2; shift ;;
 --http) test "$TEST_CHALLENGE" = http; challenge=http ;;
 --http.address) test "$2" = :8080; shift ;;
 --tls) test "$TEST_CHALLENGE" = tls-alpn-01; challenge=tls-alpn-01 ;;
 --tls.address) case "$2" in 127.0.0.1:*) ;; *) exit 1 ;; esac; shift ;;
 --path) output=$2; shift ;;
 --dns) exit 1 ;;
 esac
 shift
done
test "$domain" = "$TEST_HOST"
test "$profile" = shortlived
test "$challenge" = "$TEST_CHALLENGE"
mkdir -p "$output/certificates"
name=$(printf '%s' "$domain" | tr ':' '-')
cp "$TEST_DIR/cert" "$output/certificates/$name.crt"
cp "$TEST_DIR/key" "$output/certificates/$name.key"
`
			for name, content := range map[string][]byte{"cert": crt, "key": key, "lego": []byte(stub)} {
				if err := os.WriteFile(filepath.Join(dir, name), content, 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("TEST_DIR", dir)
			t.Setenv("TEST_HOST", host)
			t.Setenv("TEST_CHALLENGE", row.challenge)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			if err := manager.Renew(t.Context()); err != nil {
				t.Fatal(err)
			}
			if manager.ALPNAddress() != "" {
				t.Fatal("temporary TLS-ALPN-01 route was left active after renewal")
			}
			pair, err := manager.ServingCertificate(nil)
			if err != nil || pair.Leaf.VerifyHostname(host) != nil {
				t.Fatal("IP certificate not served", err)
			}
		})
	}
}

func TestGatewayInvitationLink(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := store.Write(ctx, db, masterDocument, newControl()); err != nil {
		t.Fatal(err)
	}
	m := &Master{db: db}
	for origin, warning := range map[string]string{
		"http://127.0.0.1:15174": "http", "https://[::1]": "loopback", "https://panel.example:8443": "",
		"https://10.1.1.1": "private", "https://100.64.1.1": "private", "https://[fd00::1]": "private",
	} {
		preview := httptest.NewRecorder()
		m.invitationPreview(preview, httptest.NewRequestWithContext(ctx, "GET", origin+"/api/v1/cluster/invitations/preview", nil))
		var info struct{ Origin, Warning string }
		if err := json.Unmarshal(preview.Body.Bytes(), &info); err != nil || info.Origin != origin || info.Warning != warning {
			t.Fatalf("preview for %s: %+v, %v", origin, info, err)
		}
		r := httptest.NewRequestWithContext(ctx, "POST", origin+"/api/v1/cluster/invitations", strings.NewReader(`{"name":"edge","linkOnly":true}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		m.inviteHTTP(w, r)
		var reply struct {
			InvitationLink string
			Invitation     string
			ExpiresIn      int
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		c, err := readControl(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		code, ok := strings.CutPrefix(reply.InvitationLink, origin+"/#join=")
		if w.Code != 201 || !ok || reply.Invitation != "" || reply.ExpiresIn != 600 || c.Invites[tokenDigest(code)].Name != "edge" {
			t.Fatalf("invalid link-only response, status %d", w.Code)
		}
	}
}
