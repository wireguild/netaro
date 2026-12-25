package master

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"golang.org/x/crypto/acme"
)

func TestPanelHTTPS(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	for _, name := range []string{"localhost", "netaro.internal", "1.2.3.4", "*.example.org", "https://panel.org", "a..b", "bad.domain:443"} {
		if _, _, err := n.PanelHTTPS(ctx, name); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	const host = "panel.example.org"
	if name, status, err := n.PanelHTTPS(ctx, host); err != nil || name != host || status != "pending" {
		t.Fatalf("selection: %s %s %v", name, status, err)
	}
	n.panelBase = "/0123456789"
	n.configureDirectHTTPS("8.8.8.8:443")
	if n.web.directACME.address.IsValid() {
		t.Fatal("domain mode also scheduled an IP order")
	}
	n.setChallenge(&tls.Certificate{})
	for _, name := range []string{host, clusterHost, "other.example.org"} {
		cfg, err := n.acmeChallengeConfig(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{acme.ALPNProto}})
		if err != nil || (cfg != nil) != (name == host) {
			t.Fatalf("wrong challenge routing for %s", name)
		}
	}
	n.setChallenge(nil)
	chain, key, leaf := browserPair(t, host)
	if _, err := n.BeginRenewal(ctx, 17, nodestore.RenewalRecord(n.automation(ctx))); err != nil {
		t.Fatal(err)
	}
	req := (&http.Request{PostForm: url.Values{"action": {installAction}, "host": {host}, "chain": {chain}, "key": {key}}}).WithContext(ctx)
	if err := n.storeWeb(req, 17); err != nil {
		t.Fatal(err)
	}
	if name, status, err := n.PanelHTTPS(ctx, ""); err != nil || name != host || status != "valid" {
		t.Fatalf("issued: %s %s %v", name, status, err)
	}
	pair, err := n.webCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil || !pair.Leaf.Equal(leaf) {
		t.Fatal("wrong panel certificate")
	}
	if name, _, err := n.PanelHTTPS(ctx, "ip"); err != nil || name != "ip" {
		t.Fatalf("IP selection: %s %v", name, err)
	}
	if name, status, err := n.PanelHTTPS(ctx, host); err != nil || name != host || status != "valid" {
		t.Fatalf("failed to reuse stored certificate: %s %s %v", name, status, err)
	}
	if a := n.automation(ctx); a.Next <= 0 {
		t.Fatal("reused certificate queued for immediate issuance")
	}
	if _, _, err := n.PanelHTTPS(ctx, "ip"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO web_auto VALUES(1,'other.example.org','cloudflare','valid',1)"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.PanelHTTPS(ctx, host); err == nil {
		t.Fatal("overwrote Cloudflare renewal")
	}
}

func TestSkipPanelDNSOnce(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	const host = "panel.example.org"
	if _, _, err := n.PanelHTTPSWithoutDNSOnce(ctx, host); err != nil {
		t.Fatal(err)
	}
	a, err := n.Renewal(ctx)
	if err != nil || a.Status != nodestore.PendingSkipDNS {
		t.Fatalf("order %+v: %v", a, err)
	}
	if _, status, err := n.PanelHTTPS(ctx, ""); err != nil || status != "pending" {
		t.Fatalf("reported %q: %v", status, err)
	}
	if _, err := n.BeginRenewal(ctx, 17, a); err != nil {
		t.Fatal(err)
	}
	if _, err := n.FailRenewal(ctx, 17); err != nil {
		t.Fatal(err)
	}
	if retry := n.automation(ctx); retry.Status != "failed" {
		t.Fatalf("skip persisted: %+v", retry)
	}
	if _, _, err := n.PanelHTTPS(ctx, host); err != nil {
		t.Fatal(err)
	}
	res, err := n.BeginRenewal(ctx, 18, a)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := res.RowsAffected(); err != nil || count != 0 {
		t.Fatal("stale skip applied to a new order")
	}
}
