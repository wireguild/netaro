package panel

import (
	"context"
	"crypto/tls"
	"maps"
	"net/http"
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
)

func (p *Panel) configureTLS(ctx context.Context, body data.Object) (any, error) {
	source := data.Or(data.String(body[keySource]), certificates.LetsEncrypt)
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(data.String(body[keyDomain]))), ".")

	challenge := data.Or(data.String(body["challenge"]), schemeHTTP)
	if source == certificates.Cloudflare {
		source, challenge = certificates.LetsEncrypt, certificates.DNSChallenge
	}

	body[keyDomain], body[keySource], body["challenge"] = host, source, challenge
	if !validHost(host) || !certificates.ValidSource(source) {
		return invalidResult("err.bad_value", keyDomain)
	}

	if !certificates.ValidChallenge(challenge) || (challenge == certificates.ALPNChallenge && !certificates.PublicIP(p.tls.HostForDomain(host))) {
		return invalidResult("err.bad_value", "challenge")
	}

	if _, err := netip.ParseAddr(host); host != "" && err != nil && body["force"] != true {
		if confirm := p.certificateDNSConfirmation(ctx, host); confirm != nil {
			return data.Object{"ok": false, keyConfirm: confirm}, nil
		}
	}

	reuseToken := false

	if source != certificates.Custom && challenge == certificates.DNSChallenge {
		if _, err := netip.ParseAddr(host); host == "" || err == nil {
			return invalidResult("tls.cf_need_domain", "tls_domain")
		}

		token := strings.TrimSpace(data.String(body["cf_token"]))
		if token == "" {
			reuseToken = true
			token = data.String(p.tls.Settings()["cf_token"])
		}

		if token == "" {
			return invalidResult("tls.cf_token_empty", "cf_token")
		}

		if !validCloudflareToken(token) {
			return invalidResult("tls.cf_token_bad", "cf_token")
		}

		if !p.cfg.Discovery.Demo {
			if err := p.checkCloudflareToken(ctx, host, token); err != nil {
				return nil, err
			}
		}

		body["cf_token"] = token
	} else {
		delete(body, "cf_token")
	}

	delete(body, "force")

	err := p.tls.UpdateCertificateSettings(ctx, func(current data.Object) (*tls.Certificate, error) {
		return p.applyTLSSettings(current, body, host, source, reuseToken)
	})
	if err != nil {
		return nil, err
	}

	_ = p.publishStatus()

	var web any

	if source != certificates.Custom && challenge == certificates.HTTPChallenge {
		view := p.webInfo(ctx, p.tls.Host())
		if view[keyKind] != keyNone && body["web"] == nil {
			web = view
		}
	}

	if source != certificates.Custom {
		p.renewBackground(ctx)
	}

	return data.Object{"ok": true, keyTLS: p.tls.Status(), "web": web, keyURL: p.address(p.store.Snapshot())}, nil
}

func (p *Panel) configureTLSWeb(ctx context.Context, mode string) (any, error) {
	if err := p.changeWeb(ctx, mode, ""); err != nil {
		return nil, err
	}

	p.renewBackground(ctx)

	return data.Object{"ok": true, keyTLS: p.tls.Status()}, nil
}

func (p *Panel) applyTLSSettings(current, body data.Object, host, source string, reuseToken bool) (*tls.Certificate, error) {
	var pair *tls.Certificate

	effectiveHost := p.tls.HostForDomain(host)

	if reuseToken && data.String(current["cf_token"]) != data.String(body["cf_token"]) {
		return nil, apiError{status: http.StatusConflict, label: "tls.settings_changed", field: "cf_token"}
	}

	if source == certificates.Custom {
		cert, key := strings.TrimSpace(data.String(body["cert"])), strings.TrimSpace(data.String(body[keyKey]))
		if cert == "" && key == "" && current[keySource] == certificates.Custom {
			cert, key = data.String(current["cert"]), data.String(current[keyKey])
		}

		var err error

		pair, err = p.tls.CustomPair(cert, key, effectiveHost)
		if err != nil {
			return nil, invalid("err.bad_value", "cert")
		}

		body["cert"], body[keyKey] = cert, key
	}

	if web := data.Map(current["web"]); web[keyHost] == effectiveHost {
		body["web"] = web
	} else {
		delete(body, "web")
	}

	clear(current)
	maps.Copy(current, body)

	return pair, nil
}
