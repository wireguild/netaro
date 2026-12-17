package webruntime

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const healthRequestTimeout = 4 * time.Second

// ManagerHealth checks routing readiness over the private manager socket.
func ManagerHealth(ctx context.Context, dir string) error {
	transport := ManagerTransport(dir)
	defer transport.CloseIdleConnections()

	return routingHealth(ctx, transport, "http://netaro"+HealthPath)
}

// ListenerHealth checks routing readiness on the local standalone listener.
func ListenerHealth(ctx context.Context, cfg Config) error {
	target := url.URL{Scheme: schemeHTTP, Host: healthAddress(cfg), Path: HealthPath}

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()

	if cfg.TLSMode != TLSOff {
		target.Scheme = "https"
		// The local listener may use a self-signed certificate or a public
		// name. This request carries no credentials or configuration.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} //nolint:gosec // Local readiness probes must support self-signed certificates.
	}

	return routingHealth(ctx, transport, target.String())
}

// Health checks that the public listener can reach the panel's private API.
func Health(ctx context.Context, cfg Config, dir string) error {
	target := url.URL{Scheme: schemeHTTP, Host: healthAddress(cfg), Path: cfg.Base + "/api/v1/views/system"}

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()

	if cfg.TLSMode != TLSOff {
		target.Scheme = "https"
		cert := webCertificateCache{path: filepath.Join(dir, CertificateName)}

		pairs, err := cert.read()
		if err != nil {
			return err
		}

		if pairs.selectAt(time.Now()) == nil {
			return errNoUsableCertificate
		}
		// The probe dials the local address even when the certificate is
		// self-signed or covers only the public name. Pin the exported leaf.
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, //nolint:gosec // VerifyConnection pins the published leaf certificate.
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) != 0 {
					leaf := state.PeerCertificates[0].Raw
					if pairs.containsLeaf(leaf) {
						return nil
					}

					if latest, err := cert.read(); err == nil && latest.containsLeaf(leaf) {
						return nil
					}
				}

				return errors.New("check Netaro web health: unexpected TLS certificate")
			},
		}
	}

	client := &http.Client{
		Transport: transport, Timeout: healthRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}

	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("WWW-Authenticate") != httpserver.SessionChallenge {
		return fmt.Errorf("check Netaro web health: unexpected API response %s", res.Status)
	}

	return nil
}

// ManagerTransport creates an HTTP transport for the local manager socket.
func ManagerTransport(dir string) *http.Transport {
	dialer := &net.Dialer{Timeout: 4 * time.Second}

	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", filepath.Join(dir, SocketName))
		},
		DisableCompression: true, IdleConnTimeout: 15 * time.Second,
	}
}

func routingHealth(ctx context.Context, transport http.RoundTripper, target string) error {
	client := &http.Client{
		Transport: transport, Timeout: healthRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}

	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("check Netaro routing readiness: %s", res.Status)
	}

	return nil
}

func healthAddress(cfg Config) string {
	host := cfg.Host
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}

	return net.JoinHostPort(host, cfg.Port)
}

func (pairs Certificates) containsLeaf(raw []byte) bool {
	now := time.Now()
	for _, pair := range []*tls.Certificate{pairs.Primary, pairs.Fallback} {
		if certificateUsableAt(pair, now) && bytes.Equal(raw, pair.Leaf.Raw) {
			return true
		}
	}

	return false
}
