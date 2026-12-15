package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
)

// RunACME serves the master with automatic certificate issuance and renewal.
func (m *Master) RunACME(ctx context.Context, address, dir, domain, email, port, dnsToken, webroot, server, challenge string) error {
	host, err := CheckACMEChallenge(domain, challenge, dnsToken != "")
	if err != nil {
		return err
	}

	domain = host
	base := certificates.Config{Mode: certificates.LetsEncrypt, Domain: domain, Email: email, ACMEPort: port, ACMEURL: server, ACMEChallenge: challenge}

	manager := m.prepareCertificates(dir, webroot, base)

	if dnsToken != "" || webroot != "" {
		current := manager.Settings()
		if current["source"] == nil && (current["web"] == nil || dnsToken != "") {
			if err := manager.UpdateSettings(ctx, func(settings data.Object) error {
				if dnsToken != "" {
					settings["source"], settings["challenge"], settings["cf_token"] = certificates.LetsEncrypt, certificates.DNSChallenge, dnsToken
				}

				if webroot != "" {
					settings["web"] = data.Object{keyHost: domain, keyWebroot: webroot}
				}

				return nil
			}); err != nil {
				return err
			}

			if err := m.changeControl(ctx, func(*control) error { return nil }); err != nil && !errors.Is(err, ErrFenced) {
				return err
			}
		}
	}

	return m.serveWithCertificates(ctx, address, manager, nil, true)
}

func (m *Master) prepareCertificates(dir, webroot string, base certificates.Config) *certificates.Manager {
	manager := certificates.New(certificates.Options{
		DataDir: dir, Job: &sync.Mutex{}, Storage: store.Runtime{Dir: dir, DB: m.db}, Config: func() certificates.Config { return base },
		ValidHost: func(host string) bool {
			_, err := ACMEHost(host, false)
			return err == nil && host == base.Domain
		},
		ValidWebPath: func(path string) bool { return webroot != "" && filepath.IsAbs(webroot) && path == webroot },
		HostPath:     func(path string) (string, error) { return path, nil }, WebInfo: func(context.Context, string) data.Object { return nil },
		OwnSource: func() string { return "" }, PublishStatus: func() error { return nil },
		WarnExpiry:     func(expires time.Time) { slog.Warn("master HTTPS certificate expires", slog.Any("at", expires)) },
		RequestRenewal: m.requestTLSRenewal,
	})
	m.certificates, m.webroot, m.renewTLS = manager, webroot, make(chan struct{}, 1)

	return manager
}

func (m *Master) serveWithCertificates(ctx context.Context, address string, manager *certificates.Manager, fallback *tls.Certificate, renewOnStart bool) error {
	config, err := manager.TLSConfig()
	if err != nil {
		return err
	}

	if fallback != nil {
		selectPair := config.GetCertificate
		config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, err := selectPair(hello)
			if errors.Is(err, certificates.ErrCertificateUnavailable) {
				return fallback, nil
			}

			return pair, err
		}
	}

	worker, cancel := context.WithCancel(ctx)

	var workers sync.WaitGroup

	defer func() {
		cancel()
		workers.Wait()
	}()

	workers.Go(func() {
		if !renewOnStart && manager.Settings()["source"] == nil {
			select {
			case <-worker.Done():
				return
			case <-m.renewTLS:
			}
		}

		manager.MaintainRenewal(worker, m.renewTLS, func(err error) {
			slog.WarnContext(ctx, "renew master HTTPS certificate", slog.Any("error", err))
		})
	})
	workers.Go(func() { retention.Maintain(worker, m.expireHistory) })

	return m.runTLS(ctx, address, config)
}

func (m *Master) requestTLSRenewal() {
	if m.renewTLS != nil {
		select {
		case m.renewTLS <- struct{}{}:
		default:
		}
	}
}

// CheckACMEChallenge validates the master bootstrap challenge and identifier.
func CheckACMEChallenge(host, challenge string, dns bool) (string, error) {
	switch challenge {
	case "", certificates.HTTPChallenge:
	case certificates.ALPNChallenge:
		if dns || !certificates.PublicIP(host) {
			return "", errors.New("TLS-ALPN-01 requires a public IP address and no DNS-01 token")
		}
	default:
		return "", errors.New("invalid ACME challenge")
	}

	return ACMEHost(host, dns)
}

// ACMEHost validates the certificate identifier, which never contains a port.
func ACMEHost(raw string, dns bool) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if ip, err := netip.ParseAddr(host); err == nil {
		if dns {
			return "", errors.New("ACME for IP addresses supports HTTP-01 or TLS-ALPN-01")
		}

		if !certificates.PublicIP(host) {
			return "", errors.New("ACME requires a public IP address")
		}

		return ip.String(), nil
	}

	host = strings.TrimSuffix(host, ".")
	if !validDNSName(host) {
		return "", errors.New("ACME requires a public DNS name or IP address without a port")
	}

	return host, nil
}
