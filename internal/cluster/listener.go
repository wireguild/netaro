package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster/proxyproto"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// Run starts the master’s HTTP service.
func (m *Master) Run(ctx context.Context, address, dir, cert, key, acmePort, acmeServer string) error {
	pair, host, err := loadMasterCertificate(cert, key)
	if err != nil {
		return err
	}

	manager := m.prepareCertificates(dir, "", certificates.Config{Mode: certificates.LetsEncrypt, Domain: host, ACMEPort: acmePort, ACMEURL: acmeServer})

	m.fallbackCertificate = pair.Leaf

	return m.serveWithCertificates(ctx, address, manager, &pair, false)
}

// CheckMasterCertificate validates a supplied HTTPS pair without opening cluster state.
func CheckMasterCertificate(cert, key string) error {
	_, _, err := loadMasterCertificate(cert, key)
	return err
}

func loadMasterCertificate(cert, key string) (tls.Certificate, string, error) {
	if cert == "" || key == "" {
		return tls.Certificate{}, "", errors.New("master requires an HTTPS certificate and key")
	}

	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}

	host := ""

	if pair.Leaf != nil {
		if len(pair.Leaf.DNSNames) > 0 {
			host = pair.Leaf.DNSNames[0]
		} else if len(pair.Leaf.IPAddresses) > 0 {
			host = pair.Leaf.IPAddresses[0].String()
		}
	}

	if host == "" {
		return tls.Certificate{}, "", errors.New("the master certificate must have a DNS name or IP address")
	}

	return pair, host, nil
}

func (m *Master) runTLS(ctx context.Context, address string, config *tls.Config) error {
	if err := m.StartProtectionQueue(ctx); err != nil {
		return err
	}

	server := httpserver.NewServer(m.Handler())
	server.Addr = address
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	config.MinVersion, config.ClientAuth = tls.VersionTLS13, tls.RequestClientCert
	config.CurvePreferences = masterKeyExchanges()
	server.TLSConfig = config

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer cleanup.Close(listener)

	listener = proxyproto.Wrap(listener, m.trustedProxies)
	listener = certificates.RouteALPN(ctx, listener, config, "tcp4", m.certificates.ALPNAddress)

	result := make(chan error, 1)
	go func() { result <- server.ServeTLS(listener, "", "") }()

	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		return server.Shutdown(shutdown)
	}
}
