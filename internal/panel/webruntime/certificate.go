package webruntime

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
)

const fallbackPEMType = "NETARO FALLBACK KEYPAIR"

var errNoUsableCertificate = errors.New("no usable TLS certificate is available")

// Certificates is one atomic publication of the primary and authorized fallback.
type Certificates struct {
	Primary, Fallback *tls.Certificate
}

type webCertificateCache struct {
	path  string
	mu    sync.Mutex
	info  os.FileInfo
	pairs Certificates
}

// ConfigureTLS binds session tickets to the certificate chain selected for
// each handshake. Certificates and tickets change together for new connections.
func ConfigureTLS(server *http.Server, selectCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	var (
		mu     sync.Mutex
		active *tls.Config
	)

	server.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()

			pair, err := selectCertificate(hello)
			if err != nil {
				return nil, err
			}

			if active != nil && slices.EqualFunc(active.Certificates[0].Certificate, pair.Certificate, bytes.Equal) {
				return active, nil
			}
			// ServeTLS sets up the HTTP/2 handler before accepting connections.
			protocols := []string{"http/1.1"}
			if _, ok := server.TLSNextProto["h2"]; ok {
				protocols = []string{"h2", "http/1.1"}
			}

			tickets := &tls.Config{}
			active = &tls.Config{
				MinVersion:    tls.VersionTLS12,
				NextProtos:    protocols,
				Certificates:  []tls.Certificate{*pair},
				WrapSession:   tickets.EncryptTicket,
				UnwrapSession: tickets.DecryptTicket,
			}

			return active, nil
		},
	}
}

// PublishCertificates makes the TLS keypairs visible to the public listener.
func PublishCertificates(dir string, pairs Certificates) error {
	path := filepath.Join(dir, CertificateName)
	if pairs == (Certificates{}) {
		if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}

		return nil
	}

	bundle, err := pairs.bundle()
	if err != nil {
		return err
	}

	return atomicfile.Write(path, bundle, 0o640)
}

func (pairs Certificates) bundle() ([]byte, error) {
	var raw []byte

	if pairs.Primary != nil {
		var err error

		raw, err = certificateBundle(pairs.Primary)
		if err != nil {
			return nil, err
		}
	}

	if pairs.Fallback != nil && pairs.Fallback != pairs.Primary {
		fallback, err := certificateBundle(pairs.Fallback)
		if err != nil {
			return nil, err
		}

		raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: fallbackPEMType, Bytes: fallback})...)
	}

	return raw, nil
}

func (pairs Certificates) selectAt(now time.Time) *tls.Certificate {
	for _, pair := range []*tls.Certificate{pairs.Primary, pairs.Fallback} {
		if certificateUsableAt(pair, now) {
			return pair
		}
	}

	return nil
}

func certificateUsableAt(pair *tls.Certificate, now time.Time) bool {
	return pair != nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) && now.Before(pair.Leaf.NotAfter)
}

func certificateBundle(pair *tls.Certificate) ([]byte, error) {
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, err
	}

	bundle := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	for _, cert := range pair.Certificate {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}

	return bundle, nil
}

func (c *webCertificateCache) load(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	pairs, err := c.read()
	if err != nil {
		return nil, err
	}

	pair := pairs.selectAt(time.Now())
	if pair == nil {
		return nil, errNoUsableCertificate
	}

	return pair, nil
}

func (c *webCertificateCache) read() (Certificates, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	err := c.refresh()
	if errors.Is(err, os.ErrNotExist) {
		c.info, c.pairs = nil, Certificates{}
		return Certificates{}, err
	}

	if err != nil && c.info != nil {
		return c.pairs, nil
	}

	return c.pairs, err
}

func (c *webCertificateCache) refresh() error {
	file, err := os.Open(c.path)
	if err != nil {
		return err
	}
	defer cleanup.Close(file)

	info, err := file.Stat()
	if err != nil {
		return err
	}

	if c.info != nil && os.SameFile(info, c.info) && info.ModTime().Equal(c.info.ModTime()) && info.Size() == c.info.Size() {
		return nil
	}
	// Keep the certificate and key on the same inode when the publisher
	// replaces the file during a handshake.
	bundle, err := io.ReadAll(file)
	if err != nil {
		return err
	}

	pairs, err := parseCertificates(bundle)
	if err != nil {
		return err
	}

	c.info, c.pairs = info, pairs

	return nil
}

func parseCertificates(raw []byte) (Certificates, error) {
	var pairs Certificates

	primary := false

	for remaining := raw; len(remaining) != 0; {
		block, next := pem.Decode(remaining)
		if block == nil {
			break
		}

		remaining = next

		if block.Type != fallbackPEMType {
			primary = true
			continue
		}

		if pairs.Fallback != nil {
			return Certificates{}, errors.New("duplicate fallback TLS keypair")
		}

		pair, err := parseKeyPair(block.Bytes)
		if err != nil {
			return Certificates{}, err
		}

		pairs.Fallback = pair
	}

	if primary || len(raw) != 0 && pairs.Fallback == nil {
		pair, err := parseKeyPair(raw)
		if err != nil {
			return Certificates{}, err
		}

		pairs.Primary = pair
	}

	return pairs, nil
}

func parseKeyPair(raw []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, err
	}

	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
	}

	return &pair, nil
}
