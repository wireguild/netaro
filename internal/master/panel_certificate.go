package master

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"
)

type panelCertificate struct {
	chain, key []byte
	expires    time.Time
}

// CheckPanelCertificate validates a leaf-first chain followed by one unencrypted key.
func CheckPanelCertificate(host string, r io.Reader) error {
	cert, err := readPanelCertificate(host, r, nil)
	if cert != nil {
		clear(cert.key)
	}

	return err
}

func readPanelCertificate(host string, r io.Reader, roots *x509.CertPool) (*panelCertificate, error) {
	const limit = 128 << 10

	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	defer clear(raw)

	if err != nil || len(raw) > limit {
		return nil, errors.New("cannot read panel PEM bundle (maximum 128 KiB)")
	}
	// Never persist the combined input: the chain is stored in a public column.
	var chain, key []byte

	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if block == nil || len(block.Headers) != 0 || key != nil {
			clear(key)
			return nil, errors.New("expected a certificate chain followed by one private key")
		}

		switch block.Type {
		case "CERTIFICATE":
			chain = append(chain, pem.EncodeToMemory(block)...)
		case "PRIVATE KEY", "EC PRIVATE KEY":
			key = pem.EncodeToMemory(block)
			clear(block.Bytes)
		default:
			return nil, errors.New("unsupported PEM format")
		}

		rest = bytes.TrimSpace(tail)
	}

	identity, err := parseWebIdentity(host, chain, key)
	if err != nil {
		clear(key)
		return nil, errors.New("expected a current ECDSA P-384/SHA-384 certificate for this domain and its matching key")
	}

	if err := verifyPanelChain(host, identity.cert, roots); err != nil {
		clear(key)
		return nil, err
	}

	return &panelCertificate{chain: chain, key: key, expires: identity.cert.Leaf.NotAfter}, nil
}

func verifyPanelChain(host string, pair *tls.Certificate, roots *x509.CertPool) error {
	intermediates := x509.NewCertPool()

	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}

		intermediates.AddCert(cert)
	}

	_, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates})

	return err
}
