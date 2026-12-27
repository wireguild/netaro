package nodestore

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"

	"github.com/wireguild/netaro/internal/domain"
)

const certificatePEMType = "CERTIFICATE"

// PublicCertificateChain keeps only validated certificate DER, in TLS order.
// Re-encoding also discards PEM headers and unrelated data in the input.
func PublicCertificateChain(certs [][]byte) ([]byte, error) {
	if len(certs) == 0 {
		return nil, domain.ErrInvalid
	}

	var chain []byte

	for _, der := range certs {
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, err
		}

		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: der})...)
	}

	return chain, nil
}

// Older masters stored the original bundle alongside the sealed key.
// Keep the same certificate selection as tls.X509KeyPair. Do not rewrite
// an unparseable chain or overwrite a concurrent certificate renewal.
func (n *Store) cleanWebChain(ctx context.Context) error {
	var raw []byte

	err := n.DB.QueryRowContext(ctx, "SELECT chain FROM web_identity WHERE id=1 AND instr(chain,CAST('PRIVATE KEY' AS BLOB))>0").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	defer clear(raw)

	var certs [][]byte

	for rest := raw; len(rest) > 0; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}

		if block.Type == certificatePEMType {
			certs = append(certs, block.Bytes)
		} else {
			clear(block.Bytes)
		}

		rest = next
	}

	clean, err := PublicCertificateChain(certs)
	if err != nil {
		return nil
	}

	_, err = n.DB.ExecContext(ctx, "UPDATE web_identity SET chain=? WHERE id=1 AND chain=?", clean, raw)

	return err
}
