package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

const serverSubject = "@server"

type credential struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func (c credential) crt() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw}))
}

func (c credential) private() string {
	raw, _ := x509.MarshalPKCS8PrivateKey(c.key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func parseCredential(raw []byte, key ed25519.PrivateKey) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(raw)

	public, ok := key.Public().(ed25519.PublicKey)
	if err != nil || !ok || !public.Equal(cert.PublicKey) {
		return nil, domain.ErrInvalid
	}

	return cert, nil
}

func (n *Agent) issue(server domain.LinkSpec, subject storageKey, generation int) (credential, error) {
	var c credential

	raw, found, e := n.Certificate(server.ID, subject, generation)
	if e != nil {
		return c, e
	}

	create := !found

	seed, e := newGateway(hostRuntime{n: n}).key(certificateKey(server.ID, subject, generation), 1, create)
	if e != nil {
		return c, e
	}

	c.key = ed25519.NewKeyFromSeed(seed.Bytes())
	if !create {
		c.cert, e = parseCredential(raw, c.key)
		if e != nil || time.Now().Before(c.cert.NotBefore) || time.Now().After(c.cert.NotAfter) {
			return credential{}, domain.ErrInvalid
		}

		if subject != namedKey(serverSubject) || c.cert.Subject.CommonName == server.Endpoint {
			return c, nil
		}
	}

	now := time.Now().UTC()

	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return c, e
	}

	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: subject.String()}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	authority := credential{tmpl, c.key}

	switch subject.Name {
	case "@ca":
		tmpl.IsCA = true
		tmpl.Subject.CommonName = "Netaro " + server.ID.String()
		tmpl.NotAfter = now.AddDate(5, 0, 0)
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	default:
		authority, e = n.issue(server, namedKey("@ca"), 1)
		if e != nil {
			return c, e
		}

		if subject == namedKey(serverSubject) {
			tmpl.Subject.CommonName = server.Endpoint
			tmpl.IPAddresses = []net.IP{net.ParseIP(server.Endpoint)}
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			tmpl.Subject.CommonName = fmt.Sprintf("%s.g%d", subject, generation)
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
	}

	raw, e = x509.CreateCertificate(rand.Reader, tmpl, authority.cert, c.key.Public(), authority.key)
	if e != nil {
		return c, e
	}

	e = n.SaveCertificate(server.ID, subject, generation, raw, create)
	if e != nil {
		return c, e
	}

	c.cert, e = x509.ParseCertificate(raw)

	return c, e
}

func (w *vpnEngine) removeClient(p domain.PeerSpec, family string, suspended bool) error {
	// Both paths remove admission and terminate sessions. Only permanent
	// retirement invalidates the certificate stored for this generation.
	delete(w.configs, p.Instance)

	if !suspended {
		if err := w.n.revokeCert(p); err != nil {
			return err
		}
	}

	if family == domain.FamilyIKE {
		return w.ikeRemove(p)
	}

	return w.ovpnRemove(p)
}

func (n *Agent) revokeCert(p domain.PeerSpec) error {
	return n.RevokeCertificate(p.Instance, entityKey(p.ID), p.KeyGeneration, time.Now().Unix())
}

func (n *Agent) crl(server domain.LinkSpec) (string, error) {
	ca, e := n.issue(server, namedKey("@ca"), 1)
	if e != nil {
		return "", e
	}

	now := time.Now().UTC()
	list := &x509.RevocationList{Number: big.NewInt(now.UnixNano()), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.AddDate(0, 0, 7)}

	e = n.RevokedCertificates(server.ID, func(raw []byte, stamp int64) error {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}

		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: time.Unix(stamp, 0).UTC()})

		return nil
	})
	if e != nil {
		return "", e
	}

	der, e := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
	if e != nil {
		return "", e
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})), nil
}
