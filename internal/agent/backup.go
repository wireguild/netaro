package agent

import (
	"crypto/ed25519"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Agent) RecoveryDiagnostics(info *strings.Builder, s domain.Snapshot) error {
	text, err := n.Diagnostics()
	if err != nil {
		return err
	}

	info.WriteString(text)

	for _, v := range s.Items {
		if v.IsInstance() || v.IsExit() {
			if _, err := n.life(v.ID); err != nil {
				return fmt.Errorf("invalid lifecycle %s: %w", v.ID, err)
			}
		}
	}

	now := time.Now()

	return n.ActiveCertificates(func(issuer uuid.UUID, subject storageKey, der []byte) error {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}

		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			fmt.Fprintln(info, issuer, subject, "certificate outside validity period")
		}

		return nil
	})
}

func (n *Agent) VerifySecrets() error {
	keys, e := n.KeyGenerations()
	if e != nil {
		return e
	}

	w := newGateway(hostRuntime{n: n})

	for id, g := range keys {
		if suffix, ok := strings.CutPrefix(id.Scope, "exit-profile:"); ok {
			kind := strings.TrimSuffix(suffix, ":alternate")
			if _, e = n.exitProfile(kind, id, g); e != nil {
				return e
			}

			continue
		}

		if _, e = w.key(id, g, false); e != nil {
			return e
		}
	}

	s, applied, e := n.Target()
	if e != nil {
		return e
	}

	idx := s.ByID()

	for _, v := range s.Items {
		if v.Disabled || v.Idle(idx) {
			continue
		}

		// A pending trial must retain the previous credentials even while
		// delivery of the new credentials is incomplete.
		if v.PreviousExit != nil {
			if err := n.verifyResource(v.RestoreExit(), idx, keys); err != nil {
				return fmt.Errorf("%s: %w", v.ID, err)
			}
		}

		if applied != s.Revision {
			ready, err := n.GenerationReady(v.ID, v.Generation)
			if err != nil {
				return err
			}

			if !ready {
				continue
			}
		}

		if err := n.verifyResource(v, idx, keys); err != nil {
			return fmt.Errorf("%s: %w", v.ID, err)
		}
	}

	return nil
}

func (n *Agent) verifyCertificate(server domain.Resource, subject storageKey, g int) error {
	w := newGateway(hostRuntime{n: n})

	der, found, err := n.Certificate(server.ID, subject, g)
	if err != nil {
		return err
	}

	if !found {
		return domain.ErrInvalid
	}

	seed, err := w.key(certificateKey(server.ID, subject, g), 1, false)
	if err != nil {
		return err
	}

	_, err = parseCredential(der, ed25519.NewKeyFromSeed(seed.Bytes()))

	return err
}

func (n *Agent) verifyResource(v domain.Resource, idx map[uuid.UUID]domain.Resource, keys map[storageKey]int) error {
	var e error

	switch {
	case v.Kind == domain.KindPolicy || v.Kind == domain.ExitSOCKS && !v.HasProfile():
		return nil
	case v.HasProfile():
		if keys[profileID(v.Kind, v.ID, v.ProfileSlot)] != v.ProfileVersion() {
			return domain.ErrInvalid
		}
	case v.Kind == domain.ExitWARP:
		if keys[scopedKey(v.ID, "warp")] != 1 {
			return domain.ErrInvalid
		}
	case v.IsIKE() || v.IsOpenVPN():
		for _, subject := range []string{"@ca", serverSubject} {
			if e = n.verifyCertificate(v, namedKey(subject), 1); e != nil {
				return e
			}
		}
	case v.Kind == domain.KindProfile:
		server := idx[v.Instance]
		if server.Disabled {
			return nil
		}

		if server.IsIKE() || server.IsOpenVPN() {
			if e = n.verifyCertificate(server, entityKey(v.ID), v.KeyGeneration); e != nil {
				return e
			}
		} else if keys[entityKey(v.ID)] != v.KeyGeneration {
			return domain.ErrInvalid
		}
	default:
		if keys[entityKey(v.ID)] != 1 || (v.Kind == domain.KindAWG31 || v.Kind == domain.ExitAWG) && keys[scopedKey(v.ID, "header")] != max(1, v.HeaderVersion) {
			return domain.ErrInvalid
		}
	}

	return nil
}
