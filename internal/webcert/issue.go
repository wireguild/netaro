// Package webcert handles ACME orders for the browser listener.
package webcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/privatefile"
)

const (
	DNS  = "dns-01"
	HTTP = "http-01"
	ALPN = "tls-alpn-01"
)

type Config struct {
	Challenge     func(context.Context, string, string, string) error
	Host          string
	Directory     string
	Helper        string
	State         string
	Method        string
	Client        *http.Client
	ChallengeCert func(*tls.Certificate)
}

func (c Config) account() (*ecdsa.PrivateKey, error) {
	root, err := os.OpenRoot(c.State)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	const path = "acme-account.der"

	raw, err := privatefile.Read(root, path, 4<<10)
	if errors.Is(err, os.ErrNotExist) {
		key, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if e != nil {
			return nil, e
		}

		raw, e = x509.MarshalECPrivateKey(key)
		if e != nil {
			return nil, e
		}
		defer clear(raw)

		if e = publishAccount(root, path, raw); e != nil {
			return nil, e
		}

		return key, nil
	}

	if err != nil {
		return nil, err
	}

	defer clear(raw)

	key, err := x509.ParseECPrivateKey(raw)
	if err != nil || key.Curve != elliptic.P384() {
		return nil, errors.New("invalid ACME account key")
	}

	return key, nil
}

// Publish only a complete key. A concurrent creator must never be replaced.
func publishAccount(root *os.Root, path string, raw []byte) (err error) {
	temp := path + "." + rand.Text()

	file, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Remove(temp)) }()

	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}

	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}

	return root.Link(temp, path)
}

func (c Config) deploy(ctx context.Context, op, token, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	if c.Challenge != nil {
		return c.Challenge(ctx, op, token, value)
	}

	if !filepath.IsAbs(c.Helper) {
		return errors.New("invalid helper")
	}

	cmd := exec.CommandContext(ctx, c.Helper, op, c.Method, c.Host, token, value) // #nosec G204 G702 -- executable is fixed by the system administrator.

	return cmd.Run()
}

func (c Config) authorize(ctx context.Context, client *acme.Client, uri string) (err error) {
	auth, err := client.GetAuthorization(ctx, uri)
	if err != nil {
		return err
	}

	identifier := "dns"
	if net.ParseIP(c.Host) != nil {
		identifier = "ip"
	}

	if auth.Identifier.Type != identifier || auth.Identifier.Value != c.Host || auth.Wildcard {
		return errors.New("unexpected authorization")
	}

	if auth.Status == acme.StatusValid {
		return nil
	}

	for _, ch := range auth.Challenges {
		if ch.Type != c.Method {
			continue
		}

		// All challenge types use the unpadded base64url alphabet.
		if ch.Token == "" || !ascii.All(ch.Token, func(b byte) bool { return ascii.Word(b) || b == '-' }) {
			return errors.New("invalid challenge token")
		}

		if ch.Type == ALPN {
			cert, err := client.TLSALPN01ChallengeCert(ch.Token, c.Host)
			if err != nil {
				return err
			}

			c.ChallengeCert(&cert)
			defer c.ChallengeCert(nil)

			return acceptChallenge(ctx, client, ch, uri)
		}

		var value string

		switch ch.Type {
		case HTTP:
			value, err = client.HTTP01ChallengeResponse(ch.Token)
		case DNS:
			value, err = client.DNS01ChallengeRecord(ch.Token)
		default:
			return errors.New("invalid authorization method")
		}

		if err != nil {
			return err
		}

		defer func() {
			if cleanupErr := c.deploy(context.WithoutCancel(ctx), "cleanup", ch.Token, value); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("clean up ACME challenge: %w", cleanupErr))
			}
		}()

		if err = c.deploy(ctx, "present", ch.Token, value); err != nil {
			return err
		}

		return acceptChallenge(ctx, client, ch, uri)
	}

	return errors.New("challenge not available")
}

func acceptChallenge(ctx context.Context, client *acme.Client, challenge *acme.Challenge, uri string) error {
	if _, err := client.Accept(ctx, challenge); err != nil {
		return err
	}

	_, err := client.WaitAuthorization(ctx, uri)

	return err
}

func (c Config) Issue(ctx context.Context) (chain, secret []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	switch c.Method {
	case ALPN:
		if c.ChallengeCert == nil {
			return nil, nil, errors.New("missing ALPN challenge callback")
		}
	case HTTP, DNS:
		if c.Challenge == nil && !filepath.IsAbs(c.Helper) {
			return nil, nil, errors.New("invalid helper")
		}
	default:
		return nil, nil, errors.New("invalid authorization method")
	}

	account, err := c.account()
	if err != nil {
		return nil, nil, err
	}

	client := &acme.Client{Key: account, DirectoryURL: c.Directory, HTTPClient: c.Client}
	if _, err = client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, err
	}

	ids := acme.DomainIDs(c.Host)
	csrTemplate := x509.CertificateRequest{DNSNames: []string{c.Host}, SignatureAlgorithm: x509.ECDSAWithSHA384}

	var options []acme.OrderOption

	if ip := net.ParseIP(c.Host); ip != nil {
		ids = acme.IPIDs(c.Host)

		options = append(options, acme.WithOrderIssuanceProfile("shortlived"))
		csrTemplate.DNSNames = nil
		csrTemplate.IPAddresses = []net.IP{ip}
	}

	order, err := client.AuthorizeOrder(ctx, ids, options...)
	if err != nil {
		return nil, nil, err
	}

	for _, uri := range order.AuthzURLs {
		if err = c.authorize(ctx, client, uri); err != nil {
			return nil, nil, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &csrTemplate, key)
	if err != nil {
		return nil, nil, err
	}

	certs, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, err
	}

	for _, cert := range certs {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(der)

	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
