package webcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalOrder(t *testing.T) {
	for _, method := range []string{HTTP, DNS, ALPN} {
		t.Run(method, func(t *testing.T) { testOrder(t, method, "dns", false, "proof") })
	}
}

func TestOrderCleanupFailure(t *testing.T) { testOrder(t, DNS, "dns", true, "proof") }

func TestIPOrder(t *testing.T) { testOrder(t, ALPN, "ip", false, "proof") }

func testOrder(t *testing.T, method, identifier string, failCleanup bool, token string) {
	host, profile := "panel.example.org", ""
	if identifier == "ip" {
		host, profile = "192.0.2.12", "shortlived"
	}

	dir := t.TempDir()
	helper := filepath.Join(dir, "challenge")
	t.Setenv("CHALLENGE_FILE", filepath.Join(dir, "proof"))
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nset -eu\nif [ \"$1\" = present ]; then echo \"$5\" > \"$CHALLENGE_FILE\"; else rm -f \"$CHALLENGE_FILE\"; fi\n"), 0700); err != nil {
		t.Fatal(err)
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var ready atomic.Bool
	var cert atomic.Value
	var challenge atomic.Pointer[tls.Certificate]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/dir":
			fmt.Fprintf(w, `{"newNonce":"%s/nonce","newAccount":"%s/account","newOrder":"%s/new","meta":{"profiles":{"shortlived":"info"}}}`, base, base, base)
		case "/nonce":
			w.WriteHeader(200)
		case "/account":
			w.Header().Set("Location", base+"/account/1")
			w.WriteHeader(201)
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/new":
			if method == ALPN {
				var envelope struct{ Payload string }
				var order struct {
					Profile     string
					Identifiers []struct {
						Type  string
						Value string
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&envelope)
				raw, _ := base64.RawURLEncoding.DecodeString(envelope.Payload)
				_ = json.Unmarshal(raw, &order)
				if order.Profile != profile || len(order.Identifiers) != 1 || order.Identifiers[0].Type != identifier || order.Identifiers[0].Value != host {
					t.Error("unexpected order profile or identifier")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}

			w.Header().Set("Location", base+"/order")
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"status":"pending","authorizations":["%s/auth"]}`, base)
		case "/auth":
			status := "pending"
			if ready.Load() {
				status = "valid"
			}
			fmt.Fprintf(w, `{"identifier":{"type":"%s","value":"%s"},"status":"%s","challenges":[{"type":"%s","token":"%s","url":"%s/accept"}]}`, identifier, host, status, method, token, base)
		case "/accept":
			b, e := os.ReadFile(os.Getenv("CHALLENGE_FILE"))
			if method == ALPN {
				pair := challenge.Load()
				if pair == nil {
					t.Error("ALPN challenge certificate missing")
					w.WriteHeader(http.StatusBadRequest)
					return
				}

				leaf, err := x509.ParseCertificate(pair.Certificate[0])
				if err != nil || leaf.VerifyHostname(host) != nil {
					t.Error("challenge certificate does not cover the host")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			} else if e != nil || len(b) < 40 {
				t.Error("challenge missing")
				w.WriteHeader(400)
				return
			}
			ready.Store(true)
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/order":
			fmt.Fprintf(w, `{"status":"ready","finalize":"%s/final"}`, base)
		case "/final":
			if !ready.Load() {
				t.Error("order finalized before challenge acceptance")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var envelope struct{ Payload string }
			var payload struct{ CSR string }
			_ = json.NewDecoder(r.Body).Decode(&envelope)
			body, _ := base64.RawURLEncoding.DecodeString(envelope.Payload)
			_ = json.Unmarshal(body, &payload)
			b, _ := base64.RawURLEncoding.DecodeString(payload.CSR)
			req, e := x509.ParseCertificateRequest(b)
			if e != nil || req.CheckSignature() != nil ||
				identifier == "ip" && (len(req.IPAddresses) != 1 || req.IPAddresses[0].String() != host || len(req.DNSNames) != 0) ||
				identifier != "ip" && (len(req.DNSNames) != 1 || req.DNSNames[0] != host) {
				t.Error("bad request")
				w.WriteHeader(400)
				return
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: req.DNSNames, IPAddresses: req.IPAddresses, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
			der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, req.PublicKey, issuer)
			if e != nil {
				t.Error(e)
				w.WriteHeader(400)
				return
			}
			cert.Store(der)
			fmt.Fprintf(w, `{"status":"valid","certificate":"%s/chain"}`, base)
		case "/chain":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			der, ok := cert.Load().([]byte)
			if !ok {
				t.Error("missing certificate")
				return
			}
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c := Config{Directory: server.URL + "/dir", Host: host, Helper: helper, State: dir, Method: method}
	if method == ALPN {
		c.ChallengeCert = challenge.Store
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cleanupErr := errors.New("cleanup failed")
	if failCleanup {
		c.Challenge = func(ctx context.Context, op, token, value string) error {
			if op == "cleanup" {
				return cleanupErr
			}
			return os.WriteFile(os.Getenv("CHALLENGE_FILE"), []byte(value), 0600)
		}
	}
	chain, key, err := c.Issue(ctx)
	if token != "proof" {
		if err == nil || err.Error() != "invalid challenge token" || ready.Load() || len(chain)+len(key) != 0 {
			t.Fatalf("invalid token: %v", err)
		}
		return
	}
	if failCleanup {
		if !ready.Load() || !errors.Is(err, cleanupErr) || len(chain) != 0 || len(key) != 0 {
			t.Fatalf("cleanup failure lost: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := pair.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pair.Leaf.VerifyHostname(host) != nil || pub.Curve != elliptic.P384() {
		t.Fatal("invalid certificate", err)
	}
	if _, err = os.Stat(os.Getenv("CHALLENGE_FILE")); !os.IsNotExist(err) {
		t.Fatal("challenge not removed")
	}

	if challenge.Load() != nil {
		t.Fatal("ALPN challenge not removed")
	}
}

func TestAccountRequiresPrivateKeyFile(t *testing.T) {
	c := Config{State: t.TempDir()}
	if _, err := c.account(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.account(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(c.State, "acme-account.der"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.account(); err == nil {
		t.Fatal("accepted public account key")
	}
}

func TestPublishAccountDoesNotReplaceWinner(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const path = "acme-account.der"
	c := Config{State: dir}
	// A crash can leave an incomplete staging file. It is never the account.
	if err := root.WriteFile(path+".abandoned", []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	winner, err := c.account()
	if err != nil {
		t.Fatal(err)
	}
	if err := publishAccount(root, path, []byte("late writer")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("concurrent publication: %v", err)
	}
	stored, err := c.account()
	if err != nil || !winner.Equal(stored) {
		t.Fatalf("published key changed: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("staging files left behind: %v %v", entries, err)
	}
}

func TestInvalidChallengeToken(t *testing.T) {
	for _, method := range []string{DNS, HTTP, ALPN} {
		t.Run(method, func(t *testing.T) { testOrder(t, method, "dns", false, "bad=") })
	}
}

func TestUnknownMethodBeforeRegistration(t *testing.T) {
	c := Config{State: t.TempDir(), Method: "unknown", Helper: "/unused"}
	if _, _, err := c.Issue(t.Context()); err == nil {
		t.Fatal("accepted unknown method")
	}
	if _, err := os.Stat(filepath.Join(c.State, "acme-account.der")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected account: %v", err)
	}
}
