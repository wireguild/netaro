package certificates

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScheduledRenewalUsesARIAndFallsBackToCertificateLifetime(t *testing.T) {
	const host = "panel.example.test"
	now := time.Now().UTC().Truncate(time.Second)
	start, end := now.Add(12*time.Hour), now.Add(13*time.Hour)
	for _, mode := range []string{"ari", "no endpoint", "invalid window"} {
		t.Run(mode, func(t *testing.T) {
			f := openCertificateFixture(t)
			f.cfg.Mode, f.cfg.PublicHost, f.cfg.ACMEPort = LetsEncrypt, host, "8080"
			f.tls.options.OwnSource = func() string { return "" }
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/directory":
					if mode == "no endpoint" {
						_, _ = w.Write([]byte("{}"))
						return
					}

					_ = json.NewEncoder(w).Encode(map[string]string{"renewalInfo": "http://" + r.Host + "/ari"})
				case "/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE":
					window := map[string]time.Time{"start": start, "end": end}
					if mode == "invalid window" {
						window["end"] = start
					}

					w.Header().Set("Retry-After", "3600")
					_ = json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": window})
				default:
					t.Errorf("unexpected ARI path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			f.cfg.ACMEURL = server.URL + "/directory"
			writeScheduledCertificate(t, f, host, now)

			legoDir := t.TempDir()
			argsFile := filepath.Join(legoDir, "args")
			t.Setenv("PATH", legoDir)
			t.Setenv("NETARO_TEST_LEGO_ARGS", argsFile)
			if err := os.WriteFile(filepath.Join(legoDir, "lego"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$NETARO_TEST_LEGO_ARGS\"\nexit 1\n"), 0o700); err != nil {
				t.Fatal(err)
			}

			var schedule renewalSchedule
			delay, err := f.tls.renewWhenDue(t.Context(), &schedule)
			if err != nil || delay <= 59*time.Minute {
				t.Fatalf("initial schedule = %s, %v", delay, err)
			}
			if _, err := os.Stat(argsFile); !os.IsNotExist(err) {
				t.Fatalf("lego ran before the renewal time or its output could not be checked: %v", err)
			}

			if mode == "ari" {
				if schedule.renewAt.Before(start) || !schedule.renewAt.Before(end) || delay > time.Hour {
					t.Fatalf("ARI scheduled renewal at %s and refresh in %s", schedule.renewAt, delay)
				}
			} else if want := now.Add(72 * time.Hour); !schedule.renewAt.Equal(want) {
				t.Fatalf("fallback scheduled renewal at %s, want %s", schedule.renewAt, want)
			}

			schedule.renewAt = now.Add(-time.Minute)
			delay, err = f.tls.renewWhenDue(t.Context(), &schedule)
			if err == nil || delay != time.Hour {
				t.Fatalf("failed renewal retry = %s, %v", delay, err)
			}
			args, err := os.ReadFile(argsFile)
			if err != nil || !strings.Contains(string(args), " --renew-force ") {
				t.Fatalf("scheduled renewal did not force lego to renew: %q, %v", args, err)
			}
		})
	}
}

func writeScheduledCertificate(t *testing.T, f *certificateFixture, host string, now time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber:   big.NewInt(0x87654321),
		AuthorityKeyId: []byte{0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(145 * time.Hour),
		DNSNames:       []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.tls.ACMEDir(f.cfg.ACMEURL), "certificates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for suffix, block := range map[string]*pem.Block{
		".crt": {Type: "CERTIFICATE", Bytes: der},
		".key": {Type: "PRIVATE KEY", Bytes: priv},
	} {
		if err := os.WriteFile(filepath.Join(dir, host+suffix), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
