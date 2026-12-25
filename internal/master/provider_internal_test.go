package master

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/settings"
)

func providerClient(body string) *http.Client {
	return &http.Client{Transport: warpFixture(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func TestProviderResponseBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra int
		tail  string
		valid bool
	}{
		{"exact", 0, "", true}, {"oversize", 1, "", false}, {"second document", 0, "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := func(limit int, doc string) *http.Client {
				return providerClient(doc + strings.Repeat(" ", limit-len(doc)-len(tc.tail)+tc.extra) + tc.tail)
			}
			check := func(name string, err error) {
				t.Helper()
				if tc.valid && err != nil || !tc.valid && !errors.Is(err, domain.ErrInvalid) {
					t.Errorf("%s: got %v, want valid=%t", name, err, tc.valid)
				}
			}
			_, err := latestRelease(t.Context(), client(4<<20, `[{"tag_name":"v1.2.3"}]`), settings.Stable)
			check("release", err)
			_, err = registerDevice(t.Context(), client(64<<10, `{"id":"device","token":"test"}`), "fixture")
			check("registration", err)
			d := dnsRecord{host: "vpn.example.org", zone: strings.Repeat("a", 32), token: strings.Repeat("k", 40), client: client(16<<10, `{"success":true,"result":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}`)}
			check("DNS", d.challenge(t.Context(), "present", "", "test"))
			if (d.id != "") != tc.valid {
				t.Errorf("unexpected record ID %q", d.id)
			}
		})
	}
}

func TestCommitSHAResponse(t *testing.T) {
	const sha = "abcdef0123456789abcdef0123456789abcdef01"
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"bare", sha, true}, {"lf", sha + "\n", true}, {"crlf", sha + "\r\n", true},
		{"short", sha[:39], false}, {"invalid", "z" + sha[1:], false}, {"extra", sha + "\r\n ", false}, {"json", `{"sha":"` + sha + `"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := latestRelease(t.Context(), providerClient(tc.body), "unstable:master")
			if tc.valid {
				if err != nil || got.Tag != sha {
					t.Fatalf("got %q, %v", got.Tag, err)
				}
			} else if !errors.Is(err, domain.ErrInvalid) || got.Tag != "" {
				t.Fatalf("accepted %q, %v", got.Tag, err)
			}
		})
	}
}

func TestDNSCleanupRequiresMatchingRecord(t *testing.T) {
	id := strings.Repeat("b", 32)
	d := dnsRecord{host: "vpn.example.org", zone: strings.Repeat("a", 32), token: strings.Repeat("k", 40), id: id, client: providerClient(`{"success":true,"result":{"id":"cccccccccccccccccccccccccccccccc"}}`)}
	if err := d.challenge(t.Context(), "cleanup", "", ""); !errors.Is(err, domain.ErrInvalid) || d.id != id {
		t.Errorf("cleanup returned %v, retained ID %q", err, d.id)
	}
}

func TestTelegramCommandDocument(t *testing.T) {
	const msg = `{"update_id":5,"message":{"chat":{"type":"private","id":42},"from":{"id":42},"text":"/status"}}`
	secret := strings.Repeat("s", 32)
	for _, tc := range []struct {
		name  string
		tail  string
		valid bool
	}{{"valid", "\n", true}, {"second document", "{}", false}, {"oversize", strings.Repeat(" ", 16384), false}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), "POST", "/telegram", strings.NewReader(msg+tc.tail))
			r.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
			uid, command, chat := telegramCommand(r, secret)
			if tc.valid && (uid != "42" || command != "/status" || chat != "42") || !tc.valid && (uid != "" || command != "" || chat != "") {
				t.Errorf("got %q %q %q", uid, command, chat)
			}
		})
	}
}
