package rollout_test

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/rollout"
)

type fakeRelease func(*http.Request) (*http.Response, error)

func (f fakeRelease) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownload(t *testing.T) {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("binary")))
	data := "binary"
	c := rollout.ReleaseClient(fakeRelease(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "github.com" {
			t.Fatal(req.URL)
		}
		var body string
		switch req.URL.Path {
		case "/wireguild/netaro/releases/download/v1.0/netaro-binaries.sha256":
			body = strings.Repeat("b", 64) + "  netaro-linux-amd64\n" + digest + "  netaro-linux-arm64\n"
		case "/wireguild/netaro/releases/download/v1.0/netaro-linux-arm64":
			body = data
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	path := filepath.Join(t.TempDir(), "binary")
	for _, test := range []struct{ tag, arch string }{{"../other", "arm64"}, {"v1.0", "amd64"}, {"v1.0", "other"}} {
		if rollout.Download(t.Context(), c, test.tag, test.arch, digest, path) == nil {
			t.Fatal(test)
		}
	}
	data = "tampered"
	if rollout.Download(t.Context(), c, "v1.0", "arm64", digest, path) == nil {
		t.Fatal("bad digest accepted")
	}
	data = "binary"
	if err := rollout.Download(t.Context(), c, "v1.0", "arm64", digest, path); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != data {
		t.Fatal(err)
	}
}

func TestUpgradeOrder(t *testing.T) {
	if !rollout.CanUpgrade("v1.9", "1.10") || rollout.CanUpgrade("1.11", "v1.10") || rollout.CanUpgrade("1.2", "v1.2.0") || rollout.CanUpgrade("unknown", "master") {
		t.Fatal("invalid update order")
	}
}
