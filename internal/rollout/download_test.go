package rollout_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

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
		case "/wireguild/netaro/releases/download/v1.0/netaro-binaries.sha256", "/wireguild/netaro/releases/download/v1.0.0-rc.4/netaro-binaries.sha256":
			body = strings.Repeat("b", 64) + "  netaro-linux-amd64\n" + digest + "  netaro-linux-arm64\n"
		case "/wireguild/netaro/releases/download/v1.0/netaro-linux-arm64":
			body = data
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	if _, err := rollout.Manifest(t.Context(), c, "v1.0.0-rc.4"); err != nil {
		t.Fatal(err)
	}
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

func TestUpgradeFromPrerelease(t *testing.T) {
	for _, tc := range []struct {
		current, target string
		want            bool
	}{
		{"v1.0.0-rc.3", "v0.3.0", false},
		{"v1.0.0-rc.3", "v1.0.0-rc.4", true},
		{"v1.0.0-rc.4", "v1.0.0-rc.10", true},
		{"v1.0.0-rc.10", "v1.0.0-rc.4", false},
		{"v1.0.0-rc.4", "v1.0.0-rc.4", false},
		{"v0.3.0", "v1.0.0-rc.4", true},
		{"devel", "v1.0.0-rc.4", true},
		{"v1.0.0-rc.3", "1.0.0", true},
		{"1.0.0-rc.3+build", "v1.0.1", true},
		{"v1.0.0+build-1", "1.0.0", false},
		{"devel", "v0.3.0", true},
		{"git-" + strings.Repeat("a", 40), "v0.3.0", true},
		{"git-" + strings.Repeat("a", 64), "v0.3.0", true},
		{"git-" + strings.Repeat("a", 40), "v1.0.0-rc.4", true},
	} {
		if got := rollout.CanUpgrade(tc.current, tc.target); got != tc.want {
			t.Errorf("CanUpgrade(%q, %q) = %t, want %t", tc.current, tc.target, got, tc.want)
		}
	}
}

func TestReleaseLinkRelations(t *testing.T) {
	for _, tc := range []struct {
		link string
		want string
	}{
		{`<page2>; title="a\",b"; rel = "n\ext"`, "v1.1.0"},
		{`<page2>; title="unfinished; rel=next`, "v1.0.0"},
		{`<page2>; rel=next`, "v1.1.0"},
		{`<a,b>; title="one, two"; REL="last  next"`, "v1.1.0"},
		{`<page2>; rel="next"; anchor="/other"`, "v1.0.0"},
		{`<page2>; rel=last; rel="next"`, "v1.0.0"},
		{`<page2>; otherrel="next"; rel=last`, "v1.0.0"},
		{`<page2>; title="a, b; rel=next"; rel=last`, "v1.0.0"},
	} {
		c := rollout.ReleaseClient(fakeRelease(func(req *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
			body := `[{"tag_name":"v1.1.0"}]`
			if req.URL.Query().Get("page") == "1" {
				resp.Header.Set("Link", tc.link)
				body = `[{"tag_name":"v1.0.0"}]`
			}
			resp.Body = io.NopCloser(strings.NewReader(body))
			return resp, nil
		}))
		if got, err := rollout.LatestRelease(t.Context(), c, "stable"); err != nil || got.Tag != tc.want {
			t.Errorf("%s: got %q, want %q, err %v", tc.link, got.Tag, tc.want, err)
		}
	}
}

func TestLatestReleasePages(t *testing.T) {
	status := http.StatusOK
	c := rollout.ReleaseClient(fakeRelease(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" || req.URL.Path != "/repos/wireguild/netaro/releases" {
			t.Fatalf("unexpected page URL: %v", req.URL)
		}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
		var body string
		switch req.URL.Query().Get("page") {
		case "1":
			resp.Header.Add("Link", `<https://unexpected.invalid/>; rel="last"`)
			resp.Header.Add("Link", `<https://unexpected.invalid/>; rel="next"`)
			body = `[{"tag_name":"v1.9.0"},{"tag_name":"v5.0.0","draft":true}]`
		case "2":
			resp.Header.Set("Link", `<https://unexpected.invalid/>; rel="prev", <https://unexpected.invalid/>; rel="next"`)
			body = `[{"tag_name":"v1.8.0"}]`
		case "3":
			resp.StatusCode = status
			body = `[{"tag_name":"v1.10.0"},{"tag_name":"v2.0.0-rc.3","prerelease":true}]`
		default:
			t.Fatal("unexpected page")
		}
		resp.Body = io.NopCloser(strings.NewReader(body))
		return resp, nil
	}))
	for channel, want := range map[string]string{"stable": "v1.10.0", "unstable": "v2.0.0-rc.3"} {
		if got, err := rollout.LatestRelease(t.Context(), c, channel); err != nil || got.Tag != want {
			t.Errorf("%s: got %q, want %q, err %v", channel, got.Tag, want, err)
		}
	}
	status = http.StatusBadGateway
	if got, err := rollout.LatestRelease(t.Context(), c, "stable"); err == nil || got.Tag != "" {
		t.Fatal("used partial release list", got, err)
	}
}

func TestReleaseRedirectPolicy(t *testing.T) {
	c := rollout.ReleaseClient(nil)
	for url, allowed := range map[string]bool{
		"https://release-assets.githubusercontent.com/binary": true,
		"http://github.com/download":                          false,
		"https://user@github.com/download":                    false,
		"https://github.com.example.net/download":             false,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.CheckRedirect(req, []*http.Request{req}) == nil; got != allowed {
			t.Errorf("%s allowed=%t", url, got)
		}
	}
}

func TestCanceledReleaseBody(t *testing.T) {
	digest := strings.Repeat("a", 64)
	manifest := digest + "  netaro-linux-amd64\n" + digest + "  netaro-linux-arm64\n"
	for _, stage := range []string{"page", "manifest", "binary"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := rollout.ReleaseClient(fakeRelease(func(req *http.Request) (*http.Response, error) {
				var body io.Reader
				if stage == "binary" && strings.HasSuffix(req.URL.Path, ".sha256") {
					body = strings.NewReader(manifest)
				} else {
					cancel()
					body = iotest.ErrReader(ctx.Err())
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
			}))
			path := filepath.Join(t.TempDir(), "binary")
			var err error
			switch stage {
			case "page":
				_, err = rollout.LatestRelease(ctx, c, "stable")
			case "manifest":
				_, err = rollout.Manifest(ctx, c, "v1.0")
			case "binary":
				err = rollout.Download(ctx, c, "v1.0", "arm64", digest, path)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("expected cancellation, got %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected file state: %v", err)
			}
		})
	}
}
