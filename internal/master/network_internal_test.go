package master

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/settings"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestPanelResolverSettings(t *testing.T) {
	m := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "POST", listPath, nil)
	r.PostForm = url.Values{"hours": {"24"}, "limit": {"20"}, "raw": {"12"}, "exits": {"yes"}, "channel": {"stable"}, "update_hours": {"8"}, "tls_name": {"dns.example.org"}, "resolver": {"127.0.0.1"}}
	if m.savePreferences(r, 0) == nil {
		t.Fatal("accepted loopback")
	}
	r.PostForm.Set("resolver", "1.1.1.1")
	if e := m.savePreferences(r, 0); e != nil {
		t.Fatal(e)
	}
	p, e := m.providers(t.Context())
	if e != nil || p.Network.TLSName != "dns.example.org" || p.Network.Hours != 8 {
		t.Fatal(p.Network, e)
	}
	d, e := m.panelResolver(t.Context())
	if e != nil || d.Dial == nil || !d.PreferGo {
		t.Fatal(e)
	}
	for _, channel := range []string{"stable", "unstable", "unstable:master"} {
		client := &http.Client{Transport: warpFixture(func(req *http.Request) (*http.Response, error) {
			path := "/repos/wireguild/netaro/releases"
			body := `[{"tag_name":"v1.2.3"}]`
			if channel == "unstable:master" {
				path = "/repos/wireguild/netaro/commits/master"
				if req.Header.Get("Accept") != "application/vnd.github.sha" {
					t.Fatal("expected SHA media type")
				}
				body = "abcdef0123456789abcdef0123456789abcdef01"
			}
			if req.URL.Path != path {
				t.Fatal(req.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		result, e := latestRelease(t.Context(), client, channel)
		if e != nil || result.Tag == "" {
			t.Fatal(result, e)
		}
	}
}

func TestLatestCommit(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for _, tc := range []struct{ body, want string }{
		{sha[:40], sha[:40]}, {sha[:40] + "\n", sha[:40]}, {sha[:40] + "\n\r\n", ""}, {sha, sha}, {sha + "\r\n", sha},
		{sha[:41], ""}, {sha[:63], ""}, {sha + "0", ""}, {sha[:63] + "z", ""},
	} {
		client := &http.Client{Transport: warpFixture(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		got, err := latestCommit(t.Context(), client, "master")
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("latestCommit(%q) = %q, %v, want %q", tc.body, got, err, tc.want)
		}
	}
}

func TestProxyFailover(t *testing.T) {
	for _, allow := range []bool{false, true} {
		called := false
		direct := func(context.Context, string, string) (net.Conn, error) { called = true; return nil, errors.New("test") }
		transport := proxyTransport(&http.Transport{DialContext: direct}, "", allow)
		if _, err := transport.DialContext(t.Context(), "tcp", "api.telegram.org:443"); err == nil || called != allow {
			t.Fatal(allow, called, err)
		}
	}
}
func TestPolicyDiff(t *testing.T) {
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Kind: "policy", Direct: true}
	v := View{Items: []domain.Resource{p, {ID: uuid.MustParse("018f0000-0000-7000-8000-7265b875feb0"), Kind: "wireguard"}, {ID: uuid.MustParse("018f0000-0000-7000-8000-879923da020d"), Kind: "profile", Policy: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Instance: uuid.MustParse("018f0000-0000-7000-8000-7265b875feb0")}}}
	v.index = domain.Snapshot{Items: v.Items}.ByID()
	p.Rules = []domain.Rule{{Destination: "8.8.8.8/32", Exit: domain.Route("deny")}}
	rows, ok := policyDiff(v, p, netip.MustParseAddr("8.8.8.8"), 1)
	if !ok || len(rows) != 1 || rows[0] != (routeDelta{v.Items[2].ID, domain.Route("direct"), domain.Route("deny")}) {
		t.Fatal(rows)
	}
}
func TestMiniLanguages(t *testing.T) {
	for lang, want := range map[string]string{"en": "My profiles", "zh": "我的配置", "ru": "Мои профили"} {
		var out strings.Builder
		if e := mini.Execute(&out, miniPage{Lang: lang, B: botSettings{Language: lang}, Code: "example", Rows: []profileRow{{CanDownload: true}}}); e != nil || !strings.Contains(out.String(), want) {
			t.Fatal(out.String(), e)
		}
	}
}

func TestDemo(t *testing.T) {
	m := testPanel(t)
	if err := m.seedDemo(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/console/state", nil)
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
	w := httptest.NewRecorder()
	m.demoRequest(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "mobile") {
		t.Fatal(w.Code)
	}
	for _, path := range []string{maintenancePath, httpsPath, listPath, integrationPath, "/sync"} {
		w = httptest.NewRecorder()
		m.demoRequest(w, httptest.NewRequestWithContext(t.Context(), "POST", path, nil))
		if w.Code != 403 {
			t.Fatal(path)
		}
	}
}

func TestCloudDNS(t *testing.T) {
	t.Setenv("NETARO_ACME_HOST", "")
	m := testPanel(t)
	zone, id, token := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("k", 40)
	r := httptest.NewRequestWithContext(t.Context(), "POST", httpsPath, nil)
	r.PostForm = url.Values{"action": {autoWeb}, "method": {cloudDNS}, "zone": {zone}, "host": {"vpn.example.org"}, "cf_token": {token}}
	if m.changeWeb(r) == nil {
		t.Fatal("missing terms")
	}
	r.PostForm.Set("terms", "yes")
	if e := m.changeWeb(r); e != nil {
		t.Fatal(e)
	}
	var raw string
	if err := m.DB.QueryRowContext(t.Context(), "SELECT encrypted FROM web_dns").Scan(&raw); err != nil || strings.Contains(raw, token) {
		t.Fatal("token storage", err)
	}
	calls := 0
	d := dnsRecord{host: "vpn.example.org", zone: zone, token: token, client: &http.Client{Transport: warpFixture(func(req *http.Request) (*http.Response, error) {
		calls++
		path := "/client/v4/zones/" + zone + "/dns_records"
		if req.Method == "DELETE" {
			path += "/" + id
		} else {
			raw, e := io.ReadAll(req.Body)
			if e != nil || !strings.Contains(string(raw), "_acme-challenge.vpn.example.org") {
				t.Fatal("bad challenge")
			}
		}
		if req.URL.Path != path || req.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("bad request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"result":{"id":"` + id + `"}}`))}, nil
	})}}
	if d.challenge(t.Context(), "cleanup", "", "") == nil || calls != 0 {
		t.Fatal("cleanup without id")
	}
	for _, op := range []string{"present", "cleanup"} {
		if err := d.challenge(t.Context(), op, "", "test"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || d.id != "" {
		t.Fatal("incorrect lifecycle")
	}
	r.PostForm.Set("action", manualWeb)
	if e := m.changeWeb(r); e != nil {
		t.Fatal(e)
	}
	var count int
	if err := m.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM web_dns").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}

func TestReleaseCancellationStopsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	exited := make(chan struct{})
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dial context.Context, _, _ string) (net.Conn, error) {
			defer close(exited)
			cancel()
			<-dial.Done()
			return nil, dial.Err()
		},
	}
	defer transport.CloseIdleConnections()
	_, err := latestRelease(ctx, &http.Client{Transport: transport, Timeout: 5 * time.Second}, settings.Stable)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("dial still running after canceled release check")
	}
}

func TestACMERejectsInvalidPanelDNS(t *testing.T) {
	n := testPanel(t)
	client := n.acmeClient()
	defer client.CloseIdleConnections()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil || transport.Proxy == nil {
		t.Fatal("missing ACME transport")
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO panel_network(id,resolver,tls_name,channel,hours) VALUES(1,'','dns.example.org','stable',0)"); err != nil {
		t.Fatal(err)
	}
	if resolver, err := n.panelResolver(t.Context()); err == nil || resolver != nil {
		t.Fatal("invalid DNS settings selected a resolver", err)
	}
	if _, err := transport.DialContext(t.Context(), "tcp", "invalid-address"); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("ACME bypassed DNS validation: %v", err)
	}
}

func TestBotRouteReadFailureDoesNotDialDirect(t *testing.T) {
	n := testPanel(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	transport := n.botTransport(ctx, botSettings{Via: "gateway/exit", Fallback: true})
	defer transport.CloseIdleConnections()
	if _, err := transport.DialContext(t.Context(), "tcp", "invalid-address"); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("unexpected dial after failed route lookup: %v", err)
	}
}

func TestUpdateBranch(t *testing.T) {
	m := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "POST", listPath, nil)
	r.PostForm = url.Values{"hours": {"24"}, "limit": {"20"}, "raw": {"12"}, "exits": {"yes"}, "channel": {"unstable"}, "update_hours": {"8"}, "branch": {"feature/test"}}
	if err := m.savePreferences(r, 0); err != nil {
		t.Fatal(err)
	}
	p, err := nodestore.ReadNetwork(t.Context(), m.DB)
	if err != nil || p.Branch != "feature/test" || p.Channel != "unstable" {
		t.Fatal(p, err)
	}
	client := &http.Client{Transport: warpFixture(func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.EscapedPath(), "/commits/feature%2Ftest") {
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", 40)))}, nil
	})}
	if _, err = latestRelease(t.Context(), client, settings.SourceKey(p.Channel, p.Branch)); err != nil {
		t.Fatal(err)
	}
	if _, err = m.DB.ExecContext(t.Context(), "UPDATE panel_network SET checked=1,latest='old',github_latest='v0.3.0',prerelease=1,failed=1"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../bad", "a//b", "-x", "a.lock", "x?y", "x;y"} {
		r.PostForm.Set("branch", bad)
		if m.savePreferences(r, 1) == nil {
			t.Fatal(bad)
		}
	}
	r.PostForm.Del("branch")
	if err = m.savePreferences(r, 1); err != nil {
		t.Fatal(err)
	}
	p, err = nodestore.ReadNetwork(t.Context(), m.DB)
	if err != nil || p.Branch != "" || p.Latest != "" || p.GitHubLatest != "" || p.Prerelease || p.Checked != 0 || p.Failed {
		t.Fatal(p, err)
	}
}

func TestDefaultBalanceForm(t *testing.T) {
	form := url.Values{"balancefallbacks": {`{"pool":"direct"}`}, "defaultbalance": {"pool"}, "groups": {`{"pool":["018f0000-0000-7000-8000-000000000001","018f0000-0000-7000-8000-000000000002"]}`}, "rules": {`[{"Destination":"0.0.0.0/0","Exit":"pool"},{"Destination":"::/0","Exit":"pool"}]`}}
	var p domain.Resource
	if err := readPolicy(&p, form.Get); err != nil || p.DefaultBalance != "pool" || p.BalanceFallbacks["pool"] != domain.Route("direct") || p.Balance || len(p.Groups["pool"]) != 2 {
		t.Fatal(p, err)
	}
}

func TestReleaseChannels(t *testing.T) {
	client := &http.Client{Transport: warpFixture(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" || req.URL.Path != "/repos/wireguild/netaro/releases" {
			t.Fatal(req.URL)
		}
		header := http.Header{}
		var body string
		switch req.URL.Query().Get("page") {
		case "1":
			header.Set("Link", `<https://example.org/>; rel="next"`)
			body = `[{"tag_name":"v1.0.0-rc.4","prerelease":true},{"tag_name":"v0.3.0"},{"tag_name":"v2.0.0","draft":true},{"tag_name":"v0.4.0","prerelease":true}]`
		case "2":
			body = `[{"tag_name":"v1.0.0-rc.10","prerelease":true},{"tag_name":"v1.0.0-rc.9"},{"tag_name":"v0.2.9"},{"tag_name":"v1.0.0-rc.11","draft":true},{"tag_name":"bad"}]`
		default:
			t.Fatal(req.URL)
		}
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	for channel, want := range map[string]string{settings.Stable: "v0.3.0", settings.Unstable: "v1.0.0-rc.10"} {
		got, err := latestRelease(t.Context(), client, channel)
		if err != nil || got.Tag != want {
			t.Fatalf("%s: got %q, %v, want %q", channel, got.Tag, err, want)
		}
	}
}

func TestReleaseBadges(t *testing.T) {
	ctx := t.Context()
	latest := rollout.GitHubLatest(ctx, providerClient(`{"tag_name":"v0.3.0"}`))
	if latest != "v0.3.0" || rollout.GitHubLatest(ctx, providerClient(`{"tag_name":"v1.0.0-rc.4","prerelease":true}`)) != "" {
		t.Fatal("wrong GitHub latest label", latest)
	}
	m := testPanel(t)
	p := settings.Network{Channel: settings.Unstable, Latest: "v1.0.0-rc.4", Prerelease: true, GitHubLatest: latest}
	if err := nodestore.SaveCheck(ctx, m.DB, p, false); err != nil {
		t.Fatal(err)
	}
	got, err := nodestore.ReadNetwork(ctx, m.DB)
	if err != nil || got.Latest != p.Latest || got.GitHubLatest != latest || !got.Prerelease {
		t.Fatal(got, err)
	}
}

func TestReleaseBodyInterruptions(t *testing.T) {
	for _, source := range []string{"stable", "unstable:master"} {
		t.Run(source, func(t *testing.T) {
			for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
				client := &http.Client{Transport: warpFixture(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(cause))}, nil
				})}
				got, err := latestRelease(t.Context(), client, source)
				if got.Tag != "" || !errors.Is(err, cause) || !errors.Is(err, domain.ErrInvalid) {
					t.Errorf("interrupted by %v: got %q, %v", cause, got.Tag, err)
				}
			}
		})
	}
}
