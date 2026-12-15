package routelist

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestPreparePreservesLastLineWithoutNewline(t *testing.T) {
	const first = "192.0.2.0/24"
	const last = "198.51.100.0/24"
	srv := listTestServer(t)
	for _, tt := range []struct {
		path string
		want []string
	}{
		{"/single-close", []string{last}},
		{"/multiple-gzip", []string{first, last}},
	} {
		t.Run(tt.path, func(t *testing.T) {
			dir := t.TempDir()
			source := Source{ID: testListID, Kind: KindURL, Text: srv.URL + tt.path}
			if count, err := prepareAndSave(t, dir, source); err != nil || count != len(tt.want) {
				t.Fatalf("prepare and save = %d, %v, want %d prefixes", count, err, len(tt.want))
			}
			got := make([]string, 0, len(tt.want))
			for _, prefix := range ReadStored(store.Runtime{Dir: dir}, map[string]any{"id": source.ID, "kind": source.Kind, "source": source.Text}).Networks {
				got = append(got, prefix.String())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("cached prefixes = %v, want %v", got, tt.want)
			}
		})
	}
}

// A partial refresh preserves the last complete cache, but can seed a fresh cache.
func TestPreparePartialDomainRefresh(t *testing.T) {
	srv := listTestServer(t)
	dir := t.TempDir()
	input := Source{ID: testListID, Kind: "domains", Text: "manual.example\n" + srv.URL + "/names"}
	if count, err := prepareAndSave(t, dir, input); err != nil || count != 2 {
		t.Fatalf("initial domain refresh=(%d, %v), want two domains", count, err)
	}
	partial := Update{source: input, entries: []string{"incomplete.example"}, partial: errors.New("HTTP 502")}
	if count, err := partial.SaveStored(store.Runtime{Dir: dir}); count != 0 || !errors.Is(err, partial.partial) {
		t.Errorf("partial refresh of the same source=(%d, %v), want no replacement", count, err)
	}
	if got, want := ReadStored(store.Runtime{Dir: dir}, data.Object{"id": input.ID, "kind": input.Kind, "source": input.Text}).Domains, []string{"manual.example", "remote.example"}; !slices.Equal(got, want) {
		t.Errorf("complete cache after partial refresh=%v, want %v", got, want)
	}
	input.Text = "new.example\n" + srv.URL + "/failed"
	if count, err := prepareAndSave(t, dir, input); count != 1 || err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("partial refresh of a new source=(%d, %v), want one saved domain and HTTP 502", count, err)
	}
	if got, want := ReadStored(store.Runtime{Dir: dir}, data.Object{"id": input.ID, "kind": input.Kind, "source": input.Text}).Domains, []string{"new.example"}; !slices.Equal(got, want) {
		t.Errorf("cache after partial refresh of a new source=%v, want %v", got, want)
	}
}

func TestPrepareDoesNotPublishPartialUpdateAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	input := Source{ID: "domains", Kind: KindDomains, Text: "manual.example\nhttps://lists.example/domains"}
	update, err := Prepare(ctx, input, nil, nil)
	if !errors.Is(err, context.Canceled) || update.source.ID != "" {
		t.Fatalf("Prepare = %#v, %v, want no update and context.Canceled", update, err)
	}
	if _, err := Download(ctx, "https://lists.example/domains", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Download error = %v, want context.Canceled", err)
	}
}

func TestPrepareNetworkCachesMatchTheirSources(t *testing.T) {
	srv := listTestServer(t)
	dir := t.TempDir()
	input := Source{ID: testListID, Kind: "url", Text: srv.URL + "/networks\n" + srv.URL + "/more-networks"}
	if count, err := prepareAndSave(t, dir, input); err != nil || count != 3 {
		t.Fatalf("merged network refresh=(%d, %v), want three prefixes", count, err)
	}
	if got := ReadStored(store.Runtime{Dir: dir}, data.Object{"id": input.ID, "kind": input.Kind, "source": srv.URL + "/changed"}); len(got.Networks) != 0 {
		t.Errorf("different source inherited old cache: %v", got.Networks)
	}
	entry := ReadStored(store.Runtime{Dir: dir}, data.Object{"id": input.ID, "kind": input.Kind, "source": input.Text})
	got := make([]string, 0, len(entry.Networks))
	for _, n := range entry.Networks {
		got = append(got, n.String())
	}
	if want := []string{"198.51.100.42/32", "2001:db8::/32", "203.0.113.0/24"}; !slices.Equal(got, want) {
		t.Errorf("network cache=%v, want %v", got, want)
	}
}

func TestPrepareUsesAlternateOnlyForConnectionErrors(t *testing.T) {
	srv := listTestServer(t)
	ref := srv.URL + "/networks"
	for _, tc := range []struct {
		name, address string
		transport     http.RoundTripper
		wantCalls     int
	}{
		{"untrusted_tls", ref, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}, 1},
		{"https_response_error", srv.URL + "/failed", srv.Client().Transport, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useListTestTransport(t, tc.transport)
			calls := 0
			alternate := func(_ context.Context, address string) (string, error) {
				calls++
				if address != tc.address {
					return "", fmt.Errorf("alternate address=%s, want %s", address, tc.address)
				}
				return "192.0.2.0/24\n", nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			update, err := Prepare(ctx, Source{ID: testListID, Kind: "url", Text: tc.address}, nil, alternate)
			if calls != tc.wantCalls {
				t.Errorf("alternate calls=%d, want %d", calls, tc.wantCalls)
			}
			if tc.wantCalls == 0 {
				if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
					t.Errorf("Prepare error=%v, want HTTPS HTTP 502", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("prepare via alternate: %v", err)
			}
			dir := t.TempDir()
			if count, err := update.SaveStored(store.Runtime{Dir: dir}); err != nil || count != 1 {
				t.Fatalf("save alternate result=(%d, %v), want one prefix", count, err)
			}
			if got := ReadStored(store.Runtime{Dir: dir}, map[string]any{"id": testListID, "kind": KindURL, "source": tc.address}).Networks; len(got) != 1 || got[0].String() != "192.0.2.0/24" {
				t.Errorf("alternate cache=%v, want 192.0.2.0/24", got)
			}
		})
	}
}

func TestPrepareUsesAlternateForUppercaseHTTPS(t *testing.T) {
	const address = "HTTPS://192.0.2.1/networks"
	dialer := &net.Dialer{Control: func(string, string, syscall.RawConn) error {
		return errors.New("test connection unavailable")
	}}
	route := &DownloadRoute{Dialer: dialer, Network: "tcp4"}
	var tried string
	update, err := Prepare(t.Context(), Source{ID: testListID, Kind: KindURL, Text: address}, route,
		func(_ context.Context, address string) (string, error) {
			tried = address
			return "192.0.2.0/24\n", nil
		})
	if err != nil || tried != address || len(update.entries) != 1 || update.entries[0] != "192.0.2.0/24" {
		t.Fatalf("alternate address = %q, entries = %v, err = %v, want the prefix from the alternate", tried, update.entries, err)
	}
}

func TestIPVerseIncludesBothAddressFamilies(t *testing.T) {
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		const raw = `{"prefixes":{"ipv4":["198.51.100.0/24"],"ipv6":["2001:db8:20::/64"]}}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), ContentLength: -1, Request: req}, nil
	}))
	u, err := Prepare(t.Context(), Source{Kind: KindCountry, Text: "de"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := u.entries
	if !slices.Equal(got, []string{"198.51.100.0/24", "2001:db8:20::/64"}) {
		t.Fatalf("networks = %v", got)
	}
}

func BenchmarkPrepareNetworkURL(b *testing.B) {
	for _, size := range []int{32, 20000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var body strings.Builder
			for i := range size {
				fmt.Fprintf(&body, "198.%d.%d.0/25, 2001:db8:%x::/48 # imported\n", i>>8, i&255, i)
			}
			text := body.String()
			useListTestTransport(b, listRoundTripper(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(text)), ContentLength: -1, Request: req}, nil
			}))
			source := Source{Kind: KindURL, Text: "https://feed.example/networks"}
			b.ReportAllocs()
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				u, err := Prepare(b.Context(), source, nil, nil)
				if err != nil || len(u.entries) != 2*size {
					b.Fatalf("got %d entries: %v", len(u.entries), err)
				}
			}
		})
	}
}

func TestStreamNetworkURL(t *testing.T) {
	t.Setenv("NETARO_LIST_MAX_MIB", "1")
	const cidr = "192.0.2.1/24"
	source := Source{Kind: KindURL, Text: "https://feed.example/networks"}
	body := "#" + strings.Repeat("x", (1<<20)-len(cidr)-2) + "\n" + cidr
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1, Request: req}, nil
	}))
	check := func() {
		t.Helper()
		u, err := Prepare(t.Context(), source, nil, nil)
		if err != nil || !slices.Equal(u.entries, []string{"192.0.2.0/24"}) {
			t.Fatalf("entries %v, err %v", u.entries, err)
		}
	}
	check()
	body += "\n"
	if u, err := Prepare(t.Context(), source, nil, nil); err == nil || !strings.Contains(err.Error(), "exceeds") || len(u.entries) > 0 {
		t.Fatalf("oversized update = %v, %v", u.entries, err)
	}
	body = cidr + "\r\n0.0.0.0/0"
	source.Text += " https://mirror.example/networks"
	check()
}

func TestNetworkStreamRejectsTruncation(t *testing.T) {
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		body := io.MultiReader(strings.NewReader("192.0.2.0/24\n"), iotest.ErrReader(io.ErrUnexpectedEOF))
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(body), ContentLength: -1, Request: req}, nil
	}))
	u, err := Prepare(t.Context(), Source{Kind: KindURL, Text: "https://feed.example/networks"}, nil, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(u.entries) > 0 {
		t.Fatalf("truncated update = %v, %v", u.entries, err)
	}
}

func TestDomainStreamDiscardsOnlyFailedSource(t *testing.T) {
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		body := iotest.OneByteReader(strings.NewReader("ok.example.org\r\nlast.example.net"))
		if req.URL.Path == "/bad" {
			body = io.MultiReader(strings.NewReader("example.org\nlast.example.net\nbad.example\n"), iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(body), ContentLength: -1, Request: req}, nil
	}))
	source := Source{Kind: KindDomains, Text: "https://feed.example/good\nhttps://feed.example/bad"}
	u, err := Prepare(t.Context(), source, nil, nil)
	if err != nil || !errors.Is(u.Complete(), io.ErrUnexpectedEOF) || !slices.Equal(u.entries, []string{"last.example.net", "ok.example.org"}) {
		t.Fatalf("entries %v, partial %v, err %v", u.entries, u.Complete(), err)
	}
}

func BenchmarkPrepareDomainURL(b *testing.B) {
	var body strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&body, "host%d.example.org # imported\n", i)
	}
	text := body.String()
	useListTestTransport(b, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(text)), ContentLength: -1, Request: req}, nil
	}))
	for b.Loop() {
		u, err := Prepare(b.Context(), Source{Kind: KindDomains, Text: "https://feed.example/list"}, nil, nil)
		if err != nil || len(u.entries) != 20000 {
			b.Fatalf("entries %d, err %v", len(u.entries), err)
		}
	}
}

func BenchmarkPrepareASNProvider(b *testing.B) {
	for _, backup := range []bool{false, true} {
		b.Run(fmt.Sprintf("backup-%t", backup), func(b *testing.B) {
			var body strings.Builder
			if backup {
				body.WriteString(`{"data":{"prefixes":[`)
			} else {
				body.WriteString(`{"prefixes":{"ipv4":[`)
			}
			for i := range 20000 {
				if i > 0 {
					body.WriteByte(',')
				}
				if backup {
					fmt.Fprintf(&body, `{"prefix":"198.%d.%d.0/24"}`, i>>8, i&255)
				} else {
					fmt.Fprintf(&body, `"198.%d.%d.0/24"`, i>>8, i&255)
				}
			}
			body.WriteString("]}}")
			text := body.String()
			addrs := Addresses{"asn": "https://feed.example/main", "asnBackup": "https://feed.example/alternate"}
			useListTestTransport(b, listRoundTripper(func(req *http.Request) (*http.Response, error) {
				raw := text
				if backup && req.URL.Path == "/main" {
					raw = "{}"
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), ContentLength: -1, Request: req}, nil
			}))
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				u, err := addrs.Prepare(b.Context(), Source{Kind: KindASN, Text: "AS64500"}, nil, nil)
				if err != nil || len(u.entries) != 20000 {
					b.Fatalf("entries %d: %v", len(u.entries), err)
				}
			}
		})
	}
}

func TestASNProviderRejectsPartialResults(t *testing.T) {
	addrs := Addresses{"asn": "https://feed.example/main", "asnBackup": "https://feed.example/alternate"}
	trailer := ""
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		raw := `{"prefixes":{"ipv4":["198.51.100.0/24"]}} {}`
		if req.URL.Path == "/alternate" {
			raw = `{"data":{"prefixes":[{"prefix":"10.0.0.1/8\n2001:db8::1/32"},{"prefix":"10.0.0.0/8"},{"prefix":"0.0.0.0/0"}]}}` + trailer
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), ContentLength: -1, Request: req}, nil
	}))
	source := Source{Kind: KindASN, Text: "AS64500"}
	u, err := addrs.Prepare(t.Context(), source, nil, nil)
	if err != nil || !slices.Equal(u.entries, []string{"10.0.0.0/8", "2001:db8::/32"}) {
		t.Fatalf("entries %v: %v", u.entries, err)
	}
	trailer = " {}"
	if _, err := addrs.Prepare(t.Context(), source, nil, nil); err == nil {
		t.Fatal("accepted trailing JSON")
	}
}

func TestASNProviderDuplicateAcrossSources(t *testing.T) {
	addrs := Addresses{"asn": "https://feed.example/{asn}", "asnBackup": "https://feed.example/alternate"}
	calls := 0
	useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Path == "/alternate" {
			return nil, errors.New("unexpected fallback")
		}
		const raw = `{"prefixes":{"ipv4":["198.51.100.2/24"]}}`
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), ContentLength: -1, Request: req}, nil
	}))
	u, err := addrs.Prepare(t.Context(), Source{Kind: KindASN, Text: "AS64500 AS64501"}, nil, nil)
	if err != nil || calls != 2 || !slices.Equal(u.entries, []string{"198.51.100.0/24"}) {
		t.Fatalf("entries %v calls %d: %v", u.entries, calls, err)
	}
}

func TestListDialTimeoutRetry(t *testing.T) {
	const address = "https://example.org/feed"
	for _, tc := range []struct {
		name     string
		failures int
		want     string
		wantErr  error
	}{
		{name: "succeeds_after_first_timeout", failures: 1, want: "192.0.2.0/24"},
		{name: "returns_second_timeout", failures: 2, wantErr: syscall.ETIMEDOUT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls <= tc.failures {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ETIMEDOUT}
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("192.0.2.0/24")), Request: req}, nil
			}))
			text, err := DownloadFeed(t.Context(), address, nil)
			if text != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("DownloadFeed(%q) = %q, %v, want %q, %v", address, text, err, tc.want, tc.wantErr)
			}
			if calls != 2 {
				t.Errorf("DownloadFeed(%q) attempted %d connections, want 2", address, calls)
			}
		})
	}
}

func TestNetworkKeyRoundTrip(t *testing.T) {
	seen := make(map[prefixKey]netip.Prefix)
	for _, text := range []string{"0.0.0.0", "255.255.255.255", "::", "::fffe:0:1", "2001:db8::1", "ffff::1"} {
		addr := netip.MustParseAddr(text)
		for bits := 0; bits <= addr.BitLen(); bits++ {
			p := netip.PrefixFrom(addr, bits).Masked()
			if p.Addr().Is4In6() {
				continue
			}
			k := networkKey(p)
			if other, found := seen[k]; found && other != p {
				t.Fatalf("%v collides with %v", p, other)
			}
			seen[k] = p
			if got := k.prefix(); got != p {
				t.Fatalf("round trip: %v, want %v", got, p)
			}
		}
	}
}

func listTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback listeners unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("bind loopback: %v", err)
	}
	srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reply string
		switch r.URL.Path {
		case "/single-close":
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijack test connection: %v", err)
				return
			}
			defer cleanup.Close(conn)
			_, _ = fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n198.51.100.0/24")
			if err := rw.Flush(); err != nil {
				t.Errorf("flush test response: %v", err)
			}
			return
		case "/multiple-gzip":
			var compressed strings.Builder
			zw := gzip.NewWriter(&compressed)
			_, _ = zw.Write([]byte("192.0.2.0/24\n198.51.100.0/24"))
			if err := zw.Close(); err != nil {
				t.Errorf("compress test response: %v", err)
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(compressed.Len()))
			reply = compressed.String()
		case "/names":
			reply = "domain:remote.example\n"
		case "/networks":
			reply = "203.0.113.1/24\n0.0.0.0/0\n"
		case "/more-networks":
			reply = "198.51.100.42\n2001:db8::/32\n"
		case "/failed":
			w.WriteHeader(http.StatusBadGateway)
			return
		default:
			t.Errorf("unexpected list request: %s", r.URL)
			http.NotFound(w, r)
			return
		}
		if _, err := fmt.Fprint(w, reply); err != nil {
			t.Errorf("send list fixture: %v", err)
		}
	})}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	useListTestTransport(t, srv.Client().Transport)
	return srv
}

func prepareAndSave(t *testing.T, dir string, source Source) (int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	update, err := Prepare(ctx, source, nil, nil)
	if err != nil {
		return 0, err
	}
	return update.SaveStored(store.Runtime{Dir: dir})
}
