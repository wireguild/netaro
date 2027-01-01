package master

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/wireguild/netaro/internal/testsession"
)

func TestListSourceError(t *testing.T) {
	n := testPanel(t)
	form := url.Values{
		"action":  {"save"},
		"updated": {"0"},
		"name":    {"Заблокированные ресурсы"},
		"source":  {"domain:ru\nhttp://example.org#geosite:ru-blocked"},
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, listPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	n.lists(w, r)
	var detail listError
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Code != "list.source.invalid" || detail.Line != 2 || strings.Contains(w.Body.String(), "example.org") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestListDownloadError(t *testing.T) {
	for code, cause := range map[string]error{
		"list.timeout":  context.DeadlineExceeded,
		"list.dns":      &net.DNSError{IsNotFound: true},
		"list.download": net.ErrClosed,
	} {
		err := listDownloadError(&url.Error{Op: "Get", URL: "https://example.org/?token=private", Err: cause})
		if err.Error() != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}
}

type listDeadlineRecorder struct {
	*httptest.ResponseRecorder
	cleared bool
}

func (w *listDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.cleared = deadline.IsZero()
	return nil
}

func TestListDownloadDeadline(t *testing.T) {
	n := testPanel(t)
	for _, tc := range []struct {
		action, source string
		clear          bool
	}{
		{"save", "https://example.org#geosite:", true},
		{"country", "", true},
		{"save", "", false},
		{"remove", "https://example.org", false},
	} {
		form := url.Values{"action": {tc.action}, "source": {tc.source}, "updated": {"0"}, "name": {"Test"}}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, listPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := &listDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		n.lists(w, r)
		if w.cleared != tc.clear {
			t.Errorf("%s source=%q: deadline cleared=%t", tc.action, tc.source, w.cleared)
		}
	}
}

func TestListLargeForm(t *testing.T) {
	n := testPanel(t)
	var entries strings.Builder
	for i := range 250001 {
		entries.WriteString("host-" + strconv.Itoa(i) + ".large-routing-list.example.org\n")
	}
	form := url.Values{"action": {"save"}, "updated": {"0"}, "name": {"Large list"}, "entries": {entries.String()}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, listPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	rows, err := n.routeLists(t.Context())
	if err != nil || len(rows) != 1 || rows[0].Entries != strings.TrimSuffix(entries.String(), "\n") {
		t.Fatal("large list not preserved", err)
	}
}

func TestListLargeGeoDownload(t *testing.T) {
	field := func(text string) string { return string(binary.AppendUvarint([]byte{10}, uint64(len(text)))) + text }
	// Reuse a single group so the fixture itself doesn't need 97 MiB.
	group := field(field("ZZ") + "\x12" + string(binary.AppendUvarint(nil, 1<<20)) + strings.Repeat("x", 1<<20))
	parts := make([]io.Reader, 0, 98)
	for range 97 {
		parts = append(parts, strings.NewReader(group))
	}
	parts = append(parts, strings.NewReader("\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"))
	got, err := decodeFeed(io.MultiReader(parts...), "", "geosite", "US")
	if err != nil || got != "example.org" {
		t.Fatal(got, err)
	}
}

func TestListRedirectChain(t *testing.T) {
	via := make([]*http.Request, 0, 10)
	for i := range 10 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://github.com/download/"+strconv.Itoa(i), nil)
		if i != 0 && feedRedirect(req, via) != nil {
			t.Fatalf("redirect %d rejected", i)
		}
		via = append(via, req)
	}
	if feedRedirect(via[1], via[:7]) == nil {
		t.Fatal("redirect loop accepted")
	}
	next := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://github.com/download/10", nil)
	if !errors.Is(feedRedirect(next, via), http.ErrUseLastResponse) {
		t.Fatal("unbounded chain of distinct redirects")
	}
}

func TestListManySources(t *testing.T) {
	n := testPanel(t)
	_, err := n.fetchList(t.Context(), strings.Repeat("domain:ru\n", 7)+"http://invalid.example")
	detail, ok := errors.AsType[*listError](err)
	if !ok || detail.Line != 8 || detail.Code != "list.source.invalid" {
		t.Fatalf("expected validation of source 8, got %#v", err)
	}
}

func TestPolicyListChangeError(t *testing.T) {
	n := new(Master)
	for _, tc := range []struct{ path, accept string }{
		{apiPath, ""},
		{"/change", jsonType},
		{"/change", "Application/JSON"},
	} {
		path := tc.path
		for _, code := range []string{"list.dns.required", "policy.dns.invalid", listStale, listEntriesError} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
			if path == "/change" {
				r.Header.Set("Accept", tc.accept)
			}
			w := httptest.NewRecorder()
			n.writeChangeError(w, r, Change{}, &listError{Code: code})
			var detail listError
			if w.Code != http.StatusConflict || w.Header().Get("Content-Type") != jsonType || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Code != code {
				t.Fatalf("%s %s: %d %s", path, code, w.Code, w.Body.String())
			}
		}
	}
}

type interruptedFeed struct{ *strings.Reader }

func (r interruptedFeed) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.Len() == 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestInterruptedNetworkFeed(t *testing.T) {
	const input = `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`
	got, err := decodeFeed(interruptedFeed{strings.NewReader(input)}, "", cloudFormat, "")
	if got != "" || err == nil {
		t.Fatalf("published entries %q from interrupted response, error %v", got, err)
	}
}

func TestNetworkFeedFamily(t *testing.T) {
	for _, tc := range []struct{ provider, body string }{
		{"", `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"},{"ipv6Prefix":"1.1.1.0/24"}]}`},
		{feedCountry, `{"prefixes":{"ipv6":["2600::/32"],"ipv4":["2606:4700::/32"]}}`},
	} {
		got, err := decodeFeed(strings.NewReader(tc.body), tc.provider, cloudFormat, "")
		if got != "" || err == nil {
			t.Errorf("published entries %q despite wrong address family, error %v", got, err)
		}
	}
}

func TestCloudFeedRejectsIncompleteRows(t *testing.T) {
	for _, row := range []string{"null", "{}", `{"ipv6Prefix":""}`, `{"service":"Google Cloud"}`} {
		body := `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"},` + row + `]}`
		got, err := decodeFeed(strings.NewReader(body), "", cloudFormat, "")
		if got != "" || err == nil || err.Error() != listDecodeError {
			t.Errorf("row %s: got %q, err=%v, want the whole feed rejected", row, got, err)
		}
	}
}

func TestNetworkFeedBudget(t *testing.T) {
	for provider, body := range map[string]string{
		feedCountry4: "8.8.8.0/24\n",
		"":           `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`,
	} {
		limit := int64(len(body))
		got, err := readNetworkFeed(strings.NewReader(body), provider, limit)
		if got != "8.8.8.0/24" || err != nil {
			t.Errorf("exact limit: %q, %v", got, err)
		}
		got, err = readNetworkFeed(strings.NewReader(body+" "), provider, limit)
		if got != "" || err == nil {
			t.Errorf("over limit: %q, %v", got, err)
		}
	}
}

func TestNetworkFeedTimeout(t *testing.T) {
	for _, prefix := range []string{"", `{"prefixes":`, `{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`} {
		body := io.MultiReader(strings.NewReader(prefix), iotest.ErrReader(context.DeadlineExceeded))
		got, err := decodeFeed(body, "", cloudFormat, "")
		if got != "" || err == nil || err.Error() != "list.timeout" {
			t.Errorf("timeout after %q: %q, %v", prefix, got, err)
		}
	}
}

func TestBinaryFeedTimeout(t *testing.T) {
	for _, format := range []string{"srs", "geoip", "geosite"} {
		category := "US"
		if format == "srs" {
			category = ""
		}
		got, err := decodeFeed(iotest.ErrReader(context.DeadlineExceeded), "", format, category)
		if got != "" || err == nil || err.Error() != "list.timeout" {
			t.Errorf("%s: got %q, err=%v, want list.timeout", format, got, err)
		}
	}
}

func TestFeedSocketTimeout(t *testing.T) {
	cause := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ETIMEDOUT}
	for format, category := range map[string]string{"": "", cloudFormat: "", "srs": "", "geoip": "US"} {
		got, err := decodeFeed(iotest.ErrReader(cause), "", format, category)
		if got != "" || err == nil || err.Error() != "list.timeout" {
			t.Errorf("format %q: got %q, err=%v, want list.timeout", format, got, err)
		}
	}
}

func TestASNDownloadFailure(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	// Invalid panel DNS stops both providers before any network access.
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO panel_network(id,resolver,tls_name,channel,hours) VALUES(1,'','dns.example.org','stable',0)"); err != nil {
		t.Fatal(err)
	}
	for source, want := range map[string]string{"asn:123": "list.download", "asn:0": "list.source.invalid"} {
		_, err := n.fetchList(ctx, "domain:example.org\n"+source)
		detail, ok := errors.AsType[*listError](err)
		if !ok || detail.Code != want || detail.Line != 2 {
			t.Errorf("%s: got %#v, want %s on line 2", source, err, want)
		}
	}
}

func TestPlainFeedInterruptedAtLineBoundary(t *testing.T) {
	body := io.MultiReader(strings.NewReader("example.org\n"), iotest.ErrReader(errors.Join(io.EOF, context.DeadlineExceeded)))
	got, err := decodeFeed(body, "", "", "")
	if got != "" || err == nil || err.Error() != "list.timeout" {
		t.Fatalf("interrupted feed: got %q, err=%v, want list.timeout", got, err)
	}
}

func TestGeoSiteExactRootDotAtDNSLimit(t *testing.T) {
	field := func(tag byte, data string) string {
		return string(binary.AppendUvarint([]byte{tag}, uint64(len(data)))) + data
	}
	name := strings.Repeat(strings.Repeat("x", 63)+".", 3) + strings.Repeat("a", 61)
	for _, suffix := range []string{"", ".", "a.", ".."} {
		feed := field(10, field(10, "US")+field(18, "\x08\x03"+field(18, name+suffix)))
		got, err := decodeFeed(strings.NewReader(feed), "", "geosite", "US")
		if suffix == "" || suffix == "." {
			if err != nil || got != name {
				t.Errorf("suffix %q: got %q, err=%v", suffix, got, err)
			}
		} else if err == nil || got != "" {
			t.Errorf("accepted invalid suffix %q", suffix)
		}
	}
}
