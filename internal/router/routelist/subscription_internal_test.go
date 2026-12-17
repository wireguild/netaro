package routelist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
)

func TestSubscriptionDirectives(t *testing.T) {
	const url = "https://example.org/sites.dat"
	const source = "# categories\n\ngeosite:google@ads " + url + "\nexclude:static.example.org\n"
	for _, tt := range []struct {
		hours int
		via   string
	}{{1, "direct"}, {720, testListID}} {
		got, err := ParseSubscription(source + fmt.Sprintf("hours %d\nvia %s", tt.hours, tt.via))
		if err != nil || got.Hours != tt.hours || got.Via != tt.via ||
			!slices.Equal(got.Feeds, []Feed{{Format: "geosite", Tag: "google@ads", URL: url}}) ||
			!slices.Equal(got.Extra, []string{"exclude:static.example.org"}) {
			t.Errorf("hours %d via %s: got %+v, error %v", tt.hours, tt.via, got, err)
		}
	}
	for _, invalid := range []string{
		"hours 0", "hours 721", "hours 2.5", "hours 1\nhours 2",
		"via unknown", "via direct\nvia " + testListID,
		"hours:x 6", "hours: 6", "via:x direct", "via: direct",
		"domains: " + url, "cidr: " + url, "cloud: " + url, "srs: " + url, "clash: " + url,
		"geoip:google@ads " + url, "geosite " + url, "cidr:google " + url,
		"geoip: " + url, "geosite: " + url, "geosite:@ads " + url, "geosite:google@ " + url,
	} {
		if _, err := ParseSubscription(source + invalid); err == nil {
			t.Errorf("accepted invalid directive %q", invalid)
		}
	}
}

func TestSubscriptionRealFiles(t *testing.T) {
	dir := os.Getenv("NETARO_FEED_FIXTURES")
	if dir == "" {
		t.Skip("set NETARO_FEED_FIXTURES to the directory containing the netaro feed samples")
	}
	for _, f := range []string{"geosite", "geoip", "youtube", "catalog-geoip-ru"} {
		t.Run(f, func(t *testing.T) {
			ext := ".dat"
			if f == "youtube" || f == "catalog-geoip-ru" {
				ext = ".srs"
			}
			raw, err := os.ReadFile(filepath.Join(dir, "netaro-"+f+ext))
			if err != nil {
				t.Fatal(err)
			}
			tags := "category-cdn-!cn category-cdn-cn category-ads-and-telemetry twitter facebook youtube openai telegram discord spotify apple github google cloudflare instagram whatsapp netflix tiktok steam aws azure microsoft category-ads-all category-porn ru-blocked ru-available-only-inside"
			if f == "geoip" {
				tags = "ru telegram twitter facebook netflix ru-blocked ru-whitelist cloudflare"
			}
			if ext == ".srs" {
				tags = "srs"
			}
			body := string(raw)
			for tag := range strings.FieldsSeq(tags) {
				t.Run(tag, func(t *testing.T) {
					kind := f + ":" + tag
					if tag == "srs" {
						kind = tag
					}
					checkCatalogFeed(t, kind, body, f == "geoip" || f == "catalog-geoip-ru")
				})
			}
		})
	}
}

func TestSubscriptionSemantics(t *testing.T) {
	field := func(n protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, n, 2), v)
	}
	item := append([]byte{8, 3}, field(2, []byte("only.test"))...)
	item = append(item, field(3, field(1, []byte("ads")))...)
	group := append(field(1, []byte("TEST")), field(2, item)...)
	group = append(group, field(2, field(2, []byte("skip")))...)
	source := "geosite:test@ads https://test.example/site\nclash https://test.example/rules\nexclude:skip.example.org"
	values, err := subscriptionEntries(source, func(u string) (string, error) {
		if strings.HasSuffix(u, "site") {
			return string(field(1, group)), nil
		}
		return "payload:\n - DOMAIN-SUFFIX,example.org\n - DOMAIN-KEYWORD,matchme\n - DOMAIN-REGEX,^test[0-9]+[.]net$\n - IP-CIDR,1.2.3.0/24", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := store.Runtime{Dir: t.TempDir()}
	id := "9m4e2mr0ui3e8a215n4g"
	u := Update{source: Source{id, KindSubscription, source}, entries: values}
	if _, err = u.SaveStored(st); err != nil {
		t.Fatal(err)
	}
	var c Compiler
	set := c.CompileStored(st, []data.Object{{"id": id, "kind": KindSubscription, "source": source}})
	if got := set.Networks[id]; !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("1.2.3.0/24")}) {
		t.Fatalf("compiled Clash networks = %v, want [1.2.3.0/24]", got)
	}
	for name, want := range map[string]bool{"a.only.test": false, "only.test": true, "sub.example.org": true, "skip.example.org": false, "a.skip.example.org": false, "matchme.net": true, "test12.net": true, "skip.test": false} {
		if got := set.ContainsDomain(id, name); got != want {
			t.Errorf("ContainsDomain(%q) = %t, want %t", name, got, want)
		}
	}
}

func TestOtherCatalogFeeds(t *testing.T) {
	dir := os.Getenv("NETARO_FEED_FIXTURES")
	if dir == "" {
		t.Skip("set NETARO_FEED_FIXTURES to the directory containing the netaro feed samples")
	}
	for file, kind := range map[string]string{
		"v2ray-rules-dat-geoip.dat": "geoip:private", "Iran-v2ray-rules-geoip.dat": "geoip:ir", "raw.githubusercontent.com-blackbook.txt": "domains", ".-phishing_army_blocklist.txt": "domains", ".-cloud.json": "cloud",
	} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, "netaro-catalog-"+file))
			if err != nil {
				t.Fatal(err)
			}
			checkCatalogFeed(t, kind, string(raw), kind != "domains")
		})
	}
}

func TestSubscriptionHistoryAndExceptions(t *testing.T) {
	st := store.Runtime{Dir: t.TempDir()}
	src := Source{testListID, KindSubscription, "cidr https://test.example/net\nexclude:10.1.0.0/16\nexclude:2001:db8::1"}
	values, err := subscriptionEntries(src.Text, func(string) (string, error) { return "10.0.0.0/8\n2001:db8::/32", nil })
	if err != nil {
		t.Fatal(err)
	}
	u := Update{source: src, entries: values}
	if _, err = u.SaveStored(st); err != nil {
		t.Fatal(err)
	}
	current := data.Object{"id": src.ID, "kind": src.Kind, "source": src.Text + "\nhours 5"}
	var c Compiler
	set := c.CompileStored(st, []data.Object{current})
	for address, want := range map[string]bool{"10.1.1.2": false, "10.2.0.1": true, "2001:db8::1": false, "2001:db8::2": true} {
		if set.ContainsIP(src.ID, netip.MustParseAddr(address)) != want {
			t.Error(address)
		}
	}
	// A smaller valid replacement is archived like any other change.
	v := Update{source: src, entries: []string{"test.org"}}
	if _, err = v.SaveStored(st); err != nil {
		t.Fatal(err)
	}
	original, err := src.Restore(st, u.Version())
	if err != nil || original.Version() != u.Version() {
		t.Fatal("incorrect history", err)
	}
	if _, err = original.SaveStored(st); err != nil {
		t.Fatal(err)
	}
	if restored := ReadStored(st, current); len(restored.Domains) != 0 || !slices.Equal(restored.Networks, set.Networks[src.ID]) {
		t.Fatalf("after rollback got %d networks and %v domains, want the %d original networks only", len(restored.Networks), restored.Domains, len(set.Networks[src.ID]))
	}
}

func TestFeedReuseAndRevalidation(t *testing.T) {
	var c FeedCache
	const etag = `"v1"`
	const modified = "Wed, 21 Oct 2015 07:28:00 GMT"
	calls := 0
	useListTestTransport(t, feedTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		gotETag, gotModified := req.Header.Get("If-None-Match"), req.Header.Get("If-Modified-Since")
		if calls == 1 {
			if gotETag != "" || gotModified != "" {
				t.Errorf("initial request sent validators (%q, %q), want empty headers", gotETag, gotModified)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": {etag}, "Last-Modified": {modified}},
				Body:       io.NopCloser(strings.NewReader("one.test\ntwo.test")),
			}, nil
		}
		if gotETag != etag || gotModified != modified {
			t.Errorf("revalidation sent validators (%q, %q), want (%q, %q)", gotETag, gotModified, etag, modified)
		}
		return &http.Response{StatusCode: http.StatusNotModified, Body: http.NoBody}, nil
	}))
	source := Source{testListID, KindSubscription, "domains https://list.example/a"}
	check := func(stage string, wantCalls int) {
		t.Helper()
		u, err := c.Prepare(t.Context(), source, nil, nil)
		if want := []string{"one.test", "two.test"}; err != nil || !slices.Equal(u.entries, want) {
			t.Fatalf("%s: Prepare returned %q, %v, want %q", stage, u.entries, err, want)
		}
		if calls != wantCalls {
			t.Errorf("%s: made %d HTTP requests, want %d", stage, calls, wantCalls)
		}
	}
	check("initial download", 1)
	check("fresh cache", 1)

	key := "\x00https://list.example/a"
	x, ok := c.items.GetIfPresent(key)
	if !ok {
		t.Fatal("missing cached feed before revalidation")
	}
	x.checked = time.Time{}
	c.items.Set(key, x)
	check("revalidation with empty HTTP 304", 2)
	check("fresh cache after revalidation", 2)
}

func TestUnsupportedSubscriptions(t *testing.T) {
	for _, test := range []struct{ format, data string }{
		{"srs", "SRS\x01broken"}, {"geosite:x", "garbage"}, {"geoip:x", ""}, {"clash", "payload: [MATCH]x"}, {"clash", "payload: ['DST-PORT,443']"}, {"domains", "include:unknown"}, {"domains", "regexp:["},
	} {
		_, e := subscriptionEntries(test.format+" https://example.com/data", func(string) (string, error) { return test.data, nil })
		if e == nil {
			t.Errorf("%s unexpectedly accepted", test.format)
		}
	}
}

func TestSlowSubscriptionDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		useListTestTransport(t, feedTransport(func(req *http.Request) (*http.Response, error) {
			reader, writer := io.Pipe()
			go func() {
				select {
				case <-req.Context().Done():
					_ = writer.CloseWithError(req.Context().Err())
				case <-time.After(75 * time.Second):
					_, _ = io.WriteString(writer, "example.org")
					_ = writer.Close()
				}
			}()
			return &http.Response{StatusCode: http.StatusOK, Body: reader}, nil
		}))
		body, err := DownloadFeed(t.Context(), "https://example.com/data", nil)
		if err != nil || body != "example.org" {
			t.Fatalf("slow feed: body=%q err=%v", body, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if _, err := DownloadFeed(ctx, "https://example.com/data", nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller deadline: %v", err)
		}
	})
}

func TestSubscriptionLimits(t *testing.T) {
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "1")
	src := "domains https://example.com/data"
	fetch := func(string) (string, error) { return "one.test\ntwo.test", nil }
	if _, err := subscriptionEntries(src, fetch); err == nil {
		t.Fatal("entry limit ignored")
	}
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "2")
	if _, err := subscriptionEntries(src, fetch); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_FEED_MAX_MIB", "1")
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = feedTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: -1, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.Repeat("a", 1<<20+1)))}, nil
	})
	if _, err := DownloadFeed(t.Context(), "https://example.com/data", nil); err == nil {
		t.Fatal("unbounded chunked response")
	}
	t.Setenv("NETARO_FEED_MAX_MIB", "2")
	if _, err := DownloadFeed(t.Context(), "https://example.com/data", nil); err != nil {
		t.Fatal(err)
	}
}

func TestFeedCacheConcurrentCategories(t *testing.T) {
	var c FeedCache
	var calls [2]atomic.Int32
	via := func(_ context.Context, url, route string) (string, error) {
		if route != testListID {
			return "", fmt.Errorf("unexpected route %q", route)
		}
		switch url {
		case "https://test.example/0":
			calls[0].Add(1)
			return "first.example", nil
		case "https://test.example/1":
			calls[1].Add(1)
			return "second.example", nil
		default:
			return "", fmt.Errorf("unexpected feed URL %q", url)
		}
	}
	var group sync.WaitGroup
	for i := range 32 {
		group.Go(func() {
			category := i % 2
			src := Source{testListID, KindSubscription, fmt.Sprintf("via %s\ndomains https://test.example/%d", testListID, category)}
			u, err := c.Prepare(t.Context(), src, nil, via)
			want := []string{"first.example", "second.example"}[category]
			if err != nil || !slices.Equal(u.entries, []string{want}) {
				t.Errorf("category %d: entries=%q, err=%v, want [%s]", category, u.entries, err, want)
			}
		})
	}
	group.Wait()
	for i := range calls {
		if got := calls[i].Load(); got != 1 {
			t.Errorf("category %d: %d downloads, want 1", i, got)
		}
	}
}

func TestSubscriptionEffectiveQuota(t *testing.T) {
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "1")
	src := strings.Repeat("domains https://example.com/data\n", 17) + strings.Repeat("one.test\n", 5001)
	values, err := subscriptionEntries(src, func(string) (string, error) { return "one.test", nil })
	if err != nil || !slices.Equal(values, []string{"one.test"}) {
		t.Fatalf("duplicate destinations at quota 1 = %q, %v, want only one.test", values, err)
	}
}

func TestSubscriptionManyIPExceptions(t *testing.T) {
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "0")
	var source strings.Builder
	source.WriteString("cidr https://example.com/net\nexclude:10.1.0.0/16\nexclude:10.1.0.5\n")
	for i := range 128 {
		fmt.Fprintf(&source, "exclude:10.0.0.%d\n", 2*i)
	}
	values, err := subscriptionEntries(source.String(), func(string) (string, error) { return "10.0.0.0/24\n10.1.0.0/24\n2001:db8::/32", nil })
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, 1, 129)
	want[0] = "2001:db8::/32"
	for i := range 128 {
		want = append(want, fmt.Sprintf("10.0.0.%d/32", 2*i+1))
	}
	slices.Sort(want)
	slices.Sort(values)
	if len(values) != len(want) {
		t.Fatalf("got %d entries, want 128 odd IPv4 hosts and the original IPv6 network", len(values))
	}
	for i, v := range values {
		if v != want[i] {
			t.Fatalf("sorted entry %d = %q, want %q", i, v, want[i])
		}
	}
}

func TestSubscriptionDomainExclusionsAndQuota(t *testing.T) {
	const src = "domains https://example.com/data\nexclude:skip.example.org"
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "0")
	for _, body := range []string{"skip.example.org", "full:a.skip.example.org", "skip.example.org\nfull:a.skip.example.org"} {
		if entries, err := subscriptionEntries(src, func(string) (string, error) { return body, nil }); err == nil {
			t.Errorf("accepted empty subscription %v", entries)
		}
	}
	t.Setenv("NETARO_FEED_MAX_ENTRIES", "1")
	entries, err := subscriptionEntries(src, func(string) (string, error) { return "example.org\nskip.example.org", nil })
	if err != nil {
		t.Fatal(err)
	}
	set := Update{source: Source{testListID, KindSubscription, src}, entries: entries}.ApplyTo(policy.Lists{})
	if !set.ContainsDomain(testListID, "other.example.org") || set.ContainsDomain(testListID, "skip.example.org") {
		t.Fatal(entries)
	}
}

func TestFeedCacheIndependentCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c FeedCache
		src := Source{testListID, KindSubscription, "via " + testListID + "\ndomains https://test.example/feed"}
		var calls atomic.Int32
		via := func(ctx context.Context, _, _ string) (string, error) {
			if calls.Add(1) == 1 {
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "example.org", nil
		}
		start := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := c.Prepare(ctx, src, nil, via)
				done <- err
			}()
			synctest.Wait()
			return done
		}
		leader, stop := context.WithCancel(t.Context())
		defer stop()
		first := start(leader)
		short, cancel := context.WithCancel(t.Context())
		waiter := start(short)
		active := start(t.Context())
		cancel()
		synctest.Wait()
		select {
		case err := <-waiter:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled waiter: %v", err)
			}
		default:
			t.Error("canceled waiter still blocked on another download")
		}
		stop()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("leader: %v", err)
		}
		if err := <-active; err != nil {
			t.Errorf("active request inherited cancellation: %v", err)
		}
	})
}

type feedTransport func(*http.Request) (*http.Response, error)

func (f feedTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func checkCatalogFeed(t *testing.T, kind, body string, networks bool) {
	t.Helper()
	values, err := subscriptionEntries(kind+" https://example.com/data", func(string) (string, error) { return body, nil })
	if err != nil {
		t.Fatalf("parse %s: %v", kind, err)
	}
	if len(values) == 0 {
		t.Fatalf("%s produced no destinations", kind)
	}
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if networks && (err != nil || p.Masked() != p) {
			t.Fatalf("%s: expected a canonical network, got %q", kind, value)
		}
		if !networks && (value == "" || err == nil) {
			t.Fatalf("%s: expected a domain rule, got %q", kind, value)
		}
	}
}

func TestClashSubdomainsUseCanonicalNames(t *testing.T) {
	const source = "clash https://test.example/rules\nexclude:skip.example.org"
	entries, err := subscriptionEntries(source, func(string) (string, error) {
		return "payload: ['*.Example.ORG', '.Bücher.example', '+.Both.example']", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	lists := policy.Lists{Domains: map[string][]string{testListID: entries}}
	lists.PrepareIndex()
	for name, want := range map[string]bool{
		"example.org": false, "foo.example.org": true, "deep.foo.example.org": true,
		"skip.example.org": false, "www.skip.example.org": false, "badexample.org": false,
		"xn--bcher-kva.example": false, "shop.xn--bcher-kva.example": true,
		"both.example": true, "shop.both.example": true,
	} {
		if got := lists.ContainsDomain(testListID, name); got != want {
			t.Errorf("ContainsDomain(%q) = %t, want %t", name, got, want)
		}
	}
}

func TestClashFullyExcludedWildcardIsEmpty(t *testing.T) {
	const source = "clash https://test.example/rules\nexclude:example.org"
	_, err := subscriptionEntries(source, func(string) (string, error) {
		return "payload: ['*.example.org']", nil
	})
	if !errors.Is(err, errFormat) {
		t.Fatalf("fully excluded subscription should not replace the active list: %v", err)
	}
}
