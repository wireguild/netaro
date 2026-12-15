package routelist

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/etag"
)

const (
	// FeedTimeout leaves time for large GeoSite databases within a subscription refresh.
	FeedTimeout = 3 * time.Minute

	minDownloadedPrefixBits = 8
	feedLimitEnv            = "NETARO_FEED_MAX_MIB"
	defaultFeedLimitMiB     = 128
	defaultListLimitMiB     = 64
)

// Update holds the result of preparing a routing list.
type Update struct {
	source      Source
	entries     []string
	partial     error
	manualFirst string
}

type listConnectionError struct{ error }

type listBuilder struct {
	ctx         context.Context
	route       *DownloadRoute
	addresses   Addresses
	alternate   func(context.Context, string) (string, error)
	seen        map[string]bool
	entries     []string
	manualFirst string
	partial     error
}

// Unwrap returns the underlying connection error.
func (e listConnectionError) Unwrap() error { return e.error }

// Prepare parses and downloads a source without touching the on-disk cache.
func Prepare(ctx context.Context, input Source, route *DownloadRoute, alternate func(context.Context, string) (string, error)) (Update, error) {
	return ProviderAddresses(nil).Prepare(ctx, input, route, alternate)
}

// Prepare builds a list update using the configured provider addresses.
func (addresses Addresses) Prepare(ctx context.Context, input Source, route *DownloadRoute, alternate func(context.Context, string) (string, error)) (Update, error) {
	if err := ctx.Err(); err != nil {
		return Update{}, err
	}

	b := listBuilder{ctx: ctx, route: route, addresses: addresses, alternate: alternate, seen: make(map[string]bool)}

	var err error

	switch input.Kind {
	case KindSubscription:
		err = b.loadSubscription(input.Text)
	case KindDomains:
		err = b.loadDomains(input.Text)
	case KindCountry:
		err = b.loadCountry(input.Text)
	case KindASN:
		err = b.loadASN(input.Text)
	case KindURL:
		err = b.loadURL(input.Text)
	default:
		b.add(networkTexts(input.Text, false))
	}

	if err != nil {
		return Update{}, err
	}

	if err := ctx.Err(); err != nil {
		return Update{}, err
	}

	if len(b.entries) == 0 {
		return Update{}, errors.New("list contains no usable entries")
	}

	slices.Sort(b.entries)

	return Update{source: input, entries: b.entries, partial: b.partial, manualFirst: b.manualFirst}, nil
}

// Download retrieves a routing list through the selected route.
func Download(ctx context.Context, target string, route *DownloadRoute) (string, error) {
	return download(ctx, target, route, nil)
}

// DownloadFeed retrieves a subscription feed through the selected route.
func DownloadFeed(ctx context.Context, target string, route *DownloadRoute) (string, error) {
	return download(ctx, target, route, &snapshot{})
}

func (b *listBuilder) addEntry(v string) {
	if !b.seen[v] {
		b.seen[v] = true
		b.entries = append(b.entries, v)
	}
}

func (b *listBuilder) add(values []string) {
	for _, v := range values {
		b.addEntry(v)
	}
}

func (b *listBuilder) fallback(address string, err error) (string, error) {
	scheme, _, _ := strings.Cut(address, "://")
	if b.alternate != nil && strings.EqualFold(scheme, schemeHTTPS) {
		var connectionErr listConnectionError
		if errors.As(err, &connectionErr) && b.ctx.Err() == nil {
			if other, fail := b.alternate(b.ctx, address); fail == nil {
				return other, nil
			} else {
				return "", errors.Join(err, fail)
			}
		}
	}

	return "", err
}

// Decode the bounded response directly. Never publish prefixes from
// a failed or truncated document, even if its first array was valid.
func (b *listBuilder) fetchJSON(address string, dst any) error {
	_, err := downloadWith(b.ctx, address, b.route, nil, func(r *io.LimitedReader) error {
		return jsonv2.UnmarshalRead(r, dst, json.DefaultOptionsV1())
	})
	if err == nil {
		return nil
	}

	text, err := b.fallback(address, err)
	if err != nil {
		return err
	}

	return json.Unmarshal([]byte(text), dst)
}

// Usability is per provider, while deduplication spans all ASNs.
func (b *listBuilder) addPrefixes(text string) bool {
	usable := false

	for line := range strings.SplitSeq(text, "\n") {
		networkLine(line, func(p netip.Prefix) {
			if p.Bits() >= minDownloadedPrefixBits {
				usable = true

				b.addEntry(p.String())
			}
		})
	}

	return usable
}

func (b *listBuilder) ipverse(address string) bool {
	var response struct{ Prefixes struct{ IPv4, IPv6 []string } }
	if b.fetchJSON(address, &response) != nil {
		return false
	}

	usable := false

	for _, family := range [][]string{response.Prefixes.IPv4, response.Prefixes.IPv6} {
		for _, prefix := range family {
			if b.addPrefixes(prefix) {
				usable = true
			}
		}
	}

	return usable
}

// Keep only complete batches of lines and the unfinished tail. The
// alternate transport returns a string, so use the same parser there.
func (b *listBuilder) stream(address string, consume func(string)) error {
	_, err := downloadWith(b.ctx, address, b.route, nil, func(r *io.LimitedReader) error {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(nil, int(r.N)+1)
		scanner.Split(networkBatch)

		for scanner.Scan() {
			if err := b.ctx.Err(); err != nil {
				return err
			}

			consume(scanner.Text())
		}

		return scanner.Err()
	})
	if err == nil {
		return nil
	}

	text, err := b.fallback(address, err)
	if err == nil {
		consume(text)
	}

	return err
}

func (b *listBuilder) loadSubscription(source string) error {
	values, err := subscriptionEntries(source, func(address string) (string, error) {
		text, err := DownloadFeed(b.ctx, address, b.route)
		if err != nil {
			return b.fallback(address, err)
		}

		return text, nil
	})
	if err != nil {
		return err
	}

	b.add(values)

	return nil
}

func (b *listBuilder) loadDomains(source string) error {
	urls, manual := DomainSources(source)
	b.add(ParseDomains(manual))

	if len(urls) == 0 && len(b.entries) != 0 {
		b.manualFirst = b.entries[0]
	}

	for _, address := range urls {
		start := len(b.entries)
		usable := false
		err := b.stream(address, func(batch string) {
			visitDomains(batch, func(name string) {
				usable = true

				if !b.seen[name] {
					// A single retained token must not pin a whole input batch.
					name = strings.Clone(name)
					b.seen[name] = true
					b.entries = append(b.entries, name)
				}
			})
		})

		if cancelErr := b.ctx.Err(); cancelErr != nil {
			return cancelErr
		}

		if err != nil {
			// Roll back this source only, including any parent domains
			// that would otherwise hide names from successful sources.
			for _, name := range b.entries[start:] {
				delete(b.seen, name)
			}

			clear(b.entries[start:])
			b.entries = b.entries[:start]
			b.partial = errors.Join(b.partial, err)
		} else if !usable {
			b.partial = errors.Join(b.partial, errors.New("domain source contains no usable entries"))
		}
	}

	b.entries = compactDomains(b.entries, b.seen)
	if b.partial != nil && len(b.entries) == 0 {
		return b.partial
	}

	return nil
}

func (b *listBuilder) loadCountry(source string) error {
	if len(source) != 2 || !ascii.All(source, ascii.Lower) {
		return errors.New("invalid country code")
	}

	for _, key := range []string{KindCountry, countryBackupProvider} {
		if b.ipverse(b.addresses.country(key, source)) {
			break
		}
	}

	if len(b.entries) == 0 {
		for _, key := range []string{countryIPv4Provider, countryIPv6Provider} {
			err := b.stream(b.addresses.country(key, source), func(batch string) {
				b.addPrefixes(batch)
			})
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (b *listBuilder) loadASN(source string) error {
	for _, num := range ParseASNs(source) {
		if b.ipverse(b.addresses.asn(KindASN, num)) {
			continue
		}

		var ripestat struct {
			Data struct{ Prefixes []struct{ Prefix string } }
		}
		if err := b.fetchJSON(b.addresses.asn(asnBackupProvider, num), &ripestat); err != nil {
			return err
		}

		usable := false

		for _, row := range ripestat.Data.Prefixes {
			if b.addPrefixes(row.Prefix) {
				usable = true
			}
		}

		if !usable {
			return fmt.Errorf("AS%s has no usable IP prefixes", num)
		}
	}

	return nil
}

func (b *listBuilder) loadURL(source string) error {
	prefixes := make(map[prefixKey]struct{})

	for address := range strings.FieldsSeq(source) {
		usable := false
		visit := func(p netip.Prefix) {
			if p.Bits() >= minDownloadedPrefixBits {
				usable = true
				prefixes[networkKey(p)] = struct{}{}
			}
		}

		err := b.stream(address, func(batch string) {
			for line := range strings.SplitSeq(batch, "\n") {
				networkLine(line, visit)
			}
		})
		if err != nil {
			return err
		}

		if !usable {
			return errors.New("network source contains no usable IP prefixes")
		}
	}

	b.entries = make([]string, 0, len(prefixes))
	for p := range prefixes {
		b.entries = append(b.entries, p.prefix().String())
	}

	return nil
}

// Group complete lines so conversion to string costs one allocation per
// buffer instead of one per prefix. Keep the unfinished line for the next read.
func networkBatch(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}

	if end := bytes.LastIndexByte(data, '\n'); end >= 0 {
		return end + 1, data[:end], nil
	}

	return 0, nil, nil
}

func download(ctx context.Context, target string, route *DownloadRoute, previous *snapshot) (string, error) {
	return downloadWith(ctx, target, route, previous, nil)
}

func validateListURL(u *url.URL) error {
	if (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid list URL")
	}

	return nil
}

// A streaming consumer must read to EOF. It receives the same byte limit as
// buffered downloads and its results are discarded if the download fails.
func downloadWith(ctx context.Context, target string, route *DownloadRoute, previous *snapshot, consume func(*io.LimitedReader) error) (string, error) {
	const (
		maxRedirects = 5
		listTimeout  = 20 * time.Second
	)

	maxDownloadBytes := downloadLimit("NETARO_LIST_MAX_MIB", defaultListLimitMiB)
	timeout := listTimeout

	if previous != nil {
		maxDownloadBytes = downloadLimit(feedLimitEnv, defaultFeedLimitMiB)
		timeout = FeedTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}

	if err = validateListURL(req.URL); err != nil {
		return "", err
	}

	if previous != nil && previous.text != "" {
		if previous.etag != "" {
			req.Header.Set(etag.IfNoneMatchHeader, previous.etag)
		}

		if previous.modified != "" {
			req.Header.Set("If-Modified-Since", previous.modified)
		}
	}

	allowed := explicitPrivateListAddress(req.URL)

	h := http.Client{
		Transport: route.transport(allowed),
		CheckRedirect: func(r *http.Request, prior []*http.Request) error {
			if len(prior) > maxRedirects {
				return errors.New("too many list redirects")
			}

			if err := validateListURL(r.URL); err != nil {
				return err
			}

			return checkListRedirect(prior[0].URL, prior[len(prior)-1].URL, r.URL, allowed)
		},
	}
	defer h.CloseIdleConnections()

	res, err := h.Do(req)
	// Retry a timed-out connection once, before consuming any response.
	// Both attempts share the download deadline and destination checks.
	if dial, ok := errors.AsType[*net.OpError](err); ok && dial.Op == "dial" && dial.Timeout() && ctx.Err() == nil {
		res, err = h.Do(req.Clone(ctx))
	}

	if err != nil {
		if requestErr, ok := errors.AsType[*url.Error](err); ok {
			err = requestErr.Err
		}

		if errors.Is(err, errListDestination) {
			return "", err
		}

		return "", listConnectionError{err}
	}

	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	if previous != nil && previous.text != "" && res.StatusCode == http.StatusNotModified {
		return previous.text, nil
	}

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("list HTTP %d", res.StatusCode)
	}

	if res.ContentLength > int64(maxDownloadBytes) {
		return "", fmt.Errorf("list exceeds %d MiB", maxDownloadBytes>>20)
	}

	body := &io.LimitedReader{R: res.Body, N: int64(maxDownloadBytes) + 1}

	var b strings.Builder

	if consume != nil {
		err = consume(body)
	} else {
		if res.ContentLength > 0 {
			b.Grow(int(res.ContentLength))
		}

		_, err = io.Copy(&b, body)
	}

	if err != nil {
		return "", err
	}

	if body.N == 0 {
		return "", fmt.Errorf("list exceeds %d MiB", maxDownloadBytes>>20)
	}

	if previous != nil {
		previous.etag = res.Header.Get(etag.ETagHeader)
		previous.modified = res.Header.Get("Last-Modified")
	}

	return b.String(), nil
}

func networkTexts(text string, downloaded bool) []string {
	out := []string{}

	for _, p := range ParseNetworks(text) {
		if !downloaded || p.Bits() >= minDownloadedPrefixBits {
			out = append(out, p.String())
		}
	}

	return out
}

func downloadLimit(key string, defaultMiB int) int {
	n, err := strconv.Atoi(os.Getenv(key))
	if err != nil || n < 1 || n > int(^uint(0)>>1)>>20 {
		n = defaultMiB
	}

	return n << 20
}
