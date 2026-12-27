package master

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/routelist"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	listStale         = "list.stale"
	listDecodeError   = "list.decode"
	listEntriesError  = "list.entries"
	listSourceInvalid = "list.source.invalid"
	saveAction        = "save"
	impactAction      = "impact"
	scheduleAction    = "list-schedule"
)

const (
	restoreList = "restore"
	cloudFormat = "cloud"
	httpsScheme = "https"
	listPath    = "/console/lists"
)

type routeList struct {
	Name         string
	ID           uuid.UUID
	Source       string
	Entries      string
	Updated      int64
	Count        int
	Failed       bool
	NetworksOnly bool
}

// Accumulate normalized records once in publication order. The same sink
// accepts text and streamed records from the binary decoders.
type listSink struct {
	text strings.Builder
	seen map[string]struct{}
}

func (s *listSink) append(name string) error {
	if _, ok := s.seen[name]; ok {
		return nil
	}
	// Bound normalized output as well as downloaded bytes (including
	// compressed feeds and subscriptions assembled from several sources).
	if len(s.seen)%1024 == 0 && (int64(s.text.Len())+int64(len(s.seen))*48 > listBudget() || membudget.Current().Level == membudget.Critical) {
		return domain.ErrInvalid
	}

	if s.seen == nil {
		s.seen = map[string]struct{}{}
	}

	s.seen[name] = struct{}{}
	if s.text.Len() > 0 {
		s.text.WriteByte('\n')
	}

	s.text.WriteString(name)

	return nil
}

func numericListName(name string) bool {
	return strings.Trim(name, "0123456789.") == ""
}

func (s *listSink) add(line string) error {
	name, _, _ := strings.Cut(line, "#")

	name = strings.TrimSpace(name)
	if name == "" || strings.HasPrefix(name, "!") {
		return nil
	}

	if domain.IsPattern(name) {
		if _, err := domain.CompilePattern(name); err != nil {
			return err
		}
	} else {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if name == "" {
			return nil
		}

		if strings.Contains(name, "/") {
			prefix, err := netip.ParsePrefix(name)
			if err != nil || !domain.ValidIP(prefix.Addr()) || prefix.Bits() == 0 {
				return domain.ErrInvalid
			}

			name = prefix.Masked().String()
		} else if ip, err := netip.ParseAddr(name); err == nil {
			if !domain.ValidIP(ip) {
				return domain.ErrInvalid
			}

			name = netip.PrefixFrom(ip, ip.BitLen()).String()
		} else if !validHost(name) || !strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") {
			return domain.ErrInvalid
		}
	}

	return s.append(name)
}

func (s *listSink) result() (string, error) {
	if s.text.Len() == 0 {
		return "", domain.ErrInvalid
	}

	return s.text.String(), nil
}

func listEntries(raw string) (string, error) {
	var s listSink
	s.text.Grow(len(raw))

	for line := range strings.SplitSeq(raw, "\n") {
		if err := s.add(line); err != nil {
			return "", err
		}
	}

	return s.result()
}

func readListEntries(input io.Reader) (string, error) {
	var s listSink

	bounded := &io.LimitedReader{R: input, N: listBudget() + 1}

	reader := bufio.NewReader(bounded)
	for {
		line, err := reader.ReadString('\n')

		if bounded.N == 0 {
			return "", domain.ErrInvalid
		}

		if err != nil && err != io.EOF {
			return "", listDownloadError(err)
		}

		if len(line) == 0 {
			break
		}

		if e := s.add(line); e != nil {
			return "", e
		}

		if err == io.EOF {
			break
		}
	}

	return s.result()
}

//nolint:gochecknoglobals // Fixed exclusions in addition to the shared egress policy.
var listExclusions = [...]netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/23"),
}

func listTarget(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsInterfaceLocalMulticast() || domain.BlockedDestination(ip) {
		return false
	}

	for _, prefix := range listExclusions {
		if prefix.Contains(ip) {
			return false
		}
	}

	return true
}

func (n *Master) dialList(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" {
		return nil, domain.ErrInvalid
	}

	resolver, err := n.panelResolver(ctx)
	if err != nil {
		return nil, err
	}

	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}

	lastErr := domain.ErrInvalid

	for _, ip := range ips {
		if listTarget(ip) {
			conn, e := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return syncwire.ProgressConn{Conn: conn}, nil
			}

			lastErr = e
		}
	}

	return nil, lastErr
}

type listError struct {
	Code   string `json:"code"`
	Line   int    `json:"line,omitempty"`
	Status int    `json:"status,omitempty"`
}

func (e *listError) Error() string { return e.Code }

func listTimeout(err error) bool {
	e, ok := errors.AsType[net.Error](err)
	return ok && e.Timeout() || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

func listDownloadError(err error) error {
	var dns *net.DNSError
	switch {
	case listTimeout(err):
		return &listError{Code: "list.timeout"}
	case errors.As(err, &dns):
		return &listError{Code: "list.dns"}
	default:
		return &listError{Code: "list.download"}
	}
}

func (n *Master) fetchList(ctx context.Context, source string) (string, error) {
	ctx, cleanup := cacheFeeds(ctx)
	defer cleanup()

	var result listSink

	appendPart := func(part string) error {
		for entry := range strings.SplitSeq(part, "\n") {
			if err := result.append(entry); err != nil {
				return err
			}
		}

		return nil
	}

	remote := false

	i := 0
	for line := range strings.SplitSeq(source, "\n") {
		i++

		line = strings.TrimSpace(line)

		entry, full := strings.CutPrefix(line, domain.PatternFull+":")
		if full || strings.HasPrefix(line, domain.PatternDomain+":") {
			if full {
				// Reject networks and nested selectors before parsing as a bare name.
				name, _, _ := strings.Cut(entry, "#")

				name = strings.TrimSpace(name)
				if strings.ContainsAny(name, "/:") {
					return "", &listError{Code: listSourceInvalid, Line: i}
				}

				if routelist.NeedsExactSelector(name) {
					entry = domain.PatternFull + ":" + strings.TrimSuffix(name, ".")
				}
			}

			normalized, err := listEntries(entry)
			if err != nil {
				return "", &listError{Code: listSourceInvalid, Line: i}
			}

			if err := appendPart(normalized); err != nil {
				return "", err
			}

			continue
		}

		part, err := n.fetchSource(ctx, line)
		if err != nil {
			var detail *listError
			if !errors.As(err, &detail) {
				detail = &listError{Code: listSourceInvalid}
			}

			detail.Line = i

			return "", detail
		}

		if i == 1 && !strings.Contains(source, "\n") {
			return part, nil
		}

		remote = true

		if err := appendPart(part); err != nil {
			return "", err
		}
	}

	if !remote {
		return "", &listError{Code: "list.remote.required"}
	}

	return result.result()
}

func feedRedirect(req *http.Request, via []*http.Request) error {
	// Match net/http's default bound even if each redirect has a new URL.
	if len(via) >= 10 {
		return http.ErrUseLastResponse
	}

	u := req.URL
	if len(via) > 0 && via[0].URL.Host == "github.com" && u.Scheme == httpsScheme && u.User == nil && (u.Host == "github.com" || u.Host == "release-assets.githubusercontent.com") {
		for _, previous := range via {
			if previous.URL.Host == u.Host && previous.URL.RequestURI() == u.RequestURI() {
				return http.ErrUseLastResponse
			}
		}

		return nil
	}

	return http.ErrUseLastResponse
}

func (n *Master) fetchSource(ctx context.Context, source string) (string, error) {
	kind, value, _ := strings.Cut(source, ":")
	if kind == feedCountry || kind == feedASN {
		return n.fetchNetworks(ctx, kind, value)
	}

	return n.fetchFeed(ctx, source, "")
}

func (n *Master) fetchFeed(ctx context.Context, source, provider string) (string, error) {
	source, spec, _ := strings.Cut(source, "#")
	format, category, _ := strings.Cut(spec, ":")

	switch format {
	case "geoip", "geosite":
		if category == "" || strings.ContainsAny(category, "#:/? \t\n\r") {
			return "", domain.ErrInvalid
		}
	case "srs", cloudFormat:
		if spec != format {
			return "", domain.ErrInvalid
		}
	case "":
		if spec != "" {
			return "", domain.ErrInvalid
		}
	default:
		return "", domain.ErrInvalid
	}

	u, err := url.Parse(source)
	if err != nil || u.Scheme != httpsScheme || !validHost(u.Host) || u.User != nil || (u.RawQuery != "" && (provider != feedASNBackup || !strings.HasPrefix(u.RawQuery, "resource=AS") || !validNetworkSource(feedASN, strings.TrimPrefix(u.RawQuery, "resource=AS")))) || u.Fragment != "" {
		return "", domain.ErrInvalid
	}

	cache, _ := ctx.Value(feedCacheKey{}).(*feedCache)

	geo := cache != nil && (format == "geoip" || format == "geosite")
	if geo && cache.files[source] != nil {
		return cache.decode(source, format, category)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil) // #nosec G704 -- HTTPS only, dialList checks each resolved IP before connecting.
	if err != nil {
		return "", err
	}

	client := http.Client{
		CheckRedirect: feedRedirect,
		Transport: &http.Transport{
			TLSClientConfig: syncwire.HTTPSConfig(), TLSHandshakeTimeout: time.Minute, ResponseHeaderTimeout: time.Minute,
			DialContext:            n.dialList,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16384,
		},
	}

	defer client.CloseIdleConnections()

	resp, err := client.Do(req) // #nosec G704 -- dialList also checks every allowed redirect.
	if err != nil {
		return "", listDownloadError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", &listError{Code: "list.http", Status: resp.StatusCode}
	}

	if geo {
		if err = cache.store(source, resp.Body); err != nil {
			return "", feedDecodeError(err)
		}

		return cache.decode(source, format, category)
	}

	return decodeFeed(resp.Body, provider, format, category)
}

func feedDecodeError(err error) error {
	if listTimeout(err) {
		return listDownloadError(err)
	}

	return &listError{Code: listDecodeError}
}

// Binary decoders report malformed and interrupted input alike. Keep the
// underlying read error so the panel can distinguish a download timeout.
type binaryFeedReader struct {
	io.Reader
	err error
}

func (r *binaryFeedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}

	return n, err
}

func decodeFeed(body io.Reader, provider, format, category string) (string, error) {
	if provider != "" || format == cloudFormat {
		entries, err := readNetworkEntries(body, provider)
		if err != nil {
			if detail, ok := errors.AsType[*listError](err); ok {
				return "", detail
			}

			return "", feedDecodeError(err)
		}

		return entries, nil
	}

	if format == "" {
		result, err := readListEntries(body)

		var detail *listError
		if err != nil && !errors.As(err, &detail) {
			return "", &listError{Code: listEntriesError}
		}

		return result, err
	}

	var (
		sink    listSink
		invalid bool
	)

	input := &binaryFeedReader{Reader: body}

	err := routelist.DecodeInto(input, format, category, func(line string) error {
		e := sink.add(line)
		invalid = e != nil

		return e
	})
	if invalid || err == nil && sink.text.Len() == 0 {
		return "", &listError{Code: listEntriesError}
	}

	if err != nil || input.err != nil {
		return "", feedDecodeError(input.err)
	}

	return sink.result()
}

func (n *Master) routeLists(ctx context.Context) ([]routeList, error) {
	rows, err := n.RouteLists(ctx)
	if err != nil {
		return nil, err
	}

	return readList(rows, listForAPI)
}

func (n *Master) lists(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		n.subscriptionInfo(w, r)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	// Keep small administrative actions (including delete and scheduling)
	// available even while an import is consuming the memory budget.
	large := r.ContentLength < 0 || r.ContentLength > 64<<10
	if large {
		if !n.admitList(w) {
			return
		}
		defer n.endImport()
	}

	r.Body = http.MaxBytesReader(w, r.Body, listBudget())
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "list exceeds memory budget", http.StatusRequestEntityTooLarge)
			return
		}

		http.Error(w, "invalid", http.StatusBadRequest)

		return
	}

	if !large {
		switch r.PostForm.Get("action") {
		case saveAction, restoreList, feedCountry, impactAction, "expand":
			if !n.admitList(w) {
				return
			}
			defer n.endImport()
		}
	}

	n.listAction(w, r)
}

func (n *Master) listAction(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm.Get

	// Remote downloads can outlast the panel's normal response deadline.
	// Keep the request context so disconnecting still cancels the download.
	if f("action") == feedCountry || (f("action") == saveAction && strings.TrimSpace(f("source")) != "") {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	}

	if f("action") == impactAction || f("action") == feedCountry {
		if f("action") == impactAction {
			n.previewPolicy(w, r)
			return
		}

		n.countryList(w, r)

		return
	}

	previous, err := strconv.ParseInt(f("updated"), 10, 64)
	if err == nil && f("action") == scheduleAction {
		if n.saveListSchedule(r, previous) != nil {
			http.Error(w, "invalid or stale schedule", http.StatusConflict)
			return
		}

		w.WriteHeader(http.StatusNoContent)

		return
	}

	if err == nil && f("action") == "preferences" {
		if n.savePreferences(r, previous) != nil {
			http.Error(w, "invalid or stale preferences", http.StatusConflict)
			return
		}

		w.WriteHeader(http.StatusNoContent)

		return
	}

	if err == nil && f("action") == "providers" {
		if n.updateProviders(r.Context(), previous, f("addresses")) != nil {
			http.Error(w, "invalid or stale addresses", http.StatusConflict)
			return
		}

		w.WriteHeader(http.StatusNoContent)

		return
	}

	id := domain.LookupID(f("id"))
	if f("id") == "" && f("action") == saveAction && previous == 0 && validName(strings.TrimSpace(f("name"))) {
		id = domain.NewID()
	}

	if err != nil || !domain.IsID(id) {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	v := routeList{Name: strings.TrimSpace(f("name")), ID: id, Source: strings.TrimSpace(f("source")), Entries: f("entries"), Updated: previous}
	if f("action") == restoreList {
		v.Entries = f("version")
	}

	if f("action") == "expand" {
		n.expandList(w, r, v)
		return
	}

	if err = n.writeList(r.Context(), v, f("action")); err != nil {
		var detail *listError
		if !errors.As(err, &detail) {
			detail = &listError{Code: "list.write"}
		}

		w.Header().Set("Content-Type", jsonType)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(detail)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (n *Master) writeList(ctx context.Context, v routeList, op string) error {
	var err error

	if op == saveAction {
		if v.Source != "" {
			v.Entries, err = n.fetchList(ctx, v.Source)
		} else {
			v.Entries, err = listEntries(v.Entries)
		}

		if err != nil {
			if errors.Is(err, domain.ErrInvalid) || v.Source == "" {
				return &listError{Code: listEntriesError}
			}

			return err
		}
	} else if op != removeAction && op != restoreList {
		return domain.ErrInvalid
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	if op == saveAction && v.Updated == 0 {
		if err = saveName(tx, v.ID, v.Name); err != nil {
			return err
		}
	}

	var result sql.Result

	switch {
	case op == restoreList:
		var old nodestore.ListRecord

		old, err = nodestore.HistoricalList(ctx, tx, v.ID, v.Entries)
		if err != nil {
			return err
		}

		result, err = nodestore.ReplaceList(ctx, tx, old.Source, old.Entries, v.ID, v.Updated)
	case op == removeAction:
		result, err = nodestore.DeleteList(ctx, tx, v.ID, v.Updated)
	case v.Updated == 0:
		result, err = nodestore.InsertList(ctx, tx, v.ID, v.Source, v.Entries)
	default:
		result, err = nodestore.ReplaceList(ctx, tx, v.Source, v.Entries, v.ID, v.Updated)
	}

	if err != nil {
		return err
	}

	if count, e := result.RowsAffected(); e != nil {
		return e
	} else if count != 1 {
		return &listError{Code: listStale}
	}

	return commitChanges(tx, uuid.Nil(), []Change{{Action: "list." + op, Resource: domain.Resource{ID: v.ID}}})
}

// Refresh only the catalogue. Publishing changes to active policies requires review.
func (n *Master) refreshLists(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		if membudget.Current().Level >= membudget.Defer {
			timer.Reset(time.Minute)
			continue
		}

		delay := time.Hour
		prefs, prefErr := nodestore.ReadPreferences(ctx, n.DB)

		lists, err := n.listSummaries(ctx)
		if err == nil && prefErr == nil && prefs.ListHours > 0 {
			batch, cleanup := cacheFeeds(ctx)

			for _, v := range lists {
				if v.Source == "" || (time.Now().Unix()-v.Updated)/3600 < prefs.ListHours {
					continue
				}

				state := membudget.Current()
				if !n.beginImport(state) {
					delay = time.Minute
					break
				}

				if state.Level >= membudget.Trim {
					cleanup()
					batch, cleanup = cacheFeeds(ctx)
				}

				err = n.writeList(batch, v, saveAction)
				n.endImport()

				if err != nil && membudget.Current().Level < membudget.Defer {
					_, _ = n.MarkListFailed(ctx, v.ID, v.Updated)
				}
			}

			cleanup()
		}

		timer.Reset(delay)
	}
}

func listForAPI(v *routeList, row nodestore.ListRecord) error {
	*v = routeList(row)
	if v.Name == "" && v.ID != uuid.Nil() {
		v.Name = v.ID.String()
	}

	return nil
}
