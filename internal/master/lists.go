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

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/routelist"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	listEntriesError = "list.entries"
	saveAction       = "save"
	impactAction     = "impact"
	scheduleAction   = "list-schedule"
)

const (
	restoreList = "restore"
	cloudFormat = "cloud"
	httpsScheme = "https"
	listPath    = "/console/lists"
)

type routeList struct {
	Name         string
	ID           string
	Source       string
	Entries      string
	Updated      int64
	Count        int
	Failed       bool
	NetworksOnly bool
}

func listEntries(raw string) (string, error) {
	return readListEntries(strings.NewReader(raw))
}

func readListEntries(input io.Reader) (string, error) {
	var entries []string

	seen := map[string]bool{}

	reader := bufio.NewReader(input)
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return "", listDownloadError(readErr)
		}

		if len(line) == 0 {
			break
		}

		name, _, _ := strings.Cut(line, "#")

		name = strings.TrimSpace(name)
		if strings.HasPrefix(name, "!") {
			continue
		}

		match, err := domain.CompilePattern(name)
		if err != nil {
			return "", err
		}

		if match != nil {
			if !seen[name] {
				entries = append(entries, name)
				seen[name] = true
			}

			continue
		}

		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if name == "" {
			continue
		}

		if ip, e := netip.ParseAddr(name); e == nil {
			name = netip.PrefixFrom(ip, ip.BitLen()).String()
		}

		if prefix, e := netip.ParsePrefix(name); e == nil {
			if !domain.ValidIP(prefix.Addr()) || prefix.Bits() == 0 {
				return "", domain.ErrInvalid
			}

			name = prefix.Masked().String()
		} else if !validHost(name) || !strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") {
			return "", domain.ErrInvalid
		}

		if !seen[name] {
			entries = append(entries, name)
			seen[name] = true
		}
	}

	if len(entries) == 0 {
		return "", domain.ErrInvalid
	}

	return strings.Join(entries, "\n"), nil
}

func listTarget(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsInterfaceLocalMulticast() {
		return false
	}

	for part := range strings.SplitSeq(domain.BlockedIPv4+","+domain.BlockedIPv6+",192.0.0.0/24,198.18.0.0/15,2002::/16,2001::/23", ",") {
		if netip.MustParsePrefix(part).Contains(ip) {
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

	for _, ip := range ips {
		if listTarget(ip) {
			conn, e := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return syncwire.ProgressConn{Conn: conn}, nil
			}
		}
	}

	return nil, domain.ErrInvalid
}

type listError struct {
	Code   string `json:"code"`
	Line   int    `json:"line,omitempty"`
	Status int    `json:"status,omitempty"`
}

func (e *listError) Error() string { return e.Code }

func listDownloadError(err error) error {
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return &listError{Code: "list.timeout"}
	case errors.As(err, &dns):
		return &listError{Code: "list.dns"}
	default:
		return &listError{Code: "list.download"}
	}
}

func (n *Master) fetchList(ctx context.Context, source string) (string, error) {
	var result strings.Builder

	seen := map[string]bool{}
	appendPart := func(part string) {
		for entry := range strings.SplitSeq(part, "\n") {
			if seen[entry] {
				continue
			}

			seen[strings.Clone(entry)] = true

			if result.Len() > 0 {
				result.WriteByte('\n')
			}

			result.WriteString(entry)
		}
	}

	remote := false

	i := 0
	for line := range strings.SplitSeq(source, "\n") {
		i++

		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "domain:") || strings.HasPrefix(line, "full:") {
			entry := strings.TrimPrefix(line, "full:")

			normalized, err := listEntries(entry)
			if err != nil {
				return "", &listError{Code: "list.source.invalid", Line: i}
			}

			appendPart(normalized)

			continue
		}

		part, err := n.fetchSource(ctx, line)
		if err != nil {
			var detail *listError
			if !errors.As(err, &detail) {
				detail = &listError{Code: "list.source.invalid"}
			}

			detail.Line = i

			return "", detail
		}

		remote = true

		appendPart(part)
	}

	if !remote {
		return "", &listError{Code: "list.remote.required"}
	}

	return result.String(), nil
}

func feedRedirect(req *http.Request, via []*http.Request) error {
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

	if resp.StatusCode != 200 {
		return "", &listError{Code: "list.http", Status: resp.StatusCode}
	}

	return decodeFeed(resp.Body, provider, format, category)
}

func decodeFeed(body io.Reader, provider, format, category string) (string, error) {
	if provider != "" || format == cloudFormat {
		entries, err := readNetworkEntries(body, provider)
		if err != nil {
			if detail, ok := errors.AsType[*listError](err); ok {
				return "", detail
			}

			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
				return "", listDownloadError(err)
			}

			return "", &listError{Code: "list.decode"}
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

	entries, err := routelist.DecodeReader(body, format, category)
	if err != nil {
		return "", &listError{Code: "list.decode"}
	}

	result, err := listEntries(entries)
	if err != nil {
		return "", &listError{Code: listEntriesError}
	}

	return result, nil
}

func (n *Master) routeLists(ctx context.Context) ([]routeList, error) {
	rows, err := n.RouteLists(ctx)
	if err != nil {
		return nil, err
	}

	return readList(rows, func(v *routeList, row nodestore.ListRecord) error { *v = routeList(row); return nil })
}

func (n *Master) lists(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		n.subscriptionInfo(w, r)
		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid", 400)
		return
	}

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

		w.WriteHeader(204)

		return
	}

	if f("id") == "" && f("action") == saveAction && previous == 0 && validName(strings.TrimSpace(f("name"))) {
		r.PostForm.Set("id", domain.NewID())
	}

	if err != nil || !domain.ValidID(f("id")) {
		http.Error(w, "invalid", 400)
		return
	}

	v := routeList{Name: strings.TrimSpace(f("name")), ID: f("id"), Source: strings.TrimSpace(f("source")), Entries: f("entries"), Updated: previous}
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

	w.WriteHeader(204)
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
		return &listError{Code: "list.stale"}
	}

	return commitChanges(tx, "", []Change{{Action: "list." + op, Resource: domain.Resource{ID: v.ID}}})
}

// Refresh only the catalogue. Publishing changes to active policies requires review.
func (n *Master) refreshLists(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()

	for {
		prefs, prefErr := nodestore.ReadPreferences(ctx, n.DB)

		lists, err := n.listSummaries(ctx)
		if err == nil && prefErr == nil && prefs.ListHours > 0 {
			for _, v := range lists {
				if v.Source == "" || (time.Now().Unix()-v.Updated)/3600 < prefs.ListHours {
					continue
				}

				if n.writeList(ctx, v, saveAction) != nil {
					_, _ = n.MarkListFailed(ctx, v.ID, v.Updated)
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
