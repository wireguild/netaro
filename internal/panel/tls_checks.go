package panel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webfront"
	"github.com/wireguild/netaro/internal/router"
)

func validCloudflareToken(token string) bool {
	return len(token) >= 20 && len(token) <= 200 && ascii.All(token, webfront.NameByte)
}

func (p *Panel) certificateDNSConfirmation(ctx context.Context, domain string) data.Object {
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupNetIP(lookup, "ip", domain)
	if err != nil || len(addrs) == 0 {
		return data.Object{"$t": "tls.dns_none", "p": data.Object{keyDomain: domain}}
	}

	state := p.store.Snapshot()
	known := []string{}

	for _, value := range append([]string{p.publicHost(state), p.config().PublicHost}, data.Strings(data.Map(state[keySettings])[keyExtraHosts])...) {
		if ip, err := netip.ParseAddr(value); err == nil {
			known = append(known, ip.Unmap().String())
		}
	}

	if len(known) == 0 {
		return nil
	}

	got := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		text := ip.Unmap().String()
		if slices.Contains(known, text) {
			return nil
		}

		if !slices.Contains(got, text) {
			got = append(got, text)
		}
	}

	slices.Sort(known)
	known = slices.Compact(known)

	return data.Object{"$t": "tls.dns_other", "p": data.Object{keyDomain: domain, "ips": strings.Join(got[:min(4, len(got))], ", "), keyServer: strings.Join(known[:min(3, len(known))], ", ")}}
}

func (p *Panel) checkCloudflareToken(ctx context.Context, domain, token string) error {
	const base = "https://api.cloudflare.com/client/v4"

	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if transport := router.OutboundHTTPTransport(p.ownSource()); transport != nil {
		client.Transport = transport
		defer transport.CloseIdleConnections()
	}

	failure := func(key string, params data.Object) error {
		return apiError{status: http.StatusBadRequest, label: key, field: "cf_token", params: params}
	}

	request := func(route string) (int, data.Object, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+route, nil)
		if err != nil {
			return 0, nil, err
		}

		req.Header.Set("Authorization", "Bearer "+token)

		res, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

		body, err := data.DecodeBounded[data.Object](res.Body, 1<<20)

		return res.StatusCode, body, err
	}
	for name := domain; strings.Contains(name, "."); {
		status, body, err := request("/zones?" + url.Values{keyName: {name}}.Encode())
		if err != nil && status == 0 {
			return failure("tls.cf_unreachable", data.Object{keyError: "Cloudflare API request failed"})
		}

		if status != http.StatusOK || body["success"] == false || err != nil {
			return failure("tls.cf_rejected", data.Object{keyError: fmt.Sprintf("HTTP %d", status)})
		}

		for _, zone := range data.Rows(body["result"]) {
			if zone[keyName] != name || data.String(zone["id"]) == "" {
				continue
			}

			status, records, err := request("/zones/" + url.PathEscape(data.String(zone["id"])) + "/dns_records?per_page=1")
			if err != nil && status == 0 {
				return failure("tls.cf_unreachable", data.Object{keyError: "Cloudflare API request failed"})
			}

			if status != http.StatusOK || records["success"] != true || err != nil {
				return failure("tls.cf_no_dns", data.Object{"zone": name})
			}

			return nil
		}

		_, name, _ = strings.Cut(name, ".")
	}

	return failure("tls.cf_no_zone", data.Object{keyDomain: domain})
}
