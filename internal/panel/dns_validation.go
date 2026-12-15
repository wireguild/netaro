package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
)

func (p *Panel) validateRoutingDNS(ctx context.Context, state data.Object, rawRules any) error {
	rules, err := validateRules(state, rawRules)
	if err != nil {
		return err
	}

	known := dnsNames(data.Rows(data.Map(state[keyRouting])[keyRules]))
	for _, client := range data.Map(state[keyClients]) {
		for name := range dnsNames(data.Rows(data.Map(client)[keyRules])) {
			known[name] = true
		}
	}

	n := p.current()
	settings := data.Map(state[keySettings])

	var self string
	if n.plan.DNSPort > 0 {
		self = n.plan.ListenHost
	} else if n.config != nil && data.Bool(settings[keyPanelDNS]) && n.config.Network().IsValid() {
		self = n.config.Network().Addr().String()
	}

	type lookupKey struct {
		path string
		mark int
		host string
	}

	resolved := make(map[lookupKey]bool)

	job, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()

	for i, raw := range rules {
		row := data.Map(raw)
		field := fmt.Sprintf("rule_dns_%d", i)
		out := data.String(row[keyOutbound])
		path, _ := n.plan.Effective(out)

		for _, server := range data.Strings(row[keyDNS]) {
			host, fixed := ruleDNSHost(server)
			if self != "" && (host == self || fixed == self) {
				return apiError{status: http.StatusBadRequest, label: "err.rule_dns_self", field: field, params: data.Object{keyValue: self}}
			}

			if fixed != "" || known[host] || n.target == nil || p.cfg.Discovery.Demo || path == policy.OutboundBlock {
				continue
			}

			key := lookupKey{path: path, mark: n.plan.Resolve(out), host: host}

			ok, hit := resolved[key]
			if !hit {
				ok = ruleDNSResolves(job, n, settings, key.path, key.mark, host)
				resolved[key] = ok
			}

			if !ok {
				return apiError{status: http.StatusBadRequest, label: "err.dns_name", field: field, params: data.Object{keyName: host}}
			}
		}
	}

	return nil
}

func ruleDNSResolves(ctx context.Context, n network, settings data.Object, path string, mark int, host string) bool {
	if path == policy.SystemSource {
		return systemDNSResolves(ctx, host)
	}

	bin, err := os.Executable()
	if err != nil {
		return false
	}

	request := router.ProbeRequest{Mark: mark, IPv6: policy.SourceIP(path).Is6(), Resolve: host, DNS: dnsList(settings), DNSMode: data.Or(data.String(settings[keyPanelDNSEnc]), router.DNSOverHTTPS)}
	if policy.SourceIP(path).IsValid() {
		// Literal fallback resolvers do not themselves need name resolution.
		for _, server := range n.plan.FallbackDNS {
			if _, fixed := ruleDNSHost(server); fixed != "" {
				request.FallbackDNS = append(request.FallbackDNS, server)
			}
		}

		request.FallbackDNS = append(request.FallbackDNS, request.DNS...)
	}

	raw, _ := json.Marshal(request)

	answer, err := n.target.Net(ctx, string(raw), bin, router.ProbeCommand)
	if err != nil {
		return false
	}

	result, err := data.Decode(strings.NewReader(answer))

	return err == nil && data.Bool(result["ok"])
}

func systemDNSResolves(ctx context.Context, host string) bool {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host+".")
	return err == nil && len(ips) != 0
}

func dnsNames(rules []data.Object) map[string]bool {
	known := make(map[string]bool)

	for _, row := range rules {
		for _, server := range data.Strings(row[keyDNS]) {
			if host, fixed := ruleDNSHost(server); fixed == "" {
				known[host] = true
			}
		}
	}

	return known
}

func ruleDNSHost(server string) (host, fixed string) {
	if ip, err := netip.ParseAddr(server); err == nil {
		return ip.String(), ip.String()
	}

	u, err := url.Parse(server)
	if err != nil {
		return "", ""
	}

	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), ip.String()
	}

	return host, u.Fragment
}

func dnsList(settings data.Object) []string {
	if values := data.Strings(settings[keyClientDNS]); len(values) > 0 {
		return values
	}

	return router.DefaultDNSServers()
}
