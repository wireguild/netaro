package master

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// CheckPanelDNS checks every answer, including AAAA when the server also has A.
// A successful check is not a substitute for the CA's proof of reachability.
func CheckPanelDNS(ctx context.Context, listen, host string) error {
	if !validPanelDomain(host) {
		return fmt.Errorf("invalid panel domain %q", host)
	}

	endpoint, err := netip.ParseAddrPort(listen)
	if err != nil || endpoint.Port() != 443 {
		return fmt.Errorf("expected a local IP listener on TCP 443, got %q", listen)
	}

	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return &panelDNSFailure{err, "unavailable", nil, nil}
	}

	var local []netip.Addr

	for _, addr := range interfaces {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			local = append(local, prefix.Addr().Unmap())
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	answers, err := resolver.LookupNetIP(ctx, "ip", host+".")

	return matchPanelDNS(host, endpoint.Addr().Unmap(), local, answers, err)
}

type panelDNSFailure struct {
	error
	status           string
	targets, answers []netip.Addr
}

// PanelDNSReport returns a status followed by optional comma-separated lists
// of listener addresses and DNS answers for the interactive installer.
func PanelDNSReport(err error) string {
	if err == nil {
		return "ok"
	}

	var failure *panelDNSFailure
	if !errors.As(err, &failure) {
		return "error"
	}

	fields := []string{failure.status}

	for _, list := range [][]netip.Addr{failure.targets, failure.answers} {
		var values []string
		for _, addr := range list {
			values = append(values, addr.Unmap().String())
		}

		if len(values) > 0 {
			fields = append(fields, strings.Join(values, ","))
		}
	}

	return strings.Join(fields, " ")
}

func matchPanelDNS(host string, bind netip.Addr, local, answers []netip.Addr, lookupErr error) error {
	var targets []netip.Addr

	for _, ip := range local {
		if publicIP(ip) && (ip == bind || bind.IsUnspecified() && (bind.Is6() || ip.Is4())) {
			targets = append(targets, ip)
		}
	}

	if len(targets) == 0 {
		return &panelDNSFailure{fmt.Errorf("no public interface address for listener %s; cannot verify %s", bind, host), "no-address", nil, nil}
	}

	var dnsErr *net.DNSError
	if lookupErr != nil && (!errors.As(lookupErr, &dnsErr) || !dnsErr.IsNotFound) {
		return &panelDNSFailure{fmt.Errorf("lookup %s: %w", host, lookupErr), "unavailable", targets, nil}
	}

	if lookupErr != nil || len(answers) == 0 {
		return &panelDNSFailure{fmt.Errorf("%s has no A or AAAA records", host), "missing", targets, nil}
	}

	for _, ip := range answers {
		if !slices.Contains(targets, ip.Unmap()) {
			err := fmt.Errorf("%s resolves to %v; %s does not match server addresses %v", host, answers, ip, targets)
			return &panelDNSFailure{err, "mismatch", targets, answers}
		}
	}

	return nil
}
