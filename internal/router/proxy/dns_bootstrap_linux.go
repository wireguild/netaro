//go:build linux

package proxy

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/router/routemark"
)

const (
	dnsBootstrapMinTTL   = time.Minute
	dnsBootstrapMaxTTL   = time.Hour
	dnsBootstrapTimeout  = 3 * time.Second
	dnsBootstrapCapacity = 256
)

type dnsBootstrapKey struct {
	mark         int
	host, config string
	tcp          bool
}

type dnsBootstrapEntry struct {
	ready   chan struct{}
	address netip.Addr
	expires time.Time
}

func (d *dnsResolver) bootstrapServer(ctx context.Context, server string, mark int, tcp bool) (string, error) {
	if d.currentPlan == nil {
		return server, nil
	}

	plan := d.currentPlan()
	if plan == nil {
		return server, nil
	}

	if address, ok := dnsLiteralAddress(server); ok {
		if address.String() == plan.ListenHost || address.String() == plan.ListenHost6 {
			return "", errors.New("DNS upstream is the panel DNS listener")
		}

		return server, nil
	}

	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Hostname() == "" {
		return server, nil
	}

	host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))

	if plan.IPv6Marks[mark] {
		dialer := DialerWithResolver(mark, true)

		addresses, err := dialer.Resolver.LookupNetIP(ctx, "ip6", host+".")
		if err != nil || len(addresses) == 0 {
			return "", errors.New("DNS upstream name has no IPv6 address")
		}

		for _, address := range addresses {
			if address.String() != plan.ListenHost6 && address.IsGlobalUnicast() {
				endpoint.Fragment = address.String()
				return endpoint.String(), nil
			}
		}

		return "", errors.New("DNS upstream name has no usable IPv6 address")
	}

	primary := DNSDefaults(plan.DNSServers, plan.DNSMode)
	config := dnsPathConfig(primary, plan.FallbackDNS)

	address := d.bootstrapAddress(ctx, plan, dnsBootstrapKey{mark: mark, host: host, config: config, tcp: tcp}, primary)
	if !address.IsValid() && ctx.Err() == nil && directDNSMark(mark) && slices.Contains(plan.FallbackDNS, server) {
		address = plan.FallbackDNSHints[server]
	}

	if !address.IsValid() || address.String() == plan.ListenHost {
		return "", errors.New("DNS upstream name has no IPv4 address")
	}

	endpoint.Fragment = address.String()

	return endpoint.String(), nil
}

func (d *dnsResolver) bootstrapAddress(ctx context.Context, plan *workerConfig, key dnsBootstrapKey, primary []string) netip.Addr {
	d.mu.Lock()
	now := time.Now()
	// Either transport can reuse a resolved address. A pending attempt or
	// failure must not stop the other transport from reaching the resolver.
	other := key

	other.tcp = !key.tcp
	for _, candidate := range [2]dnsBootstrapKey{key, other} {
		if entry := d.bootstrap[candidate]; entry != nil && entry.address.IsValid() && now.Before(entry.expires) {
			d.mu.Unlock()
			return entry.address
		}
	}

	if entry := d.bootstrap[key]; entry != nil {
		if !entry.expires.IsZero() && now.Before(entry.expires) {
			d.mu.Unlock()
			return netip.Addr{}
		}

		if entry.expires.IsZero() {
			d.mu.Unlock()

			select {
			case <-entry.ready:
				return entry.address
			case <-ctx.Done():
				return netip.Addr{}
			}
		}

		delete(d.bootstrap, key)
	}

	if len(d.bootstrap) >= dnsBootstrapCapacity {
		for old, entry := range d.bootstrap {
			if !entry.expires.IsZero() && !now.Before(entry.expires) {
				delete(d.bootstrap, old)
			}
		}

		if len(d.bootstrap) >= dnsBootstrapCapacity {
			for old, entry := range d.bootstrap {
				if !entry.expires.IsZero() {
					delete(d.bootstrap, old)
					break
				}
			}
		}

		if len(d.bootstrap) >= dnsBootstrapCapacity {
			d.mu.Unlock()
			return netip.Addr{}
		}
	}

	if d.bootstrap == nil {
		d.bootstrap = make(map[dnsBootstrapKey]*dnsBootstrapEntry)
	}

	entry := &dnsBootstrapEntry{ready: make(chan struct{})}
	d.bootstrap[key] = entry
	d.mu.Unlock()

	// Reserve time for the encrypted request, including when a literal
	// bootstrap resolver silently drops packets and an IP hint is available.
	job, cancel := context.WithTimeout(ctx, dnsBootstrapTimeout)
	address, ttl := d.findBootstrapAddress(job, plan, key, primary)

	cancel()
	d.mu.Lock()

	entry.address, entry.expires = address, time.Now().Add(ttl)
	if ctx.Err() != nil && !address.IsValid() {
		delete(d.bootstrap, key)
	}

	close(entry.ready)
	d.mu.Unlock()

	return address
}

func (d *dnsResolver) findBootstrapAddress(ctx context.Context, plan *workerConfig, key dnsBootstrapKey, primary []string) (netip.Addr, time.Duration) {
	name, err := dnsmessage.NewName(key.host + ".")
	if err != nil {
		return netip.Addr{}, dnsBootstrapMinTTL
	}

	query := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}

	raw, err := query.Pack()
	if err != nil {
		return netip.Addr{}, dnsBootstrapMinTTL
	}

	try := primary

	if directDNSMark(key.mark) {
		d.mu.Lock()
		if path := d.direct[key.mark]; path != nil && path.config == key.config && path.primary.unavailable() {
			try = nil
		}
		d.mu.Unlock()

		try = append(slices.Clone(try), plan.FallbackDNS...)
		if key.mark != DirectMark && plan.DNSMode != DNSPlain {
			try = append(try, DNSDefaults(plan.DNSServers, DNSPlain)...)
		}
	}

	attempted := make(map[string]bool, len(try))
	for _, server := range try {
		if ctx.Err() != nil {
			break
		}

		address, literal := dnsLiteralAddress(server)
		// Looking up an upstream by another unresolved name can recurse.
		if !literal || address.String() == plan.ListenHost || attempted[server] {
			continue
		}

		attempted[server] = true

		_, answer, err := d.exchangeReply(ctx, server, key.mark, raw, query, key.tcp)
		if err != nil || answer.RCode != dnsmessage.RCodeSuccess {
			continue
		}

		for _, record := range answer.Answers {
			if body, ok := record.Body.(*dnsmessage.AResource); ok {
				address := netip.AddrFrom4(body.A)
				if !address.IsUnspecified() && !address.IsMulticast() {
					ttl := min(max(time.Duration(record.Header.TTL)*time.Second, dnsBootstrapMinTTL), dnsBootstrapMaxTTL)
					return address, ttl
				}
			}
		}
	}

	return netip.Addr{}, dnsBootstrapMinTTL
}

func directDNSMark(mark int) bool {
	return mark == DirectMark || routemark.IsSource(mark)
}

func dnsLiteralAddress(server string) (netip.Addr, bool) {
	if address, err := netip.ParseAddr(server); err == nil {
		return address, !address.Is4In6() && address.Zone() == ""
	}

	u, err := url.Parse(server)
	if err != nil {
		return netip.Addr{}, false
	}

	host := u.Hostname()
	if u.Fragment != "" {
		host = u.Fragment
	}

	address, err := netip.ParseAddr(host)

	return address, err == nil && !address.Is4In6() && address.Zone() == ""
}
