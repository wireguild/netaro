// Package dnshints resolves DNS server addresses asynchronously for routing decisions.
package dnshints

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	fallbackHintTimeout = 3 * time.Second
	fallbackHintRefresh = 10 * time.Minute
	fallbackHintRetry   = time.Minute
)

// Cache retains resolved server addresses across asynchronous lookups.
type Cache struct {
	hosts  map[string]*fallbackHint
	lookup func(context.Context, string, string) ([]netip.Addr, error)
}

type fallbackHint struct {
	address netip.Addr
	next    time.Time
	result  <-chan netip.Addr
	cancel  context.CancelFunc
}

// Snapshot starts asynchronous lookups while the caller holds Engine.mu. A previous
// answer remains usable while a refresh is pending or temporarily fails.
func (h *Cache) Snapshot(ctx context.Context, servers []string) map[string]netip.Addr {
	names := make(map[string]string, len(servers))

	wanted := make(map[string]bool, len(servers))
	for _, server := range servers {
		endpoint, err := url.Parse(server)
		if err != nil || endpoint.Fragment != "" || endpoint.Hostname() == "" {
			continue
		}

		switch endpoint.Scheme {
		case "tls", "https", "h3":
		default:
			continue
		}

		host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}

		names[server], wanted[host] = host, true
	}

	for host, entry := range h.hosts {
		if !wanted[host] {
			if entry.cancel != nil {
				entry.cancel()
			}

			delete(h.hosts, host)
		}
	}

	if len(wanted) == 0 {
		return nil
	}

	if h.hosts == nil {
		h.hosts = make(map[string]*fallbackHint)
	}

	now := time.Now()

	for host := range wanted {
		entry := h.hosts[host]
		if entry == nil {
			entry = &fallbackHint{}
			h.hosts[host] = entry
		}

		if entry.result != nil {
			select {
			case address := <-entry.result:
				entry.result, entry.cancel = nil, nil

				entry.next = now.Add(fallbackHintRetry)
				if address.IsValid() {
					entry.address = address
					entry.next = now.Add(fallbackHintRefresh)
				}
			default:
			}
		}

		if entry.result == nil && !now.Before(entry.next) {
			h.start(ctx, host, entry)
		}
	}

	result := make(map[string]netip.Addr, len(names))
	for server, host := range names {
		if address := h.hosts[host].address; address.IsValid() {
			result[server] = address
		}
	}

	return result
}

func (h *Cache) start(ctx context.Context, host string, entry *fallbackHint) {
	lookup := h.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}

	job, cancel := context.WithTimeout(context.WithoutCancel(ctx), fallbackHintTimeout)
	result := make(chan netip.Addr, 1)

	entry.result, entry.cancel = result, cancel
	go func() {
		defer cancel()

		addrs, err := lookup(job, "ip4", host+".")

		var hint netip.Addr

		if err == nil {
			for _, address := range addrs {
				address = address.Unmap()
				if address.Is4() && !address.IsUnspecified() && !address.IsMulticast() && (!hint.IsValid() || address.Less(hint)) {
					hint = address
				}
			}
		}

		result <- hint
	}()
}
