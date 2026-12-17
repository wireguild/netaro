package proxy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
)

// DNSStats summarizes DNS activity.
type DNSStats struct {
	Queries    int64  `json:"queries"`
	Cached     int64  `json:"cached"`
	Errors     int64  `json:"errors"`
	Refused    int64  `json:"refused"`
	Cache      int    `json:"cache"`
	LastError  string `json:"upstream_error,omitempty"`
	DirectDown bool   `json:"direct_down,omitempty"`
	Fallback   string `json:"fallback,omitempty"`
}

// ReadStoredDomains loads learned domains from storage.
func ReadStoredDomains(storage store.Runtime, name string) map[netip.Addr]time.Time {
	out, _ := LoadStoredDomains(storage, name)
	return out
}

// LoadStoredDomains rejects an incomplete snapshot before replacing nftables.
func LoadStoredDomains(storage store.Runtime, name string) (map[netip.Addr]time.Time, error) {
	out, err := storage.LearnedAddresses(name)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	for ip, expire := range out {
		if !publicDNSAddress(ip) || !now.Before(expire) || expire.After(now.Add(25*time.Hour)) {
			delete(out, ip)
		}
	}

	return out, nil
}

// DomainElements builds network set elements for learned domains.
func DomainElements(known map[netip.Addr]time.Time, now time.Time, ipv6 bool) string {
	addresses := make([]netip.Addr, 0, len(known))
	for addr, end := range known {
		if addr.Is6() == ipv6 && end.After(now) {
			addresses = append(addresses, addr)
		}
	}

	slices.SortFunc(addresses, netip.Addr.Compare)

	values := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		values = append(values, fmt.Sprintf("%s timeout %ds", addr, max(1, int(known[addr].Sub(now)/time.Second))))
	}

	return strings.Join(values, ", ")
}

func publicDNSAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || policy.ClientDestinationBlocked(ip) {
		return false
	}

	if ip.Is6() {
		return true
	}

	_, local := policy.LocalIPv4Network(ip)

	return !local
}
