//go:build linux

package proxy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/store"
)

const (
	minLearnedTTL           = 30 * time.Minute / time.Second
	maxLearnedTTL           = 24 * time.Hour / time.Second
	learnedRenewalAllowance = time.Minute
)

type domainLearner struct {
	storage store.Runtime
	mu      sync.Mutex
	path    string
	known   map[netip.Addr]time.Time
}

func (d *domainLearner) learn(p *workerConfig, name string, rr []dnsmessage.Resource) bool {
	if p.DNSFilterPath == "" || !p.domainMatched(name) {
		return true
	}

	storage := d.storage
	if storage.DB == nil {
		storage.Dir = filepath.Dir(p.DNSFilterPath)
	}

	key := filepath.Base(p.DNSFilterPath)

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.path != p.DNSFilterPath {
		d.path = p.DNSFilterPath
		d.known = ReadStoredDomains(storage, key)
	} else if len(d.known) != 0 {
		if _, err := storage.Updated(key); errors.Is(err, os.ErrNotExist) {
			clear(d.known)
		}
	}

	now := time.Now()

	add := d.renewalsLocked(rr, p.ListenHost6 != "", now)
	if len(add) == 0 {
		return true
	}

	count := map[bool]int{}

	for ip, end := range d.known {
		if !end.After(now) {
			delete(d.known, ip)
		} else {
			count[ip.Is6()]++
		}
	}

	var ipv4, ipv6 []netip.Addr

	for ip := range add {
		if _, ok := d.known[ip]; !ok {
			count[ip.Is6()]++
		}

		if ip.Is6() {
			ipv6 = append(ipv6, ip)
		} else {
			ipv4 = append(ipv4, ip)
		}
	}

	if count[false] > DomainCapacity || count[true] > DomainCapacity {
		return !p.DNSFilter
	}

	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()

	lock, err := filelock.Acquire(ctx, d.path+".lock")
	if err != nil {
		return !p.DNSFilter
	}
	defer cleanup.Close(lock)

	allUpdated, updated := true, false
	deadline, _ := ctx.Deadline()

	for _, addresses := range [][]netip.Addr{ipv4, ipv6} {
		slices.SortFunc(addresses, netip.Addr.Compare)

		for chunk := range slices.Chunk(addresses, 256) {
			if err := refreshDomainElements(chunk, chunk[0].Is6(), add, now, deadline); err != nil {
				allUpdated = false
				break
			}

			for _, ip := range chunk {
				d.known[ip] = add[ip]
			}

			updated = true
		}

		if !allUpdated {
			break
		}
	}

	if updated {
		if err := storage.WriteJSON(key, d.known); err != nil {
			d.known = ReadStoredDomains(storage, key)
			allUpdated = false
		}
	}

	return allUpdated || !p.DNSFilter
}

func (d *domainLearner) renewalsLocked(rr []dnsmessage.Resource, ipv6 bool, now time.Time) map[netip.Addr]time.Time {
	add := map[netip.Addr]time.Time{}

	for _, answer := range rr {
		var ip netip.Addr

		switch a := answer.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(a.A)
		case *dnsmessage.AAAAResource:
			if !ipv6 {
				continue
			}

			ip = netip.AddrFrom16(a.AAAA)
		}

		if !publicDNSAddress(ip) {
			continue
		}

		end := now.Add(time.Duration(max(uint32(minLearnedTTL), min(uint32(maxLearnedTTL), answer.Header.TTL))) * time.Second)
		if end.Sub(d.known[ip]) >= learnedRenewalAllowance && end.After(add[ip]) {
			add[ip] = end
		}
	}

	return add
}
