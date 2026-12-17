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
	storage    store.Runtime
	mu         sync.Mutex
	path       string
	known      map[netip.Addr]time.Time
	nextExpiry time.Time
	counts     map[bool]int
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
		known, err := LoadStoredDomains(storage, key)
		if err != nil {
			return !p.DNSFilter
		}

		d.path = p.DNSFilterPath
		d.known = known
		d.counts = nil
	} else if len(d.known) != 0 {
		if _, err := storage.Updated(key); errors.Is(err, os.ErrNotExist) {
			clear(d.known)
			d.counts = nil
		}
	}

	now := time.Now()

	add := d.renewalsLocked(rr, p.ListenHost6 != "", now)
	if len(add) == 0 {
		return true
	}

	d.expireLocked(now)

	count := map[bool]int{false: d.counts[false], true: d.counts[true]}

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

	allUpdated := true
	updated := make(map[netip.Addr]time.Time, len(add))
	deadline, _ := ctx.Deadline()

	for _, addresses := range [][]netip.Addr{ipv4, ipv6} {
		slices.SortFunc(addresses, netip.Addr.Compare)

		for chunk := range slices.Chunk(addresses, 256) {
			if err := refreshDomainElements(chunk, chunk[0].Is6(), add, now, deadline); err != nil {
				allUpdated = false
				break
			}

			for _, ip := range chunk {
				d.rememberLocked(ip, add[ip])
				updated[ip] = add[ip]
			}
		}

		if !allUpdated {
			break
		}
	}

	if len(updated) > 0 {
		if err := storage.RenewAddresses(ctx, key, d.known, updated); err != nil {
			d.path = ""
			d.known = nil
			d.counts = nil
			allUpdated = false
		}
	}

	return allUpdated || !p.DNSFilter
}

// A renewal can leave nextExpiry earlier than necessary, never later.
func (d *domainLearner) expireLocked(now time.Time) {
	if d.counts == nil || !now.Before(d.nextExpiry) {
		d.counts = map[bool]int{}

		d.nextExpiry = now.Add(25 * time.Hour)
		for ip, end := range d.known {
			if !end.After(now) {
				delete(d.known, ip)
				continue
			}

			d.counts[ip.Is6()]++
			if end.Before(d.nextExpiry) {
				d.nextExpiry = end
			}
		}
	}
}

func (d *domainLearner) rememberLocked(ip netip.Addr, end time.Time) {
	if _, exists := d.known[ip]; !exists {
		d.counts[ip.Is6()]++
	}

	if end.Before(d.nextExpiry) {
		d.nextExpiry = end
	}

	d.known[ip] = end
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
