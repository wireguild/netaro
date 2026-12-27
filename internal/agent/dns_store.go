package agent

import (
	"maps"
	"net/netip"
	"slices"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
)

// Addresses are immutable after insertion. Only DNS packets, the generic
// policy compiler and the diagnostic report use their textual representation.
type learnedAnswer struct {
	ips   []netip.Addr
	until int64
}

func packAnswer(a domain.DNSAnswer) learnedAnswer {
	ips := make([]netip.Addr, len(a.Addresses))
	for j, s := range a.Addresses {
		ips[j] = netip.MustParseAddr(s)
	}

	return learnedAnswer{ips, a.Until}
}

func (a learnedAnswer) export() domain.DNSAnswer {
	ips := make([]string, len(a.ips))
	for j, ip := range a.ips {
		ips[j] = ip.String()
	}

	return domain.DNSAnswer{Addresses: ips, Until: a.until}
}

func (a learnedAnswer) matches(ips []string) bool {
	if len(a.ips) != len(ips) {
		return false
	}

	for j, raw := range ips {
		if ip, err := netip.ParseAddr(raw); err != nil || ip != a.ips[j] {
			return false
		}
	}

	return true
}

type answerKey = domain.DNSAnswerKey

// A scope is immutable for one policy revision. Store it once instead
// of repeating the UUID, resolver and generation in every index entry.
type cacheKey struct {
	scope *domain.LearnedScope
	host  dnsHost
}

func (k cacheKey) question() answerKey { return k.scope.Question(k.host.typ, k.host.name) }

func (i *inspection) key(k answerKey) cacheKey {
	if i.scopeKeys == nil {
		i.scopeKeys = make(map[domain.LearnedScope]*domain.LearnedScope)
	}

	scope := i.scopeKeys[k.Scope]
	if scope == nil {
		scope = new(k.Scope)
		i.scopeKeys[k.Scope] = scope
	}

	return cacheKey{scope, dnsHost{k.Name, k.Type}}
}

// Both observed and published indexes share this immutable object.
// The common single A record needs no separate address allocation.
type storedAnswer struct {
	other *[]netip.Addr
	until int64
	v4    [4]byte
}

func storeIPs(a learnedAnswer) *storedAnswer {
	if a.until == 0 {
		return nil
	}

	s := &storedAnswer{until: a.until}
	if len(a.ips) == 1 && a.ips[0].Is4() {
		s.v4 = a.ips[0].As4()
	} else {
		s.other = new(a.ips)
	}

	return s
}

func (s *storedAnswer) read() learnedAnswer {
	if s == nil {
		return learnedAnswer{}
	}

	if s.other != nil {
		return learnedAnswer{*s.other, s.until}
	}

	return learnedAnswer{[]netip.Addr{netip.AddrFrom4(s.v4)}, s.until}
}

type expiry struct {
	scope *domain.LearnedScope
	until int64
}

// inspection.mu protects the expiry buckets and the journal. A renewal
// moves the key instead of leaving a stale timer for every packet.
func (i *inspection) storeAnswer(k answerKey, a learnedAnswer) {
	if i.learned == nil {
		i.learned = make(map[cacheKey]*storedAnswer)
	}

	if i.deadlines == nil {
		i.deadlines = make(map[expiry]map[dnsHost]struct{})
	}

	if i.dirty == nil {
		i.dirty = make(map[cacheKey]struct{})
	}

	key := i.key(k)

	old := i.learned[key].read()
	if old.until == a.until && slices.Equal(old.ips, a.ips) {
		return
	}

	i.extraIPs += max(0, len(a.ips)-1) - max(0, len(old.ips)-1)
	if old.until != a.until {
		prev := expiry{key.scope, old.until}
		bucket := i.deadlines[prev]
		delete(bucket, key.host)

		if len(bucket) == 0 {
			delete(i.deadlines, prev)
		}

		if a.until != 0 {
			next := expiry{key.scope, a.until}
			if i.deadlines[next] == nil {
				i.deadlines[next] = make(map[dnsHost]struct{})
			}

			i.deadlines[next][key.host] = struct{}{}
		}
	}

	if a.until == 0 {
		delete(i.learned, key)
		delete(i.confirmed, k)
		updateRefs(i.cacheCounts, k.Scope.Policy, -1)
	} else {
		i.learned[key] = storeIPs(a)
	}

	i.dirty[key] = struct{}{}
}

func (i *inspection) expireAnswers(now int64) {
	if now == i.lastSweep {
		return
	}

	i.lastSweep = now
	for bucket, keys := range i.deadlines {
		if bucket.until <= now {
			// A renewal moves the key to another bucket. Detach this
			// bucket once instead of deleting from it for every answer.
			delete(i.deadlines, bucket)

			updateRefs(i.cacheCounts, bucket.scope.Policy, -len(keys))

			for h := range keys {
				key := cacheKey{bucket.scope, h}
				if other := i.learned[key].other; other != nil {
					i.extraIPs -= max(0, len(*other)-1)
				}

				delete(i.learned, key)
				k := key.question()
				delete(i.confirmed, k)
				i.dirty[key] = struct{}{}
			}
		}
	}
}

type dnsHost struct {
	name string
	typ  uint16
}

// Records are shared by all selectors in one policy. Each rule has
// separate address counts and a stable pair of nft sets.
type liveDNS struct {
	*dnsSet
	scope     domain.LearnedScope
	records   map[dnsHost]*storedAnswer
	sample    map[dnsHost]struct{}
	pending   map[dnsHost]*storedAnswer
	selectors []dnsSelector
	groups    map[int]*dnsSet
	matcher   *dnsMatcher
	positions []int
	indexed   map[int]domain.RuleSet
	slots     map[string][]int
	mask      []uint64
	static    map[string][]string
	conflicts map[netip.Addr]bool
}

type dnsSet struct {
	refs4  map[[4]byte]int
	refs6  map[[16]byte]int
	delta  map[netip.Addr]int
	exit   domain.RouteTarget
	v4, v6 int
}

func (l *dnsSet) references(ip netip.Addr) int {
	if ip.Is4() {
		return l.refs4[ip.As4()]
	}

	if ip.Is6() {
		return l.refs6[ip.As16()]
	}

	return 0
}

func updateRefs[K comparable](refs map[K]int, key K, d int) {
	if n := refs[key] + d; n != 0 {
		refs[key] = n
	} else {
		delete(refs, key)
	}
}

func (l *liveDNS) stage(k answerKey, s *storedAnswer) {
	a := s.read()
	if slices.ContainsFunc(a.ips, domain.BlockedDestination) {
		s = nil
		a = learnedAnswer{}
	}

	h := dnsHost{k.Name, k.Type}

	old, ok := l.pending[h]
	if !ok {
		old = l.records[h]
	}

	l.pending[h] = s

	previous := old.read()
	if slices.Equal(previous.ips, a.ips) {
		return
	}

	for set := range l.matching(k.Name) {
		for _, ip := range previous.ips {
			set.adjust(ip, -1)
		}

		for _, ip := range a.ips {
			set.adjust(ip, 1)
		}
	}
}

// Only called after a successful transaction, with publication and mu held.
func (l *liveDNS) publish() {
	for h, a := range l.pending {
		if a == nil {
			delete(l.records, h)
			delete(l.sample, h)
		} else {
			l.records[h] = a
			// Retain a stable bounded sample between reports. Renewal must not
			// evict another name merely because map iteration order changed.
			if len(l.sample) < maxReportedDNSAnswers {
				l.sample[h] = struct{}{}
			}
		}
	}

	if len(l.pending) > 2048 {
		l.pending = make(map[dnsHost]*storedAnswer)
	} else {
		clear(l.pending)
	}

	for _, set := range l.groups {
		set.commit()
	}
}

func (l *dnsSet) commit() {
	for ip, n := range l.delta {
		if ip.Is4() {
			updateRefs(l.refs4, ip.As4(), n)
		} else {
			updateRefs(l.refs6, ip.As16(), n)
		}
	}

	clear(l.delta)
}

func (l *liveDNS) answer(k answerKey) learnedAnswer {
	if l == nil || l.scope != k.Scope {
		return learnedAnswer{}
	}

	return l.records[dnsHost{k.Name, k.Type}].read()
}

func (w *router) livePolicies(index map[uuid.UUID]domain.Resource) (map[uuid.UUID]domain.LearnedScope, map[uuid.UUID]*liveDNS) {
	scopes := map[uuid.UUID]domain.LearnedScope{}
	next := map[uuid.UUID]*liveDNS{}

	for _, p := range index {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		// Do not compile excluded list members into the shared matcher.
		for _, set := range p.RuleSets {
			if set.Disabled {
				p.Domains = p.ActiveDomains()
				break
			}
		}

		if !p.HasPatterns() {
			continue
		}

		scope := p.LearnedPrefix()

		scopes[p.ID] = scope

		if selectors := liveSelectors(p); len(selectors) != 0 {
			l := w.live[p.ID]
			if l == nil || l.scope != scope || !slices.Equal(l.selectors, selectors) {
				if w.dnsChangesDefault(p, scope) {
					continue
				}

				l = buildLive(p, selectors)
			}

			next[p.ID] = l
		}
	}

	// Proxy output chains do not use the tunnel DNS sets.
	for _, v := range index {
		if v.Kind == domain.KindProfile && index[v.Instance].IsProxy() {
			delete(next, v.Policy)
		}
	}
	// Use the conservative shared cache budget when any policy requires full compilation.
	if len(next) != len(scopes) {
		clear(next)
	}

	return scopes, next
}

func (w *router) collectChanges(index map[uuid.UUID]domain.Resource, now time.Time) {
	i := &w.inspection

	scopes, next := w.livePolicies(index)
	if state := membudget.Current(); state.Total > 0 && len(scopes) > 0 {
		i.baseLimit, i.compactLimit = adaptiveLimits(state, len(i.learned)+i.extraIPs)
	} else if i.cacheLimit == 0 && len(scopes) > 0 {
		i.baseLimit, i.compactLimit = learnedLimits()
	}

	if i.baseLimit > 0 {
		i.cacheLimit = i.baseLimit
		if len(next) > 0 {
			i.cacheLimit = i.compactLimit
		}
	}

	i.policyLimit = max(1, i.cacheLimit/max(1, len(scopes)))
	if i.cacheCounts == nil {
		i.cacheCounts = map[uuid.UUID]int{}
	}

	if w.learned == nil || i.scopes == nil {
		w.learned = map[answerKey]domain.DNSAnswer{}
	}

	i.expireAnswers(now.Unix())

	if !maps.Equal(i.scopes, scopes) || !maps.Equal(w.live, next) {
		maps.DeleteFunc(w.dnsCoverage, func(scope domain.LearnedScope, _ bool) bool {
			return scopes[scope.Policy] != scope
		})

		for key := range i.learned {
			k := key.question()
			if scopes[k.Scope.Policy] != k.Scope {
				i.storeAnswer(k, learnedAnswer{})
			} else {
				i.dirty[key] = struct{}{}
			}
		}

		i.scopes = scopes
		w.live = next
	}

	for key := range i.dirty {
		k := key.question()

		a := i.learned[key]
		if scopes[k.Scope.Policy] != k.Scope {
			i.storeAnswer(k, learnedAnswer{})
			delete(w.learned, k)

			continue
		}

		if l := w.live[k.Scope.Policy]; l != nil && l.scope == k.Scope {
			l.stage(k, a)
			delete(w.learned, k)
		} else if a == nil {
			delete(w.learned, k)
		} else {
			w.learned[k] = a.read().export()
		}
	}

	// One second of expirations can dwarf normal batches. Do not scan
	// that high-water mark on every subsequent routing transaction.
	if len(i.dirty) > 2048 {
		i.dirty = make(map[cacheKey]struct{})
	} else {
		clear(i.dirty)
	}

	for scope := range i.scopeKeys {
		if scopes[scope.Policy] != scope {
			delete(i.scopeKeys, scope)
		}
	}

	// Snapshot the earliest expiry under the same lock as the staged
	// changes. The diagnostic sample may omit the first binding to expire.
	w.learnedUntil = 0
	for bucket := range i.deadlines {
		if w.learnedUntil == 0 || bucket.until < w.learnedUntil {
			w.learnedUntil = bucket.until
		}
	}

	w.learnedCounts = maps.Clone(i.cacheCounts)

	for id := range next {
		delete(w.learnedCounts, id)
	}
}

// A kernel element belongs to the selector, not to an individual question.
// A rotation of one name cannot revoke a shared address of another name.
func (l *dnsSet) changes(v6, full bool) (remove, add []string) {
	if full && v6 {
		add = fullMembers(l.refs6, l.delta, netip.AddrFrom16)
	}

	if full && !v6 {
		add = fullMembers(l.refs4, l.delta, netip.AddrFrom4)
	}

	for ip, d := range l.delta {
		if ip.Is6() != v6 || d == 0 {
			continue
		}

		n := l.references(ip)
		if n == 0 && d > 0 {
			add = append(add, ip.String())
		}

		if !full && n > 0 && n+d == 0 {
			remove = append(remove, ip.String())
		}
	}

	return remove, add
}

func (w *router) publishLive() {
	if len(w.live) == 0 {
		return
	}

	i := &w.inspection
	i.publication.Lock()
	i.mu.Lock()
	for _, l := range w.live {
		l.publish()
	}
	i.mu.Unlock()
	i.publication.Unlock()
}

func fullMembers[K comparable](refs map[K]int, delta map[netip.Addr]int, addr func(K) netip.Addr) []string {
	add := make([]string, 0, len(refs))
	for k, n := range refs {
		ip := addr(k)
		if n+delta[ip] > 0 {
			add = append(add, ip.String())
		}
	}

	return add
}
