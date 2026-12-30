package agent

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type answer struct {
	ips   []string
	until time.Time
}

func resolvePlain(ctx context.Context, address, name string, config domain.PolicyConfig) ([]netip.Addr, error) {
	// A temporary failure for either family leaves domain rules incomplete.
	dial, err := policyDNSDialer(config)
	if err != nil {
		return nil, err
	}

	resolver := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if config.DNSTCP {
			network = "tcp"
		}

		return dial.DialContext(ctx, network, address)
	}}

	return resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(name, ".")+".")
}

func (w *router) prepare(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, now time.Time) (map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) {
	ready := maps.Clone(index)
	down := map[uuid.UUID]bool{}
	maps.Copy(down, failed)

	if w.answers == nil {
		w.answers = map[string]answer{}
	}

	for k, a := range w.answers {
		if !now.Before(a.until) {
			delete(w.answers, k)
		}
	}

	w.prepareLists(ready)

	w.checkExits(ready, down, now)
	w.history = slices.DeleteFunc(w.history, func(o domain.DNSObservation) bool {
		p := ready[o.Policy]
		if o.Client != "" {
			v := index[o.Profile]
			return !p.DNSHistory || !v.Enabled(index) || v.Policy != p.ID || o.At < now.Unix()-domain.DNSHistorySeconds || o.Client != v.Address && o.Client != v.Address6
		}

		ips, exists := p.Domains[o.Name]

		return !p.DNSHistory || p.Disabled || !exists || len(ips) != 0 || o.At < now.Unix()-domain.DNSHistorySeconds
	})
	w.refreshDomains(ready, down, now)

	for id, p := range ready {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		for name, ips := range p.Domains {
			if len(ips) > 0 || domain.IsPattern(name) {
				continue
			}

			a := w.answers[p.DNSKey(name)]

			if len(a.ips) == 0 {
				down[id] = true
				p.Disabled = true
				p.PolicyConfig = p.WithoutRoutes()

				break
			}

			p.Domains[name] = a.ips
		}

		if l := w.live[id]; l != nil {
			l.stageStatic(p.Domains)

			if p.Strict {
				l.checkConflicts()
			}
		} else {
			if list, ok := w.dynamicLists[id]; ok && len(p.RuleSets) == 0 {
				p.ApplyLearnedWithRules(w.learned, now.Unix(), list.matcher.rules)
			} else if ok {
				p.PolicyConfig = list.bind(p, w.learned, now.Unix())
				w.dynamicLists[id] = list
			} else {
				p.ApplyLearned(w.learned, now.Unix())
			}
		}

		if !p.DomainsReady() || (p.Strict && w.live[id] != nil && len(w.live[id].conflicts) > 0) {
			down[id] = true
			p.Disabled = true
			p.PolicyConfig = p.WithoutRoutes()
		}

		ready[id] = p
	}

	return ready, down
}

type exitCheck struct {
	generation int
	next       time.Time
	failures   int
	ready      bool
}

func (w *router) exitReady(v domain.Resource, now time.Time) bool {
	if w.checks == nil {
		w.checks = map[uuid.UUID]exitCheck{}
	}

	c := w.checks[v.ID]
	if c.generation != v.Generation {
		c = exitCheck{generation: v.Generation}
	}

	if now.Before(c.next) {
		return c.ready
	}

	c.next = now.Add(time.Duration(v.CheckSeconds) * time.Second)
	started := time.Now()
	raw, err := w.linkCommand(v.ID, "show", iface(v.ID), "latest-handshakes")

	now = now.Add(time.Since(started))

	fields := strings.Fields(raw)
	if err != nil || len(fields) != 2 || fields[0] != v.PublicKey {
		c.ready = false
	} else {
		stamp, e := strconv.ParseInt(fields[1], 10, 64)
		switch {
		case e != nil || stamp > now.Unix():
			c.ready = false
		case stamp > 0 && now.Unix()-stamp <= 180:
			c.failures = 0
			c.ready = true
		default:
			c.failures++
			c.ready = c.ready && c.failures < max(1, v.FailureThreshold)
		}
	}

	w.checks[v.ID] = c

	return c.ready
}

func (w *router) checkExits(index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, now time.Time) {
	started := time.Now()
	checked := map[uuid.UUID]bool{}

	defer func() {
		for id := range w.checks {
			if !checked[id] {
				delete(w.checks, id)
			}
		}
	}()

	for _, p := range index {
		if p.Kind != domain.KindPolicy || p.Disabled || len(p.Groups) == 0 {
			continue
		}

		check := func(id uuid.UUID) {
			v := index[id]
			if checked[id] || v.Disabled || v.Kind != domain.ExitWG && v.Kind != domain.ExitAWG {
				return
			}

			checked[id] = true
			if !w.exitReady(v, now.Add(time.Since(started))) {
				down[id] = true
			}
		}

		// Keep monitoring configured pools unless all their references
		// are explicitly disabled. A shared active rule still needs probes.
		inactive := map[string]bool{}
		for _, rule := range p.Rules {
			if _, seen := inactive[rule.Exit.Name]; !seen || inactive[rule.Exit.Name] {
				inactive[rule.Exit.Name] = p.RuleSets[rule.Destination].Disabled
			}
		}

		for group, ids := range p.Groups {
			if inactive[group] {
				continue
			}

			for _, x := range ids {
				check(x)
			}

			check(p.BalanceFallbacks[group].ID)
		}
	}

	w.checkSingleAWG(index, checked, down, now.Add(time.Since(started)))
}

// With keepalives disabled a healthy idle peer can have an old handshake.
func (w *router) checkSingleAWG(index map[uuid.UUID]domain.Resource, checked, down map[uuid.UUID]bool, now time.Time) {
	started := time.Now()

	for id, v := range index {
		if checked[id] || v.Kind != domain.ExitAWG || v.Disabled || down[id] || v.PublicKey == "" {
			continue
		}

		if prior := w.checks[id]; prior.generation == v.Generation && now.Before(prior.next) {
			checked[id] = true
			if !prior.ready {
				down[id] = true
			}

			continue
		}

		if v.ImportedAWG {
			profile, err := w.n.linkProfile(v.Link())
			if err != nil {
				down[id] = true
				continue
			}

			if profile.Keepalive == "0" {
				continue
			}
		}

		checked[id] = true

		if v.CheckSeconds == 0 {
			v.CheckSeconds = 5
		}

		if !w.exitReady(v, now.Add(time.Since(started))) {
			down[id] = true
		}
	}
}

func dnsAnswer(addrs []netip.Addr, err error, now time.Time) answer {
	a := answer{until: now.Add(5 * time.Second)}
	if err != nil {
		return a
	}

	for _, ip := range addrs {
		if domain.ValidIP(ip) && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			a.ips = append(a.ips, ip.String())
		}
	}

	if len(a.ips) > 0 {
		a.until = now.Add(time.Minute)
	}

	return a
}

// Bound the whole refresh, so independent leases do not wait for a timeout
// per name. Only the reconciliation goroutine updates the shared cache.
func (w *router) refreshDomains(index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, now time.Time) {
	pending := w.pendingQueries(index, down)
	w.runQueries(pending, now)
}

func (w *router) pendingQueries(index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool) map[string]*dnsQuery {
	pending := map[string]*dnsQuery{}

	for _, p := range index {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		for name, ips := range p.Domains {
			if domain.IsPattern(name) {
				continue
			}

			key := p.DNSKey(name)
			if _, cached := w.answers[key]; !cached && len(ips) == 0 {
				if pending[key] == nil {
					pending[key] = newDNSQuery(p.PolicyConfig, name, index, down)
				}

				if p.DNSHistory {
					pending[key].policies = append(pending[key].policies, p.ID)
				}
			}
		}
	}

	return pending
}

func (w *router) runQueries(pending map[string]*dnsQuery, now time.Time) {
	if len(pending) == 0 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	jobs := make(chan string, len(pending))
	for key := range pending {
		jobs <- key
	}

	close(jobs)

	var batch resolverBatch
	defer batch.close()

	var workers sync.WaitGroup
	for range min(len(pending), 16) {
		workers.Go(func() {
			for key := range jobs {
				if ctx.Err() != nil {
					return
				}

				w.lookupDomain(ctx, pending[key], now, &batch)
			}
		})
	}

	workers.Wait()

	for key, a := range pending {
		if !a.until.IsZero() {
			w.answers[key] = a.answer
			for _, policy := range a.policies {
				w.history = append(w.history, domain.DNSObservation{Policy: policy, Name: a.name, Resolver: a.resolver, Addresses: slices.Clone(a.ips[:min(16, len(a.ips))]), At: now.Unix()})
				if len(w.history) > domain.MaxDNSHistory {
					w.history = w.history[1:]
				}
			}
		}
	}
}

const maxReportedDNSAnswers = 1 << 16

// Export only lookups referenced by this revision, never the entire resolver cache.
func (w *router) routeAnswers(index map[uuid.UUID]domain.Resource) map[domain.DNSAnswerKey]domain.DNSAnswer {
	out := map[domain.DNSAnswerKey]domain.DNSAnswer{}
	maps.Copy(out, w.learned)
	// Keep the diagnostic report bounded independently of local forwarding.
	// The full index can be much larger than the wire message limit.
	for _, l := range w.live {
		for h := range l.sample {
			a := l.records[h].read()

			if len(out) >= maxReportedDNSAnswers {
				break
			}

			out[l.scope.Question(h.typ, h.name)] = a.export()
		}
	}

	if len(w.answers) == 0 {
		return out
	}

	now := time.Now()

	for _, p := range index {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		// The dynamic entries are already in learned. Only static lookups
		// can contribute additional resolver answers.
		names := p.Domains
		if list, ok := w.dynamicLists[p.ID]; ok && list.matcher.prefix == p.LearnedPrefix() {
			names = list.base
		}

		for name, ips := range names {
			if len(ips) != 0 || domain.IsPattern(name) {
				continue
			}

			key := p.DNSKey(name)

			a := w.answers[key]
			if len(a.ips) > 0 && now.Before(a.until) {
				out[domain.DNSAnswerKey{Name: key}] = domain.DNSAnswer{Addresses: a.ips, Until: a.until.Unix()}
			}
		}
	}

	return out
}

func policyDNSDialer(p domain.PolicyConfig) (*net.Dialer, error) {
	if p.DNSExit.ID != uuid.Nil() {
		return exitDialer(p.DNSExit.ID)
	}

	return &net.Dialer{}, nil
}

func newDNSQuery(p domain.PolicyConfig, name string, index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool) *dnsQuery {
	q := &dnsQuery{config: p, name: name}
	if p.DNSExit != (domain.RouteTarget{}) {
		for i, server := range []string{p.DNS, p.DNSFallback} {
			if server != "" {
				q.blocked[i] = !dnsExitAvailable(p, netip.MustParseAddr(server), index, down)
			}
		}
	}

	return q
}

type dnsQuery struct {
	blocked    [2]bool
	diagnostic bool
	err        error
	policies   []uuid.UUID
	resolver   string
	config     domain.PolicyConfig
	name       string
	answer
}

const defaultDNSTimeoutMillis = 1000

func (w *hostRuntime) lookupDomain(ctx context.Context, q *dnsQuery, now time.Time, batch *resolverBatch) {
	budget := q.config.DNSTimeout
	if budget == 0 {
		budget = defaultDNSTimeoutMillis
	}

	expires := time.Now().Add(time.Duration(budget) * time.Millisecond)

	for i, server := range []string{q.config.DNS, q.config.DNSFallback} {
		if i > 0 && server == "" || ctx.Err() != nil {
			break
		}

		if q.blocked[i] {
			q.err = domain.ErrInvalid
			continue
		}

		deadline := expires
		if server == q.config.DNS && q.config.DNSFallback != "" {
			deadline = deadline.Add(-time.Duration(budget) * time.Millisecond / 2)
		}

		child, stop := context.WithDeadline(ctx, deadline)
		q.resolver = server

		var (
			addrs []netip.Addr
			err   error
		)

		ttl := q.config.DNSLifetime()

		switch {
		case w.lookup != nil:
			addrs, err = w.lookup(child, server, q.name)
		case server == "" && q.diagnostic:
			addrs, err = (&net.Resolver{PreferGo: true, StrictErrors: true}).LookupNetIP(child, "ip", q.name+".")
		case q.config.EncryptedDNS():
			var dial *net.Dialer

			dial, err = policyDNSDialer(q.config)
			if err == nil {
				e := batch.server(server, q.config, dial)
				addrs, ttl, err = e.lookupAddresses(child, q.name, ttl, q.diagnostic)
			}
		default:
			addrs, err = resolvePlain(child, net.JoinHostPort(server, strconv.Itoa(domain.DNSPort)), q.name, q.config)
		}

		stop()

		if q.diagnostic {
			q.err = err
			if err == nil {
				for _, ip := range addrs {
					if domain.ValidIP(ip) {
						q.ips = append(q.ips, ip.String())
					}
				}
			}
		} else {
			q.answer = dnsAnswer(addrs, err, now)
		}

		if len(q.ips) > 0 {
			q.until = now.Add(time.Duration(ttl) * time.Second)
			break
		}
	}
}
