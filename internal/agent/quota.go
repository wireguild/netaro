package agent

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

type reading struct {
	rx      int64
	tx      int64
	missing bool
	gap     bool
	started string
}

// Compare elapsed monotonic time with the wall clock. Across a cold start
// only the persisted last observation is available. After a gap longer than
// one minute require a fresh heartbeat before renewing timed permissions.
func (n *Agent) accountingTime(tx *nodestore.Accounting, now time.Time) (time.Time, error) {
	anchor := n.clockAnchor
	if anchor.IsZero() {
		stamp, err := tx.LastObservation()
		if err != nil {
			return time.Time{}, err
		}

		if stamp != 0 {
			anchor = time.Unix(stamp, 0)
		} else {
			anchor = now
		}
	}

	elapsed := now.Sub(anchor)
	wall := now.Unix() - anchor.Unix()

	drift := wall - int64(elapsed/time.Second)
	if n.ClockDisputed || drift > 5 || drift < -5 || wall < 0 || wall > 60 {
		if !n.ClockDisputed || n.clockPending {
			if err := tx.DisputeClock(); err != nil {
				return time.Time{}, err
			}
		}

		return anchor, nil
	}

	return now, nil
}

func prepareReadings(index map[uuid.UUID]domain.Resource, samples map[uuid.UUID]reading) ([]nodestore.AccountingRecord, map[uuid.UUID]int64, error) {
	// Visit nearby primary keys together, before Bind takes references
	// into the records. The SQLite page cache is deliberately small.
	ids := make([]uuid.UUID, 0, len(samples))
	for id := range samples {
		ids = append(ids, id)
	}

	slices.SortFunc(ids, uuid.UUID.Compare)

	totals := map[uuid.UUID]int64{}

	batch := make([]nodestore.AccountingRecord, len(ids))
	for i, id := range ids {
		p := index[id]
		if p.Quota > 0 {
			totals[p.Owner] = 0
		}

		source := ""
		if index[p.Instance].IsProxy() {
			source = p.Email()
		}

		if err := batch[i].Bind(source, id, p.Owner); err != nil {
			return nil, nil, err
		}
	}

	return batch, totals, nil
}

func (n *Agent) charge(index map[uuid.UUID]domain.Resource, samples map[uuid.UUID]reading, now time.Time) (map[uuid.UUID]domain.Status, error) {
	batch, totals, e := prepareReadings(index, samples)
	if e != nil {
		return nil, e
	}

	tx, e := n.BeginAccounting()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()

	result := make(map[uuid.UUID]domain.Status, len(samples))

	stamp, e := n.accountingTime(tx, now)
	if e != nil {
		return nil, e
	}

	month := stamp.UTC().Format(domain.AccountingMonthLayout)

	if e = tx.ReadBaselines(batch); e != nil {
		return nil, e
	}

	for i := range batch {
		r := &batch[i]
		result[r.ID] = n.recordReading(r, index[r.ID], samples[r.ID], stamp, now)
	}

	if e = tx.RecordBatch(month, batch); e != nil {
		return nil, e
	}

	if e = tx.ReadUsage(month, batch, result); e != nil {
		return nil, e
	}

	faults, e := tx.UncertainOwners()
	if e != nil {
		return nil, e
	}

	// Include all devices, even those absent from this poll.
	if e = tx.ReadTotals(month, totals); e != nil {
		return nil, e
	}

	for i := range batch {
		id, owner := batch[i].ID, batch[i].Owner

		st, p := result[id], index[id]
		if faults[owner] && (p.Quota > 0 || p.Global > 0) {
			st.Blocked = domain.BlockedAccountingUncertain
		}

		if p.Quota > 0 && totals[owner] >= p.Quota {
			st.Blocked = domain.BlockedMonthlyLimit
		}

		if p.Global > 0 && st.Blocked == "" && n.remainingFor(owner, p.Global, now) <= 0 {
			st.Blocked = domain.BlockedGlobalConfirmation
		}

		result[id] = st
	}

	if e = tx.Commit(); e != nil {
		return nil, e
	}

	// Only a committed sample may advance the clock across a quota boundary.
	n.clockPending = false

	n.clockAnchor = stamp
	if !stamp.Equal(now) {
		n.ClockDisputed = true
	}

	return result, nil
}

type meterKey struct {
	dev, addr, name string
}

// The named counters stay in the accounting table when this anonymous
// lookup is replaced. Match both interface and address as in the scalar rules.
func writeMeters(b *strings.Builder, table, family string, keys []meterKey) {
	if len(keys) <= profilesPerChain {
		for _, k := range keys {
			fmt.Fprintf(b, "add rule inet %s measure iifname %q %s saddr %s counter name %srx\n", table, k.dev, family, k.addr, k.name)
			fmt.Fprintf(b, "add rule inet %s measure oifname %q %s daddr %s counter name %stx\n", table, k.dev, family, k.addr, k.name)
		}

		return
	}

	for _, dir := range []struct{ device, addr, suffix string }{{"iifname", "saddr", "rx"}, {"oifname", "daddr", "tx"}} {
		fmt.Fprintf(b, "add rule inet %s measure counter name %s . %s %s map { ", table, dir.device, family, dir.addr)

		for j, k := range keys {
			if j > 0 {
				b.WriteString(", ")
			}

			fmt.Fprintf(b, "%q . %s : %q", k.dev, k.addr, k.name+dir.suffix)
		}

		b.WriteString(" }\n")
	}
}

// Named counters outlive changes to the routing table and key rotation.
type meterPlan struct{ create, rules string }

func (w *router) meter(index map[uuid.UUID]domain.Resource, now time.Time) (meterPlan, error) {
	return w.meterPass(index, now, false)
}

// During a burst, cumulative kernel counters cover the whole interval.
// Keep the last durable baseline until the next regular pass or 100 ms.
// Never coalesce a timed, metered, changed or uncertain source.
func (w *router) deferDNSCharge(next meterSources, values map[uuid.UUID]reading, now time.Time) bool {
	old := &w.sources
	if old.generation == 0 || len(old.timed)+len(next.timed)+len(old.proxies)+len(next.proxies) != 0 ||
		len(values) == 0 || len(old.last) != len(values) || len(next.tunnels) != len(values) ||
		now.Unix() != old.charged.Unix() || now.Before(old.charged) || now.Sub(old.charged) >= 100*time.Millisecond {
		return false
	}

	for id, r := range values {
		previous, ok := old.last[id]
		v, p := next.index[id], old.index[id]

		status, known := w.usage[id]
		if !ok || !known || status.Missing || status.Blocked != "" || previous.missing || previous.gap || r.missing || r.gap ||
			r.rx < previous.rx || r.tx < previous.tx || p.ProfileConfig != v.ProfileConfig || p.Disabled != v.Disabled ||
			p.Generation != v.Generation || p.Address != v.Address || p.Address6 != v.Address6 || old.tunnels[id] != next.tunnels[id] {
			return false
		}
	}

	return true
}

func (w *router) meterPass(index map[uuid.UUID]domain.Resource, now time.Time, waiting bool) (meterPlan, error) {
	table := iface(w.n.Link.ID) + "acct"

	var generation uint32
	if w.execute == nil {
		generation = nftGeneration()
	}

	// Only reuse the chain validation, never a previous traffic reading.
	// A concurrent ruleset update invalidates the dump inside namedCounters.
	var (
		raw     string
		current map[string]int64
		gap     bool
		e       error
	)

	if generation != 0 && generation == w.sources.generation && w.measureRules > 0 {
		current = namedCounters(table, generation)
	}

	if current == nil {
		raw, e = w.local("", "nft", "-j", "list", "table", "inet", table)
		if e != nil {
			w.rulesHash = ""
			if _, e = w.local("", "nft", "add", "table", "inet", table); e != nil {
				return meterPlan{}, e
			}

			raw, e = w.local("", "nft", "-j", "list", "table", "inet", table)
			if e != nil {
				return meterPlan{}, e
			}
		}

		current, gap, e = w.decodeCounters(raw)
		if e != nil {
			return meterPlan{}, e
		}
	}

	sources := newMeterSources(index)
	values := w.readSources(sources, current, gap)

	var v4, v6 []meterKey

	var b, create strings.Builder
	fmt.Fprintf(&b, "add chain inet %s measure { type filter hook forward priority 5; }\nflush chain inet %s measure\n", table, table)

	for _, id := range sortedIDs(index) {
		p := index[id]
		if p.Kind == domain.KindProfile && !index[p.Instance].IsProxy() {
			name := sources.tunnels[id]
			for _, suffix := range []string{"rx", "tx"} {
				key := name + suffix
				if _, ok := current[key]; !ok {
					fmt.Fprintf(&create, "add counter inet %s %s\n", table, key)
				}
			}

			dev := iface(p.Instance)
			v4 = append(v4, meterKey{dev, p.Address, name})

			if p.Address6 != "" {
				v6 = append(v6, meterKey{dev, p.Address6, name})
			}
		}
	}

	writeMeters(&b, table, domain.NftIPv4, v4)
	writeMeters(&b, table, domain.NftIPv6, v6)

	if waiting && raw == "" && generation != 0 && generation == w.sources.generation && create.Len() == 0 && w.deferDNSCharge(sources, values, now) {
		return meterPlan{rules: b.String()}, nil
	}

	w.usage, e = w.n.charge(index, values, now)
	if e == nil {
		if !gap && w.measureRules > 0 && len(sources.tunnels) > 0 {
			sources.generation = generation
		}

		sources.charged = now
		sources.last = values
		w.sources = sources

		w.accountingDigest = nil
		if raw != "" {
			w.accountingDigest = domain.Digest([]byte(raw))
		}
	}

	return meterPlan{create.String(), b.String()}, e
}

func (n *Agent) permissionTTL(p domain.Resource, measured, now time.Time) (time.Duration, bool) {
	if p.Quota == 0 && p.Global == 0 && p.Expires == 0 {
		return 0, true
	}

	ttl := time.Duration(math.MaxInt64)
	if p.Quota > 0 || p.Global > 0 {
		ttl = measured.Add(10 * time.Second).Sub(now)
	}

	if p.Global > 0 {
		ttl = min(ttl, time.Duration(n.remaining(p, now))*time.Second)
	}

	// Compare Unix seconds first. A distant int64 expiry may overflow
	// time.Time and can never shorten the current lease.
	if p.Expires > 0 && p.Expires <= now.Add(ttl).Unix() {
		ttl = min(ttl, time.Unix(p.Expires, 0).Sub(now))
	}

	return ttl, ttl >= time.Millisecond
}

func (n *Agent) permission(p domain.Resource, measured, now time.Time) (string, bool) {
	ttl, valid := n.permissionTTL(p, measured, now)
	if !valid || ttl == 0 {
		return "", valid
	}

	return fmt.Sprintf(" timeout %dms", ttl.Milliseconds()), true
}

// Settle acknowledges only the source and exact baseline reviewed by the operator.
func (n *Agent) Settle(source string, rx, tx int64) error {
	return n.SettleContext(context.Background(), source, rx, tx)
}

func (n *Agent) SettleContext(ctx context.Context, source string, rx, tx int64) error {
	base, generation, qualified := strings.Cut(source, ".g")
	if !qualified {
		source = ""
	}

	return n.SettleSample(ctx, domain.LookupID(base), source, generation, rx, tx)
}

// Include the previous instance when deletion and rotation share a snapshot.
func retiring(next map[uuid.UUID]domain.Resource, pending []domain.Resource) map[uuid.UUID]domain.Resource {
	last := map[uuid.UUID]domain.Resource{}
	instances := map[uuid.UUID]domain.Resource{}
	stopping := map[uuid.UUID]bool{}

	for _, v := range pending {
		if v.IsInstance() {
			instances[v.ID] = v

			// A gateway can miss the stopped revision during a listener edit.
			// Retire reads Xray counters before removing the old container,
			// even when the new listener is active and its users are unchanged.
			target := next[v.ID]
			stopping[v.ID] = target.Disabled || v.IsProxy() && !v.Disabled && !sameListener(target, v)
		}
	}

	for _, p := range pending {
		if p.Kind != domain.KindProfile || p.Disabled {
			continue
		}

		v, exists := next[p.ID]

		server, changed := instances[p.Instance]
		if !changed {
			server = next[p.Instance]
		}

		if exists && !v.Disabled && v.KeyGeneration == p.KeyGeneration && !server.Disabled {
			continue
		}

		last[p.ID] = p
		last[server.ID] = server
	}

	for _, p := range next {
		if p.Kind != domain.KindProfile || p.Disabled {
			continue
		}

		if stopping[p.Instance] {
			if _, exists := last[p.ID]; !exists {
				last[p.ID] = p
			}

			last[p.Instance] = instances[p.Instance]
		}
	}

	return last
}

func (w *router) finalize(last map[uuid.UUID]domain.Resource) error {
	_, e := w.meter(last, time.Now())
	return e
}

func (n *Agent) recordReading(record *nodestore.AccountingRecord, p domain.Resource, s reading, stamp, now time.Time) domain.Status {
	sample := record.Sample
	old := reading{rx: sample.RX, tx: sample.TX, started: sample.Started}

	seen, epoch, uncertain := sample.Observed, sample.Epoch, sample.Uncertain
	if seen > 0 && (s.gap || s.missing || s.rx < old.rx || s.tx < old.tx || now.Unix() < seen) {
		uncertain = true
	}

	// A missing sample blocks access but cannot establish a counter baseline.
	observed := seen

	if s.missing {
		s.rx, s.tx, s.started = old.rx, old.tx, old.started
	} else {
		observed = max(seen, stamp.Unix())
	}

	if old.started != "" && s.started != old.started {
		// Both counters belong to a new process. Its first reading is all new traffic.
		old.rx, old.tx = 0, 0
		uncertain = true
		epoch++
	} else if s.rx < old.rx || s.tx < old.tx {
		epoch++
	}

	if s.rx < old.rx {
		old.rx = 0
	}

	if s.tx < old.tx {
		old.tx = 0
	}

	next := nodestore.Sample{RX: s.rx, TX: s.tx, Started: s.started, Observed: observed, Epoch: epoch, Uncertain: uncertain, Missing: s.missing}
	record.Sample, record.RX, record.TX = next, s.rx-old.rx, s.tx-old.tx

	return n.readingStatus(p, s, seen, stamp, now)
}

func (n *Agent) readingStatus(p domain.Resource, s reading, seen int64, stamp, now time.Time) domain.Status {
	st := domain.Status{Measured: stamp.Unix()}
	if (n.ClockDisputed || !stamp.Equal(now)) && (p.Quota > 0 || p.Global > 0 || p.Expires > 0) {
		st.Blocked = domain.BlockedClockConfirmation
	}

	if s.missing {
		st.Missing = true
		st.LastObserved = seen
		st.Measured = 0

		if p.Quota > 0 || p.Global > 0 {
			st.Blocked = domain.BlockedMeasurementRequired
		}
	}

	if p.Expires > 0 && max(now.Unix(), seen) >= p.Expires {
		st.Blocked = domain.BlockedExpired
	}

	return st
}
