package agent

import (
	"encoding/json"
	"maps"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Build the source list only when applying the routing configuration.
// Polling costs one read per engine, independent of the number of policies.
type meterSources struct {
	charged    time.Time
	generation uint32
	timed      map[uuid.UUID]bool
	index      map[uuid.UUID]domain.Resource
	tunnels    map[uuid.UUID]string
	proxies    map[uuid.UUID]map[uuid.UUID]string
	last       map[uuid.UUID]reading
}

func newMeterSources(index map[uuid.UUID]domain.Resource) meterSources {
	s := meterSources{timed: map[uuid.UUID]bool{}, index: index, tunnels: map[uuid.UUID]string{}, proxies: map[uuid.UUID]map[uuid.UUID]string{}}
	for id, p := range index {
		if p.Kind != domain.KindProfile {
			continue
		}

		if p.Quota > 0 || p.Global > 0 || p.Expires > 0 {
			s.timed[id] = true
		}

		server := index[p.Instance]
		if !server.IsProxy() {
			s.tunnels[id] = iface(id)
			continue
		}

		if server.Disabled || p.Disabled {
			continue
		}

		if s.proxies[p.Instance] == nil {
			s.proxies[p.Instance] = map[uuid.UUID]string{}
		}

		s.proxies[p.Instance][id] = p.Email()
	}

	return s
}

func (w *router) readSources(s meterSources, current map[string]int64, gap bool) map[uuid.UUID]reading {
	values := make(map[uuid.UUID]reading, len(s.tunnels))
	for id, name := range s.tunnels {
		rx, a := current[name+"rx"]
		tx, b := current[name+"tx"]
		values[id] = reading{rx: rx, tx: tx, gap: gap, missing: !a || !b || rx < 0 || tx < 0}
	}

	record := func(instance uuid.UUID, stats map[string]reading, err error) {
		if w.proxyMeasured != nil {
			if err == nil {
				w.proxyMeasured[instance] = true
			} else {
				delete(w.proxyMeasured, instance)
			}
		}

		for id, email := range s.proxies[instance] {
			r, present := stats[email]
			r.missing = err != nil || !present
			values[id] = r
		}
	}

	// The shutdown reader shares a deadline and accumulates errors serially.
	if len(s.proxies) < 2 || w.proxyMeasured == nil {
		for instance := range s.proxies {
			stats, err := w.readProxy(s.index[instance])
			record(instance, stats, err)
		}

		return values
	}

	// Overlap independent container queries, but limit concurrent helpers on
	// small gateways. Only the reconciliation goroutine publishes readings.
	type result struct {
		id    uuid.UUID
		stats map[string]reading
		err   error
	}

	jobs := make(chan uuid.UUID, len(s.proxies))
	for id := range s.proxies {
		jobs <- id
	}

	close(jobs)

	results := make(chan result)

	for range 2 {
		go func() {
			for id := range jobs {
				stats, err := w.readProxy(s.index[id])
				results <- result{id, stats, err}
			}
		}()
	}

	for range len(s.proxies) {
		r := <-results
		record(r.id, r.stats, r.err)
	}

	return values
}

func (w *router) decodeCounters(raw string) (map[string]int64, bool, error) {
	var data struct {
		Nftables []struct {
			Counter *struct {
				Name  string
				Bytes *int64
			}
			Chain *struct {
				Name string
				Hook string
			}
			Rule *struct{ Chain string }
		}
	}
	if e := json.Unmarshal([]byte(raw), &data); e != nil {
		return nil, false, e
	}

	current := map[string]int64{}

	hasMeasure, rules := false, 0

	for _, obj := range data.Nftables {
		if obj.Chain != nil && obj.Chain.Name == "measure" && obj.Chain.Hook == "forward" {
			hasMeasure = true
		}

		if obj.Rule != nil && obj.Rule.Chain == "measure" {
			rules++
		}

		if c := obj.Counter; c != nil {
			if _, duplicate := current[c.Name]; duplicate || c.Bytes == nil {
				current[c.Name] = -1
			} else {
				current[c.Name] = *c.Bytes
			}
		}
	}

	// Compare with the last successful install, not the incoming profile set.
	// Surviving named counters still contain billable traffic before the gap.
	gap := w.measureRules > 0 && (!hasMeasure || rules != w.measureRules)
	if gap {
		w.rulesHash = ""
	}

	return current, gap, nil
}

// Poll against the same committed baseline as a full pass. Do not refresh
// permissions or change host state here. A changed access decision, reset,
// missing measurement or failure requires immediate enforcement by reconcile.
func (w *router) pollUsage(now time.Time) (map[uuid.UUID]domain.Status, bool) {
	s := &w.sources
	if s.last == nil {
		return nil, false
	}

	table := iface(w.n.Link.ID) + "acct"

	current := namedCounters(table, s.generation)
	if current == nil {
		raw, err := w.local("", "nft", "-j", "list", "table", "inet", table)
		if err != nil {
			return nil, false
		}

		var gap bool

		current, gap, err = w.decodeCounters(raw)
		if err != nil || gap {
			return nil, false
		}
	}

	values := w.readSources(*s, current, false)
	if maps.Equal(values, s.last) {
		return nil, true
	}

	// Keep timed profiles in the transaction: one device can exhaust the
	// shared allowance of an otherwise idle sibling.
	changed := make(map[uuid.UUID]reading)

	for id, r := range values {
		old := s.last[id]
		if r.missing || r.rx < old.rx || r.tx < old.tx || r.started != old.started {
			return nil, false
		}

		if r != old || s.timed[id] {
			changed[id] = r
		}
	}

	usage, err := w.n.charge(s.index, changed, now)
	if err != nil {
		return nil, false
	}

	for id, st := range usage {
		if st.Blocked != w.usage[id].Blocked || st.Missing {
			return nil, false
		}
	}

	s.last = values
	w.accountingDigest = nil
	maps.Copy(w.usage, usage)

	return usage, true
}
