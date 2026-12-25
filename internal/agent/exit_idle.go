package agent

import (
	"encoding/json"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type verifiedExit struct {
	spec       domain.EgressSpec
	generation int
	ifindex    int
	status     domain.Status
	until      time.Time
}

// Only skip Docker inspection and AWG configuration checks. Ownership,
// addresses, routing and independent handshake probes stay live every cycle.
// Never retain a dump (it includes secrets) or extend the deadline on a hit.
func (w *gateway) checkAWGExit(v domain.Resource, now time.Time, full func() (domain.Status, error)) (domain.Status, error) {
	spec := domain.EgressSpec{LinkSpec: v.Link(), ExitConfig: v.ExitConfig}

	last, ok := w.awgExits[v.ID]
	if ok && last.generation == v.Generation && last.spec == spec && now.Before(last.until) {
		if owned, err := w.owned(v.ID); err == nil && owned && w.readyIndex(spec.LinkSpec) == last.ifindex {
			return last.status, nil
		}
	}

	delete(w.awgExits, v.ID)

	st, err := full()
	if err != nil {
		return st, err
	}

	if index := w.readyIndex(spec.LinkSpec); index > 0 {
		if w.awgExits == nil {
			w.awgExits = make(map[uuid.UUID]verifiedExit)
		}

		w.awgExits[v.ID] = verifiedExit{spec: spec, generation: v.Generation, ifindex: index, status: st, until: now.Add(30 * time.Second)}
	}

	return st, nil
}

func (w *gateway) readyIndex(v domain.LinkSpec) int {
	raw, err := w.local("", "ip", "-j", "addr", "show", "dev", iface(v.ID))

	var links []struct{ Ifindex int }
	if err != nil || !v.Ready(raw) || json.Unmarshal([]byte(raw), &links) != nil || len(links) != 1 {
		return 0
	}

	return links[0].Ifindex
}
