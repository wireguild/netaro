package agent

import (
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type linkCounters struct {
	rx, tx uint64
	valid  bool
}

// Interface counters are for charts only. Do not feed them into profile quotas.
func measureInterfaces(gatewayID uuid.UUID, index map[uuid.UUID]domain.Resource, statuses []domain.Status, now int64, read func(string, *linkCounters) (string, bool, bool)) {
	var proxies map[uuid.UUID]linkCounters

	for i := range statuses {
		st := &statuses[i]

		v := index[st.ID]
		if st.State != domain.StateRunning || (!v.IsInstance() && !v.IsExit()) {
			continue
		}

		var counters linkCounters

		if v.IsProxy() {
			// Xray has no tunnel interface. Its profile counters are payload bytes.
			if proxies == nil {
				proxies = make(map[uuid.UUID]linkCounters)

				for _, p := range statuses {
					profile := index[p.ID]
					if profile.Kind != domain.KindProfile || p.Measured <= 0 || p.Missing {
						continue
					}

					sum := proxies[profile.Instance]
					sum.rx += p.RX
					sum.tx += p.TX
					sum.valid = true
					proxies[profile.Instance] = sum
				}
			}

			counters = proxies[st.ID]
		} else {
			alias, exists, ok := read(iface(st.ID), &counters)
			if !ok || !exists || alias != "netaro:"+gatewayID.String()+":"+st.ID.String() {
				continue
			}
		}

		if counters.valid {
			st.RX, st.TX, st.Measured = counters.rx, counters.tx, now
		}
	}
}
