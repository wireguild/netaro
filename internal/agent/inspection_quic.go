package agent

import (
	"bytes"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/agent/quicinitial"
)

const (
	maxQUICPacketBytes  = 4096
	maxWaitingPackets   = 128
	maxPacketsPerFlight = 8
	flightTimeout       = 500 * time.Millisecond
)

type (
	verdict func(bool)
	flight  struct {
		initial   string
		last      time.Time
		packets   [][]byte
		decisions []verdict
		timer     *time.Timer
		accepted  bool
	}
)

func (f *flight) finish(allow bool) {
	if f.timer != nil {
		f.timer.Stop()
	}

	f.accepted = allow
	for _, answer := range f.decisions {
		answer(allow)
	}

	f.packets = nil
	f.decisions = nil
}

// Hold every datagram of the Initial flight until its SNI is available.
// The caller owns i.mu. Incomplete flights must not fill the kernel queue.
func (i *inspection) quic(c clientPolicy, key connection, data []byte, answer verdict) {
	if !c.strict || len(data) == 0 {
		answer(false)
		return
	}

	f := i.flights[key]
	if !quicinitial.IsInitial(data) {
		if f != nil && f.accepted {
			f.last = time.Now()

			answer(true)
		} else {
			answer(false)
		}

		return
	}

	if len(data) < 6 || len(data) > maxQUICPacketBytes || data[5] > quicinitial.MaxConnectionIDBytes || 6+int(data[5]) >= len(data) {
		answer(false)
		return
	}

	id := string(data[6 : 6+int(data[5])])
	if f != nil && f.accepted && quicinitial.UsesInitialKeys(data, f.initial) {
		answer(true)
		return
	}

	if f != nil && (id != f.initial || f.accepted) {
		f.finish(false)
		delete(i.flights, key)

		f = nil
	}

	if f == nil {
		if len(i.flights) >= maxInspectionFlows || i.waiting >= maxWaitingPackets {
			answer(false)
			return
		}

		f = &flight{initial: id, last: time.Now()}
		i.flights[key] = f
		f.timer = time.AfterFunc(flightTimeout, func() {
			i.mu.Lock()
			defer i.mu.Unlock()

			if i.flights[key] == f && !f.accepted {
				f.finish(false)
				delete(i.flights, key)
			}
		})
	}

	if len(f.packets) >= maxPacketsPerFlight || i.waiting >= maxWaitingPackets {
		answer(false)
		return
	}

	i.waiting++

	f.decisions = append(f.decisions, func(ok bool) { i.waiting--; answer(ok) })

	f.packets = append(f.packets, bytes.Clone(data))
	if name, ok := quicinitial.ServerName(f.packets); ok {
		f.finish(c.allows(strings.ToLower(strings.TrimSuffix(name, ".")), key.dst.Addr()))

		if !f.accepted {
			delete(i.flights, key)
		}
	}
}

func (i *inspection) clearFlights(all bool) {
	for key, f := range i.flights {
		if all || time.Since(f.last) > inspectionIdleTimeout {
			f.finish(false)
			delete(i.flights, key)
		}
	}
}
