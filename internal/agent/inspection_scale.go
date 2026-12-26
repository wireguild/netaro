package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// All changes to the socket list and the nft dispatch rules run on the
// existing reconciliation goroutine. Packet handlers only signal activity.
type queueDispatch struct {
	web, dns queueRange
}

func (i *inspection) currentDispatch() queueDispatch {
	if i.scaling.active.web.first != 0 {
		return i.scaling.active
	}

	web, dns := i.queues()

	return queueDispatch{web, dns}
}

// Replace just the actions, without unregistering a hook or touching leases,
// counters, conntrack, or the inspection state of existing connections.
func (q queueDispatch) rules(table string, replace bool) string {
	var b strings.Builder

	for _, action := range []struct{ name, target string }{
		{"inspect_web", q.web.String()},
		{"inspect_dns", q.dns.String()},
		{"inspect_history", q.dns.String() + " bypass"},
	} {
		if replace {
			fmt.Fprintf(&b, "flush chain inet %s %s\n", table, action.name)
		}

		fmt.Fprintf(&b, "add rule inet %s %s queue num %s\n", table, action.name, action.target)
	}

	return b.String()
}

const (
	queueBacklogThreshold = 64
	queueOverloadPPS      = 12_000
	queueBusyPPS          = 6_000
	queueAverageBusyPPS   = 2_000
	queueRetryDelay       = 5 * time.Second
	queueHoldTime         = 15 * time.Second
)

type queueStat struct {
	pending, drops, missed, sequence uint32
}

type queueSample [maxInspectionQueues]queueStat

func readQueues(data string, n int) (queueSample, bool) {
	var sample queueSample

	var seen [maxInspectionQueues]bool

	if n < 1 || n > len(sample) {
		return sample, false
	}

	var found int

	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}

		id, err := strconv.Atoi(f[0])
		if err != nil || id < inspectionQueue || id >= inspectionQueue+n {
			continue
		}

		j := id - inspectionQueue
		if seen[j] {
			return sample, false
		}

		seen[j] = true

		var v [4]uint32

		for k, column := range [...]int{2, 5, 6, 7} {
			x, e := strconv.ParseUint(f[column], 10, 32)
			if e != nil {
				return sample, false
			}

			v[k] = uint32(x)
		}

		sample[j] = queueStat{v[0], v[1], v[2], v[3]}
		found++
	}

	return sample, found == n
}

type queueScaling struct {
	active                    queueDispatch
	last, check, quiet, retry time.Time
	shareUntil, webBusyUntil  time.Time
	previous                  queueSample
	draining, uncertain       bool
}

func (i *inspection) markOffline() { i.offline.Store(true) }

func (i *inspection) trimQueues(keep int) {
	for len(i.workers) > keep {
		j := len(i.workers) - 1
		i.workers[j]()
		i.workers = i.workers[:j]
	}
}

func (w *router) adjustQueues(table string, now time.Time) {
	i := &w.inspection
	if !i.adaptive || len(i.workers) == 0 || now.Before(i.scaling.check) || i.offline.Load() {
		return
	}

	i.scaling.check = now.Add(time.Second)
	data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")

	sample, ok := readQueues(string(data), len(i.workers))
	if err != nil || !ok {
		i.scaling.last, i.scaling.quiet = time.Time{}, time.Time{}
		i.scaling.draining = false

		return
	}

	i.balance(now, sample, i.workerCapacity(), startInspection, func(q queueDispatch) error {
		return w.updateRules(q.rules(table, true))
	})
}

// Short bursts can fill a socket before the next tick. Expand immediately
// on pressure and require sustained low traffic before giving CPUs back.
func (s *queueScaling) target(now time.Time, sample queueSample, count, capacity uint16) uint16 {
	if s.last.IsZero() {
		return count
	}

	var (
		packets  uint64
		peak     uint32
		pressure bool
	)

	for j, cur := range sample[:count] {
		prev := s.previous[j]
		arrivals := cur.sequence - prev.sequence
		peak = max(peak, arrivals)
		packets += uint64(arrivals)
		pressure = pressure || cur.drops != prev.drops || cur.missed != prev.missed || cur.pending >= queueBacklogThreshold
	}

	// One busy DNS socket can overflow while the other class is idle.
	seconds := now.Sub(s.last).Seconds()

	busiest := float64(peak) / seconds
	if capacity < count || pressure || busiest >= queueOverloadPPS {
		s.quiet = time.Time{}
		return capacity
	}

	if busiest >= queueBusyPPS || float64(packets)/seconds >= queueAverageBusyPPS*float64(count) {
		s.quiet = time.Time{}
		return count
	}

	if s.quiet.IsZero() {
		s.quiet = now
	}

	if now.Sub(s.quiet) >= queueHoldTime {
		s.quiet = time.Time{}
		return max(1, count/2)
	}

	return count
}

// Count distinct profiles (not addresses) so a synchronized burst can
// use already-bound workers before the next sample. One extra profile
// beyond four workers suffices to select the largest supported range.
const (
	profilesPerWorker = 32
	maxActiveDNS      = (maxInspectionQueues/2)*profilesPerWorker + 1
)

func (i *inspection) dnsReserve(capacity uint16) uint16 {
	i.mu.Lock()
	n := len(i.activeDNS)
	clear(i.activeDNS)
	i.mu.Unlock()

	count := uint16(1)
	for count < capacity && n > int(count)*profilesPerWorker {
		count *= 2
	}

	return count
}

func (i *inspection) balance(now time.Time, sample queueSample, capacity uint16, open queueOpener, publish func(queueDispatch) error) {
	s := &i.scaling
	defer func() { s.last, s.previous = now, sample }()

	if now.Before(s.retry) {
		return
	}

	if s.uncertain {
		// A timed-out nft command may have committed. Keep both sets of sockets
		// until the known-good configuration has been confirmed.
		if publish(i.currentDispatch()) == nil {
			s.uncertain = false
		} else {
			s.retry = now.Add(queueRetryDelay)
		}

		return
	}

	reserve := i.dnsReserve(capacity)

	count := max(reserve, s.target(now, sample, i.queueCount, capacity))
	if reserve >= i.queueCount {
		s.quiet = time.Time{}
	}

	current := i.currentDispatch()
	// Keep the previous mapping for active TCP and QUIC traffic. Independent
	// UDP DNS transactions can use the new range immediately.
	webPackets := i.webPackets.Swap(0)
	pinned := webPackets > 0
	// DNS may borrow idle web workers. Stop sharing when web traffic
	// alone reaches the per-worker busy threshold, without moving web flows.
	if elapsed := now.Sub(s.last).Seconds(); !s.last.IsZero() && elapsed > 0 && float64(webPackets) >= queueBusyPPS*elapsed*float64(current.web.last-current.web.first+1) {
		s.webBusyUntil = now.Add(queueHoldTime)
	}

	stream := i.dnsStream.Swap(false)

	if pinned {
		count = max(count, current.web.last-inspectionQueue+1)
	}

	if stream && count != i.queueCount {
		i.drain(sample)
		return
	}

	if count > i.queueCount {
		count = i.grow(count, open)
		if count == i.queueCount {
			s.retry = now.Add(queueRetryDelay)

			i.drain(sample)

			return
		}
	}

	// Let DNS bursts from many independent clients use idle web workers.
	// Preserve the flow hash for ongoing TCP DNS and avoid switching back
	// and forth when the number of active profiles fluctuates.
	// With just two queues the whole DNS stream otherwise lands on
	// one socket. Borrow the idle web worker on a sustained UDP burst.
	dual := count == 2 && capacity == 2
	if reserve == maxInspectionQueues || dual && i.queueCount == 2 && s.busyDNS(now, sample, webPackets) {
		s.shareUntil = now.Add(queueHoldTime)
	}

	// If already counting down to a reduction, retire the extra DNS
	// workers in the same transaction instead of restarting the timer.
	reducing := !s.quiet.IsZero() && current.dns.first == inspectionQueue && i.queueCount == maxInspectionQueues

	web, dns := queueRanges(count)
	if stream {
		dns = current.dns
	} else if (count == maxInspectionQueues || dual) && !now.Before(s.webBusyUntil) && (now.Before(s.shareUntil) || reducing) {
		dns.first = inspectionQueue
	}

	if pinned {
		web = current.web
	}

	next := queueDispatch{web, dns}
	if next == current {
		i.drain(sample)
		return
	}

	if publish(next) != nil {
		s.draining = false
		s.uncertain = true
		s.retry = now.Add(queueRetryDelay)

		return
	}

	i.queueCount = count
	s.active = next
	s.draining = false
	s.quiet = time.Time{}
}

func (i *inspection) grow(count uint16, open queueOpener) uint16 {
	opened := len(i.workers)
	for j := uint16(0); j < count; j++ {
		if int(j) < len(i.workers) {
			continue
		}

		stop, err := open(inspectionQueue+j, i.packet, i.markOffline)
		if err != nil {
			// Use the largest complete prefix. Existing workers may
			// still be draining a previous configuration.
			for count > j {
				count /= 2
			}

			i.trimQueues(max(opened, int(count)))

			return count
		}

		i.workers = append(i.workers, stop)
	}

	return count
}

// A queued packet remains in the kernel until its individual verdict,
// including deferred QUIC and DNS verdicts. Require two empty samples
// with unchanged sequence numbers after removing the last reference.
func (i *inspection) drain(sample queueSample) {
	s := &i.scaling
	if len(i.workers) <= int(i.queueCount) {
		return
	}

	for j := int(i.queueCount); j < len(i.workers); j++ {
		if sample[j].pending != 0 || sample[j].sequence != s.previous[j].sequence {
			s.draining = false
			return
		}
	}

	if s.draining {
		i.mu.Lock()
		waiting := i.flights.waiting.Load() != 0 || len(i.replies) != 0
		i.mu.Unlock()

		if waiting {
			return
		}

		i.trimQueues(int(i.queueCount))

		s.draining = false

		return
	}

	s.draining = true
}

func (s *queueScaling) busyDNS(now time.Time, sample queueSample, web uint64) bool {
	if s.last.IsZero() || !now.After(s.last) {
		return false
	}

	arrivals := uint64(sample[1].sequence - s.previous[1].sequence)

	if s.active.dns.first == inspectionQueue {
		arrivals += uint64(sample[0].sequence - s.previous[0].sequence)
		arrivals -= min(arrivals, web)
	}

	return sample[1].pending >= queueBacklogThreshold || float64(arrivals) >= queueOverloadPPS*now.Sub(s.last).Seconds()
}
