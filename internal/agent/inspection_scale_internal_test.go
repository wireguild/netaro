package agent

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"
)

func TestInspectionQueueSample(t *testing.T) {
	const row = "31753 7 11 2 65531 3 4 4294967295 1\n"
	sample, ok := readQueues("42 1 1 1 1 1 1 1\n"+row, 1)
	if !ok || sample[0] != (queueStat{11, 3, 4, ^uint32(0)}) {
		t.Fatal(sample, ok)
	}

	for _, data := range []string{row, row + row, row + "31754 0 0 0 0 0 x 9"} {
		if _, ok := readQueues(data, 2); ok {
			t.Fatalf("accepted invalid counters %q", data)
		}
	}

	now := time.Unix(100, 0)
	state := queueScaling{last: now, previous: sample}
	sample[0].sequence = 1
	if state.target(now.Add(time.Second), sample, 1, 8) != 1 {
		t.Fatal("sequence rollover triggered expansion")
	}

	sample[0].missed++
	if state.target(now.Add(time.Second), sample, 1, 8) != 8 {
		t.Fatal("ignored netlink loss")
	}
}

func TestInspectionQueueTransitions(t *testing.T) {
	i := inspection{adaptive: true}
	live := map[uint16]bool{}
	var busy uint16
	open := func(id uint16, _ func([]byte, verdict), _ func()) (func(), error) {
		if id == busy {
			return nil, errors.New("busy")
		}

		if live[id] {
			t.Fatalf("duplicate queue %d", id)
		}

		live[id] = true

		return func() { delete(live, id) }, nil
	}
	stop, err := i.openQueues(4, open)
	if err != nil {
		t.Fatal(err)
	}

	defer stop()

	var sample queueSample
	var fail bool
	var updates int
	tick := func(sec int64, capacity uint16, want, workers int) {
		t.Helper()
		i.balance(time.Unix(100+sec, 0), sample, capacity, open, func(q queueDispatch) error {
			updates++
			if !live[q.web.last] || !live[q.dns.last] {
				t.Fatal("published before registration")
			}

			if fail {
				return errors.New("unknown commit status")
			}

			return nil
		})

		if int(i.queueCount) != want || len(live) != workers {
			t.Fatalf("tick %d count=%d live=%v", sec, i.queueCount, live)
		}
	}

	tick(0, 4, 4, 4)
	for n := int64(1); n <= 15; n++ {
		tick(n, 4, 4, 4)
	}

	i.webPackets.Add(1)
	tick(16, 4, 2, 4)
	if i.currentDispatch().web.last != inspectionQueue+1 {
		t.Fatal("remapped active web inspection")
	}

	sample[3].pending = 1
	tick(17, 4, 2, 4)
	tick(18, 4, 2, 4)
	sample[3].pending = 0
	tick(19, 4, 2, 4)
	sample[3].sequence++
	tick(20, 4, 2, 4)
	tick(21, 4, 2, 4)
	tick(22, 4, 2, 2)

	busy = inspectionQueue + 3
	sample[1].sequence += 30000
	tick(23, 4, 2, 2)
	busy = 0
	fail = true
	sample[1].pending = 64
	tick(28, 4, 2, 4)
	tick(33, 4, 2, 4)
	fail = false
	sample[1].pending = 0
	tick(38, 4, 2, 4)
	tick(39, 4, 2, 4)
	tick(40, 4, 2, 2)
	sample[0].drops++
	tick(41, 4, 4, 4)
	i.dnsStream.Store(true)
	tick(42, 1, 4, 4)
	tick(43, 1, 1, 4)
	tick(44, 1, 1, 4)
	tick(45, 1, 1, 1)
	if updates != 7 {
		t.Fatalf("unexpected nft transactions %d", updates)
	}
}

func TestInspectionDispatch(t *testing.T) {
	web, dns := queueRanges(4)
	rules := (queueDispatch{web, dns}).rules("gateway", true)
	if strings.Count(rules, "bypass") != 1 || !strings.Contains(rules, "inspect_history queue num 31755-31756 bypass") ||
		strings.Count(rules, "flush chain inet gateway inspect_") != 3 || strings.Contains(rules, "table ") ||
		!strings.Contains(rules, "inspect_web queue num 31753-31754\n") || !strings.Contains(rules, "inspect_dns queue num 31755-31756\n") {
		t.Fatal(rules)
	}
}

func TestInspectionHotQueue(t *testing.T) {
	now := time.Unix(100, 0)
	state := queueScaling{last: now, quiet: now.Add(-time.Minute)}
	var sample queueSample
	sample[3].sequence = 6500
	if state.target(now.Add(time.Second), sample, 4, 8) != 4 {
		t.Fatal("idle siblings hid a busy queue")
	}

	sample[3].sequence = 12000
	if state.target(now.Add(time.Second), sample, 4, 8) != 8 {
		t.Fatal("did not expand before overflow")
	}
}

func TestInspectionDNSReserve(t *testing.T) {
	i := inspection{adaptive: true, clients: make(map[netip.Addr]clientPolicy)}
	for j := range 256 {
		addr := netip.AddrFrom4([4]byte{10, 0, 1, byte(j)})
		i.clients[addr] = clientPolicy{id: testResourceID(strconv.Itoa(j)), history: true}
	}

	for _, tc := range []struct {
		active         int
		capacity, want uint16
	}{{0, 8, 1}, {1, 8, 1}, {32, 8, 1}, {33, 8, 2}, {64, 8, 2}, {65, 8, 4}, {128, 8, 4}, {129, 8, 8}, {256, 8, 8}, {256, 4, 4}, {256, 1, 1}} {
		for j := range tc.active {
			addr := netip.AddrFrom4([4]byte{10, 0, 1, byte(j)})
			c := i.clients[addr]
			key := connection{src: netip.AddrPortFrom(addr, 1234)}
			for range 3 {
				i.recordQuestion(c, key, parsedQuestion{name: "good.example"})
			}
		}

		if len(i.activeDNS) != min(tc.active, maxActiveDNS) {
			t.Fatalf("unbounded or duplicate activity for %d profiles", tc.active)
		}

		if got := i.dnsReserve(tc.capacity); got != tc.want || len(i.activeDNS) != 0 {
			t.Fatalf("profiles %d capacity %d reserve %d want %d", tc.active, tc.capacity, got, tc.want)
		}
	}

	c := i.clients[netip.MustParseAddr("10.0.1.1")]
	i.recordQuestion(c, connection{}, parsedQuestion{})
	i.adaptive = false
	i.recordQuestion(c, connection{}, parsedQuestion{name: "good.example"})
	if len(i.activeDNS) != 0 {
		t.Fatal("counted an invalid question or fixed-mode traffic")
	}
}

func TestInspectionReserveCooldown(t *testing.T) {
	i := inspection{adaptive: true, queueCount: 8, activeDNS: make(map[uuid.UUID]struct{})}
	for n := range maxActiveDNS {
		i.activeDNS[groupPeerID(n)] = struct{}{}
	}

	now := time.Unix(100, 0)
	i.scaling.last = now.Add(-time.Second)
	i.scaling.quiet = now.Add(-time.Minute)
	publish := func(queueDispatch) error { return nil }
	i.balance(now, queueSample{}, 8, nil, publish)
	for sec := 1; sec <= 15; sec++ {
		i.balance(now.Add(time.Duration(sec)*time.Second), queueSample{}, 8, nil, publish)
		if i.queueCount != 8 {
			t.Fatalf("early reduction at %d seconds", sec)
		}
	}

	i.balance(now.Add(16*time.Second), queueSample{}, 8, nil, publish)
	if i.queueCount != 4 {
		t.Fatalf("idle profiles retained %d queues", i.queueCount)
	}
}

func TestInspectionDNSBurst(t *testing.T) {
	i := inspection{adaptive: true, queueCount: 8, activeDNS: make(map[uuid.UUID]struct{})}
	for n := range maxActiveDNS {
		i.activeDNS[groupPeerID(n)] = struct{}{}
	}

	now := time.Unix(100, 0)
	original := i.currentDispatch()
	var sample queueSample
	step := func(sec int64, stream bool) {
		i.dnsStream.Store(stream)
		i.webPackets.Add(1)
		sample[7].sequence += 20000
		i.balance(now.Add(time.Duration(sec)*time.Second), sample, 8, nil, func(q queueDispatch) error {
			if q.web != original.web || stream {
				t.Fatal("remapped active stream", q)
			}

			return nil
		})
	}

	step(0, true)
	if i.currentDispatch() != original {
		t.Fatal("moved DNS over TCP")
	}
	step(1, false)
	if i.currentDispatch().dns.String() != "31753-31760" {
		t.Fatal("did not share workers")
	}
	step(14, false)
	step(15, true)
	if i.currentDispatch().dns.first != inspectionQueue {
		t.Fatal("premature return")
	}
	step(16, false)
	if i.currentDispatch() != original {
		t.Fatal("did not restore separate workers")
	}
}

func TestBusyTwoQueueDNS(t *testing.T) {
	i := inspection{queueCount: 2, adaptive: true}
	now := time.Now()
	publish := func(queueDispatch) error { return nil }
	var sample queueSample
	i.balance(now, sample, 2, nil, publish)
	sample[1].sequence = 16000
	i.balance(now.Add(time.Second), sample, 2, nil, publish)
	if i.currentDispatch().dns.first != inspectionQueue {
		t.Fatal("busy DNS did not borrow idle socket")
	}
	i.webPackets.Add(9000)
	sample[0].sequence = 9000
	i.balance(now.Add(2*time.Second), sample, 2, nil, publish)
	if i.currentDispatch().dns.first != inspectionQueue+1 {
		t.Fatal("busy web socket not returned")
	}
}
