package agent

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
	"uuid"
)

func TestInspectionConcurrentStreams(t *testing.T) {
	client := netip.MustParseAddr("10.0.0.2")
	dest := netip.MustParseAddr("198.18.0.1")
	w := newGateway(hostRuntime{})
	i := &w.inspection
	i.stop = func() {}
	policy := clientPolicy{strict: true, domains: inspectionDomains(map[string][]string{"good.example": {dest.String()}})}
	check(t, w.installInspection(map[netip.Addr]clientPolicy{client: policy}))
	send := func(port uint16, syn bool, payload string) bool {
		b := make([]byte, 40, 40+len(payload))
		b[0], b[9], b[32] = 0x45, 6, 0x50
		if syn {
			b[33] = 2
		}
		copy(b[12:], client.AsSlice())
		copy(b[16:], dest.AsSlice())
		binary.BigEndian.PutUint16(b[20:], port)
		binary.BigEndian.PutUint16(b[22:], 80)
		ok := false
		i.packet(append(b, payload...), func(v bool) { ok = v })
		return ok
	}
	const valid = "GET / HTTP/1.1\r\nHost: good.example\r\n\r\n"
	const wrong = "GET / HTTP/1.1\r\nHost: bad.example\r\n\r\n"
	var wg sync.WaitGroup
	for j := range 16 {
		wg.Go(func() {
			for n := range maxInspectionFlows / 16 {
				port := uint16(10000 + 2*j + 32*n)
				if !send(port, false, valid) || !send(port, false, "body") {
					t.Error("valid stream rejected")
					return
				}
			}
		})
	}
	wg.Wait()
	if i.streams.size.Load() != maxInspectionFlows || send(50000, false, valid) {
		t.Fatal("global stream bound")
	}
	if !send(10000, true, "") || send(10000, false, wrong) || send(10000, false, valid) {
		t.Fatal("reused decision across SYN or cleared rejection")
	}
	check(t, w.installInspection(map[netip.Addr]clientPolicy{client: policy}))
	if !send(10002, false, "body") {
		t.Fatal("lost unchanged stream")
	}
	policy.generation++
	check(t, w.installInspection(map[netip.Addr]clientPolicy{client: policy}))
	if i.streams.size.Load() != 0 || send(10002, false, wrong) {
		t.Fatal("stale authorization")
	}
}

func TestInspectionBusyWebQueues(t *testing.T) {
	i := inspection{queueCount: 8, adaptive: true}
	now := time.Unix(100, 0)
	original := i.currentDispatch()
	var sample queueSample
	step := func(sec int, packets uint64, tcp bool) {
		i.activeDNS = make(map[uuid.UUID]struct{})
		for j := range maxActiveDNS {
			i.activeDNS[groupPeerID(j)] = struct{}{}
		}
		i.webPackets.Add(packets)
		i.dnsStream.Store(tcp)
		i.balance(now.Add(time.Duration(sec)*time.Second), sample, 8, nil, func(q queueDispatch) error {
			if q.web != original.web || tcp {
				t.Fatal("moved active stream")
			}
			return nil
		})
	}
	step(0, 1, false)
	if i.currentDispatch().dns.first != inspectionQueue {
		t.Fatal("idle web workers unavailable")
	}
	step(1, 30000, true)
	if i.currentDispatch().dns.first != inspectionQueue {
		t.Fatal("moved DNS over TCP")
	}
	step(2, 30000, false)
	step(16, 1, false)
	if i.currentDispatch() != original {
		t.Fatal("busy web workers not reserved")
	}
	step(17, 1, false)
	if i.currentDispatch().dns.first != inspectionQueue {
		t.Fatal("workers not returned after cooldown")
	}
}

func TestInspectionOwnsIncompleteSegment(t *testing.T) {
	var i inspection
	key := connection{netip.MustParseAddrPort("10.0.0.2:40001"), netip.MustParseAddrPort("1.1.1.1:80")}
	c := clientPolicy{strict: true, domains: inspectionDomains(map[string][]string{"good.example": {"1.1.1.1"}})}
	var packet [128]byte
	seq := uint32(0)
	for _, part := range []string{"GET / HTTP/1.1\r\nHost: goo", "d.exa", "mple\r\n\r\n"} {
		clear(packet[:])
		packet[12] = 0x50
		binary.BigEndian.PutUint32(packet[4:], seq)
		copy(packet[20:], part)
		if !i.tcp(c, key, packet[:20+len(part)]) {
			t.Fatal("fragment rejected")
		}
		seq += uint32(len(part))
	}
	if f := i.streams.shard(key).entries[key]; !f.accepted || f.data != nil {
		t.Fatal("request not completed")
	}
}
