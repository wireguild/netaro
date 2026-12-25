package agent

import (
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestParallelInspectionQueues(t *testing.T) {
	t.Setenv("NETARO_PARALLEL_INSPECTION", "yes")
	w := newGateway(hostRuntime{})
	i := &w.inspection
	busy := errors.New("busy")
	for fail := uint16(31753); fail <= 31761; fail++ {
		live := map[uint16]bool{}
		stop, err := i.startQueues(func(queue uint16, _ func([]byte, verdict), _ func()) (func(), error) {
			if queue == fail {
				return nil, busy
			}
			if queue < 31753 || queue > 31760 || live[queue] {
				t.Fatal(queue)
			}
			live[queue] = true
			return func() {
				if !live[queue] {
					t.Fatal("double close")
				}
				delete(live, queue)
			}, nil
		})
		if fail <= 31760 {
			if !errors.Is(err, busy) || stop != nil {
				t.Fatal(fail, err)
			}
		} else {
			check(t, err)
			if len(live) != 8 {
				t.Fatal(live)
			}
			stop()
		}
		if len(live) != 0 {
			t.Fatal("leaked queues", live)
		}
	}
}

func TestParallelInspectionRules(t *testing.T) {
	t.Setenv("NETARO_PARALLEL_INSPECTION", "yes")
	w := newGateway(hostRuntime{})
	w.inspection.stop = func() {}
	index := groupedProfiles(18)
	p := index[fixtureAllowID]
	p.Strict, p.DNSHistory = true, true
	p.Domains = map[string][]string{"good.example": {"192.0.2.1"}, "subdomain:example": {}}
	p.DNS = "1.1.1.1"
	index[fixtureAllowID] = p
	var b strings.Builder
	check(t, w.inspectClients(&b, index, nil))
	rules := b.String()
	if strings.Contains(rules, "bypass") || strings.Count(rules, "queue num 31753-31756") != 4 || strings.Count(rules, "queue num 31757-31760") != 4 {
		t.Fatal(rules)
	}
	for line := range strings.SplitSeq(rules, "\n") {
		if strings.Contains(line, "port 53 ") && !strings.HasSuffix(line, "queue num 31757-31760") {
			t.Fatal(line)
		}
	}
	if os.Getenv(isolatedTestEnv) == "yes" {
		_, err := runTool("table inet test_parallel {\n"+rules+"}\n", "nft", "-c", "-f", "-")
		check(t, err)
	}
}

func TestInspectionHistoryOrder(t *testing.T) {
	w := newGateway(hostRuntime{})
	i := &w.inspection
	i.stop = func() {}
	ip := netip.MustParseAddr("10.0.0.2")
	clients := map[netip.Addr]clientPolicy{ip: {id: uuid.MustParse("018f0000-0000-7000-8000-b7216580e296"), history: true}}
	for _, n := range []int{domain.MaxDNSHistory*3 + 7, 2} {
		for j := range n {
			i.observe(domain.DNSObservation{Client: ip.String(), Profile: uuid.MustParse("018f0000-0000-7000-8000-b7216580e296"), Name: strconv.Itoa(j)})
		}
		check(t, w.installInspection(clients))
		for j := range min(n, domain.MaxDNSHistory) {
			if got := w.history[len(w.history)-1-j].Name; got != strconv.Itoa(n-1-j) {
				t.Fatal(n, j, got)
			}
		}
		if len(w.history) != domain.MaxDNSHistory || len(i.pending) != 0 || i.pendingHead != 0 {
			t.Fatal("history limit or reset")
		}
	}
}

func TestInspectionVerdictBarrier(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.2")
	i := inspection{clients: map[netip.Addr]clientPolicy{ip: {history: true}}}
	for _, proto := range []byte{6, 17} {
		raw := make([]byte, 40)
		raw[0], raw[9], raw[23], raw[32] = 0x45, proto, 53, 0x50
		copy(raw[12:16], ip.AsSlice())
		calls := 0
		i.packet(raw, func(accept bool) {
			calls++
			if !accept {
				t.Fatal("unexpected rejection")
			}
			if !i.mu.TryLock() {
				t.Fatal("netlink write holds state lock")
			}
			i.mu.Unlock()
			if i.publication.TryLock() {
				i.publication.Unlock()
				t.Fatal("policy can change before verdict")
			}
		})
		if calls != 1 || !i.publication.TryLock() {
			t.Fatal(proto, calls)
		}
		i.publication.Unlock()
	}
}

func TestParallelInspectionPublication(t *testing.T) {
	w := newGateway(hostRuntime{})
	i := &w.inspection
	i.stop = func() {}
	ip := netip.MustParseAddr("10.0.0.2")
	raw := make([]byte, 28, 58)
	raw[0], raw[9], raw[23] = 0x45, 17, 53
	copy(raw[12:16], ip.AsSlice())
	raw = append(raw, []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04good\x07example\x00\x00\x01\x00\x01")...)
	var workers sync.WaitGroup
	ready := make(chan struct{})
	for range 8 {
		workers.Go(func() {
			<-ready
			for range 400 {
				calls := 0
				i.packet(raw, func(allow bool) {
					calls++
					if allow != (len(i.clients) > 0) {
						t.Error("verdict crossed policy change")
					}
				})
				if calls != 1 {
					t.Error("missing or duplicate verdict")
				}
			}
		})
	}
	close(ready)
	for j := range 80 {
		clients := map[netip.Addr]clientPolicy{}
		if j%2 == 0 {
			clients[ip] = clientPolicy{id: uuid.MustParse("018f0000-0000-7000-8000-b7216580e296"), history: true}
		}
		i.stop = func() {}
		check(t, w.installInspection(clients))
	}
	workers.Wait()
}

func TestInspectionUnexpectedReply(t *testing.T) {
	p := domain.Resource{DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	ip := netip.MustParseAddr("10.0.0.2")
	i := inspection{clients: map[netip.Addr]clientPolicy{ip: {dynamic: newDNSMatcher(p)}}}
	raw := make([]byte, 28, 58)
	raw[0], raw[9], raw[21], raw[23] = 0x45, 17, 53, 80
	copy(raw[12:16], []byte{1, 1, 1, 1})
	copy(raw[16:20], ip.AsSlice())
	raw = append(raw, []byte("\x00\x01\x81\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04good\x07example\x00\x00\x01\x00\x01")...)
	calls := 0
	i.packet(raw, func(accept bool) {
		calls++
		if accept || !i.mu.TryLock() {
			t.Fatal("unexpected reply accepted or state locked")
		}
		i.mu.Unlock()
	})
	if calls != 1 || len(i.replies) > 0 {
		t.Fatal("unexpected DNS verdict")
	}
}
