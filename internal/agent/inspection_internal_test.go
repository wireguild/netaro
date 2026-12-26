package agent

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

func TestInspectNames(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		defer a.Close()
		_ = tls.Client(a, &tls.Config{ServerName: "good.example", MinVersion: tls.VersionTLS13}).HandshakeContext(t.Context())
	}()
	header := make([]byte, 5)
	check(t, readAllInto(b, header))
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	check(t, readAllInto(b, body))
	hello := bytes.Join([][]byte{header, body}, nil)
	if n, ok := requestName(443, hello); !ok || n != "good.example" {
		t.Fatal(n, ok)
	}
	// A TLS record boundary need not coincide with a handshake boundary.
	record := func(payload []byte) []byte {
		h := binary.BigEndian.AppendUint16(bytes.Clone(header[:3]), uint16(len(payload)))
		return append(h, payload...)
	}
	for _, split := range []int{2, len(body) / 2} {
		first := record(body[:split])
		stream := append(bytes.Clone(first), record(body[split:])...)
		for _, end := range []int{len(first), len(first) + 2, len(stream) - 1} {
			if name, complete := requestName(443, stream[:end]); complete || name != "" {
				t.Errorf("split %d, prefix %d: premature decision (%q, %t)", split, end, name, complete)
			}
		}
		if name, complete := requestName(443, stream); !complete || name != "good.example" {
			t.Errorf("split %d: got (%q, %t)", split, name, complete)
		}
	}
	if name, complete := requestName(443, record([]byte{1, 0, 0, 0})); !complete || name != "" {
		t.Errorf("malformed hello: got (%q, %t)", name, complete)
	}
	client := netip.MustParseAddr("10.0.0.2")
	i := inspection{clients: map[netip.Addr]clientPolicy{client: {strict: true, history: true, domains: inspectionDomains(map[string][]string{"good.example": {"1.1.1.1"}})}}}
	packet := func(port uint16, seq int, data []byte) bool {
		raw := make([]byte, 40, 40+len(data))
		raw[0] = 0x45
		raw[9] = 6
		raw[32] = 0x50
		copy(raw[12:16], client.AsSlice())
		copy(raw[16:20], []byte{1, 1, 1, 1})
		binary.BigEndian.PutUint16(raw[22:], port)
		binary.BigEndian.PutUint32(raw[24:], uint32(seq))
		var ok bool
		i.packet(append(raw, data...), func(v bool) { ok = v })
		return ok
	}
	if !packet(443, 0, hello[:25]) || !packet(443, 25, hello[25:]) || !packet(443, len(hello), []byte("data")) {
		t.Fatal("split hello")
	}
	bad := []byte("GET / HTTP/1.1\r\nHost: wrong.example\r\n\r\n")
	if packet(80, 0, bad) {
		t.Fatal("mismatched name")
	}
	if packet(80, 0, bad) {
		t.Fatal("wrong host")
	}
	dns := []byte("\x00\x16\x00\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01")
	if !packet(53, 0, dns[:4]) || !packet(53, 4, dns[4:]) || len(i.pending) != 1 || i.pending[0].Name != "test" {
		t.Fatal(i.pending)
	}
}
func readAllInto(r io.Reader, b []byte) error { _, err := io.ReadFull(r, b); return err }

func TestQUICPolicy(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		raw, err := os.ReadFile("quicinitial/testdata/quic-chromium153-" + version + ".hex")
		check(t, err)
		for _, good := range []bool{false, true} {
			name := "other.test"
			if good {
				name = "quic.test"
			}
			c := clientPolicy{strict: true, domains: inspectionDomains(map[string][]string{name: {"1.1.1.1"}})}
			var i inspection
			key := connection{dst: netip.MustParseAddrPort("1.1.1.1:443")}
			var decisions []bool
			for s := range strings.FieldsSeq(string(raw)) {
				data, e := hex.DecodeString(s)
				check(t, e)
				i.quic(c, key, data, func(ok bool) { decisions = append(decisions, ok) })
			}
			i.clearFlights(true)
			if len(decisions) != 2 || decisions[0] != good || decisions[1] != good || i.flights.waiting.Load() != 0 {
				t.Fatal(version, decisions)
			}
		}
	}
}

func TestStrictDomainUsesCanonicalAddressAndName(t *testing.T) {
	const raw = "2606:4700:4700:0000:0000:0000:0000:1111"
	dst := netip.MustParseAddr(raw)
	for _, name := range []string{"good.example", "Good.Example."} {
		idx := example().ByID()
		p := idx[fixtureAllowID]
		p.Strict = true
		p.Direct = false
		p.Domains = map[string][]string{name: {raw}}
		p.Rules = []domain.Rule{{Destination: name, Exit: domain.Route(domain.RouteDirect)}}
		idx[p.ID] = p
		if !p.ValidPolicy(idx) || p.Trace(dst, fixtureClientID, idx, nil).Exit != domain.Route(domain.RouteDirect) {
			t.Fatal("configured route not available")
		}

		w := newGateway(hostRuntime{})
		w.inspection.stop = func() {} // No kernel queue in this test.
		check(t, w.inspectClients(new(strings.Builder), idx, nil))
		c := w.inspection.clients[netip.MustParseAddr(idx[fixtureClientID].Address)]
		if !c.allows("good.example", dst) {
			t.Errorf("%s: rejected equivalent name and IPv6 address", name)
		}
		if c.allows("other.example", dst) || c.allows("good.example", netip.MustParseAddr("2606:4700:4700::1001")) {
			t.Errorf("%s: accepted a different destination or name", name)
		}
		if p.Domains[name][0] != raw {
			t.Fatal("inspection changed the snapshot")
		}
	}
}

func TestInspectionMergesDomainAliases(t *testing.T) {
	got := inspectionDomains(map[string][]string{
		"good.example":  {"2606:4700:4700::1111", "1.1.1.1"},
		"Good.Example.": {"2606:4700:4700:0000:0000:0000:0000:1111", "1.0.0.1"},
	})
	want := []netip.Addr{netip.MustParseAddr("1.0.0.1"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	if len(got.byName) != 1 || !slices.Equal(got.byName["good.example"], want) {
		t.Fatalf("unstable address list for equivalent names: %v", got)
	}
}

func TestStrictUnlistedName(t *testing.T) {
	c := clientPolicy{strict: true, domains: inspectionDomains(map[string][]string{
		"one.example": {"192.0.2.1"},
		"two.example": {"192.0.2.2", "2001:db8::1"},
	})}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"} {
		if c.allows("other.example", netip.MustParseAddr(ip)) {
			t.Errorf("unlisted name allowed on reserved address %s", ip)
		}
	}
	if !c.allows("other.example", netip.MustParseAddr("192.0.2.3")) {
		t.Error("unlisted name rejected on unrelated address")
	}
}

func TestInspectionDomainSlicesAreIndependent(t *testing.T) {
	index := inspectionDomains(map[string][]string{
		"a.example": {"192.0.2.1"},
		"b.example": {"192.0.2.2"},
		"c.example": {"192.0.2.3"},
	})
	for name, ips := range index.byName {
		index.byName[name] = append(ips, netip.IPv6Loopback())
	}
	for name, ips := range index.byName {
		if ips[0].IsLoopback() {
			t.Errorf("appending another domain changed %s", name)
		}
	}
}

func TestInspectionRefreshKeepsOnlyEquivalentFlights(t *testing.T) {
	sets := inspectionFixture()
	w := router{hostRuntime: &hostRuntime{}}
	i := &w.inspection
	i.stop = func() {}
	i.clients = sets[0]
	var denied atomic.Bool
	i.quic(clientPolicy{strict: true}, connection{}, []byte{0xc0, 0, 0, 0, 1, 1, 1, 0}, func(ok bool) { denied.Store(!ok) })
	check(t, w.installInspection(sets[1]))
	if denied.Load() || i.flights.size.Load() != 1 {
		t.Fatal("unchanged clients dropped pending packet")
	}
	ip := netip.MustParseAddr("10.77.0.1")
	c := sets[1][ip]
	c.domains = inspectionDomains(map[string][]string{"other.example": {"192.0.2.1"}})
	sets[1][ip] = c
	check(t, w.installInspection(sets[1]))
	if !denied.Load() || i.flights.size.Load() != 0 || !i.clients[ip].allows("other.example", netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("policy change did not invalidate flight")
	}
}

func TestQUICQueueIndependence(t *testing.T) {
	var i inspection
	c := clientPolicy{strict: true}
	key := func(port uint16) connection {
		return connection{src: netip.AddrPortFrom(netip.IPv4Unspecified(), port)}
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	go i.quic(c, key(1), []byte{1}, func(bool) { close(entered); <-release })
	<-entered
	go i.quic(c, key(2), []byte{1}, func(bool) { close(done) })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unrelated flow blocked by pending verdict")
	}
}

func TestQUICWaitingLimitAcrossQueues(t *testing.T) {
	var i inspection
	c := clientPolicy{strict: true}
	var denied atomic.Int32
	for j := range maxWaitingPackets + 1 {
		key := connection{src: netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(j))}
		i.quic(c, key, []byte{0xc0, 0, 0, 0, 1, 1, 1, 0}, func(ok bool) {
			if !ok {
				denied.Add(1)
			}
		})
	}
	if i.flights.waiting.Load() != maxWaitingPackets || denied.Load() != 1 {
		t.Fatal("global pending limit")
	}
	i.clearFlights(true)
	if i.flights.waiting.Load() != 0 || i.flights.size.Load() != 0 || denied.Load() != maxWaitingPackets+1 {
		t.Fatal("pending verdicts not drained")
	}
}
