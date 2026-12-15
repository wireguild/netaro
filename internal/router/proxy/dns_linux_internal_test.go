//go:build linux

package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

func TestDoHUsesZeroUpstreamIDAndRestoresCallerID(t *testing.T) {
	// RFC 8484 §4.1.1 uses this AAAA question for www.example.com.
	question, err := hex.DecodeString("00000100000100000000000003777777076578616d706c6503636f6d00001c0001")
	if err != nil {
		t.Fatal(err)
	}
	// RFC 8484 §4.2.2 supplies the corresponding DNS answer.
	answer, err := hex.DecodeString("00008180000100010000000003777777076578616d706c6503636f6d00001c0001c00c001c000100000e7d001020010db8abcd0000120001000200030004")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMessageType ||
			r.Header.Get("Accept") != dnsMessageType {
			t.Errorf("unexpected DoH request: %s %s %v", r.Proto, r.Method, r.Header)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(raw, question) {
			t.Errorf("DoH body = %x, want RFC question with ID zero, read error %v", raw, err)
		}
		w.Header().Set("Content-Type", dnsMessageType)
		_, _ = w.Write(answer)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	const callerID = 0x7d13
	request := bytes.Clone(question)
	binary.BigEndian.PutUint16(request, callerID)
	response, err := exchangeDoH(t.Context(), server.Client().Transport, server.URL+"/dns-query", request)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(answer)
	binary.BigEndian.PutUint16(want, callerID)
	if !bytes.Equal(response, want) {
		t.Errorf("answer = %x, want %x", response, want)
	}
	if binary.BigEndian.Uint16(request) != callerID {
		t.Error("exchange modified the caller's request")
	}
}

func TestDoHResponseUsesHTTPAge(t *testing.T) {
	// RFC 8484 §4.2.2 contains this complete independent wire example (TTL 3709).
	pkt, err := hex.DecodeString("00008180000100010000000003777777076578616d706c6503636f6d00001c0001c00c001c000100000e7d001020010db8abcd0000120001000200030004")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name       string
		status     int
		media, age string
		ttl        uint32
	}{
		{"ordinary", 200, dnsMessageType, "250", 3459},
		{"other success", 202, dnsMessageType, "1", 3708},
		{"expired", 200, dnsMessageType, "42949672960", 0},
		{"wrong media", 200, "application/json", "", 0},
		{"HTTP failure", 502, dnsMessageType, "", 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			res := &http.Response{StatusCode: row.status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(pkt))}
			defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()
			res.Header.Set("Content-Type", row.media)
			res.Header.Set("Age", row.age)
			raw, err := readDoHResponse(res)
			if row.media != dnsMessageType || row.status == 502 {
				if err == nil {
					t.Fatal("invalid HTTP representation accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var answer dnsmessage.Message
			if err := answer.Unpack(raw); err != nil {
				t.Fatal(err)
			}
			if len(answer.Answers) != 1 || answer.Answers[0].Header.TTL != row.ttl {
				t.Fatalf("answers=%v, want TTL %d", answer.Answers, row.ttl)
			}
		})
	}
}

func TestDNSCacheStoresRecordsWithoutEDNSOptions(t *testing.T) {
	for _, tt := range []struct {
		name       string
		withOption bool
		want       int
	}{{"empty_opt_is_cached", false, 1}, {"opt_with_option_is_not_cached", true, 2}} {
		t.Run(tt.name, func(t *testing.T) {
			var count int
			d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
				count++
				answer, err := testDNSAnswer(raw)
				if err != nil || !tt.withOption {
					return answer, err
				}
				var msg dnsmessage.Message
				if err := msg.Unpack(answer); err != nil {
					return nil, err
				}
				if len(msg.Additionals) != 1 || msg.Additionals[0].Header.Type != dnsmessage.TypeOPT {
					return nil, errors.New("upstream query did not carry its OPT record")
				}
				msg.Additionals[0].Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: []byte{0, 0}}}}
				return msg.Pack()
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
				Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
			for _, id := range []uint16{11, 22} {
				var query dnsmessage.Message
				if err := query.Unpack(testDNSRequest(t, id, false)); err != nil {
					t.Fatal(err)
				}
				query.Additionals = []dnsmessage.Resource{dnsResponseOPT(0, true)}
				raw, err := query.Pack()
				if err != nil {
					t.Fatal(err)
				}
				var reply dnsmessage.Message
				if err := reply.Unpack(d.query(p, "10.8.1.2", raw)); err != nil {
					t.Fatal(err)
				}
				if opt, _ := dnsOPT(reply); opt == nil || reply.ID != id || !reply.Response || reply.RCode != dnsmessage.RCodeSuccess {
					t.Fatalf("invalid reply for transaction %d: %+v", id, reply)
				}
				requireTestDNSAddress(t, reply)
			}
			if count != tt.want {
				t.Errorf("upstream queries=%d, want %d", count, tt.want)
			}
			if tt.withOption && len(d.cache) != 0 {
				t.Errorf("cached %d replies with transaction-specific EDNS options", len(d.cache))
			}
			for _, entry := range d.cache {
				var msg dnsmessage.Message
				if err := msg.Unpack(entry.reply); err != nil {
					t.Fatal(err)
				}
				if opt, _ := dnsOPT(msg); opt != nil {
					t.Error("stored a transaction-specific OPT record")
				}
			}
		})
	}
}

func TestDNSResolverSendsOPTWithAnswersFromLegacyUpstream(t *testing.T) {
	for _, transport := range []struct {
		name string
		tcp  bool
	}{{"UDP", false}, {"TCP", true}} {
		t.Run(transport.name, func(t *testing.T) {
			var calls int
			d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
				calls++
				var legacy dnsmessage.Message
				if err := legacy.Unpack(raw); err != nil {
					return nil, err
				}
				legacy.Additionals = nil
				question, err := legacy.Pack()
				if err != nil {
					return nil, err
				}
				return testDNSAnswer(question)
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
				Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
			for _, id := range []uint16{11, 22} {
				var question dnsmessage.Message
				if err := question.Unpack(testDNSRequest(t, id, false)); err != nil {
					t.Fatal(err)
				}
				question.Additionals = []dnsmessage.Resource{dnsResponseOPT(0, true)}
				raw, err := question.Pack()
				if err != nil {
					t.Fatal(err)
				}
				wire := d.resolveQuery(p, "10.8.1.2", raw, transport.tcp)
				var reply dnsmessage.Message
				if err := reply.Unpack(wire); err != nil {
					t.Fatal(err)
				}
				opt, duplicate := dnsOPT(reply)
				if opt == nil || duplicate || !opt.DNSSECAllowed() || reply.ID != id || !reply.Response {
					t.Fatalf("transaction %d: want one OPT with DO set, got %+v", id, reply)
				}
				requireTestDNSAddress(t, reply)
			}
			if calls != 1 {
				t.Fatalf("upstream calls = %d, want one miss and one hit", calls)
			}
		})
	}
}

func TestDNSTCPCachedReplyFitsFrameWithRestoredOPT(t *testing.T) {
	for _, tt := range []struct {
		size int
		code dnsmessage.RCode
	}{{maxDNSMessageBytes, dnsmessage.RCodeSuccess}, {maxDNSMessageBytes + 1, dnsmessage.RCodeServerFailure}} {
		t.Run(fmt.Sprint(tt.size), func(t *testing.T) {
			question := dnsmessage.Question{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
			query := dnsmessage.Message{Questions: []dnsmessage.Question{question}, Additionals: []dnsmessage.Resource{dnsResponseOPT(0, true)}}
			raw, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			// A legacy upstream omits OPT. Size the TXT data so that adding
			// the client's OPT and the compressed answer header reaches tt.size.
			var parts []string
			for left := tt.size - len(raw) - 12; left > 0; left -= 256 {
				parts = append(parts, strings.Repeat("x", min(255, left-1)))
			}
			var calls int
			d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, request []byte, _ bool) ([]byte, error) {
				calls++
				answer := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(request), Response: true},
					Questions: query.Questions,
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 30},
						Body:   &dnsmessage.TXTResource{TXT: parts},
					}},
				}
				return answer.Pack()
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}}, Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
			for _, id := range []uint16{1, 2} {
				binary.BigEndian.PutUint16(raw, id)
				wire := d.resolveQuery(p, "10.8.1.2", raw, true)
				var reply dnsmessage.Message
				if err := reply.Unpack(wire); err != nil || len(wire) > maxDNSMessageBytes || reply.ID != id || reply.RCode != tt.code {
					t.Fatalf("transaction %d: %d bytes, %+v, %v, want %v", id, len(wire), reply.Header, err, tt.code)
				}
				if tt.code == dnsmessage.RCodeSuccess && len(wire) != tt.size {
					t.Errorf("reply length = %d, want %d", len(wire), tt.size)
				}
			}
			if calls != 1 {
				t.Errorf("made %d upstream calls, want one miss and one hit", calls)
			}
		})
	}
}

func TestDNSNegativeTTLWithAlias(t *testing.T) {
	msg := dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError},
		Answers:     []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{TTL: 100}, Body: &dnsmessage.CNAMEResource{}}},
		Authorities: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{TTL: 50}, Body: &dnsmessage.SOAResource{MinTTL: 20}}},
	}
	if ttl := answerTTL(msg); ttl != 20 {
		t.Errorf("negative TTL = %d, want 20", ttl)
	}
	msg.Authorities = nil
	if ttl := answerTTL(msg); ttl != 0 {
		t.Errorf("negative TTL without SOA = %d, want zero", ttl)
	}
}

func TestDNSCachedNegativeAnswerDecrementsSOAMinimum(t *testing.T) {
	for _, test := range []struct {
		name string
		code dnsmessage.RCode
	}{
		{"NXDOMAIN", dnsmessage.RCodeNameError},
		{"NODATA", dnsmessage.RCodeSuccess},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				queries := 0
				d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
					queries++
					var msg dnsmessage.Message
					if err := msg.Unpack(raw); err != nil {
						return nil, err
					}
					msg.Response, msg.RCode = true, test.code
					zone := dnsmessage.MustNewName("example.")
					msg.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, TTL: 100, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.")},
					}}
					msg.Authorities = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: zone, TTL: 50, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 20},
					}}
					return msg.Pack()
				}}
				p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
					Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
				d.query(p, "10.8.1.2", testDNSRequest(t, 19, false))
				time.Sleep(5 * time.Second)
				var reply dnsmessage.Message
				if err := reply.Unpack(d.query(p, "10.8.1.2", testDNSRequest(t, 20, false))); err != nil {
					t.Fatal(err)
				}
				if queries != 1 || reply.ID != 20 || reply.RCode != test.code || len(reply.Authorities) != 1 || reply.Authorities[0].Header.TTL != 15 {
					t.Fatalf("cached negative answer has %d queries, header %+v, authorities %+v; want one query and SOA TTL 15", queries, reply.Header, reply.Authorities)
				}
				time.Sleep(15 * time.Second)
				d.query(p, "10.8.1.2", testDNSRequest(t, 21, false))
				if queries != 2 {
					t.Errorf("expired negative answer was reused, queries = %d", queries)
				}
			})
		})
	}
}

func TestDNSCachesResolutionFailureForOneSecondPerTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int32
		d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
			var q dnsmessage.Message
			if q.Unpack(raw) == nil && len(q.Questions) == 1 && q.Questions[0].Type == dnsmessage.TypeA {
				count.Add(1)
			}
			return nil, errors.New("resolver did not respond")
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
		ask := func(id uint16, tcp bool) {
			t.Helper()
			var msg dnsmessage.Message
			if err := msg.Unpack(d.resolveQuery(p, "10.8.1.2", testDNSRequest(t, id, false), tcp)); err != nil ||
				msg.RCode != dnsmessage.RCodeServerFailure || msg.ID != id {
				t.Fatalf("reply = %+v, %v", msg.Header, err)
			}
		}
		ask(11, false)
		ask(22, false)
		if got := count.Load(); got != 1 {
			t.Errorf("UDP sent %d upstream requests before failure expiry, want 1", got)
		}
		ask(33, true)
		if got := count.Load(); got != 2 {
			t.Errorf("TCP did not get its own attempt: upstream count %d", got)
		}
		time.Sleep(time.Second)
		ask(44, false)
		if got := count.Load(); got != 3 {
			t.Errorf("UDP did not retry after expiry: upstream count %d", got)
		}
	})
}

func TestDNSUDPRespectsClientPayloadAndPreservesTruncatedResponse(t *testing.T) {
	for _, scenario := range []struct {
		name          string
		size          int
		wantTruncated bool
	}{
		{"classic", 0, true},
		{"small EDNS", 400, true},
		{"sufficient EDNS", 1232, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, request []byte, _ bool) ([]byte, error) {
				var msg dnsmessage.Message
				if err := msg.Unpack(request); err != nil {
					return nil, err
				}
				msg.Response, msg.RecursionAvailable = true, true
				msg.RCode = dnsmessage.RCodeNameError
				msg.Additionals = append(msg.Additionals, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 220), strings.Repeat("y", 220), strings.Repeat("z", 220)}},
				})
				return msg.Pack()
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
				Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
			query := dnsmessage.Message{Header: dnsmessage.Header{ID: 17, RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
			if scenario.size != 0 {
				var opt dnsmessage.Resource
				_ = opt.Header.SetEDNS0(scenario.size, 0, true)
				opt.Body = &dnsmessage.OPTResource{}
				query.Additionals = []dnsmessage.Resource{opt}
			}
			request, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			raw := d.query(p, "10.8.1.2", request)
			var reply dnsmessage.Message
			if err := reply.Unpack(raw); err != nil || len(raw) > max(512, scenario.size) || reply.Truncated != scenario.wantTruncated ||
				reply.RCode != dnsmessage.RCodeNameError || reply.ID != 17 || len(reply.Questions) != 1 {
				t.Fatalf("UDP reply (%d bytes) = %+v, %v", len(raw), reply.Header, err)
			}
			if scenario.size != 0 && (len(reply.Additionals) == 0 || reply.Additionals[0].Header.Type != dnsmessage.TypeOPT) {
				t.Fatal("EDNS reply omitted OPT")
			}
		})
	}
}

func TestDNSRejectsDuplicateOPTAndUnsupportedEDNSVersion(t *testing.T) {
	for _, test := range []struct {
		name    string
		count   int
		version uint32
		code    dnsmessage.RCode
	}{
		{"duplicate", 2, 0, dnsmessage.RCodeFormatError},
		{"unsupported version", 1, 1, 16},
	} {
		t.Run(test.name, func(t *testing.T) {
			var query dnsmessage.Message
			if err := query.Unpack(testDNSRequest(t, 22, false)); err != nil {
				t.Fatal(err)
			}
			for range test.count {
				var opt dnsmessage.Resource
				_ = opt.Header.SetEDNS0(1232, 0, false)
				opt.Header.TTL |= test.version << 16
				opt.Body = &dnsmessage.OPTResource{}
				query.Additionals = append(query.Additionals, opt)
			}
			packet, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
				return testDNSAnswer(raw)
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
				Settings: Settings{DNSServers: []string{"192.0.2.53"}}}
			var reply dnsmessage.Message
			if err := reply.Unpack(d.query(p, "10.8.1.2", packet)); err != nil {
				t.Fatal(err)
			}
			if len(reply.Additionals) != 1 || reply.Additionals[0].Header.Type != dnsmessage.TypeOPT ||
				reply.Additionals[0].Header.ExtendedRCode(reply.RCode) != test.code {
				t.Fatalf("EDNS reply = %+v, want one OPT with RCODE %d", reply, test.code)
			}
		})
	}
}

func TestDNSMalformedEDNSOptionReturnsFORMERRWithOPT(t *testing.T) {
	var request dnsmessage.Message
	if err := request.Unpack(testDNSRequest(t, 11, false)); err != nil {
		t.Fatal(err)
	}
	opt := dnsResponseOPT(0, false)
	opt.Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 15, Data: []byte{0, 0}}}}
	request.Additionals = []dnsmessage.Resource{opt}
	packet, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// Increase the advertised option length without adding option data.
	packet[len(packet)-4] = 1
	d := &dnsResolver{}
	var reply dnsmessage.Message
	if err := reply.Unpack(d.query(&workerConfig{}, "10.8.1.2", packet)); err != nil {
		t.Fatal(err)
	}
	if reply.RCode != dnsmessage.RCodeFormatError || reply.ID != 11 || len(reply.Questions) != 1 ||
		len(reply.Additionals) != 1 || reply.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Fatalf("malformed EDNS option reply = %+v, want FORMERR with the question and one OPT", reply)
	}
}

func TestDNSStreamAppliesPolicyChangesAndRevocation(t *testing.T) {
	const clientIP = "10.8.1.2"
	initial := &workerConfig{
		Global:   Policy{Default: Route{Mark: DirectMark}},
		Settings: Settings{DNSPort: 10553, ClientACL: map[string]bool{clientIP: true}, DNSServers: []string{"192.0.2.53"}},
	}
	var plan atomic.Pointer[workerConfig]
	plan.Store(initial)
	d := &dnsResolver{currentPlan: plan.Load, exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
		return testDNSAnswer(packet)
	}}
	server, client := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("DNS stream did not exit after both ends of the connection closed")
		}
	})
	go func() {
		defer close(done)
		defer cleanup.Close(server)
		d.stream(initial, dnsTCPTestConn{server})
	}()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set DNS client deadline: %v", err)
	}

	writeQuery := func(id uint16) {
		t.Helper()
		packet := testDNSRequest(t, id, false)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(packet)))
		if _, err := client.Write(append(frame, packet...)); err != nil {
			t.Fatal(err)
		}
	}
	expectAnswer := func(id uint16, code dnsmessage.RCode) {
		t.Helper()
		var length [2]byte
		if _, err := io.ReadFull(client, length[:]); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(client, raw); err != nil {
			t.Fatal(err)
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(raw); err != nil || msg.ID != id || msg.RCode != code {
			t.Fatalf("reply for %d = %+v, %v; want %v", id, msg.Header, err, code)
		}
		if code == dnsmessage.RCodeSuccess {
			requireTestDNSAddress(t, msg)
		}
	}
	writeQuery(11)
	expectAnswer(11, dnsmessage.RCodeSuccess)

	blocked := *initial
	blocked.Global.Default.Mark = BlockMark
	plan.Store(&blocked)
	writeQuery(22)
	expectAnswer(22, dnsmessage.RCodeRefused)

	revoked := *initial
	revoked.ClientACL = nil
	plan.Store(&revoked)
	writeQuery(33)
	if _, err := client.Read(make([]byte, 2)); !errors.Is(err, io.EOF) {
		t.Errorf("revoked client got %v, want closed connection", err)
	}
}

func TestDNSStreamClosesWhenServerDNSIsDisabled(t *testing.T) {
	initial := &workerConfig{
		Global:   Policy{Default: Route{Mark: DirectMark}},
		Settings: Settings{DNSPort: 10553, ClientACL: map[string]bool{"10.8.1.2": true}, DNSServers: []string{"192.0.2.53"}},
	}
	var plan atomic.Pointer[workerConfig]
	plan.Store(initial)
	d := dnsResolver{currentPlan: plan.Load, exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
		return testDNSAnswer(packet)
	}}
	server, client := net.Pipe()
	defer cleanup.Close(server)
	defer cleanup.Close(client)
	go func() {
		defer cleanup.Close(server)
		d.stream(initial, dnsTCPTestConn{server})
	}()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := testDNSRequest(t, 11, false)
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(request))), request...)
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(client, size[:]); err != nil {
		t.Fatalf("enabled DNS did not send a reply: %v", err)
	}
	if _, err := io.CopyN(io.Discard, client, int64(binary.BigEndian.Uint16(size[:]))); err != nil {
		t.Fatal(err)
	}

	disabled := *initial
	disabled.DNSPort = 0
	plan.Store(&disabled)
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, size[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("DNS stream read after disabling server DNS: %v, want EOF", err)
	}
}

func TestDNSCoalescesQueriesAndPreservesIDsFlagsAndTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int32
		release := make(chan struct{})
		d := &dnsResolver{exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
			count.Add(1)
			<-release
			return testDNSAnswer(packet)
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{"192.0.2.53"}, DNSMode: DNSPlain}}
		type request struct {
			id      uint16
			tcp, cd bool
			upper   bool
			result  chan []byte
		}
		requests := []request{{id: 42}, {id: 81, upper: true}, {id: 17, cd: true}, {id: 55, tcp: true}}
		for i := range requests {
			r := &requests[i]
			r.result = make(chan []byte, 1)
			packet := testDNSRequest(t, r.id, r.cd)
			if r.upper {
				copy(packet[13:20], bytes.ToUpper(packet[13:20]))
			}
			go func() { r.result <- d.resolveQuery(p, "10.8.1.2", packet, r.tcp) }()
		}
		synctest.Wait()
		if got := count.Load(); got != 3 {
			t.Errorf("upstream requests = %d, want 3", got)
		}
		close(release)
		for _, r := range requests {
			var msg dnsmessage.Message
			if err := msg.Unpack(<-r.result); err != nil || msg.ID != r.id || msg.CheckingDisabled != r.cd || !msg.Response ||
				msg.RCode != dnsmessage.RCodeSuccess || !msg.RecursionDesired || !msg.RecursionAvailable {
				t.Errorf("response for query %d: %+v, %v", r.id, msg.Header, err)
				continue
			}
			requireTestDNSAddress(t, msg)
			want := "example.test."
			if r.upper {
				want = "EXAMPLE.test."
			}
			if len(msg.Questions) != 1 || msg.Questions[0].Name.String() != want {
				t.Errorf("question for query %d: %v, want %q", r.id, msg.Questions, want)
			}
		}
	})
}

func TestDNSHedgesSlowEncryptedQueryAfterDuplicateArrives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int32
		abandoned := make(chan struct{})
		d := &dnsResolver{exchange: func(ctx context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
			if server != "tls://192.0.2.53" {
				return nil, errors.New("unexpected DNS server")
			}
			if count.Add(1) == 1 {
				<-ctx.Done()
				close(abandoned)
				return nil, ctx.Err()
			}
			return testDNSAnswer(packet)
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{"tls://192.0.2.53"}}}
		first, next := testDNSRequest(t, 11, false), testDNSRequest(t, 22, false)
		start := time.Now()
		a, b := make(chan []byte, 1), make(chan []byte, 1)
		go func() { a <- d.query(p, "10.8.1.2", first) }()
		synctest.Wait()
		time.Sleep(time.Second)
		if got := count.Load(); got != 1 {
			t.Errorf("before repeat, upstream requests = %d, want 1", got)
		}
		d.mu.Lock()
		path := d.directPathLocked(DirectMark, dnsPathConfig(p.DNSServers, nil))
		path.primary.lastFail = time.Now()
		path.primary.retry = time.Now().Add(time.Minute)
		d.mu.Unlock()
		go func() { b <- d.query(p, "10.8.1.3", next) }()
		for index, raw := range [][]byte{<-a, <-b} {
			var msg dnsmessage.Message
			if err := msg.Unpack(raw); err != nil || msg.ID != uint16(11*(index+1)) || msg.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("hedged reply %d: %+v, %v", index, msg.Header, err)
			}
		}
		if elapsed := time.Since(start); elapsed != dnsHedgeAfter {
			t.Errorf("hedge completed after %v, want %v", elapsed, dnsHedgeAfter)
		}
		<-abandoned
		d.mu.Lock()
		unavailable := path.primary.unavailable()
		d.mu.Unlock()
		if !unavailable {
			t.Error("hedged response restored a DNS path that had already failed")
		}
	})
}

func TestDNSCoalescesAcrossFallbackAndWaitsForHedge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const fallback = "https://192.0.2.54"
		var count atomic.Int32
		fallbackStarted, hedgeStarted := make(chan struct{}), make(chan struct{})
		d := &dnsResolver{exchange: func(ctx context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
			if server != fallback {
				return nil, errors.New("primary is unavailable")
			}
			switch count.Add(1) {
			case 1:
				close(fallbackStarted)
				select {
				case <-hedgeStarted:
					return nil, errors.New("first fallback attempt failed")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			case 2:
				close(hedgeStarted)
				time.Sleep(100 * time.Millisecond)
				return testDNSAnswer(packet)
			default:
				return nil, errors.New("unexpected fallback attempt")
			}
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{"192.0.2.53"}, FallbackDNS: []string{fallback}}}
		first, next := testDNSRequest(t, 11, false), testDNSRequest(t, 22, false)
		a, b := make(chan []byte, 1), make(chan []byte, 1)
		go func() { a <- d.query(p, "10.8.1.2", first) }()
		<-fallbackStarted
		go func() { b <- d.query(p, "10.8.1.3", next) }()
		synctest.Wait()
		if got := count.Load(); got != 1 {
			t.Errorf("fallback requests before hedge = %d, want 1", got)
		}
		for i, reply := range [][]byte{<-a, <-b} {
			var msg dnsmessage.Message
			if err := msg.Unpack(reply); err != nil || msg.ID != uint16(11*(i+1)) || msg.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("fallback reply %d: %+v, %v", i, msg.Header, err)
			}
		}
		if got := count.Load(); got != 2 {
			t.Errorf("fallback requests after hedge = %d, want 2", got)
		}
	})
}

func TestDNSFallbackCanStartWhileIdenticalPrimaryIsStalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const primary, fallback = "192.0.2.53", "192.0.2.54"
		primaryRelease, fallbackRelease := make(chan struct{}), make(chan struct{})
		var activeFallback atomic.Int32
		d := &dnsResolver{exchange: func(_ context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
			if server == primary {
				<-primaryRelease
				return nil, errors.New("primary is unavailable")
			}
			activeFallback.Add(1)
			<-fallbackRelease
			return testDNSAnswer(packet)
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{primary}, FallbackDNS: []string{fallback}}}
		first, next := testDNSRequest(t, 11, false), testDNSRequest(t, 22, false)
		a, b := make(chan []byte, 1), make(chan []byte, 1)
		go func() { a <- d.query(p, "10.8.1.2", first) }()
		synctest.Wait()
		d.mu.Lock()
		path := d.directPathLocked(DirectMark, dnsPathConfig(p.DNSServers, p.FallbackDNS))
		path.primary.lastFail = time.Now()
		path.primary.retry = time.Now().Add(time.Minute)
		d.mu.Unlock()
		go func() { b <- d.query(p, "10.8.1.3", next) }()
		synctest.Wait()
		if got := activeFallback.Load(); got != 1 {
			t.Errorf("fallback requests while primary is stalled = %d, want 1", got)
		}
		close(primaryRelease)
		synctest.Wait()
		if got := activeFallback.Load(); got != 1 {
			t.Errorf("fallback requests after primary failure = %d, want 1", got)
		}
		close(fallbackRelease)
		for i, reply := range [][]byte{<-a, <-b} {
			var msg dnsmessage.Message
			if err := msg.Unpack(reply); err != nil || msg.ID != uint16(11*(i+1)) || msg.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("fallback reply %d: %+v, %v", i, msg.Header, err)
			}
		}
	})
}

func TestDNSPrimaryFailureFallsBackWhileHedgeIsStalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const primary, fallback = "tls://192.0.2.53", "192.0.2.54"
		hedged := make(chan struct{})
		var count atomic.Int32
		d := &dnsResolver{exchange: func(ctx context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
			if server == fallback {
				return testDNSAnswer(packet)
			}
			var query dnsmessage.Message
			if err := query.Unpack(packet); err != nil || len(query.Questions) != 1 || query.Questions[0].Type != dnsmessage.TypeA {
				return nil, errors.New("primary is unavailable")
			}
			if count.Add(1) == 1 {
				select {
				case <-hedged:
					return nil, errors.New("primary is unavailable")
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			close(hedged)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
			Settings: Settings{DNSServers: []string{primary}, FallbackDNS: []string{fallback}}}
		first, next := testDNSRequest(t, 11, false), testDNSRequest(t, 22, false)
		a, b := make(chan []byte, 1), make(chan []byte, 1)
		start := time.Now()
		go func() { a <- d.query(p, "10.8.1.2", first) }()
		synctest.Wait()
		go func() { b <- d.query(p, "10.8.1.3", next) }()
		for i, reply := range [][]byte{<-a, <-b} {
			var msg dnsmessage.Message
			if err := msg.Unpack(reply); err != nil || msg.ID != uint16(11*(i+1)) || msg.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("fallback reply %d: %+v, %v", i, msg.Header, err)
			}
		}
		if elapsed := time.Since(start); elapsed != dnsHedgeAfter {
			t.Errorf("fallback completed after %v, want %v", elapsed, dnsHedgeAfter)
		}
	})
}

func TestDNSFallbackOnUpstreamServerFailure(t *testing.T) {
	const primary, fallback = "192.0.2.53", "192.0.2.54"
	for _, tt := range []struct {
		name        string
		primaryCode dnsmessage.RCode
		wantCode    dnsmessage.RCode
		wantBackup  bool
	}{
		{"SERVFAIL", dnsmessage.RCodeServerFailure, dnsmessage.RCodeSuccess, true},
		{"NXDOMAIN", dnsmessage.RCodeNameError, dnsmessage.RCodeNameError, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backupCalled := false
			d := &dnsResolver{exchange: func(_ context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
				if server == fallback {
					backupCalled = true
					return testDNSAnswer(packet)
				}
				var msg dnsmessage.Message
				if err := msg.Unpack(packet); err != nil {
					return nil, err
				}
				msg.Response = true
				msg.RCode = tt.primaryCode
				return msg.Pack()
			}}
			p := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
				Settings: Settings{DNSServers: []string{primary}, FallbackDNS: []string{fallback}}}
			var msg dnsmessage.Message
			if err := msg.Unpack(d.query(p, "10.8.1.2", testDNSRequest(t, 19, false))); err != nil || msg.RCode != tt.wantCode || msg.ID != 19 {
				t.Fatalf("DNS response = %+v, %v; want RCODE %v with transaction ID 19", msg.Header, err, tt.wantCode)
			}
			if backupCalled != tt.wantBackup {
				t.Errorf("fallback used = %t, want %t", backupCalled, tt.wantBackup)
			}
			if tt.wantBackup {
				requireTestDNSAddress(t, msg)
			}
		})
	}
}

func TestDNSUsesCurrentFallbackAfterWaitingOnPrimary(t *testing.T) {
	for _, tt := range []struct {
		name        string
		replacement bool
		disabled    bool
	}{{name: "removed"}, {name: "replaced", replacement: true}, {name: "server DNS disabled", disabled: true}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const primary = "192.0.2.53"
				const previous = "192.0.2.54"
				const next = "192.0.2.55"
				first := &workerConfig{Global: Policy{Default: Route{Mark: DirectMark}},
					Settings: Settings{DNSPort: 10553, DNSServers: []string{primary}, FallbackDNS: []string{previous},
						ClientACL: map[string]bool{"10.8.1.2": true}}}
				second := *first
				second.FallbackDNS = nil
				if tt.replacement {
					second.FallbackDNS = []string{next}
				}
				if tt.disabled {
					second.DNSPort, second.DNSServers = 0, nil
				}
				first.dnsPaths = buildDNSDefaultPaths(first)
				second.dnsPaths = buildDNSDefaultPaths(&second)
				var live atomic.Pointer[workerConfig]
				live.Store(first)
				release := make(chan struct{})
				var removedCalls, newCalls atomic.Int32
				d := &dnsResolver{currentPlan: live.Load, exchange: func(_ context.Context, server string, _ int, packet []byte, _ bool) ([]byte, error) {
					switch server {
					case primary:
						<-release
						return nil, errors.New("primary is unavailable")
					case previous:
						removedCalls.Add(1)
					case next:
						newCalls.Add(1)
					}
					return testDNSAnswer(packet)
				}}
				raw := testDNSRequest(t, 19, false)
				done := make(chan []byte, 1)
				go func() { done <- d.query(first, "10.8.1.2", raw) }()
				synctest.Wait()
				live.Store(&second)
				close(release)
				wantCode, wantCalls := dnsmessage.RCodeServerFailure, int32(0)
				if tt.replacement {
					wantCode, wantCalls = dnsmessage.RCodeSuccess, 1
				}
				var msg dnsmessage.Message
				if err := msg.Unpack(<-done); err != nil || msg.RCode != wantCode || msg.ID != 19 {
					t.Errorf("response after reload = %+v, %v", msg.Header, err)
				}
				if removedCalls.Load() != 0 || newCalls.Load() != wantCalls {
					t.Errorf("requests to old=%d or new=%d fallback, want old=0 and new=%d", removedCalls.Load(), newCalls.Load(), wantCalls)
				}
			})
		})
	}
}

func TestDNSFallbackHealthDoesNotUseExpiredPaths(t *testing.T) {
	d := dnsResolver{}
	now := time.Now()
	system := d.directPath(DirectMark, "configured DNS")
	system.primary.lastFail, system.fallback.lastOK = now, now
	source := d.directPath(routemark.SourceBase+1, "configured DNS")
	source.primary.lastFail, source.fallback.lastFail = now.Add(-16*time.Minute), now.Add(-16*time.Minute)
	if got := d.snapshot(); !got.DirectDown || got.Fallback != "used" {
		t.Fatalf("fallback status = %+v, want the current fallback path", got)
	}
	source.primary.lastFail, source.fallback.lastFail = now, now
	if got := d.snapshot(); !got.DirectDown || got.Fallback != "down" {
		t.Fatalf("fallback status = %+v, want alert for the failing path", got)
	}
	if next := d.directPath(routemark.SourceBase+1, "new DNS"); next == source || !next.primary.lastFail.IsZero() {
		t.Fatal("changing servers retained the previous source's health")
	}
}

func BenchmarkDNSBlockedQuery(b *testing.B) {
	const count = 20_000
	domains := make([]string, count)
	for i := range domains {
		domains[i] = fmt.Sprintf("srv%05d.example", i)
	}
	p := &workerConfig{
		Global: Policy{
			Default: Route{Mark: DirectMark},
			Rules:   []Rule{{ListIDs: []string{"domains"}, Route: Route{Mark: BlockMark}}},
		},
		Lists: policy.Lists{Domains: map[string][]string{"domains": domains}},
	}
	p.Lists.PrepareIndex()
	d := dnsResolver{}
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("edge." + domains[len(domains)-1] + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	packet, err := query.Pack()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var answer dnsmessage.Message
		if err := answer.Unpack(d.query(p, "10.8.1.2", packet)); err != nil || answer.RCode != dnsmessage.RCodeRefused {
			b.Fatalf("DNS response code=%v decode=%v", answer.RCode, err)
		}
	}
}

func BenchmarkDNSCacheHitWithEncryptedDefaults(b *testing.B) {
	p := &workerConfig{
		Global:   Policy{Default: Route{Mark: DirectMark}},
		Settings: Settings{DNSServers: []string{"1.1.1.1", "1.0.0.1"}, DNSMode: DNSOverHTTPS},
	}
	p.dnsPaths = buildDNSDefaultPaths(p)
	d := dnsResolver{exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
		return testDNSAnswer(packet)
	}}
	packet := testDNSRequest(b, 11, false)
	if len(d.query(p, "10.8.1.2", packet)) == 0 {
		b.Fatal("failed to populate the DNS cache")
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if len(d.query(p, "10.8.1.2", packet)) == 0 {
				b.Error("cache hit returned no DNS response")
			}
		}
	})
	b.StopTimer()
	if stats := d.snapshot(); stats.Cached != int64(b.N) {
		b.Errorf("cache hits=%d, want %d", stats.Cached, b.N)
	}
}

func TestCachedAddressWireReply(t *testing.T) {
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.test."), Type: kind, Class: dnsmessage.ClassINET}}}
		msg := q
		msg.Response = true
		var body dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
		if kind == dnsmessage.TypeAAAA {
			body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8}}
		}
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 120}, Body: body}}
		raw, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		entry := dnsCacheEntry{saved: now.Add(-3 * time.Second), reply: raw}
		q.ID = 313
		query, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		wire := cachedAddressReply(entry, now, query, q)
		if len(wire) == 0 || !bytes.Equal(wire, cachedDNSResult(entry, now, q).reply) {
			t.Fatalf("wrong TTL, address or ID for %v", kind)
		}
		wire[0]++
		if raw[0] != 0 {
			t.Fatal("reply aliases cached data")
		}
		query[13] = 'E'
		if cachedAddressReply(entry, now, query, q) != nil {
			t.Fatal("different case requires normal reply handling")
		}
	}
}

func TestSingleQuestionDecoding(t *testing.T) {
	p := &workerConfig{Global: Policy{Default: Route{Mark: BlockMark}}}
	var d dnsResolver
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("MiXeD.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET,
	}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(wire); i++ {
		if got, want := d.resolveQuery(p, "10.8.1.2", wire[:i], false), dnsMalformedError(wire[:i]); !bytes.Equal(got, want) {
			t.Fatalf("truncated at %d: %x, want %x", i, got, want)
		}
	}
	if got, want := d.resolveQuery(p, "10.8.1.2", wire, false), dnsError(q, dnsmessage.RCodeRefused); !bytes.Equal(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
}

type dnsTCPTestConn struct{ net.Conn }

func (dnsTCPTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 8, 1, 2), Port: 42000}
}

func testDNSRequest(t testing.TB, id uint16, cd bool) []byte {
	t.Helper()
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true, CheckingDisabled: cd},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testDNSAnswer(raw []byte) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(raw); err != nil {
		return nil, err
	}
	if len(query.Questions) != 1 {
		return nil, fmt.Errorf("DNS fixture received %d questions, want one", len(query.Questions))
	}
	query.Response, query.RecursionAvailable = true, true
	query.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
	}}
	return query.Pack()
}

func requireTestDNSAddress(t *testing.T, reply dnsmessage.Message) {
	t.Helper()
	if len(reply.Answers) != 1 {
		t.Fatalf("DNS transaction %d returned %d answers, want one IPv4 record", reply.ID, len(reply.Answers))
	}
	record := reply.Answers[0]
	address, ok := record.Body.(*dnsmessage.AResource)
	if !ok || address.A != [4]byte{192, 0, 2, 1} || record.Header.Class != dnsmessage.ClassINET ||
		!strings.EqualFold(record.Header.Name.String(), "example.test.") {
		t.Errorf("DNS transaction %d answer = %+v (%+v), want example.test. IN A 192.0.2.1", reply.ID, record.Header, record.Body)
	}
}
