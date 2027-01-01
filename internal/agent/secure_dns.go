package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	maxDNSMessage = math.MaxUint16
)

type resolverEndpoint struct {
	plain          string
	ip             string
	addr           string
	dial           *net.Dialer
	config         *tls.Config
	https          bool
	direct         bool
	exit           uuid.UUID
	exitGeneration int
	pool           *resolverPool
}

func resolverName(ip string, p domain.PolicyConfig) string {
	name := p.DNSTLSName
	if ip == p.DNSFallback {
		name = p.DNSFallbackTLSName
	}

	if name == "" {
		return ip
	}

	return name
}

func endpoint(ip string, p domain.PolicyConfig, d *net.Dialer) resolverEndpoint {
	if !p.EncryptedDNS() && p.ForwardDNS() {
		network := domain.TransportUDP
		if p.DNSTCP {
			network = domain.TransportTCP
		}

		return resolverEndpoint{ip: ip, addr: net.JoinHostPort(ip, "53"), dial: d, plain: network}
	}

	cfg := syncwire.HTTPSConfig()
	cfg.ServerName = resolverName(ip, p)

	port := "853"
	if p.DNSHTTPS {
		port = "443"
	}

	return resolverEndpoint{ip: ip, addr: net.JoinHostPort(ip, port), dial: d, config: cfg, https: p.DNSHTTPS}
}

// exchange returns the validated wire response and populates r with
// the same aged TTLs for routing, diagnostics and client filtering.
func (e resolverEndpoint) exchange(ctx context.Context, data []byte, r *dnsmessage.Message) ([]byte, error) {
	var q dnsmessage.Message
	if len(data) > maxDNSMessage || q.Unpack(data) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return nil, domain.ErrInvalid
	}

	var (
		reply []byte
		age   uint32
		err   error
	)

	switch {
	case e.plain != "":
		reply, err = e.plainQuery(ctx, data)
	case e.https:
		reply, age, err = e.post(ctx, data)
	case e.pool != nil:
		return e.pooledQuery(ctx, data, &q, r)
	default:
		reply, err = e.stream(ctx, data)
	}

	if err != nil {
		return nil, err
	}

	if !dnswire.ValidReply(reply, &q, r) {
		return nil, domain.ErrInvalid
	}

	if age != 0 && !ageDNSReply(reply, *r, age) {
		return nil, domain.ErrInvalid
	}

	return reply, nil
}

// Read the entire datagram without retaining 64 KiB per pending DNS verdict.
//
//nolint:gochecknoglobals // Only temporary receive buffers are shared across queries.
var upstreamUDPBuffers = sync.Pool{New: func() any { return new([maxDNSMessage]byte) }}

func (e resolverEndpoint) plainQuery(ctx context.Context, data []byte) ([]byte, error) {
	dial := *e.dial
	if local, ok := dial.LocalAddr.(*net.TCPAddr); ok && e.plain == domain.TransportUDP {
		dial.LocalAddr = &net.UDPAddr{IP: local.IP}
	}

	c, err := dial.DialContext(ctx, e.plain, e.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if e.plain == domain.TransportTCP {
		return dnswire.ExchangeFrame(ctx, c, data)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Second)
	}

	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()

	if _, err = c.Write(data); err != nil {
		return nil, err
	}

	buf, _ := upstreamUDPBuffers.Get().(*[maxDNSMessage]byte)
	defer upstreamUDPBuffers.Put(buf)

	n, err := c.Read(buf[:])

	return bytes.Clone(buf[:n]), err
}

func (e resolverEndpoint) stream(ctx context.Context, data []byte) ([]byte, error) {
	c, err := (&tls.Dialer{NetDialer: e.dial, Config: e.config}).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	return dnswire.ExchangeFrame(ctx, c, data)
}

func (e resolverEndpoint) transport(reuse bool) *http.Transport {
	// net/http detaches connection establishment from request cancellation.
	// Bound both stages in a shared pool. One-shot probes close their
	// transport on return and may have a longer diagnostic deadline.
	var timeout time.Duration
	if reuse {
		timeout = defaultDNSTimeoutMillis * time.Millisecond
	}

	return &http.Transport{
		TLSClientConfig:     e.config.Clone(),
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   !reuse,
		ForceAttemptHTTP2:   true,
		MaxConnsPerHost:     dnsConnections,
		MaxIdleConnsPerHost: dnsConnections,
		IdleConnTimeout:     15 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if reuse {
				var cancel context.CancelFunc

				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}

			return e.dial.DialContext(ctx, "tcp", e.addr)
		},
	}
}

func (e resolverEndpoint) post(ctx context.Context, data []byte) ([]byte, uint32, error) {
	var t *http.Transport
	if e.pool != nil {
		t = e.pool.transport
	} else {
		t = e.transport(false)
		defer t.CloseIdleConnections()
	}

	reply, age, err := dnswire.Post(ctx, t, e.config.ServerName, data)

	return reply, httpAge(age), err
}

func (e resolverEndpoint) lookup(ctx context.Context, name string, lifetime int) ([]netip.Addr, int, error) {
	return e.lookupAddresses(ctx, name, lifetime, false)
}

func (e resolverEndpoint) lookupAddresses(ctx context.Context, name string, lifetime int, diagnostic bool) ([]netip.Addr, int, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, 0, err
	}

	type result struct {
		ips []string
		ttl int
		err error
	}

	// Join both families before the batch owner retires its transports.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	answers := make(chan result, 2)

	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func() {
			m := dnsmessage.Message{RecursionDesired: true, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}

			b, err := m.Pack()
			if err == nil {
				_, err = e.exchange(ctx, b, &m)
			}

			if err != nil {
				answers <- result{err: err}
				return
			}

			if m.Truncated {
				answers <- result{err: domain.ErrInvalid}
				return
			}

			if diagnostic && m.RCode == dnsmessage.RCodeNameError {
				answers <- result{err: &net.DNSError{IsNotFound: true, Name: name}}
				return
			}

			if m.RCode != dnsmessage.RCodeSuccess {
				answers <- result{err: domain.ErrInvalid}
				return
			}

			ips, ttl := collectDNSAddresses(m, dnsName(n), lifetime, diagnostic)
			answers <- result{ips: ips, ttl: ttl}
		}()
	}

	var out []netip.Addr

	ttl := lifetime

	for j := range 2 {
		r := <-answers
		if r.err != nil {
			if j == 0 {
				cancel()
				<-answers
			}

			return nil, 0, r.err
		}

		if len(r.ips) > 0 {
			ttl = min(ttl, r.ttl)
		}

		for _, addr := range r.ips {
			out = append(out, netip.MustParseAddr(addr))
		}
	}

	return out, ttl, nil
}

// RFC 9111 sections 1.2.2 and 5.1. Ignore invalid values and saturate
// large delta-seconds without letting an integer overflow reset the age.
func httpAge(header string) uint32 {
	first, _, _ := strings.Cut(header, ",")

	var age uint64

	for _, c := range strings.Trim(first, " \t") {
		if c < '0' || c > '9' {
			return 0
		}

		age = min(math.MaxUint32, age*10+uint64(c-'0'))
	}

	return uint32(age)
}

// RFC 2181 section 8: treat TTLs with the high bit set as zero,
// before subtracting any HTTP cache age.
func dnsTTL(ttl uint32) uint32 {
	if ttl > math.MaxInt32 {
		return 0
	}

	return ttl
}

// RFC 8484 section 5.1. Patch only TTLs in the validated wire message.
// Repacking opaque RDATA could invalidate embedded compression pointers.
func ageDNSReply(raw []byte, msg dnsmessage.Message, age uint32) bool {
	const headerSize, questionFields, recordFields = 12, 4, 10

	pos := dnsNameEnd(raw, headerSize) + questionFields

	for _, section := range [][]dnsmessage.Resource{msg.Answers, msg.Authorities, msg.Additionals} {
		for j := range section {
			rr := &section[j]

			pos = dnsNameEnd(raw, pos)
			if pos+recordFields+int(rr.Header.Length) > len(raw) {
				return false
			}
			// RFC 6891 section 6.1.3. OPT stores flags in the TTL field.
			if rr.Header.Type != dnsmessage.TypeOPT {
				ttl := dnsTTL(rr.Header.TTL)
				rr.Header.TTL = ttl - min(ttl, age)
				binary.BigEndian.PutUint32(raw[pos+4:], rr.Header.TTL)
			}

			pos += recordFields + int(rr.Header.Length)
		}
	}

	return pos <= len(raw)
}

// The message has already been unpacked. A pointer ends the encoded name.
func dnsNameEnd(raw []byte, pos int) int {
	for pos < len(raw) {
		n := int(raw[pos])
		if n == 0 {
			return pos + 1
		}

		if n&0xc0 == 0xc0 {
			return pos + 2
		}

		pos += 1 + n
	}

	return len(raw)
}
