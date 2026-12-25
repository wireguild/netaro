package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	dnsMedia      = "application/dns-message"
	maxDNSMessage = math.MaxUint16
)

type resolverEndpoint struct {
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

func endpoint(ip string, p domain.PolicyConfig, d *net.Dialer) resolverEndpoint {
	cfg := syncwire.HTTPSConfig()

	cfg.ServerName = p.DNSTLSName
	if ip == p.DNSFallback {
		cfg.ServerName = p.DNSFallbackTLSName
	}

	if cfg.ServerName == "" {
		cfg.ServerName = ip
	}

	port := "853"
	if p.DNSHTTPS {
		port = "443"
	}

	return resolverEndpoint{ip: ip, addr: net.JoinHostPort(ip, port), dial: d, config: cfg, https: p.DNSHTTPS}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	data := make([]byte, binary.BigEndian.Uint16(header[:]))
	_, err := io.ReadFull(r, data)

	return data, err
}

func writeDNSFrame(w io.Writer, data []byte) error {
	if len(data) > maxDNSMessage {
		return domain.ErrInvalid
	}

	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)) // #nosec G115 -- length checked before framing.

	return err
}

func (e resolverEndpoint) exchange(ctx context.Context, data []byte) ([]byte, error) {
	var q, r dnsmessage.Message
	if len(data) > maxDNSMessage || q.Unpack(data) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return nil, domain.ErrInvalid
	}

	var (
		reply []byte
		age   uint32
		err   error
	)

	switch {
	case e.https:
		reply, age, err = e.post(ctx, data)
	case e.pool != nil:
		return e.pooledQuery(ctx, data, &q)
	default:
		reply, err = e.stream(ctx, data)
	}

	if err != nil {
		return nil, err
	}

	if !validDNSReply(reply, &q, &r) {
		return nil, domain.ErrInvalid
	}

	if age != 0 && !ageDNSReply(reply, r, age) {
		return nil, domain.ErrInvalid
	}

	return reply, nil
}

func validDNSReply(reply []byte, q, r *dnsmessage.Message) bool {
	return len(reply) <= maxDNSMessage && r.Unpack(reply) == nil && r.Response && r.OpCode == 0 && r.ID == q.ID && len(r.Questions) == 1 && r.Questions[0] == q.Questions[0]
}

func (e resolverEndpoint) stream(ctx context.Context, data []byte) ([]byte, error) {
	c, err := (&tls.Dialer{NetDialer: e.dial, Config: e.config}).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	return exchangeFrame(ctx, c, data)
}

func exchangeFrame(ctx context.Context, c net.Conn, data []byte) ([]byte, error) {
	var err error

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Second)
	}

	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}

	// DialContext no longer observes cancellation once the handshake completes.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })

	var reply []byte
	if err = writeDNSFrame(c, data); err == nil {
		reply, err = readDNSFrame(c)
	}

	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return reply, err
}

func (e resolverEndpoint) transport(reuse bool) *http.Transport {
	return &http.Transport{
		TLSClientConfig:     e.config.Clone(),
		DisableKeepAlives:   !reuse,
		ForceAttemptHTTP2:   true,
		MaxConnsPerHost:     dnsConnections,
		MaxIdleConnsPerHost: dnsConnections,
		IdleConnTimeout:     15 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(e.config.ServerName, "443")+"/dns-query", bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}

	req.Header.Set("Accept", dnsMedia)
	req.Header.Set("Content-Type", dnsMedia)

	resp, err := t.RoundTrip(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != dnsMedia || resp.StatusCode != http.StatusOK {
		return nil, 0, domain.ErrInvalid
	}

	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessage+1))

	return reply, httpAge(resp.Header.Get("Age")), err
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

	answers := make(chan result, 2)

	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func() {
			m := dnsmessage.Message{RecursionDesired: true, Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}

			b, err := m.Pack()
			if err == nil {
				b, err = e.exchange(ctx, b)
			}

			if err != nil {
				answers <- result{err: err}
				return
			}

			if m.Unpack(b) != nil || m.Truncated {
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

	for range 2 {
		r := <-answers
		if r.err != nil {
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

	for _, c := range strings.TrimSpace(first) {
		if c < '0' || c > '9' {
			return 0
		}

		age = min(math.MaxUint32, age*10+uint64(c-'0'))
	}

	return uint32(age)
}

// RFC 8484 section 5.1. Patch only TTLs in the validated wire message.
// Repacking opaque RDATA could invalidate embedded compression pointers.
func ageDNSReply(raw []byte, msg dnsmessage.Message, age uint32) bool {
	const headerSize, questionFields, recordFields = 12, 4, 10

	pos := dnsNameEnd(raw, headerSize) + questionFields

	for _, section := range [][]dnsmessage.Resource{msg.Answers, msg.Authorities, msg.Additionals} {
		for _, rr := range section {
			pos = dnsNameEnd(raw, pos)
			if pos+recordFields+int(rr.Header.Length) > len(raw) {
				return false
			}
			// RFC 6891 section 6.1.3. OPT stores flags in the TTL field.
			if rr.Header.Type != dnsmessage.TypeOPT {
				ttl := rr.Header.TTL
				binary.BigEndian.PutUint32(raw[pos+4:], ttl-min(ttl, age))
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
