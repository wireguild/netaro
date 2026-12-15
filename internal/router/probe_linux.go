//go:build linux

package router

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	socks "golang.org/x/net/proxy"

	resourcecleanup "github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

const (
	probeCodeField = "code"
	probeIPField   = "ip"
	probeUDPField  = "udp"

	probeDNSQueryID    = 4718
	probeDNSName       = "example.com."
	probeDNSUDPTimeout = 2 * time.Second
)

func networkProbe(ctx context.Context, request ProbeRequest) data.Object {
	const maxExternalIPResponseBytes = 120

	mark := request.Mark
	if mark != 0 && !availableRouteMark(mark) {
		return data.Object{probeOKField: false, probeErrorField: "exit is unavailable", probeCodeField: "operation.probe_unavailable"}
	}

	if request.SOCKS != "" {
		return checkSOCKS(ctx, request)
	}

	if mark == 0 {
		mark = directMark
	}

	switch request.ExitHealth {
	case exitProbeInternet:
		return checkExitTLS(ctx, routemark.Dialer(mark))
	case exitProbeUDP:
		return data.Object{probeOKField: checkExitUDP(ctx, mark)}
	}

	if request.Resolve != "" {
		return probeResolve(ctx, request, mark)
	}

	dialer := proxyworker.DialerWithResolver(mark, request.IPv6)

	ipNetwork, server, udpServer := "4", "https://api.ipify.org", cloudflarePrimaryDNS
	if request.IPv6 {
		ipNetwork, server, udpServer = "6", "https://api64.ipify.org", proxyworker.CloudflarePrimaryIPv6DNS
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp"+ipNetwork, addr)
	}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()

	client := http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server, nil)
	if err != nil {
		return probeError(err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return data.Object{probeOKField: false, probeErrorField: "external IP check failed", probeCodeField: "operation.probe_external_ip"}
	}

	defer func() { resourcecleanup.ReportClose(resp.Body, resp.Body.Close()) }()

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxExternalIPResponseBytes))

	ip, e := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || e != nil || policy.IPVersion(ip.Unmap()) != ipNetwork || resp.StatusCode != http.StatusOK {
		return data.Object{probeOKField: false, probeErrorField: "invalid external IP response", probeCodeField: "operation.probe_external_ip"}
	}

	result := data.Object{probeOKField: true, probeIPField: ip.String(), probeLatencyField: time.Since(start).Milliseconds(), probeUDPField: nil}

	if !request.SkipUDP {
		q := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: probeDNSQueryID, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(probeDNSName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		wire, _ := q.Pack()

		udp, cancel := context.WithTimeout(ctx, probeDNSUDPTimeout)
		defer cancel()

		b, e = proxyworker.ExchangeDNS(udp, dialer, "udp"+ipNetwork, net.JoinHostPort(udpServer, strconv.Itoa(proxyworker.DNSPort)), wire, false)

		var message dnsmessage.Message

		result[probeUDPField] = e == nil && message.Unpack(b) == nil && message.Response && message.ID == q.ID && message.RCode == dnsmessage.RCodeSuccess
	}

	return result
}

func probeResolve(ctx context.Context, r ProbeRequest, mark int) data.Object {
	if r.IPv6 {
		dialer := proxyworker.DialerWithResolver(mark, true)

		ips, err := dialer.Resolver.LookupNetIP(ctx, tokenIP6, strings.TrimSuffix(r.Resolve, ".")+".")
		if err != nil || len(ips) == 0 {
			return probeError(errors.New("no DNS answer"))
		}

		return data.Object{probeOKField: true, probeIPField: ips[0].String()}
	}

	name, err := dnsmessage.NewName(strings.TrimSuffix(r.Resolve, ".") + ".")
	if err != nil {
		return probeError(err)
	}

	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: probeDNSQueryID, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}

	raw, err := q.Pack()
	if err != nil {
		return probeError(err)
	}

	for _, s := range append(proxyworker.DNSDefaults(r.DNS, r.DNSMode), r.FallbackDNS...) {
		b, err := proxyworker.QueryServer(ctx, s, mark, raw)

		var reply dnsmessage.Message
		if err != nil || reply.Unpack(b) != nil || !reply.Response || reply.ID != q.ID ||
			len(reply.Questions) != 1 || reply.Questions[0] != q.Questions[0] {
			continue
		}

		for _, a := range reply.Answers {
			if record, ok := a.Body.(*dnsmessage.AResource); ok {
				return data.Object{probeOKField: true, probeIPField: netip.AddrFrom4(record.A).String()}
			}
		}
	}

	return probeError(errors.New("no DNS A answer"))
}

func checkSOCKS(ctx context.Context, request ProbeRequest) data.Object {
	pc, err := exitconf.Parse(request.SOCKS, "")
	if err != nil || pc.SOCKS == nil {
		return probeError(errors.New("invalid SOCKS5 configuration"))
	}

	ip, err := netip.ParseAddr(request.Address)
	if err != nil {
		return probeError(errors.New("SOCKS5 address is unavailable"))
	}

	pc.SOCKS.Host = net.JoinHostPort(ip.String(), pc.SOCKS.Port())

	proxy, err := socks.FromURL(pc.SOCKS, routemark.Dialer(request.Mark))
	if err != nil {
		return probeError(errors.New("could not initialize SOCKS5"))
	}

	dialer, ok := proxy.(socks.ContextDialer)
	if !ok {
		return probeError(errors.New("SOCKS5 dialer is unavailable"))
	}

	return checkExitTLS(ctx, dialer)
}

func checkExitTLS(ctx context.Context, dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
},
) data.Object {
	start := time.Now()

	var lastErr error

	for _, endpoint := range exitHealthEndpoints() {
		job, stop := context.WithTimeout(ctx, 3*time.Second)

		c, err := dialer.DialContext(job, "tcp4", net.JoinHostPort(endpoint.address, strconv.Itoa(proxyworker.HTTPSPort)))
		if err == nil {
			t := tls.Client(c, &tls.Config{ServerName: endpoint.name, MinVersion: tls.VersionTLS12})
			err = t.HandshakeContext(job)
			_ = c.Close()
		}

		stop()

		if err == nil {
			return data.Object{probeOKField: true, probeLatencyField: time.Since(start).Milliseconds()}
		}

		if lastErr == nil {
			lastErr = err
		}
	}

	return probeError(fmt.Errorf("exit data check failed: %w", lastErr))
}

func checkExitUDP(ctx context.Context, mark int) bool {
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: probeDNSQueryID, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(probeDNSName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, _ := query.Pack()
	dialer := routemark.Dialer(mark)

	for _, endpoint := range exitHealthEndpoints() {
		job, stop := context.WithTimeout(ctx, probeDNSUDPTimeout)
		reply, err := proxyworker.ExchangeDNS(job, dialer, "udp4", net.JoinHostPort(endpoint.address, strconv.Itoa(proxyworker.DNSPort)), raw, false)

		stop()

		var result dnsmessage.Message
		if err == nil && result.Unpack(reply) == nil && result.Response && result.ID == query.ID &&
			len(result.Questions) == 1 && result.Questions[0] == query.Questions[0] {
			return true
		}
	}

	return false
}
