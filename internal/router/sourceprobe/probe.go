// Package sourceprobe observes the public address of an outgoing path.
package sourceprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	resourcecleanup "github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

// Command names the source address probe command.
const Command = "source-probe"

const sourceProviderTimeout = 5 * time.Second

// Observation records the public address seen on each probe path, the reported country,
// completion time, and any error.
type Observation struct {
	Bound, Marked, Country string
	Err                    error
	CompletedAt            time.Time
}

type sourceProvider struct{ host, path string }

type sourceProbeRequest struct {
	Slot, Provider int
	IP             string
	Staged         bool
}

type sourceProbeResponse struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
}

// Run checks a fixed external IP service inside the AWG network namespace.
func Run(ctx context.Context, in io.Reader, out io.Writer) error {
	const maxRequestBytes = 4 << 10

	request, err := data.DecodeBounded[sourceProbeRequest](in, maxRequestBytes)
	if err != nil {
		return errors.New("invalid outgoing address probe")
	}

	ip, addrErr := netip.ParseAddr(request.IP)
	if addrErr != nil || !Usable(ip.String()) || request.Slot < 1 || request.Slot > routemark.MaxSources ||
		request.Provider < 0 || request.Provider >= len(sourceProviders()) {
		return errors.New("invalid outgoing address probe")
	}

	dialer, err := sourceProbeDialer(request.Slot, request.Staged)
	if err != nil {
		return err
	}

	result, err := probePublicIP(ctx, dialer, sourceProviders()[request.Provider], ip)
	if err != nil {
		return err
	}

	return json.NewEncoder(out).Encode(result)
}

// Check measures a bound source and the selected marked route on the AWG target.
func Check(ctx context.Context, target nscmd.NetNS, local string, slot int, staged bool) Observation {
	bin, err := os.Executable()
	if err != nil {
		return Observation{Err: err}
	}

	return observeSourceAddress(ctx, local, func(provider int, ip netip.Addr, bound sourceProbeResponse) Observation {
		request, _ := json.Marshal(sourceProbeRequest{Slot: slot, Provider: provider, IP: ip.String(), Staged: staged})

		raw, err := target.Run(ctx, string(request), bin, Command)
		if err != nil {
			return Observation{Err: errors.New("no internet over the selected outgoing route")}
		}

		var marked sourceProbeResponse
		if json.Unmarshal([]byte(raw), &marked) != nil || !Usable(marked.IP) {
			return Observation{Err: errors.New("invalid IP reported for the selected outgoing route")}
		}

		return Observation{Bound: bound.IP, Marked: marked.IP, Country: marked.Country}
	})
}

// Bound measures the system route using the specified local address, or the default address
// if ip is empty.
func Bound(ctx context.Context, ip string) Observation {
	return observeSourceAddress(ctx, ip, func(_ int, _ netip.Addr, result sourceProbeResponse) Observation {
		return Observation{Bound: result.IP, Marked: result.IP, Country: result.Country}
	})
}

// UsableIPv4 reports whether value is an eligible IPv4 source address.
func UsableIPv4(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}

	bytes := ip.As4()

	return bytes[0] != 0 && bytes[0] < 224
}

// Usable reports whether value is an eligible source address.
func Usable(value string) bool {
	ip := policy.SourceIP(value)
	if ip.Is6() {
		return ip.IsGlobalUnicast()
	}

	return UsableIPv4(value)
}

func sourceProviders() []sourceProvider {
	return []sourceProvider{
		{"1.1.1.1", "/cdn-cgi/trace"},
		{"ipinfo.io", "/json"},
		{"ifconfig.me", "/ip"},
		{"one.one.one.one", "/cdn-cgi/trace"},
	}
}

func observeSourceAddress(ctx context.Context, local string, check func(int, netip.Addr, sourceProbeResponse) Observation) Observation {
	dialer := &net.Dialer{Timeout: sourceProviderTimeout}
	if local != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
	}

	localIP, _ := netip.ParseAddr(local)
	version := policy.IPVersion(localIP)
	last := errors.New("external address lookup failed")

	for i, provider := range sourceProviders() {
		lookup, stop := context.WithTimeout(ctx, sourceProviderTimeout)
		ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip"+version, provider.host)

		stop()

		if err != nil || len(ips) == 0 {
			continue
		}

		for _, ip := range ips[:min(2, len(ips))] {
			ip = ip.Unmap()
			if policy.IPVersion(ip) != version {
				continue
			}

			bound, err := probePublicIP(ctx, dialer, provider, ip)
			if err != nil {
				last = err
				continue
			}

			result := check(i, ip, bound)
			if result.Err == nil {
				return result
			}

			last = result.Err
		}
	}

	return Observation{Err: last}
}

func probePublicIP(ctx context.Context, dialer *net.Dialer, provider sourceProvider, ip netip.Addr) (sourceProbeResponse, error) {
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp"+policy.IPVersion(ip), net.JoinHostPort(ip.String(), "443"))
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: sourceProviderTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+provider.host+provider.path, nil)
	if err != nil {
		return sourceProbeResponse{}, err
	}

	response, err := client.Do(req)
	if err != nil {
		return sourceProbeResponse{}, fmt.Errorf("external IP check via %s failed", provider.host)
	}
	defer func() { resourcecleanup.ReportClose(response.Body, response.Body.Close()) }()

	if response.StatusCode != http.StatusOK {
		return sourceProbeResponse{}, fmt.Errorf("%s returned HTTP %d", provider.host, response.StatusCode)
	}

	const maxProviderBytes = 4 << 10

	result, err := io.ReadAll(io.LimitReader(response.Body, maxProviderBytes))
	if err != nil {
		return sourceProbeResponse{}, err
	}

	reported, err := decodePublicIP(result)
	if err == nil && policy.IPVersion(policy.SourceIP(reported.IP)) != policy.IPVersion(ip) {
		return sourceProbeResponse{}, errors.New("service reported an address from the wrong IP family")
	}

	return reported, err
}

func decodePublicIP(raw []byte) (sourceProbeResponse, error) {
	result := sourceProbeResponse{IP: strings.TrimSpace(string(raw))}
	switch {
	case strings.HasPrefix(result.IP, "{"):
		if json.Unmarshal(raw, &result) != nil {
			return sourceProbeResponse{}, errors.New("invalid external IP response")
		}
	case strings.Contains(result.IP, "="):
		result.IP = ""

		for line := range strings.SplitSeq(string(raw), "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "ip":
				result.IP = strings.TrimSpace(value)
			case "loc":
				result.Country = strings.TrimSpace(value)
			}
		}
	}

	ip, err := netip.ParseAddr(result.IP)
	if err != nil || !Usable(ip.String()) {
		return sourceProbeResponse{}, errors.New("service did not report a usable IP address")
	}

	if result.Country == "XX" || len(result.Country) != 2 || result.Country[0] < 'A' || result.Country[0] > 'Z' ||
		result.Country[1] < 'A' || result.Country[1] > 'Z' {
		result.Country = ""
	}

	result.IP = ip.String()

	return result, nil
}
