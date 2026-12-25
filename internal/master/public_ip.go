package master

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/webcert"

	"golang.org/x/crypto/acme"
)

const publicIPPEM = "public-ip.pem"

func publicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}

	if ip.Is6() {
		return netip.MustParsePrefix("2000::/3").Contains(ip) && !netip.MustParsePrefix("2001:db8::/32").Contains(ip)
	}

	nonPublicIPv4 := [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	}
	for _, prefix := range nonPublicIPv4 {
		if prefix.Contains(ip) {
			return false
		}
	}

	return true
}

// PublicListenIP selects a locally configured public address on the HTTPS port.
func PublicListenIP(endpoint string) netip.Addr {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || port != "443" {
		return netip.Addr{}
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}

	if !ip.IsUnspecified() {
		if publicIP(ip) {
			return ip
		}

		return netip.Addr{}
	}

	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}
	}

	var ipv6 netip.Addr

	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil || !publicIP(prefix.Addr()) {
			continue
		}

		if prefix.Addr().Is4() {
			return prefix.Addr()
		}

		if ip.Is6() && !ipv6.IsValid() {
			ipv6 = prefix.Addr()
		}
	}

	return ipv6
}

type directACME struct {
	listen        string
	address       netip.Addr
	challengeName string
	cached        bool
	challenge     atomic.Pointer[tls.Config]
}

func reverseIP(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}

	var reverse strings.Builder

	b := ip.As16()
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&reverse, "%x.%x.", b[i]&15, b[i]>>4)
	}

	reverse.WriteString("ip6.arpa")

	return reverse.String()
}

func (n *Master) configureDirectHTTPS(addr string) {
	if n.panelBase == "" {
		return
	}

	if a := n.automation(context.Background()); a.Method == webcert.ALPN {
		if validPanelDomain(a.Host) && strings.HasSuffix(addr, ":443") {
			n.web.directACME.listen = addr
			n.web.directACME.challengeName = a.Host
		}

		return
	}

	ip := PublicListenIP(addr)
	if !ip.IsValid() {
		return
	}

	n.web.directACME.address = ip
	n.web.directACME.challengeName = reverseIP(ip)

	root, err := os.OpenRoot(n.Dir)
	if err != nil {
		log.Printf("open automatic HTTPS state: %v", err)
		return
	}
	defer root.Close()

	bundle, err := privatefile.Read(root, publicIPPEM, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return
	}

	if err != nil {
		log.Printf("read automatic HTTPS certificate: %v", err)
		return
	}

	defer clear(bundle)

	pair, err := parseIPTLS(bundle)
	if err != nil || pair.Leaf.VerifyHostname(ip.String()) != nil {
		return
	}

	n.web.publicIP.Store(pair)
	n.web.directACME.cached = true
}

func (n *Master) acmeChallengeConfig(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto &&
		strings.EqualFold(hello.ServerName, n.web.directACME.challengeName) {
		return n.web.directACME.challenge.Load(), nil
	}

	return nil, nil
}

func (n *Master) renewPublicIP(ctx context.Context) {
	if !n.web.directACME.address.IsValid() {
		return
	}

	var delay time.Duration
	if n.web.directACME.cached {
		delay = renewalDelay(n.web.publicIP.Load())
	}

	for {
		timer := time.NewTimer(delay)

		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		pair, err := n.issuePublicIP(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}

			log.Printf("automatic HTTPS for %s: %v", n.web.directACME.address, err)

			delay = time.Hour

			continue
		}

		log.Printf("automatic HTTPS certificate installed for %s", n.web.directACME.address)

		delay = renewalDelay(pair)
	}
}

func renewalDelay(pair *tls.Certificate) time.Duration {
	return max(0, time.Until(pair.Leaf.NotAfter.Add(-48*time.Hour)))
}

func (n *Master) issuePublicIP(ctx context.Context) (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	client := n.acmeClient()
	defer client.CloseIdleConnections()

	ip := n.web.directACME.address.String()
	config := webcert.Config{Client: client, Host: ip, State: n.Dir, Method: webcert.ALPN, ChallengeCert: n.setChallenge}

	chain, key, err := config.Issue(ctx)
	defer clear(key)

	if err != nil {
		return nil, err
	}

	bundle := slices.Concat(chain, key)
	defer clear(bundle)

	pair, err := parseIPTLS(bundle)
	if err != nil {
		return nil, err
	}

	if err = pair.Leaf.VerifyHostname(ip); err != nil {
		return nil, err
	}

	if err = storeIPTLS(n.Dir, bundle); err != nil {
		return nil, err
	}

	n.web.publicIP.Store(pair)

	return pair, nil
}

func (n *Master) setChallenge(cert *tls.Certificate) {
	if cert == nil {
		n.web.directACME.challenge.Store(nil)
		return
	}

	n.web.directACME.challenge.Store(&tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{acme.ALPNProto},
		MinVersion:   tls.VersionTLS12,
	})
}

func storeIPTLS(dir string, bundle []byte) error {
	f, err := os.CreateTemp(dir, ".public-ip-*.pem")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()

	_, err = f.Write(bundle)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}

	return os.Rename(f.Name(), filepath.Join(dir, publicIPPEM))
}
