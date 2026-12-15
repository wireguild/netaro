package awg

import (
	"strings"
	"testing"
)

func TestIngressGateScopesPublishedPorts(t *testing.T) {
	got := ingressRules([]udpPublication{
		{HostPort: "51820", HostIP: "0.0.0.0"},
		{HostPort: "51821", HostIP: "198.51.100.1"},
		{HostPort: "51822", HostIP: "2001:db8::1"},
		{HostPort: "51823", HostIP: "127.0.0.1"},
	})
	for _, want := range []string{
		"fib daddr type local udp dport 51820 drop",
		"fib daddr type local ip daddr 198.51.100.1 udp dport 51821 drop",
		"fib daddr type local ip6 daddr 2001:db8::1 udp dport 51822 drop",
		"fib daddr type local ip daddr 127.0.0.1 udp dport 51823 drop",
		"type filter hook output priority -110",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing ingress rule %q", want)
		}
	}
}
