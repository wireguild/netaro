//go:build live_dns

package agent

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

// Use the same resolver and TLS policy as the agent, without changing system DNS.
func TestPublicResolvers(t *testing.T) {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 33, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := q.Pack()
	check(t, err)
	for _, provider := range []struct {
		ip   string
		host string
	}{{"1.1.1.1", "cloudflare-dns.com"}, {"8.8.8.8", "dns.google"}} {
		for _, transport := range []string{"doh", "dot"} {
			t.Run(provider.host+"/"+transport, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				p := domain.PolicyConfig{DNS: provider.ip, DNSTLSName: provider.host, DNSHTTPS: transport == "doh", DNSTLS: transport == "dot"}
				reply, err := endpoint(p.DNS, p, &net.Dialer{}).exchange(ctx, data)
				check(t, err)
				var m dnsmessage.Message
				check(t, m.Unpack(reply))
				for _, a := range m.Answers {
					if a.Header.Name == q.Questions[0].Name && a.Header.Type == dnsmessage.TypeA && m.RCode == dnsmessage.RCodeSuccess {
						return
					}
				}
				t.Fatalf("no matching A answer, rcode %s", m.RCode)
			})
		}
	}
}
