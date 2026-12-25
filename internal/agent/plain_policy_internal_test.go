package agent

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPlainPolicyDNSPartialFailure(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	check(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			data, err := dnswire.ReadFrame(c)
			var msg dnsmessage.Message
			if err != nil || msg.Unpack(data) != nil || len(msg.Questions) != 1 {
				c.Close()
				return
			}
			q := msg.Questions[0]
			msg.Response = true
			msg.RecursionAvailable = true
			if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}}}
			} else if q.Name.String() == "policy.example." {
				msg.RCode = dnsmessage.RCodeServerFailure
			}
			reply, err := msg.Pack()
			if err == nil {
				_ = dnswire.WriteFrame(c, reply)
			}
			c.Close()
		}
	}()
	defer func() { ln.Close(); <-done }()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ips, err := resolvePlain(ctx, ln.Addr().String(), "ipv4.example", domain.PolicyConfig{DNSTCP: true})
	if err != nil || len(ips) != 1 || ips[0].String() != "1.1.1.1" {
		t.Fatalf("valid IPv4-only answer: %v %v", ips, err)
	}
	ips, err = resolvePlain(ctx, ln.Addr().String(), "policy.example", domain.PolicyConfig{DNSTCP: true})
	if err == nil {
		t.Fatalf("accepted partial policy addresses after AAAA failure: %v", ips)
	}
}
