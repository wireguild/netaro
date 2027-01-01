package domain_test

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func BenchmarkRouteSection(b *testing.B) {
	for _, n := range []int{32, 100000} {
		names := make([]string, n)
		for i := range names {
			names[i] = "domain:site" + strconv.Itoa(i) + ".example.org"
		}
		build := func() string {
			var builder domain.IndexBuilder
			for _, name := range names {
				if !builder.Add(name) {
					b.Fatal(name)
				}
			}
			return builder.Encode()
		}
		body := build()
		b.Run("publish/"+strconv.Itoa(n), func(b *testing.B) {
			for b.Loop() {
				if _, err := domain.DecodeRouteIndex(build()); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("decode/"+strconv.Itoa(n), func(b *testing.B) {
			for b.Loop() {
				if _, err := domain.DecodeRouteIndex(body); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkRouteWriter(b *testing.B) {
	for _, n := range []int{1, 128, 4096} {
		ips := make([]string, n)
		ip := netip.MustParseAddr("2001:db8::1")
		for i := range ips {
			ips[i] = ip.String()
			ip = ip.Next()
		}
		key := "@" + domain.NewID().String()
		p := domain.PolicyConfig{
			DNS:      "1.1.1.1",
			Domains:  map[string][]string{"domain:example.org": ips},
			Rules:    []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDeny)}},
			RuleSets: map[string]domain.RuleSet{key: {Targets: []string{"domain:example.org", "8.8.8.0/24"}}},
		}
		p = p.WithStaticNetworks()
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			for b.Loop() {
				p.PrepareWriter()
			}
		})
	}
}

func BenchmarkRouteLookup(b *testing.B) {
	var builder domain.IndexBuilder
	ip := netip.MustParseAddr("11.0.0.0")
	for range 88585 {
		if !builder.Add(netip.PrefixFrom(ip, 32).String()) {
			b.Fatal(ip)
		}
		ip = ip.Next().Next()
	}
	body := builder.Encode()
	idx, err := domain.DecodeRouteIndex(body)
	if err != nil {
		b.Fatal(err)
	}
	key := "@" + domain.NewID().String()
	p := domain.PolicyConfig{Rules: []domain.Rule{{Destination: key, Exit: domain.Route("018f0000-0000-7000-8000-1f3055ba62bd")}}, RuleSets: map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: domain.RouteHash(body), Index: idx}}}}}
	exits := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), Kind: domain.ExitWG}}
	resolver := netip.MustParseAddr("9.9.9.9")
	b.Run("resolver", func(b *testing.B) {
		for b.Loop() {
			if got := p.TraceResolver(resolver, exits, nil)(uuid.Nil()); got.Reason != "default_deny" {
				b.Fatal(got)
			}
		}
	})
	b.Run("late-hit", func(b *testing.B) {
		last := ip.Prev().Prev()
		want := last.String() + "/32"
		for b.Loop() {
			if got := p.TraceResolver(last, exits, nil)(uuid.Nil()); got.Destination != want {
				b.Fatal(got)
			}
		}
	})
	b.Run("decode", func(b *testing.B) {
		for b.Loop() {
			if _, err := domain.DecodeRouteIndex(body); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ipv6filter", func(b *testing.B) {
		for b.Loop() {
			if p.DNSIPv6Filter(exits) == nil {
				b.Fatal("no filter")
			}
		}
	})
}

func BenchmarkRouteHash(b *testing.B) {
	for _, size := range []int{1024, 2 << 20, domain.MaxRouteSectionBytes} {
		body := strings.Repeat("x", size)
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.SetBytes(int64(size))
			for b.Loop() {
				domain.RouteHash(body)
			}
		})
	}
}

func BenchmarkNameExpressions(b *testing.B) {
	p := domain.PolicyConfig{Domains: map[string][]string{}}
	for i := range 150 {
		p.Domains[`regexp:(^|\.)cdn`+strconv.Itoa(i)+`[0-9]{2}\.(org|net)$`] = nil
	}
	rules := p.NameRules()
	for _, tc := range []struct {
		name string
		hit  bool
	}{
		{"a.cdn14925.org", true},
		{"a.cdn14925.invalid", false},
		{"a.other.org", false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if rules.Matches(tc.name) != tc.hit {
					b.Fatal(tc.name)
				}
			}
		})
	}
}

func BenchmarkSnapshotIndex(b *testing.B) {
	s := domain.Snapshot{Items: make([]domain.Resource, 2050)}
	for i := range s.Items {
		s.Items[i].ID = uuid.UUID{6: 0x70, 8: 0x80, 14: byte(i >> 8), 15: byte(i)}
	}
	b.Run("values", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(s.ByID()) != len(s.Items) {
				b.Fatal("incomplete index")
			}
		}
	})
	b.Run("positions", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if len(s.Positions()) != len(s.Items) {
				b.Fatal("incomplete index")
			}
		}
	})
}
