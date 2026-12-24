package domain_test

import (
	"strconv"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func BenchmarkCatalogDomains(b *testing.B) {
	for _, size := range []int{100000, 500000, 1000000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			p := domain.PolicyConfig{DNS: "1.1.1.1", Domains: make(map[string][]string, size)}
			for i := range size {
				p.Domains["domain:site"+strconv.Itoa(i)+".example"] = nil
			}
			if !p.ValidPolicy(nil) {
				b.Fatal("invalid policy")
			}
			m := p.NameRules()
			for i := range size {
				if !m.Matches("cdn.site" + strconv.Itoa(i) + ".example") {
					b.Fatal(i)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !m.Matches("cdn.site99999.example") || m.Matches("not-in-catalog.example") {
					b.Fatal("wrong match")
				}
			}
		})
	}
}
