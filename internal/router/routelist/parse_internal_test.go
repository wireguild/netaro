package routelist

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func BenchmarkParseNetworks(b *testing.B) {
	for _, size := range []int{32, 20_000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var source strings.Builder
			for i := range size {
				fmt.Fprintf(&source, "198.%d.%d.0/25, 2001:db8:%x::/48 # imported\n", i>>8, i&255, i)
			}
			text := source.String()
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				if got := len(ParseNetworks(text)); got != 2*size {
					b.Fatalf("parsed %d prefixes, want %d", got, 2*size)
				}
			}
		})
	}
}

func BenchmarkParseASNs(b *testing.B) {
	for _, size := range []int{8, 1000, 10000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			var source strings.Builder
			for i := 1; i <= size; i++ {
				fmt.Fprintf(&source, "AS%d, %d\n", i, i)
			}
			text := source.String()
			b.ReportAllocs()
			for b.Loop() {
				if got := len(ParseASNs(text)); got != size {
					b.Fatalf("got %d ASNs", got)
				}
			}
		})
	}
}
