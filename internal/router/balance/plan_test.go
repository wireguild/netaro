package balance_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/wireguild/netaro/internal/router/balance"
)

func BenchmarkSelect(b *testing.B) {
	candidates := []balance.Candidate{{ID: "east", Upload: 100, Download: 100}, {ID: "west", Upload: 100, Download: 100}}
	for _, count := range []int{20, 500} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			clients := make([]string, count)
			for i := range clients {
				clients[i] = fmt.Sprintf("client-%05d", i)
			}
			var planner balance.Planner
			now := int64(1_700_000_000_000)
			assigned := planner.Select(candidates, clients, nil, now)
			samples := make([]balance.Sample, count)
			for i, client := range clients {
				samples[i] = balance.Sample{Client: client, Exit: assigned[client], Upload: 20_000, Download: 80_000}
			}
			b.ReportAllocs()
			for b.Loop() {
				now += 1000
				if got := len(planner.Select(candidates, clients, samples, now)); got != count {
					b.Fatalf("assigned %d clients, want %d", got, count)
				}
			}
		})
	}
}
