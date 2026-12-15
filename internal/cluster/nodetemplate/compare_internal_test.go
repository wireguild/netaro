package nodetemplate

import (
	"fmt"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestEmptyTemplatePreview(t *testing.T) {
	preview := Compare(nil, nil)
	if missing, ok := preview["missingExits"].([]string); !ok || missing == nil || len(missing) != 0 {
		t.Fatalf("expected an empty array, got %#v", preview["missingExits"])
	}
	if preview["policyChanged"] != false || preview["listsRemoved"] != 0 {
		t.Fatalf("identical templates reported changes: %v", preview)
	}
}

func BenchmarkMissingTemplateExits(b *testing.B) {
	for _, size := range []struct{ rules, exits int }{{16, 16}, {200, 200}, {4096, 200}, {4096, 8}} {
		b.Run(fmt.Sprintf("%d-rules-%d-exits", size.rules, size.exits), func(b *testing.B) {
			rules := make([]any, size.rules)
			for i := range rules {
				rules[i] = data.Object{"outbound": fmt.Sprintf("exit-%04d", i%size.exits)}
			}
			routing := data.Object{"rules": rules}
			target := data.Object{"upstreams": []any{data.Object{"id": "local"}}, "settings": data.Object{"out_hosts": []any{"192.0.2.1"}}}
			b.ReportAllocs()
			for b.Loop() {
				if got := missingTemplateExits(routing, target); len(got) != size.exits {
					b.Fatalf("got %d missing exits, want %d", len(got), size.exits)
				}
			}
		})
	}
}
