package agent

import (
	"fmt"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDestinationBreakdown(t *testing.T) {
	index := map[string]domain.Resource{"one": {Kind: domain.KindProfile}, "two": {Kind: domain.KindProfile}}
	raw := fmt.Sprintf(`
 set dstup4%[1]s { elements = { 198.18.2.2 timeout 2m expires 33s counter packets 1 bytes 200,
 198.18.2.3 counter packets 2 bytes 400 } }
 set dstdown4%[1]s { elements = { 198.18.2.2 counter packets 2 bytes 300 } }
 set dstdown6%[1]s { elements = { 2001:db8::1 counter packets 3 bytes 320 } }
 set dstup4%[2]s { elements = { 198.18.2.2 counter packets 1 bytes 220 } }
 set dstup4%[3]s { elements = { 198.18.2.2 counter packets 2 bytes 9999 } }
 `, iface("one"), iface("two"), iface("gone"))
	rows := parseDestinations(raw, index)
	if len(rows) != 4 || rows[0].Up != 200 || rows[0].Down != 300 || rows[1].Address != "198.18.2.3" || rows[2].Address != "2001:db8::1" || rows[3].Profile != "two" || rows[3].Down != 0 {
		t.Fatal(rows)
	}
}
