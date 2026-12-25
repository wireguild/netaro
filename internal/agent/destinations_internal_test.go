package agent

import (
	"fmt"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDestinationBreakdown(t *testing.T) {
	index := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-49e9fcfb5617"): {Kind: domain.KindProfile}, uuid.MustParse("018f0000-0000-7000-8000-b85d38dc71a8"): {Kind: domain.KindProfile}}
	raw := fmt.Sprintf(`
 set dstup4%[1]s { elements = { 198.18.2.2 timeout 2m expires 33s counter packets 1 bytes 200,
 198.18.2.3 counter packets 2 bytes 400 } }
 set dstdown4%[1]s { elements = { 198.18.2.2 counter packets 2 bytes 300 } }
 set dstdown6%[1]s { elements = { 2001:db8::1 counter packets 3 bytes 320 } }
 set dstup4%[2]s { elements = { 198.18.2.2 counter packets 1 bytes 220 } }
 set dstup4%[3]s { elements = { 198.18.2.2 counter packets 2 bytes 9999 } }
 `, iface(uuid.MustParse("018f0000-0000-7000-8000-49e9fcfb5617")), iface(uuid.MustParse("018f0000-0000-7000-8000-b85d38dc71a8")), iface(uuid.MustParse("018f0000-0000-7000-8000-ae0629bebb63")))
	rows := parseDestinations(raw, index)
	if len(rows) != 4 || rows[0].Up != 200 || rows[0].Down != 300 || rows[1].Address != "198.18.2.3" || rows[2].Address != "2001:db8::1" || rows[3].Profile.String() != "018f0000-0000-7000-8000-b85d38dc71a8" || rows[3].Down != 0 {
		t.Fatal(rows)
	}
}
