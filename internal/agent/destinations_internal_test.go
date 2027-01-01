package agent

import (
	"fmt"
	"strconv"
	"strings"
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
 set dstup6%[1]s { elements = { 2001:0db8:0:0:0:0:0:1 timeout 2m expires 30s counter packets 1 bytes 40 } }
 set dstdown6%[1]s { elements = { 2001:db8::1 counter packets 3 bytes 320 } }
 set dstup4%[2]s { elements = { 198.18.2.2 counter packets 1 bytes 220 } }
 set dstup4%[3]s { elements = { 198.18.2.2 counter packets 2 bytes 9999 } }
 `, iface(uuid.MustParse("018f0000-0000-7000-8000-49e9fcfb5617")), iface(uuid.MustParse("018f0000-0000-7000-8000-b85d38dc71a8")), iface(uuid.MustParse("018f0000-0000-7000-8000-ae0629bebb63")))
	rows := parseDestinations(raw, index)
	if len(rows) != 4 || rows[0].Up != 200 || rows[0].Down != 300 || rows[1].Address != "198.18.2.3" || rows[2].Address != "2001:db8::1" || rows[2].Up != 40 || rows[2].Down != 320 || rows[3].Profile.String() != "018f0000-0000-7000-8000-b85d38dc71a8" || rows[3].Down != 0 {
		t.Fatal(rows)
	}
}

func TestIPv6DestinationReply(t *testing.T) {
	index := groupedProfiles(1)
	p := index[groupPeerID(0)]
	var replies, limits strings.Builder
	replyRules(&replies, index, nil, &limits, nil)
	want := fmt.Sprintf("oifname %q ip6 daddr %s update @dstdown6%s { ip6 saddr counter }", iface(p.Instance), p.Address6, iface(p.ID))
	if !strings.Contains(replies.String(), want) {
		t.Fatalf("missing IPv6 reply counter %q in %s", want, replies.String())
	}
}

func BenchmarkParseDestinations(b *testing.B) {
	index := example().ByID()
	for _, n := range []int{1, 256} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			var dump strings.Builder
			fmt.Fprintf(&dump, "set dstup4%s { elements = { ", iface(fixtureClientID))
			for i := range n {
				if i > 0 {
					dump.WriteString(", ")
				}
				fmt.Fprintf(&dump, "198.18.2.%d timeout 2m expires 33s counter packets 1 bytes %d", i, i+1)
			}
			dump.WriteString(" } }")
			raw := dump.String()
			b.ReportAllocs()
			for b.Loop() {
				rows := parseDestinations(raw, index)
				if len(rows) != n || rows[0].Up != uint64(n) {
					b.Fatal("unexpected destination counters")
				}
			}
		})
	}
}

func TestDestinationSampleBound(t *testing.T) {
	index := groupedProfiles(6)
	var dump strings.Builder
	// A rejected header must not redirect attribution to its profile.
	fmt.Fprintf(&dump, "unset dstup4%s { elements = { 192.0.2.1 counter packets 1 bytes 99999 } }", iface(groupPeerID(0)))
	for profile := range 6 {
		fmt.Fprintf(&dump, "set dstup4%s { elements = { ", iface(groupPeerID(profile)))
		for i := range 256 {
			if i != 0 {
				dump.WriteString(", ")
			}
			fmt.Fprintf(&dump, "198.18.2.%d counter packets 1 bytes %d", i, profile*256+i+1)
		}
		dump.WriteString(" } }")
	}
	rows := parseDestinations(dump.String(), index)
	if len(rows) != 1024 || cap(rows) >= 1536 {
		t.Fatalf("sample len=%d cap=%d", len(rows), cap(rows))
	}
	for i, row := range rows {
		if row.Up != uint64(1536-i) || row.Profile != groupPeerID(5-i/256) {
			t.Fatalf("row %d: %+v", i, row)
		}
	}
}

func BenchmarkDestinationSample(b *testing.B) {
	index := groupedProfiles(16)
	var dump strings.Builder
	for profile := range 16 {
		for _, direction := range []string{"up", "down"} {
			fmt.Fprintf(&dump, "set dst%s4%s { elements = { ", direction, iface(groupPeerID(profile)))
			for i := range 256 {
				if i != 0 {
					dump.WriteString(", ")
				}
				fmt.Fprintf(&dump, "198.18.2.%d timeout 2m expires 33s counter packets 1 bytes %d", i, profile*256+i+1)
			}
			dump.WriteString(" } }")
		}
	}
	raw := dump.String()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		rows := parseDestinations(raw, index)
		if len(rows) != 1024 || rows[0].Up != 4096 || rows[1023].Down != 3073 {
			b.Fatal("incomplete destination sample")
		}
	}
}
