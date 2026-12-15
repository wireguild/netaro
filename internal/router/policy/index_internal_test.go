package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
)

func TestIndexedListsPreserveMembershipAfterReload(t *testing.T) {
	set := Lists{Networks: map[string][]netip.Prefix{}, Domains: map[string][]string{}}
	for i := range 64 {
		set.Networks["v4"] = append(set.Networks["v4"], netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32))
		set.Domains["names"] = append(set.Domains["names"], fmt.Sprintf("n%d.example", i))
	}
	for i := 64; i < minIndexedEntries; i++ {
		set.Networks["v4"] = append(set.Networks["v4"], netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32))
		set.Domains["names"] = append(set.Domains["names"], fmt.Sprintf("extra%d.example", i))
	}
	set.Networks["v4"] = append(set.Networks["v4"], netip.MustParsePrefix("198.51.100.129/25"), netip.MustParsePrefix("198.51.100.240/28"))
	set.Networks["mixed"] = append(append([]netip.Prefix{}, set.Networks["v4"]...), netip.MustParsePrefix("2001:db8::/32"))
	set.Networks["all"] = append(append([]netip.Prefix{}, set.Networks["v4"]...), netip.MustParsePrefix("0.0.0.0/0"))
	set.Domains["names"] = append(set.Domains["names"], "example.org", "example.org")
	set.PrepareIndex()
	encoded, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded Lists
	if err := json.Unmarshal(encoded, &reloaded); err != nil {
		t.Fatal(err)
	}
	indexed := reloaded
	indexed.PrepareIndex()
	if len(indexed.networkIndex) != 3 || len(indexed.domainIndex) != 1 {
		t.Fatal("expected IPv4 networks in all three lists and the domain list to be indexed")
	}
	for _, id := range []string{"v4", "mixed", "all", "unknown"} {
		addresses := make([]netip.Addr, 0, 260)
		addresses = append(addresses, netip.Addr{}, netip.MustParseAddr("::ffff:198.51.100.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("255.255.255.255"))
		for i := range 256 {
			addresses = append(addresses, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
		}
		for _, addr := range addresses {
			if got, want := indexed.ContainsIP(id, addr), reloaded.ContainsIP(id, addr); got != want {
				t.Errorf("ContainsIP(%q, %v) = %t, want %t", id, addr, got, want)
			}
		}
	}
	for _, tt := range []struct {
		host string
		want bool
	}{
		{"example.org", true}, {"a.b.example.org", true}, {"a.n0.example", true},
		{"xexample.org", false}, {"EXAMPLE.ORG", false}, {"example.org.", false},
		{"n64.example", false}, {"", false},
	} {
		for _, path := range []struct {
			name string
			set  Lists
		}{{"indexed", indexed}, {"linear", reloaded}} {
			if got := path.set.ContainsDomain("names", tt.host); got != tt.want {
				t.Errorf("%s ContainsDomain(%q) = %t, want %t", path.name, tt.host, got, tt.want)
			}
		}
	}
	for _, tt := range []struct {
		id, addr string
		want     bool
	}{
		{"v4", "198.51.100.63", true},
		{"v4", "198.51.100.64", false},
		{"v4", "198.51.100.127", false},
		{"v4", "198.51.100.128", true},
		{"v4", "198.51.100.255", true},
		{"v4", "198.51.101.0", false},
		{"all", "255.255.255.255", true},
		{"mixed", "2001:db8::1", true},
		{"v4", "::ffff:198.51.100.1", false},
		{"unknown", "198.51.100.1", false},
	} {
		for _, path := range []struct {
			name string
			set  Lists
		}{{"indexed", indexed}, {"linear", reloaded}} {
			if got := path.set.ContainsIP(tt.id, netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Errorf("%s ContainsIP(%q, %q) = %t, want %t", path.name, tt.id, tt.addr, got, tt.want)
			}
		}
	}
}

func TestIndexedIPv6MatchesLinearSearch(t *testing.T) {
	mixed := make([]netip.Prefix, 0, 9+minIndexedEntries)
	mixed = append(mixed,
		netip.MustParsePrefix("2001:db8:0:1::/64"),
		netip.MustParsePrefix("2001:db8:0:2::1/128"),
		netip.MustParsePrefix("2001:db8::1/48"),
		netip.MustParsePrefix("2001:db8::/64"),
		netip.MustParsePrefix("::ffff:198.51.100.0/120"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.PrefixFrom(netip.MustParseAddr("198.51.101.0"), 33),
		netip.PrefixFrom(netip.MustParseAddr("2001:db8:1::"), 129),
		netip.Prefix{},
	)
	for i := range minIndexedEntries {
		mixed = append(mixed, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb9, byte(i)}), 40))
	}
	linear := Lists{Networks: map[string][]netip.Prefix{
		"mixed": mixed,
		"all":   append(append([]netip.Prefix{}, mixed...), netip.MustParsePrefix("::/0")),
	}}
	indexed := linear
	indexed.PrepareIndex()
	for _, id := range []string{"mixed", "all", "missing"} {
		for _, address := range []string{
			"::", "2001:db8::", "2001:db8:0:2::1", "2001:db8:0:ffff:ffff:ffff:ffff:ffff",
			"2001:db8:1::", "2001:db8::4%eth0", "2001:db9:3000::5", "2001:db9:ff00::",
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:198.51.100.255", "::ffff:198.51.101.0",
			"198.51.100.255", "198.51.101.0",
		} {
			addr := netip.MustParseAddr(address)
			if got, want := indexed.ContainsIP(id, addr), linear.ContainsIP(id, addr); got != want {
				t.Errorf("indexed ContainsIP(%q, %s) = %t, want %t", id, address, got, want)
			}
		}
	}
}

func BenchmarkContainsIP(b *testing.B) {
	for _, size := range []int{32, 20_000} {
		for _, ipv6 := range []bool{false, true} {
			prefixes := benchmarkPrefixes(size, ipv6)
			set := Lists{Networks: map[string][]netip.Prefix{"routes": prefixes}}
			set.PrepareIndex()
			family, miss := "IPv4", netip.MustParseAddr("203.0.113.1")
			if ipv6 {
				family, miss = "IPv6", netip.MustParseAddr("2001:db9::1")
			}
			for _, scenario := range []struct {
				name string
				addr netip.Addr
				hit  bool
			}{
				{"hit", prefixes[len(prefixes)-1].Addr(), true},
				{"miss", miss, false},
			} {
				b.Run(fmt.Sprintf("%s/%d/%s", family, size, scenario.name), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						if got := set.ContainsIP("routes", scenario.addr); got != scenario.hit {
							b.Fatalf("ContainsIP(%v) = %t, want %t", scenario.addr, got, scenario.hit)
						}
					}
				})
			}
		}
	}
}

func BenchmarkPrepareIPIndex(b *testing.B) {
	const size = 20_000
	for _, sc := range []struct {
		name   string
		v4, v6 int
	}{
		{"IPv4", size, 0}, {"IPv6", 0, size}, {"mixed", size / 2, size / 2},
	} {
		prefixes := append(benchmarkPrefixes(sc.v4, false), benchmarkPrefixes(sc.v6, true)...)
		set := Lists{Networks: map[string][]netip.Prefix{"routes": prefixes}}
		b.Run(sc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				set.PrepareIndex()
			}
			// A linear lookup also returns correct answers but measures no index construction.
			idx := set.networkIndex["routes"]
			if (len(idx.v4) > 0) != (sc.v4 > 0) || (len(idx.v6) > 0) != (sc.v6 > 0) {
				b.Fatalf("prepared %d IPv4 ranges and %d IPv6 prefixes for %s", len(idx.v4), len(idx.v6), sc.name)
			}
			for _, p := range []netip.Prefix{prefixes[0], prefixes[len(prefixes)-1]} {
				if !set.ContainsIP("routes", p.Addr()) {
					b.Fatalf("prepared index lost %s", p)
				}
			}
		})
	}
}

func benchmarkPrefixes(count int, ipv6 bool) []netip.Prefix {
	prefixes := make([]netip.Prefix, count)
	for i := range prefixes {
		if ipv6 {
			addr := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, byte(i >> 8), byte(i)})
			prefixes[i] = netip.PrefixFrom(addr, 48)
		} else {
			addr := netip.AddrFrom4([4]byte{198, byte(i >> 8), byte(i), 0})
			prefixes[i] = netip.PrefixFrom(addr, 25)
		}
	}
	return prefixes
}
