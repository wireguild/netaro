package routelist_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/router/routelist"
)

func TestDomainListFormats(t *testing.T) {
	input := `# comment
||AdBlock.example^$third-party
@@||ignored.example^
0.0.0.0 hosts.example
server=/dnsmasq.example/other.example/1.1.1.1
DOMAIN-SUFFIX,clash.example,Proxy
domain:v2ray.example @ads
*.рф
sub.hosts.example
invalid.123456789012345678901234
`
	want := []string{"adblock.example", "hosts.example", "dnsmasq.example", "other.example", "clash.example", "v2ray.example", "xn--p1ai"}
	if got := routelist.ParseDomains(input); !slices.Equal(got, want) {
		t.Fatalf("parsed domains = %q, want %q", got, want)
	}
}

func TestDomainParserDistinguishesNamesFromRuleTypes(t *testing.T) {
	input := "GEOIP,RU,DIRECT\ngeoip:us\nIP-CIDR,192.0.2.0/24,DIRECT\ngeoip.example\nip-cidr.example"
	want := []string{"geoip.example", "ip-cidr.example"}
	if got := routelist.ParseDomains(input); !slices.Equal(got, want) {
		t.Errorf("parsed domains = %q, want %q", got, want)
	}
}

func TestParseNetworksNormalizesIPv4AndIPv6(t *testing.T) {
	input := "192.0.2.9/24, 192.0.2.0/24 # same prefix\n2001:db8::1/128\n198.51.100.1 ; IPv4 host\ninvalid\n"
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::1/128"), netip.MustParsePrefix("198.51.100.1/32")}
	if got := routelist.ParseNetworks(input); !slices.Equal(got, want) {
		t.Errorf("ParseNetworks = %v, want %v", got, want)
	}
}

func FuzzParseNetworks(f *testing.F) {
	f.Add("192.0.2.7/24\n192.0.2.9/24\n198.51.100.10")
	f.Add("2001:db8::/32 ; IPv6\ninvalid\n")
	f.Add("0.0.0.0/0, 255.255.255.255\n")
	f.Fuzz(func(t *testing.T, input string) {
		got := routelist.ParseNetworks(input)
		seen := map[netip.Prefix]bool{}
		var canon strings.Builder
		for _, prefix := range got {
			if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix != prefix.Masked() || seen[prefix] {
				t.Fatalf("parsed non-canonical or duplicate IP prefix %v", prefix)
			}
			seen[prefix] = true
			canon.WriteString(prefix.String())
			canon.WriteByte('\n')
		}
		if normalized := routelist.ParseNetworks(canon.String()); !slices.Equal(normalized, got) {
			t.Fatalf("reparsed normalized prefixes = %v, want %v", normalized, got)
		}
	})
}

func FuzzParseDomains(f *testing.F) {
	f.Add("bücher.example\n*.bücher.example\nchild.bücher.example")
	f.Add("0.0.0.0 hosts.example\n||adblock.example^\nserver=/one.example/two.example/1.1.1.1")
	f.Add("a..example -invalid.example \x00 \xff")
	f.Add("0.0.0.0 geoip.example\nip-cidr.example")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64<<10 {
			t.Skip("input exceeds the fuzz fixture's size limit")
		}
		names := routelist.ParseDomains(input)
		seen := make(map[string]bool, len(names))
		for _, name := range names {
			if seen[name] || name == "" || len(name) > 253 {
				t.Fatalf("invalid or duplicate canonical name %q", name)
			}
			seen[name] = true
		}
		for _, name := range names {
			for i, char := range name {
				if char == '.' && seen[name[i+1:]] {
					t.Fatalf("redundant domain %q alongside its suffix %q", name, name[i+1:])
				}
			}
		}
		if canonical := routelist.ParseDomains(strings.Join(names, "\n")); !slices.Equal(names, canonical) {
			t.Fatalf("domain normalization changed canonical output %q to %q", names, canonical)
		}
	})
}

func TestParsersContinueAfterOversizedComment(t *testing.T) {
	comment := "#" + strings.Repeat("x", 1<<20)
	domains := routelist.ParseDomains("first.example\n" + comment + "\nlast.example\n")
	if want := []string{"first.example", "last.example"}; !slices.Equal(domains, want) {
		t.Errorf("domains around oversized comment = %v, want %v", domains, want)
	}
	networks := routelist.ParseNetworks("192.0.2.1\n" + comment + "\n198.51.100.1\n")
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("198.51.100.1/32")}
	if !slices.Equal(networks, want) {
		t.Errorf("networks around oversized comment = %v, want %v", networks, want)
	}
}

func TestDomainParserIgnoresTabSeparatedComments(t *testing.T) {
	input := "0.0.0.0\tactual.example\t# comment.example\nother.example\t// fallback.example\n" +
		"::1 third.example alias#owner hidden.example\nserver=/dnsmasq.example/127.0.0.1#5353"
	want := []string{"actual.example", "other.example", "third.example", "alias", "dnsmasq.example"}
	if got := routelist.ParseDomains(input); !slices.Equal(got, want) {
		t.Fatalf("parsed domains = %q, want %q", got, want)
	}
}

func TestParseASNsPreservesFirstOccurrence(t *testing.T) {
	got := routelist.ParseASNs("as00042,AS2;42\tAS4294967295\n0 AS4294967296 AS-1 002 bad")
	if !slices.Equal(got, []string{"42", "2", "4294967295"}) {
		t.Fatalf("ASNs = %v", got)
	}
}

func TestSimpleDomainBoundaries(t *testing.T) {
	label := strings.Repeat("x", 63)
	longest := strings.Repeat(label+".", 3) + strings.Repeat("y", 61)
	input := strings.Join([]string{longest, longest + "z", label + "z.net", "a..b", "n.123", "a.1z # ok", "ab--cd.example", "EXAMPLE.org", "пример.рф", "*.wild.net"}, "\n")
	want := []string{longest, "a.1z", "example.org", "xn--e1afmkfd.xn--p1ai", "wild.net"}
	if got := routelist.ParseDomains(input); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDomainListSkipsNonLiteralClashRules(t *testing.T) {
	input := "DOMAIN-REGEX,^test[0-9]+[.]net$,DIRECT\ndomain-regex,plain.example,Proxy\n" +
		"DOMAIN-KEYWORD,other,Proxy\nDST-PORT,443,Proxy\nMATCH,DIRECT\n" +
		"DOMAIN-SUFFIX,keep.example,Proxy\ndomain-regex.example,match.example,dst-port.example"
	want := []string{"keep.example", "domain-regex.example", "match.example", "dst-port.example"}
	if got := routelist.ParseDomains(input); !slices.Equal(got, want) {
		t.Fatalf("rule metadata leaked into domains: got %q, want %q", got, want)
	}
}
