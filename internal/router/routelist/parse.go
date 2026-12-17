package routelist

import (
	"iter"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/router/policy"

	"golang.org/x/net/idna"

	"github.com/wireguild/netaro/internal/ascii"
)

// networkLine yields masked prefixes without zones or IPv4-mapped IPv6.
// This lets the deduplication set use a pointer-free key and recover IPv4
// addresses from their mapped representation without ambiguity.
type prefixKey struct {
	addr [16]byte
	bits uint8
}

// ParseNetworks extracts IP prefixes from text.
func ParseNetworks(text string) []netip.Prefix {
	return parseNetworks(strings.SplitSeq(text, "\n"), text)
}

// ParseDomains extracts domain names from text.
func ParseDomains(text string) []string {
	seen := map[string]bool{}
	out := []string{}

	visitDomains(text, func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	})

	return compactDomains(out, seen)
}

// ValidListURL reports whether s has an accepted list URL format.
func ValidListURL(s string) bool {
	u, err := url.ParseRequestURI(s)
	return err == nil && u.Hostname() != "" && u.User == nil && (u.Scheme == schemeHTTP || u.Scheme == schemeHTTPS)
}

// DomainSources separates domain sources from inline entries.
func DomainSources(source string) ([]string, string) {
	urls, lines := []string{}, []string{}

	for line := range strings.SplitSeq(source, "\n") {
		if s := strings.TrimSpace(line); ValidListURL(s) {
			urls = append(urls, s)
		} else {
			lines = append(lines, line)
		}
	}

	return urls, strings.Join(lines, "\n")
}

// ParseASNs extracts autonomous system numbers from source.
func ParseASNs(source string) []string {
	out := []string{}
	seen := make(map[uint32]bool)

	for token := range strings.FieldsFuncSeq(source, func(r rune) bool { return strings.ContainsRune(",; \t\r\n", r) }) {
		number := token
		if len(token) >= 2 && (token[0] == 'A' || token[0] == 'a') && (token[1] == 'S' || token[1] == 's') {
			number = token[2:]
		}

		if len(number) == 0 || len(number) > 10 || !ascii.All(number, ascii.Digit) {
			continue
		}

		n, err := strconv.ParseUint(number, 10, 32)
		if err == nil && n > 0 && !seen[uint32(n)] {
			seen[uint32(n)] = true
			out = append(out, strconv.FormatUint(n, 10))
		}
	}

	return out
}

func networkKey(p netip.Prefix) prefixKey {
	bits := p.Bits()
	if bits < 0 || bits > 128 {
		panic("networkKey requires a valid IP prefix")
	}

	return prefixKey{addr: p.Addr().As16(), bits: uint8(bits)}
}

func (k prefixKey) prefix() netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16(k.addr).Unmap(), int(k.bits))
}

func parseNetworks(lines iter.Seq[string], text string) []netip.Prefix {
	// Imported CIDRs usually contain one slash each. Bound the estimate
	// because comments and duplicate entries can inflate it.
	hint := min(strings.Count(text, "/"), len(text)/10, 1<<16)
	seen := make(map[prefixKey]bool, hint)
	out := make([]netip.Prefix, 0, hint)

	for line := range lines {
		networkLine(line, func(prefix netip.Prefix) {
			if key := networkKey(prefix); !seen[key] {
				seen[key] = true

				out = append(out, prefix)
			}
		})
	}

	return out
}

func networkLine(line string, visit func(netip.Prefix)) {
	line, _, _ = strings.Cut(line, "#")

	line, _, _ = strings.Cut(line, ";")
	for token := range strings.FieldsFuncSeq(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' }) {
		prefix, err := netip.ParsePrefix(token)
		if err != nil {
			if addr, err := netip.ParseAddr(token); err == nil && addr.Zone() == "" && !addr.Is4In6() {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}

		prefix = prefix.Masked()
		if prefix.IsValid() && !prefix.Addr().Is4In6() {
			visit(prefix)
		}
	}
}

func visitDomains(text string, visit func(string)) {
	for line := range strings.SplitSeq(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.ContainsRune("#!;[", rune(s[0])) || strings.HasPrefix(s, "//") {
			continue
		}

		for _, marker := range [...]string{" #", "\t#", " //", "\t//"} {
			s, _, _ = strings.Cut(s, marker)
		}

		if simpleDomain(s) {
			visit(s)
			continue
		}

		for _, token := range domainTokens(s) {
			plain := strings.TrimPrefix(strings.Trim(strings.ToLower(token), "."), "*.")

			name, err := idna.Lookup.ToASCII(plain)
			if err != nil && !strings.Contains(plain, "_") {
				continue
			}

			if name == "" {
				name = plain
			}

			if len(name) > ascii.MaxDomainNameBytes {
				continue
			}

			last := ""
			valid := true

			for label := range strings.SplitSeq(name, ".") {
				if len(label) == 0 || len(label) > ascii.MaxDomainLabelBytes || label[0] == '-' || label[len(label)-1] == '-' ||
					!ascii.All(label, func(c byte) bool { return ascii.Lower(c) || ascii.Digit(c) || c == '_' || c == '-' }) {
					valid = false
					break
				}

				last = label
			}

			if valid && strings.Trim(last, "0123456789") != "" {
				visit(name)
			}
		}
	}
}

func compactDomains(names []string, seen map[string]bool) []string {
	return slices.DeleteFunc(names, func(name string) bool {
		for _, suffix, ok := strings.Cut(name, "."); ok; _, suffix, ok = strings.Cut(suffix, ".") {
			if seen[suffix] {
				return true
			}
		}

		return false
	})
}

// Lowercase letters, digits and dots need no IDNA mapping. Leave all
// other forms (including hyphens and ACE labels) to the full parser.
func simpleDomain(s string) bool {
	if len(s) > ascii.MaxDomainNameBytes {
		return false
	}

	labelLen := 0
	hasLetter := false

	for i := range len(s) {
		switch c := s[i]; {
		case c == '.':
			if labelLen == 0 || labelLen > ascii.MaxDomainLabelBytes {
				return false
			}

			labelLen, hasLetter = 0, false

			continue
		case ascii.Lower(c):
			hasLetter = true
		case !ascii.Digit(c):
			return false
		}

		labelLen++
	}

	return hasLetter && labelLen <= ascii.MaxDomainLabelBytes
}

func domainTokens(s string) []string {
	directive, value, _ := strings.Cut(s, "=/")
	switch directive {
	case "server", "nftset", "ipset", "address", "local":
		if end := strings.LastIndexByte(value, '/'); end >= 0 && !strings.Contains(value[:end], "#") {
			return strings.Split(value[:end], "/")
		}
	}

	if value, ok := strings.CutPrefix(s, "||"); ok {
		d, _, _ := strings.Cut(value, "^")

		d, _, _ = strings.Cut(d, "$")
		if !strings.ContainsAny(d, "/*") {
			return []string{d}
		}

		return nil
	}

	low := strings.ToLower(s)
	for _, prefix := range []string{domainPrefix, policy.PatternExact + ":", "domain-suffix,", "domain,", "host-suffix,", "host,", "+."} {
		if strings.HasPrefix(low, prefix) {
			d, _, _ := strings.Cut(s[len(prefix):], ",")
			d, _, _ = strings.Cut(d, ":@")
			d, _, _ = strings.Cut(strings.TrimSpace(d), " @")

			return []string{d}
		}
	}

	for _, prefix := range []string{
		policy.PatternRegexp + ":", policy.PatternKeyword + ":", "include:",
		"domain-keyword,", "domain-regex,", "dst-port,", "match,",
		"ip-cidr,", "ip-cidr6,", "ip-cidr:", "ip-cidr6:", "geoip,", "geoip:",
	} {
		if strings.HasPrefix(low, prefix) {
			return nil
		}
	}
	// Network-path references (//host) were handled above. A URI with a
	// host now requires a scheme, so skip URL parsing for plain names.
	if strings.Contains(s, ":") {
		if u, err := url.ParseRequestURI(s); err == nil && u.Hostname() != "" {
			return []string{u.Hostname()}
		}
	}

	separator := func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }

	if end := strings.IndexAny(s, ", \t"); end >= 0 {
		address, _, _ := strings.Cut(s[:end], "#")
		if _, err := netip.ParseAddr(address); err == nil {
			hosts, _, _ := strings.Cut(s[len(address):], "#")
			return strings.FieldsFunc(hosts, separator)
		}
	}

	return strings.FieldsFunc(s, separator)
}
