package prototype

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

type index struct {
	data    string
	offsets []uint32
}

func (d index) contains(s string) bool {
	n := len(d.offsets) - 1
	i := sort.Search(n, func(i int) bool { return d.data[d.offsets[i]:d.offsets[i+1]] >= s })
	return i < n && d.data[d.offsets[i]:d.offsets[i+1]] == s
}

func (d index) matches(s string) bool {
	for {
		if d.contains(s) {
			return true
		}
		_, rest, ok := strings.Cut(s, ".")
		if !ok {
			return false
		}
		s = rest
	}
}

func files(t testing.TB) []string {
	t.Helper()
	dir := os.Getenv("NETARO_CATALOG_FILES")
	if dir == "" {
		t.Skip("requires normalized catalog entries")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.entries"))
	if err != nil || len(paths) == 0 {
		t.Fatal("missing fixtures", err)
	}
	return paths
}

func TestCatalogSize(t *testing.T) {
	paths := files(t)
	seen := map[string]int{}
	counts := map[string]int{}
	total, shared, payload := 0, 0, 0
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for s := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			kind, name, ok := strings.Cut(s, ":")
			size := len(name) + 4
			if prefix, e := netip.ParsePrefix(s); e == nil {
				kind = "ipv6"
				if prefix.Addr().Is4() {
					kind = "ipv4"
				}
				size = prefix.Addr().BitLen()/8 + 1
			} else if !ok {
				kind = "exact"
				size = len(s) + 4
				s = "exact:" + s
			}
			total++
			seen[s]++
			if seen[s] == 1 {
				counts[kind]++
				payload += size
			}
			if seen[s] == 2 {
				shared++
			}
		}
	}
	t.Logf("files=%d rows=%d unique=%d shared=%d payload=%d types=%v", len(paths), total, len(seen), shared, payload, counts)
}

func BenchmarkLookup(b *testing.B) {
	var values []string
	for _, path := range files(b) {
		raw, err := os.ReadFile(path)
		if err != nil {
			b.Fatal(err)
		}
		for s := range strings.SplitSeq(string(raw), "\n") {
			if name, ok := strings.CutPrefix(s, "domain:"); ok {
				// List entries preserve selector spelling, but DNS lookups use lowercase.
				values = append(values, strings.ToLower(name))
			}
		}
	}
	if len(values) == 0 {
		b.Skip("no domain selectors")
	}
	sort.Strings(values)
	var d index
	var data strings.Builder
	for i, v := range values {
		if i == 0 || v != values[i-1] {
			d.offsets = append(d.offsets, uint32(data.Len()))
			data.WriteString(v)
		}
	}
	d.offsets = append(d.offsets, uint32(data.Len()))
	d.data = data.String()
	b.Log(len(d.offsets)-1, len(d.data)+4*len(d.offsets))
	for _, v := range values {
		if !d.contains(v) || !d.matches("www."+v) {
			b.Fatal(v)
		}
	}
	p := domain.PolicyConfig{Domains: map[string][]string{}}
	for _, v := range values {
		p.Domains["domain:"+v] = nil
	}
	rules := p.NameRules()
	// A catalog can contain example.invalid or even the entire invalid suffix.
	// Pick a suffix absent from the input, independently of both matchers.
	miss := "cdn.news.example.invalid"
	for i := 0; ; i++ {
		collision := false
		for part := miss; part != ""; _, part, _ = strings.Cut(part, ".") {
			if _, collision = p.Domains["domain:"+part]; collision {
				break
			}
		}
		if !collision {
			break
		}
		miss = "cdn.news.example.invalid" + strconv.Itoa(i)
	}
	for _, impl := range []struct {
		name  string
		match func(string) bool
	}{{"sorted", d.matches}, {"current", rules.Matches}} {
		b.Run(impl.name+"/varied", func(b *testing.B) {
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				i = (i + 7919) % len(values)
				if !impl.match(values[i]) {
					b.Fatal(values[i])
				}
			}
		})
		for _, tc := range []struct {
			name, query string
			hit         bool
		}{{"miss", miss, false}, {"parent", "www." + values[0], true}} {
			b.Run(impl.name+"/"+tc.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if impl.match(tc.query) != tc.hit {
						b.Fatal(tc.query)
					}
				}
			})
		}
	}
}
