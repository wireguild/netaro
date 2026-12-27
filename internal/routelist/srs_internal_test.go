package routelist

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestSRSSelectorSemantics(t *testing.T) {
	// One default rule with a keyword followed by a regular expression.
	const selectors = "\x01\x00\x03\x01\x03abc\x04\x01\x03^xy"
	// A seven-edge chain for the exact name 8.8.8.8, with only node 7 marked.
	const numeric = "\x01\x00\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x80" +
		"\x01\x00\x00\x00\x00\x00\x00\x6a\xaa\x078.8.8.8\xff\x00"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"selectors", selectors + "\xff\x00", "keyword:abc\nregexp:^xy\n"},
		{"numeric name", numeric, "exact:8.8.8.8\n"},
		{"single label", strings.Replace(numeric, "8.8.8.8", "retnirp", 1), "exact:printer\n"},
		{"inverted", selectors + "\xff\x01", ""},
		{"extra predicate", selectors + "\x05\xff\x00", ""},
		{"missing inversion flag", selectors + "\xff", ""},
		{"short string", "\x01\x00\x03\x01\x06abc", ""},
		{"trailing rule", selectors + "\xff\x00\x00", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			buf.WriteString("SRS\x01")
			w := zlib.NewWriter(&buf)
			if _, err := w.Write([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := Decode(buf.String(), "srs", "")
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("Decode = %q, %v; want %q, valid=%t", got, err, tc.want, tc.want != "")
			}
		})
	}
}

func TestSRSRangeFields(t *testing.T) {
	const header = "\x01\x00\x06\x01\x00\x00\x00\x00\x00\x00\x00\x01"
	var buf bytes.Buffer
	buf.WriteString("SRS\x01")
	w := zlib.NewWriter(&buf)
	if _, err := w.Write([]byte(header + "\x04\x01\x01\x01\x00\x04\x01\x01\x01\xff\xff\x00")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(buf.String(), "srs", ""); err != nil || got != "1.1.1.0/24\n" {
		t.Fatalf("range %q, %v", got, err)
	}
}

func TestSRSLargeInflatedBody(t *testing.T) {
	const count = 66000
	var buf bytes.Buffer
	buf.WriteString("SRS\x01")
	w := zlib.NewWriter(&buf)
	// A default rule with enough keyword selectors to exceed 16 MiB after decompression.
	if _, err := w.Write(binary.AppendUvarint([]byte{1, 0, 3}, count)); err != nil {
		t.Fatal(err)
	}
	item := append(binary.AppendUvarint(nil, 253), bytes.Repeat([]byte("x"), 253)...)
	for range count {
		if _, err := w.Write(item); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Write([]byte{255, 0}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := 0
	err := readSRS(&buf, func(string) error { got++; return nil })
	if err != nil || got != count {
		t.Fatalf("decoded %d of %d: %v", got, count, err)
	}
}

func TestSRSBitmapLengthOverflow(t *testing.T) {
	// This word count would wrap to zero if multiplied by eight first.
	raw := binary.AppendUvarint(nil, 1<<61)
	r := srsReader{in: bufio.NewReader(bytes.NewReader(raw))}
	if r.bitmap() != nil || !r.bad {
		t.Fatal("accepted overflowing bitmap length")
	}
}

func TestTrieSelectors(t *testing.T) {
	// Breadth-first chain: root -> 'b' -> 'a'. The last node is the only leaf.
	for _, tc := range []struct {
		edges byte
		want  string
	}{{0b11010, "exact:ab"}, {0b11110, ""}, {0, ""}} {
		raw := binary.BigEndian.AppendUint64([]byte{0, 1}, 4)
		raw = binary.BigEndian.AppendUint64(append(raw, 1), uint64(tc.edges))
		raw = append(raw, 2, 'b', 'a')
		r := srsReader{in: bufio.NewReader(bytes.NewReader(raw))}
		var got string
		err := r.trie(func(v string) error { got += v; return nil })
		if (err == nil) != (tc.want != "") || err == nil && got != tc.want {
			t.Errorf("edges %b: got %q, err=%v", tc.edges, got, err)
		}
	}
}

func rangeData(start, end string) []byte {
	data := binary.BigEndian.AppendUint64([]byte{1}, 1)
	for _, raw := range []string{start, end} {
		addr := netip.MustParseAddr(raw).AsSlice()
		data = append(data, byte(len(addr)))
		data = append(data, addr...)
	}
	return data
}

func TestSRSRangeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		start, end string
		want       []string
	}{
		{"192.0.2.1", "192.0.2.6", []string{"192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/31", "192.0.2.6/32"}},
		{"10.0.0.0", "11.255.255.255", []string{"10.0.0.0/8", "11.0.0.0/8"}},
		{"255.255.255.255", "255.255.255.255", []string{"255.255.255.255/32"}},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", []string{"2001:db8::/32"}},
		{"2001:db8::ffff:fffe", "2001:db8::1:0:2", []string{"2001:db8::ffff:fffe/127", "2001:db8::1:0:0/127", "2001:db8::1:0:2/128"}},
		{"ffff:ffff:ffff:ffff::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"ffff:ffff:ffff:ffff::/64"}},
	} {
		r := srsReader{in: bufio.NewReader(bytes.NewReader(rangeData(tc.start, tc.end)))}
		var got []string
		err := r.ranges(func(s string) error { got = append(got, s); return nil })
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s to %s: %v, %v; want %v", tc.start, tc.end, got, err, tc.want)
		}
	}
}

func BenchmarkSRSRanges(b *testing.B) {
	for _, tc := range []struct {
		name, start, end string
		count            int
	}{
		{"IPv4", "192.0.2.0", "192.0.2.255", 1},
		{"IPv6", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", 1},
		{"Partial", "192.0.2.1", "192.0.2.254", 14},
		{"Host", "2001:db8::1", "2001:db8::1", 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data := rangeData(tc.start, tc.end)
			src := bytes.NewReader(data)
			r := srsReader{in: bufio.NewReader(src)}
			b.ReportAllocs()
			for b.Loop() {
				src.Reset(data)
				r.in.Reset(src)
				n := 0
				err := r.ranges(func(string) error { n++; return nil })
				if err != nil || n != tc.count {
					b.Fatal(n, err)
				}
			}
		})
	}
}
