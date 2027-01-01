package routelist

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func TestIndexedCategory(t *testing.T) {
	const first = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	const other = "\x0a\x15\x0a\x02DE\x12\x0f\x08\x03\x12\x0bexample.net"
	const late = "\x0a\x15\x12\x0f\x08\x03\x12\x0bexample.com\x0a\x02us"
	f, err := os.CreateTemp(t.TempDir(), "feed")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, err := f.WriteString(first + other + late)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenGeo(f, int64(n-1)); err == nil {
		t.Fatal("indexed truncated group")
	}
	index, err := OpenGeo(f, int64(n))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeReader(index.Category("Us"), "geosite", "US")
	if err != nil || got != "example.org\nexample.com\n" {
		t.Fatalf("entries %q, err %v", got, err)
	}
	calls := 0
	err = DecodeInto(index.Category("US"), "geosite", "us", func(string) error { calls++; return io.ErrClosedPipe })
	if !errors.Is(err, io.ErrClosedPipe) || calls != 1 {
		t.Fatalf("emit calls %d, err %v", calls, err)
	}
}

func TestSpecialGeoRanges(t *testing.T) {
	for _, tc := range []struct {
		prefix, first, last string
		count               int
	}{
		{"224.0.0.0/3", "224.0.0.0/8", "255.0.0.0/8", 32},
		{"fc00::/7", "fc00::/8", "fd00::/8", 2},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		var got []string
		err := addGeoPrefix(p.Addr(), p.Bits(), func(v string) error { got = append(got, v); return nil })
		if err != nil || len(got) != tc.count || got[0] != tc.first || got[len(got)-1] != tc.last {
			t.Errorf("%s: %v, %v", tc.prefix, got, err)
		}
	}
}

func TestGeoIndexMatchesStream(t *testing.T) {
	// Both spellings compare equal under the streaming decoder's case fold.
	const data = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org" +
		"\x0a\x16\x0a\x03Uſ\x12\x0f\x08\x03\x12\x0bexample.net"
	f, err := os.CreateTemp(t.TempDir(), "feed")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	index, err := OpenGeo(f, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Decode(data, "geosite", "US")
	if err != nil || want != "example.org\nexample.net\n" {
		t.Fatalf("stream %q, %v", want, err)
	}
	got, err := DecodeReader(index.Category("US"), "geosite", "US")
	if err != nil || got != want {
		t.Fatalf("index %q, %v", got, err)
	}
}

func TestGeoInterruptedAfterGroup(t *testing.T) {
	const group = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	input := io.MultiReader(strings.NewReader(group), iotest.ErrReader(errors.Join(io.EOF, io.ErrUnexpectedEOF)))
	if got, err := DecodeReader(input, "geosite", "US"); err == nil || got != "" {
		t.Fatalf("interrupted feed yielded %q, err=%v", got, err)
	}
}

func TestGeoIndexRejectsShortFileAtFieldBoundary(t *testing.T) {
	const group = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	f, err := os.CreateTemp(t.TempDir(), "feed")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The second group's category is complete, but its record is missing.
	if _, err := f.WriteString(group + group[:6]); err != nil {
		t.Fatal(err)
	}
	if index, err := OpenGeo(f, int64(2*len(group))); err == nil || index != nil {
		t.Fatalf("indexed short file: %v, %v", index, err)
	}
}
