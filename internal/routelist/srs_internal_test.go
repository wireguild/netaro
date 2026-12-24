package routelist

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
)

func TestSRSSelectorSemantics(t *testing.T) {
	// One default rule with a keyword followed by a regular expression.
	const selectors = "\x01\x00\x03\x01\x03abc\x04\x01\x03^xy"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"selectors", selectors + "\xff\x00", "keyword:abc\nregexp:^xy\n"},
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
