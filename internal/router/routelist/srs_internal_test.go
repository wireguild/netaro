package routelist

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"strings"
	"testing"
)

func TestStreamSRSBoundaries(t *testing.T) {
	t.Setenv("NETARO_FEED_MAX_MIB", "1")
	encode := func(n int) string {
		t.Helper()
		var b bytes.Buffer
		b.WriteString("SRS\x01")
		w := zlib.NewWriter(&b)
		if _, err := w.Write([]byte{1, 0, 3, 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(binary.AppendUvarint(nil, uint64(n))); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(strings.Repeat("x", n))); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte{255, 0}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	const n = (1 << 20) - 9
	raw := encode(n)
	got, err := subscriptionEntries("srs https://test.example/feed", func(string) (string, error) { return raw, nil })
	if err != nil || len(got) != 1 || got[0] != "keyword:"+strings.Repeat("x", n) {
		t.Fatalf("boundary: %d entries, %v", len(got), err)
	}
	for _, tc := range []struct{ name, input string }{
		{"truncated_checksum", raw[:len(raw)-1]},
		{"one_byte_over_limit", encode(n + 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := subscriptionEntries("srs https://test.example/feed", func(string) (string, error) { return tc.input, nil })
			if err == nil || len(got) != 0 {
				t.Fatalf("subscriptionEntries returned %d entries, %v, want no entries and an error", len(got), err)
			}
		})
	}
}
