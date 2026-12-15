package encoding

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"
)

func TestGzipWeights(t *testing.T) {
	tests := []struct {
		name           string
		headers        []string
		gzip, identity float64
	}{
		{"omitted", nil, -1, -1},
		{"legacy alias", []string{"X-Gzip, identity;q=0"}, 1, 0},
		{"legacy denial", []string{"x-gzip;q=0, *"}, 0, -1},
		{"empty", []string{""}, -1, -1},
		{"explicit identity", []string{"gzip;q=1.0", " identity;q=0.25"}, 1, 0.25},
		{"wildcard denies unmatched codings", []string{"*;q=0, GZIP;Q=0.5"}, 0.5, 0},
		{"explicit denial takes precedence", []string{"gzip;q=0, *"}, 0, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gzip, identity := GzipWeights(tt.headers)
			if gzip != tt.gzip || identity != tt.identity {
				t.Fatalf("gzip=%v, identity=%v; want %v and %v", gzip, identity, tt.gzip, tt.identity)
			}
		})
	}
}

func TestGzipOutputsAreIndependent(t *testing.T) {
	first := bytes.Repeat([]byte("first response\n"), 300)
	second := []byte("second response")
	packedFirst := Gzip(first)
	packedSecond := Gzip(second)
	for _, item := range []struct{ packed, want []byte }{{packedFirst, first}, {packedSecond, second}, {GzipStatic(first), first}, {GzipStatic(nil), nil}} {
		reader, err := gzip.NewReader(bytes.NewReader(item.packed))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(reader)
		closeErr := reader.Close()
		if err != nil || closeErr != nil || !bytes.Equal(body, item.want) {
			t.Fatalf("read independently compressed body (size %d): %v, close: %v", len(body), err, closeErr)
		}
	}
}
