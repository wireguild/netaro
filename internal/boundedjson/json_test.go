package boundedjson_test

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/wireguild/netaro/internal/boundedjson"
)

func TestDecodeBoundedChecksSizeAndWholeDocument(t *testing.T) {
	type request struct{ Mark int }
	const valid = " {\n\"mark\":8193\n} "
	for _, tt := range []struct {
		name  string
		input string
		limit int64
		ok    bool
	}{
		{"empty", "", 64, false},
		{"zero_limit", valid, 0, false},
		{"maximum", valid, math.MaxInt64, true},
		{"exact", valid, int64(len(valid)), true},
		{"oversized_whitespace", valid + " ", int64(len(valid)), false},
		{"second_document", valid + "{}", 64, false},
		{"truncated", `{"mark":`, 64, false},
		{"null", "null", 64, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := boundedjson.Decode[request](strings.NewReader(tt.input), tt.limit)
			if tt.ok && (err != nil || got.Mark != 8193) {
				t.Errorf("decoded mark = %d, error = %v, want 8193 and nil", got.Mark, err)
			}
			if !tt.ok && (err == nil || got != (request{})) {
				t.Errorf("decoded invalid request to %+v, error = %v, want zero value and an error", got, err)
			}
		})
	}
}

func TestDecodeBoundedReader(t *testing.T) {
	const input = `{"n":9007199254740993}`
	t.Run("short_reads", func(t *testing.T) {
		got, err := boundedjson.Decode[map[string]any](iotest.OneByteReader(strings.NewReader(input)), int64(len(input)))
		if err != nil || got["n"] != json.Number("9007199254740993") {
			t.Fatalf("DecodeBounded = %#v, %v, want exact json.Number and nil", got, err)
		}
	})
	for _, tc := range []struct {
		name    string
		readErr error
	}{
		{"failure_after_object", errors.New("read interrupted")},
		{"unexpected_eof_after_object", io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := io.MultiReader(strings.NewReader(input), iotest.ErrReader(tc.readErr))
			got, err := boundedjson.Decode[map[string]any](r, 128)
			if got != nil || !errors.Is(err, tc.readErr) {
				t.Fatalf("DecodeBounded = %#v, %v, want nil and %v", got, err, tc.readErr)
			}
		})
	}
}
