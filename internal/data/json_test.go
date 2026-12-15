package data_test

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/wireguild/netaro/internal/data"
)

func TestFindSkipsNonObjectsAndReturnsFirstMatch(t *testing.T) {
	rows := []any{nil, "invalid", data.Object(nil), data.Object{"value": "empty"},
		data.Object{"id": "test", "value": "first"}, data.Object{"id": "test", "value": "second"}}
	if got := data.Find(rows, "test")["value"]; got != "first" {
		t.Errorf("matched value = %v, want first", got)
	}
	if got := data.Find(rows, "")["value"]; got != "empty" {
		t.Errorf("matched value for empty id = %v, want empty", got)
	}
	if got := data.Find(rows, "missing"); got != nil {
		t.Errorf("missing id returned %v", got)
	}
}

func TestDecodeRequiresOneJSONObject(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"null", "null"}, {"array", "[]"}, {"second_object", `{"value":1} {}`}, {"trailing_text", `{"value":1} trailing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := data.Decode(strings.NewReader(tc.input)); err == nil || got != nil {
				t.Errorf("Decode(%q) = %v, %v, want nil and an error", tc.input, got, err)
			}
		})
	}
	const precise = "9007199254740993"
	result, err := data.Decode(strings.NewReader(`{"value":` + precise + "} \n"))
	if err != nil {
		t.Fatalf("decode valid object: %v", err)
	}
	if got := result["value"]; got != json.Number(precise) {
		t.Errorf("number = %#v (%T), want json.Number(%s)", got, got, precise)
	}
}

func TestDecodeBoundedChecksSizeAndWholeDocument(t *testing.T) {
	type request struct{ Mark int }
	const valid = " {\n\"mark\":8193\n} "
	for _, tt := range []struct {
		name, input string
		limit       int64
		ok          bool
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
			got, err := data.DecodeBounded[request](strings.NewReader(tt.input), tt.limit)
			if tt.ok && (err != nil || got.Mark != 8193) {
				t.Errorf("decoded mark = %d, error = %v, want 8193 and nil", got.Mark, err)
			}
			if !tt.ok && (err == nil || got != (request{})) {
				t.Errorf("decoded invalid request to %+v, error = %v, want zero value and an error", got, err)
			}
		})
	}
}

func TestWriteReplacesStateAndKeepsItOnSerializationError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "current.json")
	for _, value := range []string{"old", "new"} {
		if err := data.Write(path, data.Object{"value": value}); err != nil {
			t.Fatal(err)
		}
		if got, err := data.Read(path); err != nil || got["value"] != value {
			t.Fatalf("after Write(%q) = %v, %v, want stored value and nil", value, got, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("file permissions = %o, want 600", mode)
		}
	}
	var unsupportedType *json.UnsupportedTypeError
	if err := data.Write(path, data.Object{"value": make(chan int)}); !errors.As(err, &unsupportedType) {
		t.Fatalf("write invalid JSON = %v, want UnsupportedTypeError", err)
	}
	state, err := data.Read(path)
	if err != nil || state["value"] != "new" {
		t.Errorf("committed file = %v, %v, want new value", state, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "current.json" {
		t.Errorf("state directory = %v, %v, want only current.json", files, err)
	}
}

func TestDecodeBoundedReader(t *testing.T) {
	const input = `{"n":9007199254740993}`
	t.Run("short_reads", func(t *testing.T) {
		got, err := data.DecodeBounded[data.Object](iotest.OneByteReader(strings.NewReader(input)), int64(len(input)))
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
			got, err := data.DecodeBounded[data.Object](r, 128)
			if got != nil || !errors.Is(err, tc.readErr) {
				t.Fatalf("DecodeBounded = %#v, %v, want nil and %v", got, err, tc.readErr)
			}
		})
	}
}

func TestInteger(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  int64
		ok    bool
	}{
		{json.Number("-1.20e1"), -12, true}, {json.Number("7.20E+2"), 720, true},
		{json.Number("90.00000000000000001"), 0, false}, {json.Number("1e-400"), 0, false},
		{json.Number("0e-400"), 0, true}, {"00120", 120, true}, {"0.005e+3", 5, true},
		{"", 0, false}, {"bad", 0, false}, {"1.2.3", 0, false}, {nil, 0, false},
		{int64(1<<53 - 1), 1<<53 - 1, true}, {int64(1 << 53), 0, false}, {1.25, 0, false}, {math.NaN(), 0, false},
	} {
		if got, ok := data.Integer(tc.value); ok != tc.ok || got != tc.want {
			t.Errorf("Integer(%v) = %d, %v, want %d, %v", tc.value, got, ok, tc.want, tc.ok)
		}
	}
}
