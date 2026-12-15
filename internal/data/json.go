// Package data reads and writes JSON documents.
package data

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
)

// Object represents a JSON object.
type Object = map[string]any

// Map returns v as an Object or nil.
func Map(v any) Object { result, _ := v.(Object); return result }

// String returns v as a string or the empty string.
func String(v any) string { result, _ := v.(string); return result }

// Bool reports whether v is the boolean true.
func Bool(v any) bool { result, _ := v.(bool); return result }

// Array returns v as a JSON array or nil.
func Array(v any) []any { result, _ := v.([]any); return result }

// Number converts a numeric value or numeric string to a float64.
func Number(v any) float64 {
	switch n := v.(type) {
	case json.Number:
		f, _ := n.Float64()
		return f
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case string:
		f, _ := strconv.ParseFloat(n, 64)
		return f
	default:
		return 0
	}
}

// Integer reads an integer within the exact range of a JSON float64.
// A decimal fraction can round to a whole float, so check the original
// decimal point and exponent before accepting the converted value.
func Integer(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if !integralDecimal(n.String()) {
			return 0, false
		}
	case string:
		if !integralDecimal(n) {
			return 0, false
		}
	case float64, int, int64:
	default:
		return 0, false
	}

	const limit = 1<<53 - 1

	number := Number(v)
	if !(number >= -limit && number <= limit && number == math.Trunc(number)) {
		return 0, false
	}

	return int64(number), true
}

func integralDecimal(raw string) bool {
	if raw == "" {
		return false
	}

	if raw[0] == '-' || raw[0] == '+' {
		raw = raw[1:]
	}

	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(raw), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction

	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return false
	}

	shift := 0

	if hasExponent {
		var err error

		shift, err = strconv.Atoi(exponent)
		if err != nil {
			return false
		}
	}

	// The decimal point must fall after the last nonzero digit.
	significant := strings.TrimRight(digits, "0")

	return significant == "" || shift >= len(significant)-len(whole)
}

// Rows extracts the objects from a JSON array.
func Rows(v any) []Object {
	items := Array(v)

	rows := make([]Object, 0, len(items))
	for _, item := range items {
		if row := Map(item); row != nil {
			rows = append(rows, row)
		}
	}

	return rows
}

// Strings extracts strings from an array.
func Strings(v any) []string {
	items := Array(v)
	if items == nil {
		strings, _ := v.([]string)
		return strings
	}

	result := make([]string, 0, len(items))
	for _, item := range items {
		if s := String(item); s != "" {
			result = append(result, s)
		}
	}

	return result
}

// Find looks up an object by ID.
func Find(v any, id string) Object {
	for _, item := range Array(v) {
		if row := Map(item); row != nil && String(row["id"]) == id {
			return row
		}
	}

	return nil
}

// Or returns the first nonempty string.
func Or(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}

// Decode decodes a JSON object using json.Number for numeric values.
func Decode(reader io.Reader) (Object, error) {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()

	var root Object
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}

	if root == nil {
		return nil, errors.New("expected a JSON object")
	}

	switch err := decoder.Decode(new(any)); {
	case err == nil:
		return nil, errors.New("unexpected data after JSON object")
	case err != io.EOF:
		return nil, fmt.Errorf("read after JSON object: %w", err)
	}

	return root, nil
}

// DecodeBounded reads exactly one non-null JSON value, including any surrounding
// whitespace in the byte limit.
func DecodeBounded[T any](reader io.Reader, limit int64) (T, error) {
	var zero T

	input := &io.LimitedReader{R: reader, N: limit}
	// Read one extra byte to distinguish an exact fit from trailing whitespace.
	if limit < math.MaxInt64 {
		input.N++
	}

	decoder := json.NewDecoder(input)
	decoder.UseNumber()

	var result *T
	if err := decoder.Decode(&result); err != nil {
		return zero, err
	}

	_, tail := decoder.Token()
	switch {
	case input.N == 0 && limit < math.MaxInt64:
		return zero, errors.New("JSON exceeds size limit")
	case result == nil:
		return zero, errors.New("expected a non-null JSON value")
	case tail == nil:
		return zero, errors.New("unexpected data after JSON value")
	case tail != io.EOF:
		return zero, fmt.Errorf("read after JSON value: %w", tail)
	}

	return *result, nil
}

// Read loads a JSON object from path.
func Read(path string) (Object, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer cleanup.Close(f)

	return Decode(f)
}

// ReadTrimmed reads a file and trims surrounding whitespace.
func ReadTrimmed(path string) string {
	const maxTrimmedFileBytes = 1 << 20

	file, err := os.Open(path)
	if err != nil {
		return ""
	}

	b, _ := io.ReadAll(io.LimitReader(file, maxTrimmedFileBytes))
	cleanup.Close(file)

	return strings.TrimSpace(string(b))
}

// Write stores value as JSON at path.
func Write(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	return atomicfile.Write(path, append(b, '\n'), 0o600)
}
