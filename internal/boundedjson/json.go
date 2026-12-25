// Package boundedjson reads size-limited JSON documents from external providers.
package boundedjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// NewDecoder preserves transport errors returned alongside the final bytes.
// encoding/json can finish a value before checking the error from that read.
// Replay it when the caller checks for trailing data.
func NewDecoder(r io.Reader) *json.Decoder {
	return json.NewDecoder(&documentReader{source: r})
}

type documentReader struct {
	source io.Reader
	err    error
}

func (r *documentReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	n, err := r.source.Read(p)
	r.err = err

	return n, err
}

// Decode reads exactly one non-null JSON value, including any surrounding
// whitespace in the byte limit.
func Decode[T any](reader io.Reader, limit int64) (T, error) {
	var zero T

	input := &io.LimitedReader{R: reader, N: limit}
	// Read one extra byte to distinguish an exact fit from trailing whitespace.
	if limit < math.MaxInt64 {
		input.N++
	}

	decoder := NewDecoder(input)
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
