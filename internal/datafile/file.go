// Package datafile reads local text and JSON files and atomically saves JSON documents.
package datafile

import (
	"encoding/json"
	"io"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

// Read loads a JSON object from path.
func Read(path string) (data.Object, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer cleanup.Close(f)

	return data.Decode(f)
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
