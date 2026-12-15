// Package config reads the installer's KEY=VALUE configuration without
// changing the process environment.
package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
)

// Values maps configuration keys to their values.
type Values map[string]string

// Read loads configuration values from a file.
func Read(path string) (Values, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer cleanup.Close(file)

	values := make(Values)
	scanner := bufio.NewScanner(file)

	for line := 1; scanner.Scan(); line++ {
		text := trim(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		key, raw, found := strings.Cut(text, "=")

		key = strings.TrimRight(key, " 	")
		if !found || key == "" || ascii.Digit(key[0]) || !ascii.All(key, ascii.Word) {
			return nil, fmt.Errorf("%s:%d: expected a configuration assignment", path, line)
		}

		value, ok := parseValue(raw)
		if !ok {
			return nil, fmt.Errorf("%s:%d: invalid value for %s", path, line, key)
		}

		values[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	return values, nil
}

func parseValue(value string) (string, bool) {
	trimmed := trim(value)
	if trimmed != value && strings.HasPrefix(trimmed, "#") {
		return "", true
	}

	value = trimmed
	switch {
	case strings.HasPrefix(value, "'"):
		word, tail, ok := strings.Cut(value[1:], "'")
		return word, ok && commentOrEmpty(tail)
	case strings.HasPrefix(value, `"`):
		var word strings.Builder

		for i := 1; i < len(value); i++ {
			switch value[i] {
			case '"':
				return word.String(), commentOrEmpty(value[i+1:])
			case '\\':
				i++
				if i == len(value) || value[i] != '\\' && value[i] != '"' {
					return "", false
				}
			}

			word.WriteByte(value[i])
		}

		return "", false
	default:
		if i := strings.IndexAny(value, " \t"); i >= 0 {
			for j := i; j < len(value); j++ {
				if value[j] == '#' && (value[j-1] == ' ' || value[j-1] == '\t') {
					value = value[:j]
					break
				}
			}
		}

		return trim(value), true
	}
}

func commentOrEmpty(tail string) bool {
	tail = trim(tail)
	return tail == "" || strings.HasPrefix(tail, "#")
}

func trim(s string) string { return strings.Trim(s, " \t\r") }
