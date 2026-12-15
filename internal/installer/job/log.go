// Package job owns the shared contract of host installer jobs.
package job

import (
	"bytes"
	"io"
	"os"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
)

// Deadlines for host installer jobs.
const (
	UpdateTimeout             = 45 * time.Minute
	KernelInstallationTimeout = time.Hour
)

// States used by both updater and kernel installer status.
const (
	Idle    = "idle"
	Running = "running"
	Failed  = "failed"
	Done    = "done"
)

// LogLines returns the displayable lines from the most recent part of an installer log.
func LogLines(path string) []string {
	const (
		logTailBytes = 64 << 10
		maxLineRunes = 300
	)

	lines := []string{}

	f, err := os.Open(path)
	if err != nil {
		return lines
	}
	defer cleanup.Close(f)

	st, err := f.Stat()
	if err != nil {
		return lines
	}

	start := max(0, st.Size()-logTailBytes)
	// Read one byte before the window to tell a line boundary from an
	// incomplete line that could otherwise look like an exit status.
	from := max(0, start-1)

	raw, err := io.ReadAll(io.NewSectionReader(f, from, st.Size()-from))
	if err != nil {
		return lines
	}

	if start > 0 && len(raw) != 0 {
		before := raw[0]

		raw = raw[1:]
		if before != '\n' && before != '\r' {
			newline := bytes.IndexAny(raw, "\r\n")
			if newline < 0 {
				return lines
			}

			raw = raw[newline+1:]
		}
	}

	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r", "\n"), "\n") {
		line = strings.TrimSpace(stripANSI(line))
		if line == "" || len(line) == 1 && strings.ContainsRune("|/\\-", rune(line[0])) || strings.Contains(line, "Password:") {
			continue
		}

		runes := []rune(line)
		lines = append(lines, string(runes[:min(maxLineRunes, len(runes))]))
	}

	return lines
}

func stripANSI(line string) string {
	const start = "\x1b["

	var clean strings.Builder

	for {
		before, tail, found := strings.Cut(line, start)
		if !found {
			if clean.Len() == 0 {
				return before
			}

			clean.WriteString(before)

			return clean.String()
		}

		clean.WriteString(before)

		end := 0
		for end < len(tail) && (ascii.Digit(tail[end]) || tail[end] == ';') {
			end++
		}

		if end < len(tail) && ascii.Letter(tail[end]) {
			line = tail[end+1:]
		} else {
			clean.WriteString(start)

			line = tail
		}
	}
}
