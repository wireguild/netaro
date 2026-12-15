package job_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	installjob "github.com/wireguild/netaro/internal/installer/job"
)

func TestLogLines(t *testing.T) {
	const window = 64 << 10
	const marker = "exit=0"
	for _, tc := range []struct {
		name, raw string
		want      []string
	}{
		{"progress_and_color", " \x1b[32mready\x1b[0m \r|\r/\r-\r\\\r\n  working\nexit=0\n", []string{"ready", "working", marker}},
		{"hidden_prompt", "start\n sudo: Pass\x1b[0mword: fixture\nend", []string{"start", "end"}},
		{"rune_limit", strings.Repeat("Я", 301), []string{strings.Repeat("Я", 300)}},
		{"whole_window", marker + strings.Repeat("\n", window-len(marker)), []string{marker}},
		{"after_carriage_return", "progress\r" + marker + strings.Repeat("\n", window-len(marker)), []string{marker}},
		{"partial_then_complete", "x" + marker + "\r" + strings.Repeat(" ", window-len(marker)-len("\rexit=1")) + "exit=1", []string{"exit=1"}},
		{"no_complete_line", strings.Repeat("x", window+1), []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "update.log")
			if err := os.WriteFile(path, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			if got := installjob.LogLines(path); !slices.Equal(got, tc.want) {
				t.Errorf("LogLines = %q, want %q", got, tc.want)
			}
		})
	}
}
