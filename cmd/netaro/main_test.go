package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/buildinfo"
)

func TestCLIExit(t *testing.T) {
	// Run main in a child because command errors terminate the process.
	if len(os.Args) >= 3 && os.Args[1] == "-test.run=^TestCLIExit$" && os.Args[2] == "--" {
		os.Args = append([]string{os.Args[0]}, os.Args[3:]...)
		main()
		os.Exit(0)
	}
	for _, tc := range []struct {
		name string
		arg  string
		exit int
	}{
		{"help", "-h", 0}, {"version", "--version", 0}, {"unknown", "not-a-command", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCLIExit$", "--", tc.arg)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit {
				t.Fatalf("expected exit %d, got %v, stderr %q", tc.exit, err, stderr.String())
			}
			if tc.exit != 0 {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage: netaro COMMAND") {
					t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
				}
				return
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr %q", stderr.String())
			}
			if tc.arg == "--version" {
				if stdout.String() != buildinfo.Version+"\n" || buildinfo.Version == "" {
					t.Errorf("version %q", stdout.String())
				}
			} else if !strings.HasPrefix(stdout.String(), "usage: netaro COMMAND") || !strings.Contains(stdout.String(), "settle-total DIR OWNER GATEWAY MONTH SEQ BYTES") {
				t.Errorf("help %q", stdout.String())
			}
		})
	}
}
