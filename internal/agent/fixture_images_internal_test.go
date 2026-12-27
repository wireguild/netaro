package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

const isolatedTestEnv = "NETARO_ISOLATED"

// Integration images built from tests/*.Dockerfile are distinct from the
// release archives. Pin the exact local fixture for this test process only.
func pinFixture(t *testing.T, engine, tag string) {
	t.Helper()
	if os.Getenv("NETARO_TEST_LOCAL_BUILDS") != "yes" {
		return
	}
	id, err := runTool("", "docker", "image", "inspect", tag, "--format", "{{.Id}}")
	if err != nil || !imageID.MatchString(id) || id != os.Getenv(engine) {
		t.Fatalf("fixture %s does not match %s", tag, engine)
	}
	pins := domain.ReleaseImages[runtime.GOARCH]
	original := pins[engine]
	fixture := original
	fixture.Index = id
	fixture.Config = id
	pins[engine] = fixture
	t.Cleanup(func() { pins[engine] = original })
}

func pinAWGFixture(t *testing.T) {
	t.Helper()
	if tag := os.Getenv("NETARO_TEST_AWG_TAG"); tag != "" {
		pinFixture(t, domain.AwgImage, tag)
	}
}

// Only allow reads. An argument such as an alias named "show" must not
// cause an ip link set command to be repeated.
func fixtureIPRead(args []string) bool {
	for len(args) > 0 {
		switch args[0] {
		case "-j", "-4", "-6", "-N", "-d":
			args = args[1:]
		case "addr", "link", "route", "rule":
			return len(args) > 1 && args[1] == "show"
		default:
			return false
		}
	}
	return false
}

func dockerFixtureTool(container, input, tool string, args ...string) (string, error) {
	if input == "" && tool == "ip" && fixtureIPRead(args) {
		return dockerRead(context.Background(), container, tool, args...)
	}

	cmd := []string{"exec"}
	if input != "" {
		cmd = append(cmd, "-i")
	}
	cmd = append(cmd, container, tool)
	cmd = append(cmd, args...)
	out, err := runTool(input, "docker", cmd...)
	// Docker reports a missing optional tool as exit 127 instead of ErrNotFound.
	var exit *exec.ExitError
	if (tool == "iptables" || tool == "ip6tables") && errors.As(err, &exit) && exit.ExitCode() == 127 {
		return "", exec.ErrNotFound
	}
	return out, err
}

// Report the probe status from inside the container. A failed docker exec
// must never count as a denied connection.
func dockerProbe(t *testing.T, container, denied string, args ...string) bool {
	t.Helper()
	cmd := []string{"exec", container, "bash", "-c", `"$@" >/dev/null; echo $?`, "_"}
	status, err := runTool("", "docker", append(cmd, args...)...)
	check(t, err)
	switch status {
	case "0":
		return true
	case denied:
		return false
	default:
		t.Fatalf("%s: unexpected %s status %q", container, args[0], status)
		return false
	}
}

func TestDockerFixtureLinkRead(t *testing.T) {
	for _, tc := range []struct {
		mode      string
		wantCalls string
		wantError bool
	}{
		{"empty-once", "xx", false},
		{"empty-always", "xx", true},
		{"truncated", "x", true},
		{"failed", "x", true},
		{"valid", "x", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			t.Setenv("MODE", tc.mode)
			t.Setenv("CALLS", dir+"/calls")
			check(t, os.WriteFile(dir+"/docker", []byte(`#!/bin/bash
[[ $1 == exec && $2 == gw && $7 == ip && $8 == -j && $9 == link && ${10} == show ]] || exit 2
if [[ -f $CALLS ]]; then again=yes; fi
printf x >> "$CALLS"
case "$MODE" in
  empty-once) [[ $again == yes ]] || exit 0 ;;
  empty-always) exit 0 ;;
  truncated) echo '1:[:'; exit 0 ;;
  failed) exit 1 ;;
esac
echo '2:[]:'
`), 0o700))
			w := hostRuntime{execute: func(input, tool string, args ...string) (string, error) {
				return dockerFixtureTool("gw", input, tool, args...)
			}}
			owned, err := w.owned(fixtureAwgID)
			calls, readErr := os.ReadFile(dir + "/calls")
			check(t, readErr)
			if owned || (err != nil) != tc.wantError || string(calls) != tc.wantCalls {
				t.Fatalf("owned=%t err=%v calls=%q", owned, err, calls)
			}
		})
	}
}

func TestFixtureIPRead(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		read bool
	}{
		{"-j link show", true}, {"-j -6 route show table all", true}, {"-4 -N -d rule show", true}, {"-j addr show dev x", true},
		{"link set x alias show", false}, {"-6 route add default dev show", false}, {"-4 rule del", false},
	} {
		if fixtureIPRead(strings.Fields(tc.cmd)) != tc.read {
			t.Error(tc.cmd)
		}
	}
}
