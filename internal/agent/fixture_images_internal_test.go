package agent

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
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

// Docker reports a missing optional tool as exit 127 instead of ErrNotFound.
func dockerFixtureTool(container, input, tool string, args ...string) (string, error) {
	out, err := runTool(input, "docker", append([]string{"exec", "-i", container, tool}, args...)...)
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
