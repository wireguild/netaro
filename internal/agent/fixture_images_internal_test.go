package agent

import (
	"os"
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
