package buildinfo

import "testing"

func TestLinkerVersionTakesPrecedence(t *testing.T) {
	previous := buildVersionOverride
	t.Cleanup(func() { buildVersionOverride = previous })
	buildVersionOverride = "v1.2.3-rc.1"
	if got := buildVersion(); got != "v1.2.3-rc.1" {
		t.Errorf("buildVersion() = %q", got)
	}
}
