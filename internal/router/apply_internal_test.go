package router

import (
	"context"
	"errors"
	"testing"
)

func TestNFTReadbackStopsWhenTargetNamespaceChanges(t *testing.T) {
	checks := 0
	run := func(_ context.Context, _ string, _ ...string) (string, error) {
		checks++
		return "", errors.New("namespace is unavailable")
	}
	err := installNFTRevision(t.Context(), run, func() bool { return checks >= 2 }, "")
	if !errors.Is(err, errNFTTargetChanged) || checks != 2 {
		t.Fatalf("changed namespace returned %v after %d commands", err, checks)
	}
}
