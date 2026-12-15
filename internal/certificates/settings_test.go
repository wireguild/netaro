package certificates_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
)

func TestSettingsAbortKeepsActiveAndPersistedRevision(t *testing.T) {
	options := certificates.Options{DataDir: t.TempDir()}
	manager := certificates.New(options)
	if err := manager.UpdateSettings(t.Context(), func(settings data.Object) error {
		settings["domain"] = "original.test"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("reject edit")
	for _, want := range []error{rejected, context.Canceled} {
		ctx, cancel := context.WithCancel(t.Context())
		err := manager.UpdateSettings(ctx, func(settings data.Object) error {
			settings["domain"] = "replacement.test"
			if errors.Is(want, context.Canceled) {
				cancel()
				return nil
			}
			return rejected
		})
		cancel()
		if !errors.Is(err, want) {
			t.Fatalf("update error=%v want %v", err, want)
		}
		for _, reader := range []*certificates.Manager{manager, certificates.New(options)} {
			if got := reader.Settings()["domain"]; got != "original.test" {
				t.Errorf("domain after %v = %v", want, got)
			}
		}
	}
}
