package agent

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestPullActivation(t *testing.T) {
	for _, tag := range []string{"v1.1", "v1.0.0-rc.4"} {
		t.Run(tag, func(t *testing.T) { testPullActivation(t, tag) })
	}
}

func testPullActivation(t *testing.T, tag string) {
	t.Helper()
	header := http.Header{}
	updateHeaders(header, syncwire.UpdateStatus{})
	if syncwire.Features(header.Get(syncwire.FeaturesHeader)).Has(syncwire.AgentPull) {
		t.Fatal("pull without watchdog")
	}
	dir := t.TempDir()
	id, hash := domain.NewID(), strings.Repeat("a", 64)
	u := updater{stage: dir, status: syncwire.UpdateStatus{Arch: "amd64", ID: id, Digest: hash, Phase: "ready"}}
	updateHeaders(header, u.report())
	if !syncwire.Features(header.Get(syncwire.FeaturesHeader)).Has(syncwire.AgentPull) || header.Get(syncwire.UpdateHeader) == "" {
		t.Fatal("missing feature")
	}
	v := syncwire.Update{ID: domain.NewID(), Digest: hash, Tag: tag, Phase: "activate"}
	if err := u.apply(t.Context(), &v); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "request")); !os.IsNotExist(err) {
		t.Fatal("stale activation")
	}
	v.ID = id
	if err := u.apply(t.Context(), &v); !errors.Is(err, rollout.ErrRestart) {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "request"), filepath.Join(dir, "trial")); err != nil {
		t.Fatal(err)
	}
	restarted := updater{stage: dir, status: syncwire.UpdateStatus{Arch: "amd64"}}
	if got := restarted.report(); got.ID != id || got.Digest != hash || got.Phase != "trial" {
		t.Fatal(got)
	}
}
