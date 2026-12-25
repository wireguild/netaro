package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

type updater struct {
	stage  string
	status syncwire.UpdateStatus
	done   chan error
}

func updateHeaders(header http.Header, u syncwire.UpdateStatus) {
	features := syncwire.AgentFeatures
	if u.Arch == "" {
		features = strings.Join(slices.DeleteFunc(syncwire.FeatureIDs(), func(id string) bool { return id == syncwire.AgentPull }), ",")
	} else {
		raw, _ := json.Marshal(u)
		header.Set(syncwire.UpdateHeader, string(raw))
	}

	header.Set(syncwire.FeaturesHeader, features)
}

func newUpdater() *updater {
	stage := os.Getenv("NETARO_STAGE")
	if os.Getenv("NETARO_PULL") != "1" || stage == "" || runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return nil
	}

	return &updater{stage: stage, status: syncwire.UpdateStatus{Arch: runtime.GOARCH}}
}

func (u *updater) report() syncwire.UpdateStatus {
	if u == nil {
		return syncwire.UpdateStatus{}
	}

	select {
	case err := <-u.done:
		u.done = nil
		u.status.Phase = syncwire.UpdateReady

		if err != nil {
			log.Print("agent release download failed")

			u.status.Phase = syncwire.UpdateFailed
		}
	default:
	}

	if u.status.ID == uuid.Nil() {
		for _, phase := range []string{syncwire.UpdateTrial, syncwire.UpdateHealthy, syncwire.UpdateRollback, syncwire.UpdateIncompatible} {
			raw, err := os.ReadFile(filepath.Join(u.stage, phase))

			fields := strings.Fields(string(raw))
			if err == nil && len(fields) == 3 && domain.ValidID(fields[0]) && rollout.Valid(fields[1]) {
				u.status.ID, u.status.Digest, u.status.Phase = domain.LookupID(fields[0]), fields[1], phase
				break
			}
		}
	}

	return u.status
}

func (u *updater) apply(ctx context.Context, v *syncwire.Update) error {
	if u == nil || v == nil || !domain.IsID(v.ID) || !rollout.Valid(v.Digest) || !buildinfo.StableRelease(v.Tag) {
		return nil
	}

	same := v.ID == u.status.ID && v.Digest == u.status.Digest
	switch v.Phase {
	case syncwire.UpdateDownload:
		if same || u.done != nil || u.status.Phase == syncwire.UpdateTrial {
			return nil
		}

		u.status.ID, u.status.Digest, u.status.Phase = v.ID, v.Digest, syncwire.UpdateDownloading
		if !rollout.CanUpgrade(buildinfo.Version, v.Tag) {
			u.status.Phase = syncwire.UpdateIncompatible
			return nil
		}

		u.done = make(chan error, 1)
		go func(done chan error) {
			child, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()

			path := filepath.Join(u.stage, "pull")
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				done <- err
				return
			}

			done <- rollout.Download(child, rollout.ReleaseClient(nil), v.Tag, runtime.GOARCH, v.Digest, path)
		}(u.done)
	case syncwire.UpdateActivate:
		if !same || u.status.Phase != syncwire.UpdateReady {
			return nil
		}

		tmp := filepath.Join(u.stage, "request.tmp")
		if err := os.WriteFile(tmp, []byte(v.ID.String()+" "+v.Digest+" "+v.Tag+"\n"), 0o600); err != nil {
			return err
		}

		if err := os.Rename(tmp, filepath.Join(u.stage, "request")); err != nil {
			return err
		}

		return rollout.ErrRestart
	case syncwire.UpdateCommit:
		if !same || u.status.Phase != syncwire.UpdateTrial || buildinfo.Version != v.Tag {
			return nil
		}

		if err := os.Rename(filepath.Join(u.stage, syncwire.UpdateTrial), filepath.Join(u.stage, syncwire.UpdateHealthy)); err != nil {
			return err
		}

		u.status.Phase = syncwire.UpdateHealthy
	}

	return nil
}
