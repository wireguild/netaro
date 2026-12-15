package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/panel/update"
	"github.com/wireguild/netaro/internal/panel/webfront"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/web"
)

func (cfg Config) updateSource() update.Source {
	return update.Source{Repository: cfg.Repository, Branch: data.Or(cfg.Branch, update.DefaultBranch)}
}

func (p *Panel) watchUpdates(ctx context.Context) {
	if p.cfg.Discovery.Demo {
		return
	}

	timer := time.NewTimer(time.Minute)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-p.updateCheck:
		}

		p.checkUpdate(ctx)
		timer.Reset(6 * time.Hour)
	}
}

func (p *Panel) updateStatus() data.Object {
	return p.updateStatusFor(p.config().updateSource())
}

func (p *Panel) updateStatusFor(source update.Source) data.Object {
	return source.StatusStored(p.runtimeStorage(), Version)
}

func (p *Panel) checkUpdate(ctx context.Context) data.Object {
	p.updateMu.Lock()
	defer p.updateMu.Unlock()

	source := p.config().updateSource()

	previous := p.updateStatusFor(source)
	if !update.ValidRepository(source.Repository) {
		return previous
	}

	client := http.Client{Timeout: 12 * time.Second}

	if t := router.OutboundHTTPTransport(p.ownSource()); t != nil {
		defer t.CloseIdleConnections()

		client.Transport = t
	}

	result := source.Lookup(ctx, &client)
	if source != p.config().updateSource() {
		return p.updateStatus()
	}

	if latest := source.RecordStored(p.runtimeStorage(), Version, previous, result); latest != "" {
		p.addEvent(keyUpdate, keyInfo, "Netaro "+latest+" is available.")
	}

	return p.updateStatus()
}

func (p *Panel) updateJob() data.Object {
	job := update.JobStored(p.runtimeStorage(), Version)
	job["staged"] = true

	return job
}

func (p *Panel) recoveryInstallerActive() bool {
	return update.RecoveryInstallerActiveStored(p.runtimeStorage(), Version)
}

func (p *Panel) runUpdate(ctx context.Context, operationID string) (any, error) {
	return p.runReleaseUpdate(ctx, operationID, "")
}

// A staged update may only use the exact checked release. Never pass an
// address supplied by the browser to the host installer.
func (p *Panel) runReleaseUpdate(ctx context.Context, operationID, release string) (any, error) {
	p.updateRunMu.Lock()
	defer p.updateRunMu.Unlock()

	source := p.config().updateSource()
	version := p.updateStatusFor(source)
	archive := ""

	if release != "" {
		if p.cfg.Discovery.Demo {
			if release != keyDemo {
				return nil, problem(http.StatusConflict, "err.update_none")
			}

			version["latest"] = Version
		} else {
			checked := data.String(version["release_url"])
			if checked != release || data.String(version[keyError]) != "" {
				return nil, problem(http.StatusConflict, "err.update_none")
			}

			archive = strings.Replace(checked, "/releases/tag/", "/releases/download/", 1) + "/netaro.tar.gz"
		}
	}

	if !p.cfg.Discovery.Demo && !data.Bool(version["available"]) {
		return nil, problem(http.StatusBadRequest, "err.update_none")
	}

	previous := p.updateJob()
	if previous[keyState] == installjob.Running {
		return nil, problem(http.StatusConflict, "err.update_running")
	}

	log := filepath.Join(p.cfg.DataDir, update.LogFile)
	storage := p.runtimeStorage()

	job := data.Object{"started": data.Now(), "from": Version, "to": version["latest"]}
	if operationID != "" {
		job["operationId"] = operationID
	}

	begin := func(line string) error {
		if err := p.checkpointPreviousInstaller(ctx, web.UpdateResource, previous); err != nil {
			return err
		}

		if err := atomicfile.Write(log, []byte(line+"\n"), 0o600); err != nil {
			return err
		}

		if err := storage.WriteJSON(update.JobFile, job); err != nil {
			return errors.Join(err, os.Remove(log))
		}

		return nil
	}
	if p.cfg.Discovery.Demo {
		if err := begin("Update from the panel (demo)"); err != nil {
			return nil, err
		}

		if !startPanelTask(ctx, func(ctx context.Context) { demoUpdate(ctx, log) }) {
			return nil, errors.Join(context.Canceled, os.Remove(log), storage.Remove(update.JobFile))
		}

		return p.updateJob(), nil
	}

	dir, hostLog, err := p.installerPaths(ctx, update.LogFile)
	if err != nil || !webfront.ValidPath(dir, 200) || strings.Contains(dir, "..") || hostLog == "" {
		return nil, problem(http.StatusConflict, "err.update_dir")
	}

	if source != p.config().updateSource() {
		return nil, problem(http.StatusBadRequest, "err.update_none")
	}

	if err := begin("Update from the panel: " + Version + " -> " + data.String(version["latest"])); err != nil {
		return nil, err
	}

	cmd := `cd "$1" && AWGR_REPO="$3" AWGR_BRANCH="$4" AWGR_FROM="$5" bash ./install.sh --update >>"$2" 2>&1; code=$?; printf '\nexit=%s\n' "$code" >>"$2"; exit "$code"`

	args := []string{"systemd-run", "--unit", "netaro-update", "--collect", "--quiet"}
	if archive != "" {
		args = append(args, "--setenv=AWGR_SRC_URL="+archive)
	}

	args = append(args, "/bin/bash", "-c", cmd, "netaro-update", dir, hostLog, source.Repository, source.Branch, p.ownSource())

	_, err = p.hostCommand(ctx, args...)
	if err != nil {
		_ = os.Remove(log)
		_ = storage.Remove(update.JobFile)

		return nil, problem(http.StatusConflict, "err.update_no_systemd")
	}

	return p.updateJob(), nil
}

// installerPaths finds the installation and the host path for the manager's log.
func (p *Panel) installerPaths(ctx context.Context, logName string) (string, string, error) {
	var info struct {
		Config struct{ Labels map[string]string }
		Mounts []struct{ Source, Destination string }
	}
	if err := dockerapi.Do(ctx, p.cfg.Discovery.DockerSocket, http.MethodGet, "/containers/netaro/json", nil, &info); err != nil {
		return "", "", err
	}

	dataDir, err := filepath.Abs(p.cfg.DataDir)
	if err != nil {
		return "", "", err
	}

	dir := info.Config.Labels["com.docker.compose.project.working_dir"]
	fallback, hostLog := "", ""
	depth := 0

	for _, mount := range info.Mounts {
		destination := filepath.Clean(mount.Destination)
		if !filepath.IsAbs(destination) || !webfront.ValidWebPath(mount.Source) {
			continue
		}

		if destination == dataDir || destination == defaultDataDir && fallback == "" {
			fallback = filepath.Dir(filepath.Clean(mount.Source))
		}

		relative, err := filepath.Rel(destination, dataDir)
		if err == nil && filepath.IsLocal(relative) && len(destination) > depth {
			hostLog, depth = filepath.Join(mount.Source, relative, logName), len(destination)
		}
	}

	return data.Or(dir, fallback), hostLog, nil
}

func demoUpdate(ctx context.Context, path string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer cleanup.Close(f)

	for _, line := range []string{"Checking the system", "Checking Docker", "Downloading the panel", "Replacing the panel", "Starting", "Done"} {
		select {
		case <-ctx.Done():
			_, _ = fmt.Fprintln(f, "exit=1")
			return
		case <-time.After(1500 * time.Millisecond):
		}

		if _, err := fmt.Fprintln(f, line); err != nil {
			return
		}
	}

	_, _ = fmt.Fprintln(f, "exit=0")
}
