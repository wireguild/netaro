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

func (p *Panel) updateSource() update.Source {
	cfg := p.config()

	channel := data.String(p.store.Revision().Field(keySettings, "update_channel"))
	if channel == update.Stable || channel == update.Unstable {
		cfg.Repository = data.Or(cfg.Repository, "wireguild/netaro")
	}

	if channel != update.Unstable {
		channel = update.Stable
	}

	return update.Source{Repository: cfg.Repository, Branch: update.DefaultBranch, Channel: channel}
}

func (p *Panel) setUpdateChannel(channel string) (data.Object, error) {
	return p.saveUpdateSettings(channel, nil)
}

func (p *Panel) saveUpdateSettings(channel string, interval any) (data.Object, error) {
	hours, ok := data.Integer(interval)
	if interval != nil && (!ok || hours < 24 || hours > 2562047) {
		return nil, invalid("err.bad_value", "interval_hours")
	}

	if channel != update.Stable && channel != update.Unstable {
		return nil, invalid("err.bad_value", "channel")
	}

	p.updateRunMu.Lock()
	defer p.updateRunMu.Unlock()

	if p.updateJob()[keyState] == installjob.Running {
		return nil, problem(http.StatusConflict, "err.update_running")
	}

	if err := p.store.Update(func(st data.Object) error {
		settings := data.Map(st[keySettings])

		settings["update_channel"] = channel
		if interval != nil {
			settings["update_interval_hours"] = hours
		}

		return nil
	}); err != nil {
		return nil, err
	}

	p.rescheduleUpdates()

	return p.updateStatus(), nil
}

func (p *Panel) rescheduleUpdates() {
	select {
	case p.updateCheck <- struct{}{}:
	default:
	}
}

func updateDelay(status data.Object, now float64) time.Duration {
	interval := time.Duration(data.Number(status["interval_hours"])) * time.Hour

	checked := data.Number(status["checked"])
	if checked <= 0 {
		return 0
	}

	elapsed := time.Duration(max(0, now-checked) * float64(time.Second))

	return max(0, interval-elapsed)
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

		status := p.updateStatus()
		delay := updateDelay(status, data.Now())

		if delay == 0 {
			result := p.checkUpdateIfDue(ctx, true)
			delay = time.Duration(data.Number(result["interval_hours"])) * time.Hour

			if retry := data.Number(result["retry_after"]); retry > 0 {
				delay = time.Duration(retry) * time.Second
			}
		}

		timer.Reset(delay)
	}
}

func (p *Panel) updateStatus() data.Object {
	return p.updateStatusFor(p.updateSource())
}

func (p *Panel) updateStatusFor(source update.Source) data.Object {
	status := source.StatusStored(p.runtimeStorage(), Version)
	hours, ok := data.Integer(p.store.Revision().Field(keySettings, "update_interval_hours"))

	if !ok || hours < 24 || hours > 2562047 {
		hours = 24
	}

	status["interval_hours"] = hours

	return status
}

func (p *Panel) checkUpdate(ctx context.Context) data.Object {
	defer p.rescheduleUpdates()
	return p.checkUpdateIfDue(ctx, false)
}

func (p *Panel) checkUpdateIfDue(ctx context.Context, automatic bool) data.Object {
	p.updateMu.Lock()
	defer p.updateMu.Unlock()

	source := p.updateSource()

	previous := p.updateStatusFor(source)
	if (automatic && updateDelay(previous, data.Now()) > 0) || !update.ValidRepository(source.Repository) {
		return previous
	}

	// Share the cooldown across admins, channels and background checks.
	// Restore it even when the last result belongs to a different channel.
	if p.nextUpdateLookup.IsZero() {
		saved, _ := p.runtimeStorage().Object(update.CheckFile)
		checked := data.Number(saved["checked"])

		if age := data.Now() - checked; checked > 0 && age >= 0 && age < 60 {
			p.nextUpdateLookup = time.Now().Add(time.Minute - time.Duration(age*float64(time.Second)))
		}
	}

	if wait := time.Until(p.nextUpdateLookup); wait > 0 {
		previous["retry_after"] = int((wait + time.Second - 1) / time.Second)
		return previous
	}

	client := http.Client{Timeout: 12 * time.Second}

	if t := router.OutboundHTTPTransport(p.ownSource()); t != nil {
		defer t.CloseIdleConnections()

		client.Transport = t
	}

	result := source.Lookup(ctx, &client)

	p.nextUpdateLookup = time.Now().Add(time.Minute)
	if source != p.updateSource() {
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

	source := p.updateSource()
	version := p.updateStatusFor(source)
	archive := ""

	if p.cfg.Discovery.Demo {
		if release != "" && release != keyDemo {
			return nil, problem(http.StatusConflict, "err.update_none")
		}

		if release == keyDemo {
			version["latest"] = Version
		}
	} else {
		if !data.Bool(version["available"]) || data.String(version[keyError]) != "" {
			return nil, problem(http.StatusBadRequest, "err.update_none")
		}

		if source.Channel == update.Unstable {
			revision := data.String(version["revision"])
			if revision == "" || release != revision {
				return nil, problem(http.StatusConflict, "err.update_none")
			}

			archive = "https://codeload.github.com/" + source.Repository + "/tar.gz/" + revision
		} else {
			checked := data.String(version["release_url"])
			if checked == "" || (release != "" && checked != release) {
				return nil, problem(http.StatusConflict, "err.update_none")
			}

			archive = strings.Replace(checked, "/releases/tag/", "/releases/download/", 1) + "/netaro.tar.gz"
		}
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

	if source != p.updateSource() {
		return nil, problem(http.StatusBadRequest, "err.update_none")
	}

	if err := begin("Update from the panel: " + Version + " -> " + data.String(version["latest"])); err != nil {
		return nil, err
	}

	cmd := `cd "$1" && AWGR_REPO="$3" AWGR_BRANCH="$4" AWGR_FROM="$5" bash ./install.sh --update >>"$2" 2>&1; code=$?; printf '\nexit=%s\n' "$code" >>"$2"; exit "$code"`

	args := []string{
		"systemd-run", "--unit", "netaro-update", "--collect", "--quiet",
		"--setenv=AWGR_SRC_URL=" + archive, "--setenv=AWGR_CHANNEL=" + source.Channel,
		"/bin/bash", "-c", cmd, "netaro-update", dir, hostLog, source.Repository, source.Branch, p.ownSource(),
	}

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
