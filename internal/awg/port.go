package awg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
)

const portSnapshotRepository = "netaro/awg-port-snapshot"

var errAWGPortNotReady = errors.New("AWG interface did not start on the requested port")

func portSnapshotEndpoint(containerID, token string) string {
	query := url.Values{
		"pause": {trueValue}, "container": {containerID},
		"repo": {portSnapshotRepository}, "tag": {token},
	}

	return "/commit?" + query.Encode()
}

func (t *Target) changePort(ctx context.Context, old, next *config.Config) (err error) {
	if t.DataDir == "" {
		return errors.New("AWG container port changes require a data directory for recovery")
	}

	if !config.ValidPort(next.Port()) {
		return errors.New("invalid AWG replacement port")
	}

	before := data.Object{}
	named := "/containers/" + url.PathEscape(t.Name)

	if err = dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, named+"/json", nil, &before); err != nil {
		return err
	}

	id := data.String(before["Id"])
	if id == "" || t.ContainerID != "" && id != t.ContainerID || int(data.Number(data.Map(before["State"])["Pid"])) != t.PID {
		return errors.New("AWG container changed during port update")
	}

	host, settings := data.Map(before["HostConfig"]), data.Map(before["Config"])
	if host == nil || settings == nil {
		return errors.New("missing Docker container settings")
	}

	oldPort, newPort := strconv.Itoa(old.Port())+"/udp", strconv.Itoa(next.Port())+"/udp"
	if oldPort == newPort {
		return nil
	}

	token := data.Token(portChangeTokenBytes)
	if err := t.configureReplacement(before, host, settings, oldPort, newPort, token, next.Port()); err != nil {
		return err
	}

	path, err := t.ConfigPath(ctx)
	if err != nil {
		return err
	}

	configPath, err := t.pathInTarget(path)
	if err != nil {
		return err
	}

	previous, err := t.ReadServerFile(ctx, t.ConfigName())
	if err != nil {
		return err
	}

	oldName := t.Name + portChangeOldMarker + time.Now().Format(portChangeTimestampLayout)
	marker := portChange{
		Old: oldName, Name: t.Name, OriginalID: id, ReplacementPort: next.Port(), Dir: t.Dir, Interface: t.Interface, ConfigPath: configPath, Config: string(previous),
		Managed: t.Managed, ReplacementToken: token, RestartPolicy: data.Map(host[fieldRestartPolicy]),
	}
	journal := filepath.Join(t.DataDir, portChangeFile)

	err = t.recordPortChange(journal, marker)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("an AWG container replacement is already recorded")
		}

		return err
	}

	if err = t.GateIngress(ctx, old.Port(), next.Port()); err != nil {
		return errors.Join(err, t.runtime().Remove(portChangeFile))
	}

	if t.Managed {
		err = writeManagedConfig(ctx, t.Database, []byte(next.Render(false)))
	} else {
		err = atomicfile.Write(path, []byte(next.Render(false)), 0o600)
	}

	if err != nil {
		return errors.Join(err, t.runtime().Remove(portChangeFile))
	}

	return t.replaceContainer(ctx, marker, journal, settings)
}

func (t *Target) replaceContainer(ctx context.Context, marker portChange, journal string, settings data.Object) (err error) {
	id, oldName := marker.OriginalID, marker.Old
	oldPath := "/containers/" + url.PathEscape(id)
	post := func(ctx context.Context, path string, in, out any) error {
		return dockerapi.Do(ctx, t.DockerSocket, http.MethodPost, path, in, out)
	}
	saved := data.Object{}
	create := data.Object{}

	var creationAttempted, verified bool
	defer func() {
		if err == nil || verified {
			return
		}

		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
		defer cancel()

		if creationAttempted && marker.ReplacementID == "" {
			state, inspectErr := t.inspectContainer(recovery, t.Name)
			switch {
			case dockerStatus(inspectErr, http.StatusNotFound):
			case inspectErr != nil:
				err = errors.Join(err, inspectErr)
				return
			case marker.ownsReplacement(state, t.Name):
				marker.ReplacementID = state.ID
			case state.ID != marker.OriginalID:
				err = errors.Join(err, errors.New("AWG replacement creation left an unverified container"))
				return
			}
		}

		restoreErr := t.rollbackPortChange(recovery, marker, marker.ReplacementID)
		if restoreErr == nil {
			restoreErr = t.runtime().Remove(portChangeFile)
		}

		err = errors.Join(err, restoreErr)
	}()

	if !t.Managed {
		// The operation token is journaled before Docker starts the commit.
		// The tag identifies the image even if the commit response is lost.
		if err = post(ctx, portSnapshotEndpoint(id, marker.ReplacementToken), nil, &saved); err != nil {
			return err
		}

		if image := data.String(saved["Id"]); image != "" {
			settings["Image"] = image
		} else {
			return errors.New("missing saved image in Docker response")
		}
	}

	if err = post(ctx, oldPath+"/update", data.Object{fieldRestartPolicy: data.Object{"Name": "no"}}, nil); err != nil {
		return err
	}

	if err = post(ctx, oldPath+"/stop?t=3", nil, nil); err != nil && !dockerStatus(err, http.StatusNotModified) {
		return err
	}

	if err = post(ctx, oldPath+"/rename?name="+url.QueryEscape(oldName), nil, nil); err != nil {
		return err
	}

	creationAttempted = true

	if err = post(ctx, "/containers/create?name="+url.QueryEscape(t.Name), settings, &create); err != nil {
		return err
	}

	if replacementID := data.String(create["Id"]); replacementID != "" && replacementID != marker.OriginalID {
		marker.ReplacementID = replacementID
	} else {
		return errors.New("missing replacement AWG container ID in Docker response")
	}

	if err := t.discovery().writePortReplacement(journal, marker); err != nil {
		return fmt.Errorf("record the replacement AWG container: %w", err)
	}

	replacement := recoveryContainerPath(marker.ReplacementID)
	if err = post(ctx, replacement+"/start", nil, nil); err != nil && !dockerStatus(err, http.StatusNotModified) {
		return err
	}

	candidate := *t
	if err = candidate.waitForPort(ctx, marker.ReplacementID, marker.ReplacementPort); err != nil {
		return err
	}
	// A directory sync can fail after publishing the commit. From here on,
	// recovery must use the recorded state before deciding what to keep.
	verified = true

	marker.Committed = true
	if err = t.discovery().writePortReplacement(journal, marker); err != nil {
		return fmt.Errorf("record the committed AWG replacement: %w", err)
	}

	completion, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
	defer cancel()

	d := t.discovery()
	if err := d.transferPortReplacement(completion, t.Name, marker); err != nil {
		return fmt.Errorf("transfer restart management to the committed AWG replacement: %w", err)
	}

	*t = candidate

	if err := d.cleanUpPortReplacement(completion, marker); err != nil {
		slog.WarnContext(ctx, "clean up the committed AWG port replacement", slog.Any("error", err))
	}

	return nil
}

func (t *Target) rollbackPortChange(ctx context.Context, marker portChange, replacementID string) error {
	original := recoveryContainerPath(marker.OriginalID)

	status, err := t.inspectContainer(ctx, marker.OriginalID)
	if err != nil {
		return fmt.Errorf("inspect the original AWG container: %w", err)
	}

	name := strings.TrimPrefix(status.Name, "/")
	if status.ID != marker.OriginalID || (name != marker.Old && name != t.Name) {
		return errors.New("original AWG container has an unexpected identity")
	}

	if replacementID != "" {
		if err := dockerapi.Do(ctx, t.DockerSocket, http.MethodDelete, recoveryContainerPath(replacementID)+"?force=true", nil, nil); err != nil && !dockerStatus(err, http.StatusNotFound) {
			return fmt.Errorf("remove the replacement AWG container: %w", err)
		}
	}

	post := func(action string, body data.Object) error {
		return dockerapi.Do(ctx, t.DockerSocket, http.MethodPost, original+action, body, nil)
	}
	if name == marker.Old {
		if err := post("/rename?name="+url.QueryEscape(t.Name), nil); err != nil {
			return fmt.Errorf("restore the original AWG container name: %w", err)
		}
	}
	// Restore using the container ID, which remains valid after its /proc/PID/root disappears.
	d := t.discovery()
	if err := d.restorePortConfig(ctx, marker.OriginalID, marker); err != nil {
		return fmt.Errorf("restore the original AWG configuration: %w", err)
	}

	if err := post("/update", recoveryRestartPolicy(marker)); err != nil {
		return fmt.Errorf("restore the original AWG restart policy: %w", err)
	}

	if !status.State.Running {
		if err := post("/start", nil); err != nil && !dockerStatus(err, http.StatusNotModified) {
			return err
		}

		return t.refreshContainerRoot(ctx, marker.OriginalID)
	}

	if status.State.PID != t.PID {
		// Docker may have restarted the container with the new configuration already.
		if err := t.restartContainer(ctx, marker.OriginalID); err != nil {
			return err
		}

		return t.refreshContainerRoot(ctx, marker.OriginalID)
	}

	return nil
}

func (t *Target) waitForPort(ctx context.Context, id string, port int) error {
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()

	for {
		status, err := t.inspectContainer(wait, id)
		if err != nil {
			return err
		}

		if status.ID != id {
			return errors.New("AWG container changed while waiting for the interface")
		}

		state := status.State
		if state.PID > 0 && state.Running && !state.Paused && (state.Health.Status == "" || state.Health.Status == "healthy") {
			candidate := *t

			candidate.ContainerID, candidate.PID, candidate.Root = status.ID, state.PID, fmt.Sprintf("/proc/%d/root", state.PID)
			if out, err := candidate.Native(wait, "", candidate.Tool(), "show", candidate.Interface, "listen-port"); err == nil {
				actual, parseErr := strconv.Atoi(strings.TrimSpace(out))
				if parseErr == nil && config.ValidPort(actual) && (port == 0 || actual == port) {
					*t = candidate
					return nil
				}
			}
		}

		select {
		case <-wait.Done():
			if err := ctx.Err(); err != nil {
				return err
			}

			return errAWGPortNotReady
		case <-tick.C:
		}
	}
}

func (t *Target) discovery() Discovery {
	return Discovery{DockerSocket: t.DockerSocket, DataDir: t.DataDir, Database: t.Database}
}

func (t *Target) recordPortChange(file string, marker portChange) error {
	if t.Database != nil {
		return t.runtime().CreateJSON(portChangeFile, marker)
	}

	err := writePortChange(file, marker)
	if err != nil && !errors.Is(err, os.ErrExist) && marker.ReplacementToken != "" {
		// Directory sync can fail after publishing the journal. Undo our
		// publication before any ingress, configuration or Docker changes.
		var saved portChange

		storage := t.runtime()
		if storage.ReadJSON(portChangeFile, &saved) == nil &&
			saved.ReplacementToken == marker.ReplacementToken && saved.OriginalID == marker.OriginalID {
			err = errors.Join(err, storage.Remove(portChangeFile))
		}
	}

	return err
}

func reuseVolumes(info, host data.Object) {
	binds := data.Strings(host["Binds"])

	for _, mount := range data.Rows(info["Mounts"]) {
		if mount["Type"] != "volume" {
			continue
		}

		name, destination := data.String(mount["Name"]), data.String(mount["Destination"])
		if name == "" || destination == "" {
			continue
		}

		configured := false

		for i, bind := range binds {
			source, rest, ok := strings.Cut(bind, ":")
			if !ok && bind == destination {
				binds[i] = name + ":" + destination
				configured = true

				break
			}

			target, _, _ := strings.Cut(rest, ":")
			if source != "" && target == destination {
				configured = true
				break
			}
		}

		for _, spec := range data.Rows(host["Mounts"]) {
			if spec["Target"] == destination {
				if data.String(spec["Source"]) == "" {
					spec["Source"] = name
				}

				configured = true
			}
		}

		if !configured {
			mode := "rw"
			if mount["RW"] == false {
				mode = "ro"
			}

			binds = append(binds, name+":"+destination+":"+mode)
		}
	}

	if len(binds) > 0 {
		host["Binds"] = binds
	}
}

func (t *Target) configureReplacement(before, host, settings data.Object, oldPort, newPort, token string, port int) error {
	if t.Managed {
		image := data.String(before["Image"])
		if image == "" {
			return errors.New("missing installed AWG image in Docker response")
		}
		// Managed configuration and state live outside the container layer.
		settings["Image"] = image
	}

	bindings := data.Map(host["PortBindings"])
	if bindings == nil {
		bindings = data.Object{}
		host["PortBindings"] = bindings
	}

	if bindings[newPort] != nil {
		return errors.New("new UDP port is already mapped inside the container")
	}

	if mode := data.String(host["NetworkMode"]); mode != TargetHost && !strings.HasPrefix(mode, "container:") {
		rows := data.Rows(bindings[oldPort])
		if len(rows) == 0 {
			rows = []data.Object{{"HostIp": ""}}
		}

		for _, row := range rows {
			row["HostPort"] = strconv.Itoa(port)
		}

		delete(bindings, oldPort)
		bindings[newPort] = rows
	}

	exposed := data.Map(settings["ExposedPorts"])
	if exposed == nil {
		exposed = data.Object{}
		settings["ExposedPorts"] = exposed
	}

	delete(exposed, oldPort)
	exposed[newPort] = data.Object{}

	reuseVolumes(before, host)
	settings["HostConfig"] = host

	labels := data.Map(settings["Labels"])
	if labels == nil {
		labels = data.Object{}
		settings["Labels"] = labels
	}

	labels[replacementLabelKey] = token
	networks := data.Map(data.Map(before["NetworkSettings"])["Networks"])
	endpoints := data.Object{}

	for name, detail := range networks {
		row := data.Map(detail)
		opts := data.Object{}

		for _, key := range []string{"IPAMConfig", "Links", "Aliases", "DriverOpts", "GwPriority"} {
			if row[key] != nil {
				opts[key] = row[key]
			}
		}

		if name != TargetHost && name != "none" && !strings.HasPrefix(data.String(host["NetworkMode"]), "container:") {
			endpoints[name] = opts
		}
	}

	if len(endpoints) > 0 {
		settings["NetworkingConfig"] = data.Object{"EndpointsConfig": endpoints}
	}

	return nil
}
