package awg

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/dockerapi"
)

const (
	portChangeFile            = "port-change.json"
	recoveryGrace             = time.Minute
	recoveryCommandTimeout    = 45 * time.Second
	portChangeTimestampLayout = "20060102-150405"
	portChangeOldMarker       = "-old-"
	portChangeTokenBytes      = 16
	replacementLabelKey       = "io.netaro.awg-replacement"
)

type portChange struct {
	RestartPolicy    data.Object `json:"restart_policy,omitempty"`
	Old              string      `json:"old"`
	Name             string      `json:"name,omitempty"`
	OriginalID       string      `json:"original_id,omitempty"`
	ReplacementID    string      `json:"replacement_id,omitempty"`
	ReplacementToken string      `json:"replacement_token,omitempty"`
	Dir              string      `json:"dir,omitempty"`
	Interface        string      `json:"iface,omitempty"`
	ConfigPath       string      `json:"config_path,omitempty"`
	Config           string      `json:"conf,omitempty"`
	ReplacementPort  int         `json:"replacement_port,omitempty"`
	Committed        bool        `json:"committed,omitempty"`
	Managed          bool        `json:"managed,omitempty"`
}

// RecoverContainer repairs interrupted port replacements from their journal.
func (d Discovery) RecoverContainer(ctx context.Context) (string, error) {
	if d.Demo || d.Mode == TargetHost || d.DataDir == "" {
		return "", nil
	}

	modified, err := d.runtime().Updated(portChangeFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	if time.Since(modified) < recoveryGrace {
		return "", nil
	}

	raw, err := d.runtime().Read(portChangeFile)
	if err != nil {
		return "", err
	}

	var marker portChange
	if err := json.Unmarshal(raw, &marker); err != nil {
		return "", err
	}

	name := d.portChangeName(marker)
	if name == "" {
		return "", errors.New("invalid AWG port replacement journal")
	}

	return d.recoverPortReplacement(ctx, filepath.Join(d.DataDir, portChangeFile), name, marker)
}

func (d Discovery) recoverPortReplacement(ctx context.Context, file, name string, marker portChange) (string, error) {
	if marker.OriginalID == "" || marker.OriginalID == marker.ReplacementID ||
		marker.ReplacementToken != "" && (len(marker.ReplacementToken) != 2*portChangeTokenBytes || !ascii.All(marker.ReplacementToken, ascii.LowerHex)) ||
		marker.Committed && marker.ReplacementID == "" ||
		!config.ValidInterface(marker.Interface) || !config.ValidPort(marker.ReplacementPort) {
		return "", errors.New("invalid AWG port replacement journal")
	}

	target := Target{
		Kind: TargetContainer, Name: name, Interface: marker.Interface,
		DockerSocket: d.DockerSocket, DataDir: d.DataDir, Database: d.Database,
	}
	if marker.Committed {
		return "", d.finishPortReplacement(ctx, name, marker)
	}

	state, err := target.inspectContainer(ctx, name)
	switch {
	case dockerStatus(err, http.StatusNotFound):
		// The canonical name is free. The known replacement may have been removed already.
	case err != nil:
		return "", err
	case state.ID == marker.OriginalID:
		// The original may already have its name back after a partial rollback.
	case marker.ownsReplacement(state, name):
		marker.ReplacementID = state.ID
		switch state.State.Status {
		case "running":
			if !state.State.Running || state.State.PID < 1 {
				return "", nil
			}

			err := target.waitForPort(ctx, marker.ReplacementID, marker.ReplacementPort)
			if err == nil {
				// The panel stores the original config when changing the port.
				// The installer keeps its previous image until its own update commits.
				if marker.ReplacementToken != "" && marker.Config != "" {
					marker.Committed = true
					if err := d.writePortReplacement(file, marker); err != nil {
						return "", fmt.Errorf("record the committed AWG replacement: %w", err)
					}

					return "", d.finishPortReplacement(ctx, name, marker)
				}

				if err := d.transferExternalRestart(ctx, marker.OriginalID, marker.ReplacementID); err != nil {
					return "", err
				}

				return "", d.runtime().Remove(portChangeFile)
			}

			if ctx.Err() != nil || !errors.Is(err, errAWGPortNotReady) {
				return "", err
			}
		case "created", "exited", "dead", "restarting":
		default:
			return "", nil
		}
	default:
		return "", errors.New("the original AWG container name is occupied by an unverified container")
	}

	if err := target.rollbackPortChange(ctx, marker, marker.ReplacementID); err != nil {
		return "", err
	}

	return name, d.runtime().Remove(portChangeFile)
}

func (d Discovery) finishPortReplacement(ctx context.Context, name string, marker portChange) error {
	if err := d.transferPortReplacement(ctx, name, marker); err != nil {
		return err
	}

	return d.cleanUpPortReplacement(ctx, marker)
}

func (d Discovery) transferPortReplacement(ctx context.Context, name string, marker portChange) error {
	target := Target{DockerSocket: d.DockerSocket}

	state, err := target.inspectContainer(ctx, name)
	if err != nil {
		return err
	}

	if !marker.ownsReplacement(state, name) {
		return errors.New("the committed AWG replacement is no longer at its recorded name")
	}

	return d.transferExternalRestart(ctx, marker.OriginalID, marker.ReplacementID)
}

func (d Discovery) cleanUpPortReplacement(ctx context.Context, marker portChange) error {
	target := Target{DockerSocket: d.DockerSocket}

	original, err := target.inspectContainer(ctx, marker.OriginalID)
	switch {
	case dockerStatus(err, http.StatusNotFound):
		// The previous cleanup may have removed it before recording completion.
	case err != nil:
		return err
	case original.ID != marker.OriginalID || strings.TrimPrefix(original.Name, "/") != marker.Old || original.State.Running:
		return errors.New("cannot clean up the original AWG container with changed name or state")
	default:
		if err := dockerapi.Do(ctx, d.DockerSocket, http.MethodDelete, recoveryContainerPath(marker.OriginalID), nil, nil); err != nil &&
			!dockerStatus(err, http.StatusNotFound) {
			return err
		}
	}

	return d.runtime().Remove(portChangeFile)
}

func (d Discovery) portChangeName(marker portChange) string {
	name := marker.Name
	if marker.OriginalID == "" || d.Container != "" && name != d.Container ||
		d.Container == "" && name != config.AmneziaContainer && name != externalAmneziaContainer {
		return ""
	}

	suffix, ok := strings.CutPrefix(marker.Old, name+portChangeOldMarker)
	if !ok {
		return ""
	}

	if _, err := time.Parse(portChangeTimestampLayout, suffix); err != nil {
		return ""
	}

	return name
}

func (d Discovery) restorePortConfig(ctx context.Context, container string, marker portChange) error {
	if marker.Config == "" {
		return nil
	}

	if marker.Managed {
		if d.Database == nil {
			return errors.New("managed AWG port recovery requires SQLite")
		}

		return writeManagedConfig(ctx, d.Database, []byte(marker.Config))
	}

	configPath := marker.ConfigPath
	if configPath == "" {
		if !config.ValidInterface(marker.Interface) || !path.IsAbs(marker.Dir) || path.Clean(marker.Dir) != marker.Dir || marker.Dir == "/" {
			return errors.New("invalid AWG port recovery destination")
		}

		configPath = path.Join(marker.Dir, marker.Interface+configExtension)
	}

	if !path.IsAbs(configPath) || path.Clean(configPath) != configPath || configPath == "/" || strings.ContainsAny(configPath, "\x00\r\n") {
		return errors.New("invalid AWG port recovery destination")
	}

	var body bytes.Buffer

	writer := tar.NewWriter(&body)
	if err := writer.WriteHeader(&tar.Header{Name: path.Base(configPath), Size: int64(len(marker.Config)), Mode: 0o600}); err != nil {
		return err
	}

	if _, err := writer.Write([]byte(marker.Config)); err != nil {
		return err
	}

	if err := writer.Close(); err != nil {
		return err
	}

	return dockerapi.PutArchive(ctx, d.DockerSocket, recoveryContainerPath(container)+"/archive?path="+url.QueryEscape(path.Dir(configPath)), &body)
}

func (d Discovery) writePortReplacement(file string, marker portChange) error {
	if d.Database != nil {
		return d.runtime().WriteJSON(portChangeFile, marker)
	}

	return writePortReplacement(file, marker)
}

func (marker portChange) ownsReplacement(state containerStatus, name string) bool {
	if state.ID == "" || state.ID == marker.OriginalID {
		return false
	}

	if marker.ReplacementID != "" {
		return state.ID == marker.ReplacementID
	}

	return marker.ReplacementToken != "" && strings.TrimPrefix(state.Name, "/") == name &&
		state.Config.Labels[replacementLabelKey] == marker.ReplacementToken
}

func recoveryContainerPath(name string) string { return "/containers/" + url.PathEscape(name) }

func dockerStatus(err error, status int) bool {
	var response *dockerapi.StatusError
	return errors.As(err, &response) && response.StatusCode == status
}

func recoveryRestartPolicy(marker portChange) data.Object {
	policy := marker.RestartPolicy
	if policy == nil {
		policy = data.Object{"Name": tokenAlways}
	}

	return data.Object{fieldRestartPolicy: policy}
}

func writePortChange(file string, marker portChange) error {
	raw, err := json.Marshal(marker)
	if err != nil {
		return err
	}

	return atomicfile.Create(file, append(raw, '\n'), 0o600)
}

func writePortReplacement(file string, marker portChange) error {
	if err := datafile.Write(file, marker); err != nil {
		return err
	}

	return atomicfile.SyncParent(file)
}
