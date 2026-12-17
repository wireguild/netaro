package awg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/dockerapi"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/store"
)

const (
	externalRestartFile = "awg-restart.json"
	containerIDLength   = 64
)

type externalRestartPolicy struct {
	Name              string
	MaximumRetryCount int
}

type externalRestart struct {
	ID, Name, DockerRoot, BootID, Daemon string
	Policy                               externalRestartPolicy
	Finished                             time.Time
	NextAttempt                          time.Time
	Attempts                             int
}

type externalContainerCheckpoint struct {
	ID string
	// Docker writes this flag before signalling a manually stopped container.
	HasBeenManuallyStopped *bool
	State                  struct{ StartedAt, FinishedAt time.Time }
}

// HasExternalRestart reports whether Netaro owns recovery across panel stops.
func (d Discovery) HasExternalRestart() bool {
	if d.DataDir == "" {
		return false
	}

	_, err := d.runtime().Updated(externalRestartFile)

	return !errors.Is(err, os.ErrNotExist)
}

// ManageExternalRestart disables Docker's independent auto-restart only after
// establishing a host-side guard and preserving the original restart policy.
func (d Discovery) ManageExternalRestart(ctx context.Context, target *Target, port int) error {
	if !target.ExternalContainer || target.DataDir == "" {
		return nil
	}

	file := filepath.Join(target.DataDir, externalRestartFile)

	lock, err := filelock.Acquire(ctx, file+".lock")
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	journal, err := readExternalRestartStored(d.runtime())
	if err != nil {
		return err
	}

	status, err := target.inspectContainer(ctx, target.Name)
	if err != nil {
		return err
	}

	if !target.matchesRunningContainer(status) {
		return errors.New("external AWG container changed before restart management")
	}

	policy := status.HostConfig.RestartPolicy
	if journal.ID != "" && journal.ID != status.ID {
		if _, err := target.runtime().Updated(portChangeFile); err == nil {
			return errors.New("AWG port replacement is pending")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		if err := d.releaseExternalRestart(ctx, journal); err != nil {
			return err
		}
	}

	if !policy.automatic() {
		if journal.ID == status.ID {
			boot, daemon, err := d.restartGeneration(ctx)
			if err != nil {
				return err
			}

			if boot != journal.BootID || daemon != journal.Daemon {
				journal.BootID, journal.Daemon = boot, daemon
				return d.runtime().WriteJSON(externalRestartFile, journal)
			}
		}

		return nil
	}

	if len(status.ID) != containerIDLength || !ascii.All(status.ID, ascii.LowerHex) {
		return errors.New("invalid external AWG container identity")
	}

	var engine struct{ DockerRootDir string }
	if err := dockerapi.Do(ctx, target.DockerSocket, http.MethodGet, "/info", nil, &engine); err != nil {
		return err
	}

	if !filepath.IsAbs(engine.DockerRootDir) {
		return errors.New("expected an absolute data directory from Docker")
	}

	boot, daemon, err := d.restartGeneration(ctx)
	if err != nil {
		return err
	}

	journal = externalRestart{
		ID: status.ID, Name: target.Name, Policy: policy,
		DockerRoot: filepath.Clean(engine.DockerRootDir), BootID: boot, Daemon: daemon,
	}
	// Verify access to Docker's manual-stop marker before taking ownership.
	if _, err := d.externalContainerState(journal); err != nil {
		return err
	}

	rules, err := target.ingressForPort(ctx, port, 0, true)
	if err != nil {
		return err
	}

	if rules == "" {
		return errors.New("external AWG auto-restart requires a guardable UDP listener")
	}

	if err := target.writeIngressFile(rules); err != nil {
		return err
	}

	if err := installIngress(rules, ctx); err != nil {
		return err
	}

	if err := d.runtime().WriteJSON(externalRestartFile, journal); err != nil {
		return err
	}

	return d.setRestartPolicy(ctx, journal.ID, externalRestartPolicy{Name: "no"})
}

// RecoverExternalRestart starts the exact adopted container after a crash.
// The saved guard must be installed before Docker receives the start request.
func (d Discovery) RecoverExternalRestart(ctx context.Context) (string, error) {
	if d.DataDir == "" || d.Demo || d.Mode == TargetHost {
		return "", nil
	}

	file := filepath.Join(d.DataDir, externalRestartFile)
	if _, err := d.runtime().Updated(externalRestartFile); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	// A port replacement owns the restart sequence until its journal is resolved.
	if _, err := d.runtime().Updated(portChangeFile); !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	lock, err := filelock.Acquire(ctx, file+".lock")
	if err != nil {
		return "", err
	}
	defer cleanup.Close(lock)

	journal, err := readExternalRestartStored(d.runtime())
	if err != nil || journal.ID == "" || (d.Container != "" && d.Container != journal.Name) {
		return "", err
	}

	target := Target{Name: journal.Name, ExternalContainer: true, DockerSocket: d.DockerSocket, DataDir: d.DataDir, Database: d.Database}

	info, err := target.inspectContainer(ctx, journal.ID)
	if dockerStatus(err, http.StatusNotFound) {
		return "", d.runtime().Remove(externalRestartFile)
	}

	if err != nil {
		return "", err
	}

	if info.ID != journal.ID || strings.TrimPrefix(info.Name, "/") != journal.Name ||
		info.HostConfig.RestartPolicy.automatic() || info.State.Status != "exited" || info.State.Running {
		return "", nil
	}

	return d.restartExited(ctx, journal, info)
}

// ReleaseExternalRestart releases the saved state for an external server restart.
func (d Discovery) ReleaseExternalRestart(ctx context.Context) error {
	if d.DataDir == "" {
		return nil
	}

	file := filepath.Join(d.DataDir, externalRestartFile)
	if _, err := d.runtime().Updated(externalRestartFile); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	lock, err := filelock.Acquire(ctx, file+".lock")
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	journal, err := readExternalRestartStored(d.runtime())
	if err != nil || journal.ID == "" {
		return err
	}

	return d.releaseExternalRestart(ctx, journal)
}

func (d Discovery) restartExited(ctx context.Context, journal externalRestart, info containerStatus) (string, error) {
	const (
		stableRun           = 10 * time.Second
		initialBackoff      = 100 * time.Millisecond
		maxBackoff          = time.Minute
		maxBackoffShift     = 10
		maxRecordedAttempts = 1_000_000
	)

	disk, err := d.externalContainerState(journal)
	if err != nil {
		return "", err
	}

	if !disk.State.FinishedAt.Equal(info.State.FinishedAt) || !disk.State.StartedAt.Equal(info.State.StartedAt) {
		return "", nil
	}

	boot, daemon, err := d.restartGeneration(ctx)
	if err != nil {
		return "", err
	}

	newDaemon := journal.BootID != "" && journal.BootID != boot || journal.Daemon != "" && journal.Daemon != daemon
	if (*disk.HasBeenManuallyStopped && (!newDaemon || journal.Policy.Name != tokenAlways)) ||
		(journal.Policy.Name == tokenOnFailure && (journal.Daemon == "" || newDaemon || info.State.ExitCode == 0)) {
		return "", nil
	}

	if !journal.Finished.Equal(info.State.FinishedAt) {
		journal.Finished = info.State.FinishedAt
		if info.State.FinishedAt.Sub(info.State.StartedAt) >= stableRun {
			journal.Attempts = 0
			journal.NextAttempt = time.Time{}
		}
	}

	if maxAttempts := journal.Policy.MaximumRetryCount; (journal.Policy.Name == tokenOnFailure && maxAttempts > 0 && journal.Attempts >= maxAttempts) ||
		time.Now().Before(journal.NextAttempt) {
		return "", nil
	}

	raw, err := d.runtime().Read(ingressFile)
	if err != nil {
		return "", fmt.Errorf("read guard before external AWG restart: %w", err)
	}

	rules := string(raw)
	if strings.TrimSpace(rules) == "" {
		return "", errors.New("empty guard before external AWG restart")
	}

	if err := installIngress(rules, ctx); err != nil {
		return "", err
	}
	// Keep the previous generation until we observe a running container.
	// A failed start must not consume the reboot exception for a manually
	// stopped container with the original always policy.
	journal.Attempts = min(journal.Attempts+1, maxRecordedAttempts)

	journal.NextAttempt = time.Now().Add(min(maxBackoff, initialBackoff<<min(journal.Attempts-1, maxBackoffShift)))
	if err := d.runtime().WriteJSON(externalRestartFile, journal); err != nil {
		return "", err
	}

	err = dockerapi.Do(ctx, d.DockerSocket, http.MethodPost, recoveryContainerPath(journal.ID)+"/start", nil, nil)
	if err != nil && !dockerStatus(err, http.StatusNotModified) {
		return "", err
	}

	return journal.Name, nil
}

func (d Discovery) restartGeneration(ctx context.Context) (boot, daemon string, err error) {
	boot = restartBootID()
	if boot == "" {
		return "", "", errors.New("cannot identify the current Linux boot")
	}

	daemon, err = dockerapi.Generation(ctx, d.DockerSocket, d.HostRoot)
	if err != nil {
		err = fmt.Errorf("identify the Docker daemon for external AWG restart: %w", err)
	}

	return boot, daemon, err
}

func (d Discovery) externalContainerState(journal externalRestart) (externalContainerCheckpoint, error) {
	file := filepath.Join(d.HostRoot, journal.DockerRoot, "containers", journal.ID, "config.v2.json")

	in, err := os.Open(file)
	if err != nil {
		return externalContainerCheckpoint{}, fmt.Errorf("open Docker's external AWG checkpoint: %w", err)
	}
	defer cleanup.Close(in)

	const maxCheckpointBytes = 4 << 20

	disk, err := data.DecodeBounded[externalContainerCheckpoint](in, maxCheckpointBytes)
	if err != nil {
		return externalContainerCheckpoint{}, fmt.Errorf("read Docker's external AWG checkpoint: %w", err)
	}

	if disk.ID != journal.ID || disk.HasBeenManuallyStopped == nil {
		return externalContainerCheckpoint{}, errors.New("cannot confirm an external AWG stop from the Docker checkpoint")
	}

	return disk, nil
}

func (d Discovery) setRestartPolicy(ctx context.Context, id string, policy externalRestartPolicy) error {
	return dockerapi.Do(ctx, d.DockerSocket, http.MethodPost, recoveryContainerPath(id)+"/update",
		data.Object{fieldRestartPolicy: policy}, nil)
}

func (d Discovery) releaseExternalRestart(ctx context.Context, journal externalRestart) error {
	target := Target{DockerSocket: d.DockerSocket}

	info, err := target.inspectContainer(ctx, journal.ID)
	if err != nil && !dockerStatus(err, http.StatusNotFound) {
		return err
	}

	if err == nil && info.ID == journal.ID && strings.TrimPrefix(info.Name, "/") == journal.Name &&
		!info.HostConfig.RestartPolicy.automatic() {
		if err := d.setRestartPolicy(ctx, journal.ID, journal.Policy); err != nil {
			return err
		}
	}

	return d.runtime().Remove(externalRestartFile)
}

func (d Discovery) transferExternalRestart(ctx context.Context, from, to string) error {
	file := filepath.Join(d.DataDir, externalRestartFile)
	if _, err := d.runtime().Updated(externalRestartFile); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	lock, err := filelock.Acquire(ctx, file+".lock")
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	journal, err := readExternalRestartStored(d.runtime())
	if err != nil || journal.ID != from {
		return err
	}

	journal.ID, journal.Attempts, journal.Finished, journal.NextAttempt = to, 0, time.Time{}, time.Time{}

	return d.runtime().WriteJSON(externalRestartFile, journal)
}

func (p externalRestartPolicy) automatic() bool {
	return p.Name == tokenAlways || p.Name == "unless-stopped" || p.Name == tokenOnFailure
}

func readExternalRestartStored(storage store.Runtime) (externalRestart, error) {
	raw, err := storage.Read(externalRestartFile)
	if errors.Is(err, os.ErrNotExist) {
		return externalRestart{}, nil
	}

	if err != nil {
		return externalRestart{}, err
	}

	const maxJournalBytes = 32 << 10

	state, err := data.DecodeBounded[externalRestart](bytes.NewReader(raw), maxJournalBytes)

	if err == nil && (len(state.ID) != containerIDLength || !ascii.All(state.ID, ascii.LowerHex) ||
		state.Name == "" || !filepath.IsAbs(state.DockerRoot) || !state.Policy.automatic() ||
		state.Policy.MaximumRetryCount < 0 || state.Attempts < 0) {
		err = errors.New("invalid external AWG restart journal")
	}

	return state, err
}

func restartBootID() string { return datafile.ReadTrimmed("/proc/sys/kernel/random/boot_id") }
