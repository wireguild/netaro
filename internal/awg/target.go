// Package awg manages AmneziaWG servers on the host and in containers.
package awg

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/store"
)

// DefaultInterface names the default AmneziaWG interface.
const (
	DefaultInterface         = "awg0"
	externalAmneziaContainer = "amnezia-awg"
)

// Server environments recognized by discovery.
const (
	TargetDemo      = "demo"
	TargetHost      = "host"
	TargetContainer = "container"
)

// Supported AmneziaWG engines.
const (
	EngineGo           = "go"
	EngineKernel       = "kernel"
	engineMarkerSuffix = ".netaro-engine"
)

const (
	hostBinDir   = "/usr/local/bin"
	hostUnitFile = "/etc/systemd/system/awg-quick@.service"
)

// ErrNoContainer indicates that discovery found no server container.
var ErrNoContainer = errors.New("sys.no_container")

// ErrContainerRestarting indicates that the managed container is restarting.
var ErrContainerRestarting = errors.New("managed AmneziaWG container is restarting")

// Discovery specifies where to look for an AmneziaWG server.
type Discovery struct {
	Database                                                                  *sql.DB
	Mode, Container, Interface, ContainerDir, HostDir, HostRoot, DockerSocket string
	Demo, HostLocal                                                           bool
	Managed                                                                   bool
	DataDir                                                                   string
}

// Target describes the server and its execution environment.
type Target struct {
	Database                         *sql.DB
	Kind, Name, Interface, Dir, Root string
	DockerSocket                     string
	DataDir                          string
	ContainerID                      string
	PID                              int
	HostLocal                        bool
	ExternalContainer                bool
	Managed                          bool
}

type containerStatus struct {
	ID         string `json:"Id"`
	Name       string
	Config     struct{ Labels map[string]string }
	HostConfig struct{ RestartPolicy externalRestartPolicy }
	State      struct {
		PID                   int `json:"Pid"`
		Running               bool
		Paused                bool
		Status                string
		Health                struct{ Status string }
		StartedAt, FinishedAt time.Time
		ExitCode              int
	}
}

type hostFile struct {
	path string
	raw  []byte
	mode os.FileMode
}

// ConfigureManagedVPN selects the managed server for discovery.
func (d *Discovery) ConfigureManagedVPN() {
	d.Managed = true
	d.Mode, d.Container, d.Interface, d.ContainerDir = TargetContainer, config.AmneziaContainer, DefaultInterface, ManagedRunDir
}

// Find locates the configured server.
func (d Discovery) Find(ctx context.Context) (*Target, error) {
	return d.FindAfter(ctx, nil)
}

// FindAfter keeps a lost Docker socket from switching a running container
// setup to the host. The returned target can be updated by its caller.
func (d Discovery) FindAfter(ctx context.Context, previous *Target) (*Target, error) {
	target, err := d.find(ctx, previous)
	if err != nil || previous == nil || target.Kind == TargetDemo ||
		target.Kind == previous.Kind && target.Name == previous.Name && target.PID == previous.PID && target.Interface == previous.Interface {
		return target, err
	}
	// Discovery may see a second server while the current one is still
	// serving. Keep its namespace and workers in that case.
	if link, err := previous.Net(ctx, "", "ip", "link", "show", "up", "dev", previous.Interface); err == nil && strings.TrimSpace(link) != "" && previous.Exists(ctx) {
		retained := *previous
		return &retained, nil
	}

	return target, nil
}

func (d Discovery) find(ctx context.Context, previous *Target) (*Target, error) {
	iface := data.Or(d.Interface, DefaultInterface)
	if !config.ValidInterface(iface) {
		return nil, errors.New("invalid AWG interface name")
	}

	if d.Demo {
		t := &Target{Kind: TargetDemo, Name: "demo", Interface: iface, Dir: filepath.Join(d.DataDir, "demo-server")}
		return t, Init(t.Dir, iface, DefaultPort, DefaultSubnet, false, "")
	}

	if runtime.GOOS != "linux" {
		return nil, errors.New("AmneziaWG requires Linux")
	}

	if d.Mode != TargetHost {
		if t, err := d.findContainer(ctx, previous, iface); t != nil || err != nil {
			return t, err
		}
	}

	return &Target{
		Kind: TargetHost, Name: TargetHost, Interface: iface, Dir: data.Or(d.HostDir, "/etc/amnezia/amneziawg"),
		Root: d.HostRoot, PID: 1, HostLocal: d.HostLocal, DockerSocket: data.Or(d.DockerSocket, dockerapi.DefaultSocket), DataDir: d.DataDir, Database: d.Database,
	}, nil
}

func (d Discovery) runtime() store.Runtime { return store.Runtime{Dir: d.DataDir, DB: d.Database} }

func (d Discovery) findConfig(ctx context.Context, t *Target, dir, iface string) (*Target, error) {
	if t.Exists(ctx) {
		return t, nil
	}

	if d.Interface == "" {
		if configDir, err := t.resolvePath(ctx, dir); err == nil {
			files, _ := os.ReadDir(configDir)
			for _, file := range files {
				name, ok := strings.CutSuffix(file.Name(), configExtension)
				if ok {
					t.Interface = name
					break
				}
			}
		}
	}

	if !config.ValidInterface(t.Interface) {
		return nil, errors.New("invalid container interface name")
	}

	if t.Interface == iface || !t.Exists(ctx) {
		return t, errors.New("sys.no_conf")
	}

	return t, nil
}

func (d Discovery) findContainer(ctx context.Context, previous *Target, iface string) (*Target, error) {
	names := []string{config.AmneziaContainer, externalAmneziaContainer}
	if d.Container != "" {
		names = []string{d.Container}
	}

	for _, name := range names {
		var info struct {
			ID     string `json:"Id"`
			Config struct {
				Labels      map[string]string
				Healthcheck struct{ Test []string }
			}
			State *struct {
				Running    bool
				Restarting bool
				Pid        int
			}
		}

		err := dockerapi.Do(ctx, d.DockerSocket, http.MethodGet, "/containers/"+url.PathEscape(name)+"/json", nil, &info)
		if dockerStatus(err, http.StatusNotFound) {
			continue
		}

		if errors.Is(err, os.ErrNotExist) && d.Mode != TargetContainer && d.Container == "" &&
			(previous == nil || previous.Kind != TargetContainer) {
			break
		}

		if err != nil {
			return nil, fmt.Errorf("discover AWG container %s: %w", name, err)
		}

		managed := d.Database != nil && info.Config.Labels[ManagedLabel] == trueValue
		if info.State == nil {
			return nil, fmt.Errorf("invalid Docker state for AWG container %s", name)
		}

		restarting := managed && info.State.Restarting
		if !info.State.Running && !restarting {
			continue
		}

		if !restarting && info.State.Pid < 1 {
			return nil, fmt.Errorf("invalid Docker state for AWG container %s", name)
		}

		if d.Managed && info.Config.Labels[ManagedLabel] != trueValue {
			return nil, errors.New("managed AWG container is missing its SQLite label")
		}

		pid := info.State.Pid
		if restarting {
			pid = 0
		}

		root := fmt.Sprintf("/proc/%d/root", pid)
		dir := data.Or(d.ContainerDir, "/opt/amnezia/awg")
		t := &Target{Kind: TargetContainer, Name: name, Interface: iface, Dir: dir, Root: root, PID: pid, DockerSocket: d.DockerSocket, DataDir: d.DataDir, Database: d.Database}
		t.ContainerID = info.ID

		t.Managed = managed
		if t.Managed {
			t.Dir, t.Interface = ManagedRunDir, DefaultInterface
		}

		t.ExternalContainer = info.ID != "" && info.Config.Labels["io.netaro.awg"] != trueValue &&
			!strings.Contains(strings.Join(info.Config.Healthcheck.Test, " "), "/run/amneziawg-ready")
		if restarting {
			return t, ErrContainerRestarting
		}

		return d.findConfig(ctx, t, dir, iface)
	}

	if d.Mode == TargetContainer || d.Container != "" {
		return nil, ErrNoContainer
	}

	return nil, nil
}

// Net runs a command in the server’s network namespace.
func (t *Target) Net(ctx context.Context, input string, args ...string) (string, error) {
	return nscmd.Run(ctx, input, t.NetArgs(args...)...)
}

// NetArgs builds a command that keeps the caller's filesystem and uses the target's network.
func (t *Target) NetArgs(args ...string) []string {
	if t.HostLocal {
		return args
	}

	return nscmd.Enter(t.PID, nscmd.Network, args...)
}

// Native runs a command in the target environment.
func (t *Target) Native(ctx context.Context, input string, args ...string) (string, error) {
	if !t.HostLocal {
		args = nscmd.Enter(t.PID, nscmd.Native, args...)
	}

	return nscmd.Run(ctx, input, args...)
}

// File returns the path to a named server file.
func (t *Target) File(name string) string { return filepath.Join(t.Root, t.Dir, name) }

// ConfigName returns the configuration filename for the interface.
func (t *Target) ConfigName() string { return t.Interface + configExtension }

// EngineMarkerName returns the engine marker filename for the interface.
func (t *Target) EngineMarkerName() string { return t.Interface + engineMarkerSuffix }

// Exists reports whether the target exists.
func (t *Target) Exists(ctx context.Context) bool {
	path, err := t.ConfigPath(ctx)
	if err != nil {
		return false
	}

	_, err = os.Stat(path)

	return err == nil
}

// Load reads the current server configuration.
func (t *Target) Load(ctx context.Context) (*config.Config, error) {
	b, err := t.ReadServerFile(ctx, t.ConfigName())
	if err != nil {
		return nil, err
	}

	c := config.Parse(string(b))
	if !c.HasInterface || !config.ValidKey(c.Get(config.FieldPrivateKey)) {
		return nil, errors.New("invalid AmneziaWG server configuration")
	}

	return c, nil
}

// Tool returns the command used to manage the interface.
func (t *Target) Tool() string {
	if t.Interface == "wg0" && t.Kind == TargetContainer {
		return "wg"
	}

	return "awg"
}

// Restart restarts the target server.
func (t *Target) Restart(ctx context.Context) error {
	if t.Kind == TargetDemo {
		return nil
	}

	if t.Kind == TargetContainer {
		if t.ExternalContainer {
			cfg, err := t.Load(ctx)
			if err != nil {
				return err
			}

			if err = t.GateIngress(ctx, cfg.Port(), 0); err != nil {
				return err
			}
		}

		return t.restartContainer(ctx, data.Or(t.ContainerID, t.Name))
	}

	if _, err := t.Native(ctx, "", "systemctl", "cat", "awg-quick@"+t.Interface); err == nil {
		_, err = t.Native(ctx, "", "systemctl", "restart", "awg-quick@"+t.Interface)
		return err
	}

	_, _ = t.Native(ctx, "", "awg-quick", "down", filepath.Join(t.Dir, t.ConfigName()))
	_, err := t.Native(ctx, "", "awg-quick", "up", filepath.Join(t.Dir, t.ConfigName()))

	return err
}

// Save stores the configuration and optionally restarts the server.
func (t *Target) Save(ctx context.Context, nextConfig *config.Config, restart bool) error {
	if t.Kind == TargetContainer && restart {
		old, err := t.Load(ctx)
		if err != nil {
			return err
		}

		if old.Port() != nextConfig.Port() {
			return t.changePort(ctx, old, nextConfig)
		}
	}

	if t.Managed {
		return t.saveManagedConfig(ctx, nextConfig, restart)
	}

	path, err := t.ConfigPath(ctx)
	if err != nil {
		return err
	}

	previous, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	next := []byte(nextConfig.Render(false))
	if t.Kind == TargetHost {
		// awg-quick down would overwrite our on-disk peers and options with the
		// running interface. This also applies during a failed restart's rollback.
		next = managedHostConfig(next)
	}

	if t.Kind == TargetContainer && restart {
		return t.saveContainerConfig(ctx, path, previous, next, nextConfig.Port())
	}

	if err := atomicfile.Write(path, next, 0o600); err != nil {
		return err
	}

	if t.Kind == TargetDemo {
		return nil
	}

	if restart {
		err = t.Restart(ctx)
	} else {
		err = t.syncConfig(ctx, path, nextConfig)
	}

	if err != nil {
		if t.Kind == TargetHost && restart {
			previous = managedHostConfig(previous)
		}

		restoreErr := atomicfile.Write(path, previous, 0o600)
		if restart && restoreErr == nil {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
			defer cancel()

			restoreErr = t.Restart(restore)
		}

		if !restart {
			// syncconf may have applied part of the update before exiting.
			_, commandExited := errors.AsType[*exec.ExitError](err)
			if commandExited || errors.Is(err, exec.ErrWaitDelay) {
				restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
				defer cancel()

				syncErr := t.syncConfig(restore, path, config.Parse(string(previous)))
				restoreErr = errors.Join(restoreErr, syncErr)
			}
		}

		return errors.Join(err, restoreErr)
	}

	return nil
}

// Status reads live peer status from the server.
func (t *Target) Status(ctx context.Context) (map[string]data.Object, error) {
	result := make(map[string]data.Object)
	if t.Kind == TargetDemo {
		return result, nil
	}

	out, err := t.Native(ctx, "", t.Tool(), "show", t.Interface, "dump")
	if err != nil {
		return result, err
	}

	for i, line := range strings.Split(out, "\n") {
		if i == 0 {
			continue
		}

		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			continue
		}

		result[fields[0]] = data.Object{
			"endpoint": fields[2], "allowed_ips": fields[3],
			"handshake": data.Number(fields[4]), "rx": data.Number(fields[5]), "tx": data.Number(fields[6]),
		}
	}

	return result, nil
}

// Names loads peer names and metadata.
func (t *Target) Names() (map[string]data.Object, error) {
	b, err := t.ReadServerFile(context.Background(), ClientsTableFile)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]data.Object{}, nil
	}

	if err != nil {
		return nil, err
	}

	return ParseNames(b)
}

// SaveNames persists peer metadata for the supplied configuration.
func (t *Target) SaveNames(names map[string]data.Object, config *config.Config) error {
	rows := make([]data.Object, 0, len(names))
	for _, peer := range config.Peers {
		if name, ok := names[peer.Key]; ok {
			rows = append(rows, data.Object{"clientId": peer.Key, "userData": name})
		}
	}

	raw, err := json.Marshal(rows)
	if err != nil {
		return err
	}

	return t.WriteServerFile(context.Background(), ClientsTableFile, raw)
}

func (t *Target) syncConfig(ctx context.Context, path string, config *config.Config) error {
	// The command reads the stripped config from its own mount namespace.
	tmp := filepath.Join(filepath.Dir(path), ".netaro-sync-"+data.Token(8)+configExtension)
	targetPath := tmp

	if !t.HostLocal && t.Root != "" {
		var err error

		targetPath, err = t.pathInTarget(tmp)
		if err != nil {
			return err
		}
	}

	defer cleanup.Remove(tmp)

	if err := atomicfile.Write(tmp, []byte(config.Render(true)), 0o600); err != nil {
		return err
	}

	_, err := t.Native(ctx, "", t.Tool(), "syncconf", t.Interface, targetPath)

	return err
}

func (t *Target) runtime() store.Runtime { return store.Runtime{Dir: t.DataDir, DB: t.Database} }

func (t *Target) matchesRunningContainer(status containerStatus) bool {
	return status.ID != "" && (t.ContainerID == "" || status.ID == t.ContainerID) &&
		status.State.Running && !status.State.Paused && status.State.PID == t.PID
}

func (t *Target) inspectContainer(ctx context.Context, container string) (containerStatus, error) {
	var state containerStatus

	err := dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, recoveryContainerPath(container)+"/json", nil, &state)

	return state, err
}

func (t *Target) restartContainer(ctx context.Context, id string) error {
	return dockerapi.Do(ctx, t.DockerSocket, http.MethodPost, recoveryContainerPath(id)+"/restart?t=3", nil, nil)
}

func (t *Target) refreshContainerRoot(ctx context.Context, id string) error {
	state, err := t.inspectContainer(ctx, id)
	if err != nil {
		return err
	}

	if state.ID != id || !state.State.Running || state.State.PID < 1 {
		return errors.New("AWG container did not resume after restart")
	}

	t.PID = state.State.PID
	t.ContainerID = state.ID
	t.Root = fmt.Sprintf("/proc/%d/root", t.PID)

	return nil
}

func (t *Target) saveContainerConfig(ctx context.Context, path string, previous, next []byte, port int) error {
	configPath, err := t.pathInTarget(path)
	if err != nil {
		return err
	}

	state, err := t.inspectContainer(ctx, t.Name)
	if err != nil {
		return err
	}

	if !t.matchesRunningContainer(state) {
		return errors.New("AWG container changed during configuration update")
	}

	if err := t.GateIngress(ctx, port, 0); err != nil {
		return err
	}

	if err := atomicfile.Write(path, next, 0o600); err != nil {
		return err
	}

	restart := func(ctx context.Context) error {
		if err := t.restartContainer(ctx, state.ID); err != nil {
			return err
		}

		return t.waitForPort(ctx, state.ID, port)
	}
	if err := restart(ctx); err != nil {
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryCommandTimeout)
		defer cancel()

		d := Discovery{DockerSocket: t.DockerSocket}

		restoreErr := d.restorePortConfig(recoveryCtx, state.ID, portChange{ConfigPath: configPath, Config: string(previous)})
		if restoreErr == nil {
			restoreErr = restart(recoveryCtx)
		}

		return errors.Join(err, restoreErr)
	}

	return nil
}

func (t *Target) pathInTarget(path string) (string, error) {
	relative, err := filepath.Rel(data.Or(t.Root, "/"), path)
	if err != nil || relative == "." || !filepath.IsLocal(relative) {
		return "", errors.New("AWG configuration is outside the container root")
	}

	return "/" + relative, nil
}

// ParseNames decodes stored peer names and metadata.
func ParseNames(b []byte) (map[string]data.Object, error) {
	var names map[string]data.Object
	if err := json.Unmarshal(b, &names); err == nil && names != nil {
		return names, nil
	}

	var rows []struct {
		ClientID string
		UserData data.Object
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, err
	}

	names = make(map[string]data.Object, len(rows))
	for _, row := range rows {
		if row.UserData != nil {
			names[row.ClientID] = row.UserData
		}
	}

	return names, nil
}

// InstallHost installs AmneziaWG support on the host.
func InstallHost(ctx context.Context, t *Target) error {
	files, err := hostInstallFiles(t)
	if err != nil {
		return err
	}

	for _, file := range files {
		if err := atomicfile.Write(file.path, file.raw, file.mode); err != nil {
			return err
		}
	}

	if t.HostLocal {
		return nil
	}

	if _, err := t.Native(ctx, "", "systemctl", "daemon-reload"); err != nil {
		return err
	}

	_, err = t.Native(ctx, "", "systemctl", "enable", "awg-quick@"+t.Interface)

	return err
}

func managedHostConfig(raw []byte) []byte {
	cfg := config.Parse(string(raw))
	before := len(cfg.Interface)

	cfg.Interface = slices.DeleteFunc(cfg.Interface, func(field config.Field) bool { return field.Key == "SaveConfig" })
	if len(cfg.Interface) == before {
		return raw
	}

	return []byte(cfg.Render(false))
}

func hostInstallFiles(t *Target) ([]hostFile, error) {
	if t.Kind != TargetHost {
		return nil, errors.New("not an AWG host target")
	}

	if t.HostLocal {
		_, err := exec.LookPath("awg-quick")
		return nil, err
	}

	if !filepath.IsAbs(t.Dir) || strings.ContainsAny(t.Dir, " \r\n\t%") {
		return nil, errors.New("invalid host AWG directory for systemd")
	}

	hostTools := [...]string{"awg", "awg-quick", "amneziawg-go"}

	files := make([]hostFile, 0, len(hostTools)+1)
	for _, bin := range hostTools {
		src, err := exec.LookPath(bin)
		if err != nil {
			return nil, err
		}

		b, err := os.ReadFile(src)
		if err != nil {
			return nil, err
		}

		files = append(files, hostFile{filepath.Join(t.Root, hostBinDir, bin), b, 0o755})
	}

	path := filepath.Join(t.Root, hostUnitFile)
	if info, err := os.Stat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, errors.New("AWG systemd unit is not a regular file")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		unit := fmt.Sprintf("[Unit]\nDescription=AmneziaWG via awg-quick for %%i (Netaro)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStartPre=-/usr/sbin/nft -f %s/awgr-hold-%%i.nft\nExecStartPre=-/usr/sbin/nft -f %s/awgr-hold6-%%i.nft\nExecStart=/usr/local/bin/awg-quick up %s/%%i.conf\nExecStop=/usr/local/bin/awg-quick down %s/%%i.conf\n\n[Install]\nWantedBy=multi-user.target\n", t.Dir, t.Dir, t.Dir, t.Dir)
		files = append(files, hostFile{path, []byte(unit), 0o644})
	} else {
		return nil, err
	}

	return files, nil
}
