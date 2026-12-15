package panel

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	awgconfig "github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
	configfile "github.com/wireguild/netaro/internal/installer/config"
	"github.com/wireguild/netaro/internal/panel/update"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/router"
)

const (
	maxReconcileInterval = time.Duration(math.MaxInt64) - reconcileCommandGrace
	defaultDataDir       = "/data"
)

// WebDirConfigKey names the runtime directory shared with the web process.
const WebDirConfigKey = "NETARO_WEB_DIR"

// Config holds the panel’s runtime settings.
type Config struct {
	File, SystemDir, WebDir                         string
	WebGroup                                        int
	ACMEProfile                                     string
	ACMEProfileSet, ACMEFallbackSelfSigned          bool
	DataDir, Host, Port, Base, PublicHost, Password string
	TLSMode, TLSDomain, Email, ACMEPort, ACMEURL    string
	ACMEChallenge                                   string
	Repository, Branch                              string
	DemoTraffic                                     bool
	Discovery                                       awg.Discovery
	Routing                                         router.Options
	Interval                                        time.Duration
	InitPort                                        int
	InitSubnet, InitEngine                          string
}

// LoadConfig loads panel settings from path.
func LoadConfig(path string) (Config, error) {
	return loadConfig(path, "")
}

// LoadRouterConfig keeps a local panel on loopback even with an older config file.
func LoadRouterConfig(path string) (Config, error) {
	return loadConfig(path, ipv4LoopbackAddress)
}

// DemoConfig creates a loopback-only demo with its own data directory.
func DemoConfig(dir string, port int, traffic bool) (Config, error) {
	// The public demo login documented in README is only for this loopback dry run.
	const demoLogin = "netaro-demo"

	return parseConfig(configfile.Values{
		"DRY_RUN": "1", "DEMO_TRAFFIC": strconv.FormatBool(traffic), "DATA_DIR": dir,
		"PANEL_HOST": ipv4LoopbackAddress, "PANEL_PORT": strconv.Itoa(port),
		"PANEL_PASSWORD": demoLogin, "PUBLIC_HOST": ipv4LoopbackAddress,
	})
}

func loadConfig(path, defaultHost string) (Config, error) {
	values, err := configfile.Read(path)
	if err != nil {
		return Config{}, err
	}

	cfg, err := parseConfig(values)
	if err != nil {
		return Config{}, err
	}

	if cfg.Discovery.Demo {
		if values["DATA_DIR"] == "" {
			return Config{}, errors.New("DRY_RUN requires an explicit DATA_DIR for demo state")
		}

		defaultHost = ipv4LoopbackAddress
	}

	if defaultHost != "" && values["PANEL_HOST"] == "" {
		cfg.Host = defaultHost
	}

	cfg.File = path

	return cfg, nil
}

func (cfg Config) web() webruntime.Config {
	return webruntime.Config{Host: cfg.Host, Port: cfg.Port, Base: cfg.Base, TLSMode: cfg.TLSMode}
}

func (p *Panel) readReloadConfig() (Config, error) {
	if p.cfg.File == "" {
		return p.config(), nil
	}

	next, err := LoadConfig(p.cfg.File)
	if err != nil {
		return Config{}, err
	}

	boot := p.cfg
	if p.db != nil {
		next.Discovery.Database = boot.Discovery.Database
		if boot.Discovery.Managed {
			next.Discovery.ConfigureManagedVPN()
		}

		next.Host, next.Port, next.TLSMode, next.Base = boot.Host, boot.Port, boot.TLSMode, boot.Base
	}

	switch {
	case next.Host != boot.Host || next.Port != boot.Port || next.TLSMode != boot.TLSMode:
		return Config{}, errors.New("changing PANEL_HOST, PANEL_PORT or TLS_MODE requires a restart")
	case next.Discovery != boot.Discovery || next.DataDir != boot.DataDir:
		return Config{}, errors.New("changing the data directory or AWG target requires a restart")
	case next.SystemDir != boot.SystemDir || next.WebDir != boot.WebDir || next.WebGroup != boot.WebGroup:
		return Config{}, errors.New("changing the shared runtime directory or web group requires a restart")
	}

	return next, nil
}

func parseConfig(values configfile.Values) (Config, error) {
	const defaultHostRoot = "/proc/1/root"

	valueOr := func(k, fallback string) string { return data.Or(values[k], fallback) }

	root, hasRoot := values["HOST_ROOT"]
	if !hasRoot {
		root = defaultHostRoot
	}

	dockerSocket := values["DOCKER_SOCK"]
	if root == defaultHostRoot && (dockerSocket == "" || dockerSocket == dockerapi.DefaultSocket || dockerSocket == "/run/docker.sock") {
		// Look up the host's current socket by path. A file bind mount still
		// points to the old inode when a live-restore daemon recreates it.
		dockerSocket = filepath.Join(root, "run/docker.sock")
	}

	dir := valueOr("DATA_DIR", defaultDataDir)

	init, err := optionalPort("AWG_INIT_PORT", values["AWG_INIT_PORT"])
	if err != nil {
		return Config{}, err
	}

	proxyPort, err := optionalPort("SNI_PROXY_PORT", values["SNI_PROXY_PORT"])
	if err != nil {
		return Config{}, err
	}

	mode := valueOr("AWG_MODE", "auto")
	demo := truth(values["DRY_RUN"])
	listener := parseListener(values)

	interval, err := strconv.ParseInt(valueOr("RECONCILE_INTERVAL", "10"), 10, 64)
	if err != nil || interval < 1 || interval > int64(maxReconcileInterval/time.Second) {
		return Config{}, errors.New("invalid RECONCILE_INTERVAL")
	}

	var exitCheckInterval time.Duration

	if raw := values["EXIT_CHECK_INTERVAL"]; raw != "" {
		seconds, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds < 1 || seconds > math.MaxInt64/int64(time.Second) {
			return Config{}, errors.New("invalid EXIT_CHECK_INTERVAL")
		}

		exitCheckInterval = time.Duration(seconds) * time.Second
	}

	var exitFailureThreshold int
	if raw := values["EXIT_FAILURE_THRESHOLD"]; raw != "" {
		exitFailureThreshold, err = strconv.Atoi(raw)
		if err != nil || exitFailureThreshold < 1 {
			return Config{}, errors.New("invalid EXIT_FAILURE_THRESHOLD")
		}
	}

	if _, err := optionalPort("PANEL_PORT", listener.Port); err != nil {
		return Config{}, err
	}

	if _, err := optionalPort("ACME_HTTP_PORT", values["ACME_HTTP_PORT"]); err != nil {
		return Config{}, err
	}

	if listener.TLSMode != webruntime.TLSOff && listener.TLSMode != certificates.LetsEncrypt && listener.TLSMode != certificates.SelfSignedMode {
		return Config{}, errors.New("invalid TLS_MODE")
	}

	group := -1
	if raw := values["NETARO_WEB_GID"]; raw != "" {
		group, err = strconv.Atoi(raw)
		if err != nil || group < 0 {
			return Config{}, errors.New("invalid NETARO_WEB_GID")
		}
	}

	acmeProfile, acmeProfileSet := values["ACME_PROFILE"]

	acmeChallenge := valueOr("ACME_CHALLENGE", certificates.HTTPChallenge)
	if acmeChallenge != certificates.HTTPChallenge && acmeChallenge != certificates.ALPNChallenge {
		return Config{}, errors.New("invalid ACME_CHALLENGE")
	}

	return Config{
		SystemDir: values["NETARO_SYSTEM_DIR"], WebDir: values[WebDirConfigKey], WebGroup: group,
		ACMEProfile: acmeProfile, ACMEProfileSet: acmeProfileSet, ACMEFallbackSelfSigned: truth(values["ACME_FALLBACK_SELFSIGNED"]), ACMEChallenge: acmeChallenge,
		DataDir: dir, Host: listener.Host, Port: listener.Port, Base: listener.Base, PublicHost: values["PUBLIC_HOST"],
		Password: values["PANEL_PASSWORD"], TLSMode: listener.TLSMode, TLSDomain: values["TLS_DOMAIN"], Email: values["ACME_EMAIL"],
		ACMEPort: valueOr("ACME_HTTP_PORT", "80"), ACMEURL: values["ACME_SERVER"], Repository: values["AWGR_REPO"], Branch: valueOr("AWGR_BRANCH", update.DefaultBranch),
		DemoTraffic: demo && truth(values["DEMO_TRAFFIC"]),
		Interval:    time.Duration(interval) * time.Second, InitPort: init, InitSubnet: valueOr("AWG_INIT_SUBNET", awg.DefaultSubnet),
		InitEngine: values["AWG_INIT_ENGINE"],
		Routing: router.Options{
			ExitEngine: values["EXIT_ENGINE"], SNIProxyPort: proxyPort,
			ExitCheckInterval: exitCheckInterval, ExitFailureThreshold: exitFailureThreshold,
		},
		Discovery: awg.Discovery{
			Mode: mode, Container: values["AWG_CONTAINER"], Interface: values["AWG_IFACE"],
			ContainerDir: values["AWG_DIR"], HostDir: values["HOST_AWG_DIR"], HostRoot: root, HostLocal: root == "",
			DockerSocket: dockerSocket, Demo: demo, DataDir: dir,
		},
	}, nil
}

func parseListener(values configfile.Values) webruntime.Config {
	base := strings.Trim(values["PANEL_BASE_PATH"], "/")
	if base != "" {
		base = "/" + base
	}

	return webruntime.Config{
		Host:    data.Or(values["PANEL_HOST"], "0.0.0.0"),
		Port:    data.Or(values["PANEL_PORT"], "8080"),
		Base:    base,
		TLSMode: data.Or(values["TLS_MODE"], webruntime.TLSOff),
	}
}

func optionalPort(key, value string) (int, error) {
	if value == "" || value == "0" {
		return 0, nil
	}

	port, err := strconv.Atoi(value)
	if err != nil || !awgconfig.ValidPort(port) {
		return 0, fmt.Errorf("invalid %s", key)
	}

	return port, nil
}

func truth(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
