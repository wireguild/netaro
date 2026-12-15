// Command netaro runs the VPN manager, cluster master, web panel and their helper processes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	configfile "github.com/wireguild/netaro/internal/installer/config"
	"github.com/wireguild/netaro/internal/panel"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/proxy"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	cmdCluster    = "cluster"
	cmdRun        = "run"
	cmdDemo       = "demo"
	cmdWebServe   = "web-serve"
	cmdHealth     = "health"
	cmdVersion    = "version"
	flagVersion   = "--version"
	cmdInitServer = "init-server"
)

const (
	webRuntimeFlag   = "--runtime-dir"
	passwordFileFlag = "password-file"
)

type systemFlags struct {
	dir   string
	group int
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	err := command(ctx, os.Args[1:])

	stop()

	if err != nil && !errors.Is(err, flag.ErrHelp) {
		var status interface{ ExitCode() int }
		if errors.As(err, &status) {
			os.Exit(status.ExitCode())
		}

		slog.Error("netaro", slog.Any("error", err))
		os.Exit(1)
	}
}

func command(ctx context.Context, args []string) error {
	configPath := "netaro.conf"
	configSpecified := false

	if len(args) > 0 && args[0] == "--config" {
		if len(args) < 2 || args[1] == "" {
			return errors.New("--config requires a file path")
		}

		configPath, args = args[1], args[2:]
		configSpecified = true
	}

	name := cmdRun
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}

	switch name {
	case cmdDemo:
		if configSpecified {
			return errors.New("demo uses a temporary configuration; omit --config")
		}

		return runDemo(ctx, args)
	case cmdCluster:
		return clusterCommand(ctx, configPath, args)
	case cmdResetPasskeys:
		return resetPasskeys(ctx, configPath, args)

	case cmdRun:
		boot, err := parseSystemFlags(cmdRun, args)
		if err != nil {
			return err
		}

		return runPanel(ctx, configPath, boot)
	case cmdWebServe:
		dir, err := webRuntime(configPath, args)
		if err != nil {
			return err
		}

		reload, stop := reloadRequests(ctx)
		defer stop()

		return webruntime.Run(ctx, dir, reload)
	case cmdHealth:
		return checkHealth(ctx, configPath, args)

	case cmdVersion, flagVersion:
		_, err := fmt.Println(panel.Version)
		return err
	case conntrack.FlushCommand:
		return conntrack.Run(os.Stdin, os.Stdout)
	case telegram.RequestCommand:
		return runTelegram(ctx, os.Stdin, os.Stdout)
	case router.ProbeCommand:
		return router.RunProbe(ctx, os.Stdin, os.Stdout)
	case sourceprobe.Command:
		return sourceprobe.Run(ctx, os.Stdin, os.Stdout)
	case router.ListFetchCommand:
		return router.RunListFetch(ctx, os.Stdin, os.Stdout)
	case cmdInitServer:
		return initServer(args)

	case proxy.WorkerCommand:
		return proxyWorker(ctx, args)

	default:
		return fmt.Errorf("unknown command %q", name)
	}
}

func resetPasskeys(ctx context.Context, configPath string, args []string) error {
	f := flag.NewFlagSet(cmdResetPasskeys, flag.ContinueOnError)

	passwordFile := f.String(passwordFileFlag, "", "read new admin password from this file, or - for stdin")
	if err := f.Parse(args); err != nil {
		return err
	}

	if f.NArg() != 0 {
		return errors.New("reset-passkeys accepts flags only")
	}

	password, err := readClusterSecret(*passwordFile)
	if err != nil {
		return err
	}

	cfg, err := panel.LoadConfig(configPath)
	if err != nil {
		return err
	}

	service, err := auth.Open(cfg.DataDir, cfg.Password)
	if err != nil {
		return err
	}

	return service.ResetPasskeys(ctx, password)
}

func checkHealth(ctx context.Context, configPath string, args []string) error {
	if len(args) > 0 && args[0] == webRuntimeFlag {
		dir, err := webRuntime(configPath, args)
		if err != nil {
			return err
		}

		return webHealth(ctx, dir)
	}

	boot, err := parseSystemFlags(cmdHealth, args)
	if err != nil {
		return err
	}

	if boot.dir != "" {
		return webruntime.ManagerHealth(ctx, boot.dir)
	}

	cfg, err := panel.LoadConfig(configPath)
	if err != nil {
		return err
	}

	if cfg.SystemDir != "" {
		return webruntime.ManagerHealth(ctx, cfg.SystemDir)
	}

	if cfg.WebDir != "" {
		return webHealth(ctx, cfg.WebDir)
	}

	return webruntime.ListenerHealth(ctx, webruntime.Config{Host: cfg.Host, Port: cfg.Port, TLSMode: cfg.TLSMode})
}

func initServer(args []string) error {
	f := flag.NewFlagSet(cmdInitServer, flag.ContinueOnError)
	dir, port, subnet := f.String("out", "", "output directory"), f.Int("port", 0, "UDP port"), f.String("subnet", awg.DefaultSubnet, "IPv4 subnet")

	engine := f.String("engine", "", "use amneziawg-go when set to go")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}

		return err
	}

	if f.NArg() != 0 {
		return errors.New("init-server accepts flags only")
	}

	if *dir == "" {
		return errors.New("missing --out")
	}

	return awg.Init(*dir, awg.DefaultInterface, *port, *subnet, true, *engine)
}

func proxyWorker(ctx context.Context, args []string) error {
	if len(args) >= 2 && args[0] == proxy.ManagedFlag {
		path, remaining := args[1], args[2:]

		var historyDir string
		if len(remaining) >= 2 && remaining[0] == proxy.HistoryDirFlag {
			historyDir, remaining = remaining[1], remaining[2:]
		}

		switch len(remaining) {
		case 0:
			_, stop := reloadRequests(ctx)
			defer stop()

			return proxy.ServeManagedProxy(ctx, path, "", historyDir)
		case 1:
			if remaining[0] != proxy.HistoryDirFlag {
				return proxy.ServeManagedProxy(ctx, path, remaining[0], historyDir)
			}
		}
	}

	return errors.New("proxy requires --managed PLAN [--history-dir DIR] [DATABASE]")
}

func reloadRequests(ctx context.Context) (<-chan struct{}, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)

	ctx, cancel := context.WithCancel(ctx)
	requests := make(chan struct{}, 1)

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-signals:
				select {
				case requests <- struct{}{}:
				default:
				}
			}
		}
	}()

	return requests, func() {
		cancel()
		signal.Stop(signals)
	}
}

func forwardReloads(ctx context.Context, reload <-chan struct{}, p *panel.Panel) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-reload:
			p.RequestReload()
		}
	}
}

func runPanel(ctx context.Context, path string, boot systemFlags) error {
	cfg, err := panel.LoadConfig(path)
	if err != nil {
		return err
	}

	if !cfg.Discovery.Demo {
		return errors.New("use 'netaro demo' for a temporary demo, DRY_RUN=1 for a custom demo, or install.sh to run a router")
	}

	return serveDemoPanel(ctx, cfg, boot)
}

func serveDemoPanel(ctx context.Context, cfg panel.Config, boot systemFlags) error {
	reload, stop := reloadRequests(ctx)
	defer stop()

	p, err := panel.Open(cfg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go forwardReloads(ctx, reload, p)

	if dir := systemRuntime(cfg, boot); dir != "" {
		group := boot.group
		if group < 0 {
			group = cfg.WebGroup
		}

		return p.RunSystem(ctx, dir, group)
	}

	if cfg.Base != "" || cfg.Password == "" {
		return p.Run(ctx)
	}
	// Run the same dashboard as an installed panel, with disposable demo data.
	dir := filepath.Join(cfg.DataDir, "demo-panel")

	db, err := cluster.Open(dir)
	if err != nil {
		return err
	}
	defer cleanup.Close(db)

	role, err := cluster.Role(ctx, db)
	if err != nil {
		return err
	}

	if role == "" {
		if err := cluster.InitPanel(ctx, db, func() (string, error) { return cfg.Password, nil }, func([]byte) error { return nil }); err != nil {
			return err
		}
	}

	m, err := cluster.OpenMaster(ctx, db)
	if err != nil {
		return err
	}

	return p.RunMaster(ctx, m)
}

func parseSystemFlags(name string, args []string) (systemFlags, error) {
	var boot systemFlags

	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&boot.dir, "system-dir", "", "shared directory for the manager socket")
	flags.IntVar(&boot.group, "web-gid", -1, "group for the web process")

	if err := flags.Parse(args); err != nil {
		return boot, err
	}

	if flags.NArg() != 0 || boot.group < -1 {
		return boot, errors.New("invalid system runtime options")
	}

	return boot, nil
}

func systemRuntime(cfg panel.Config, boot systemFlags) string {
	if boot.dir != "" {
		return boot.dir
	}

	return cfg.SystemDir
}

func webRuntime(path string, args []string) (string, error) {
	if len(args) == 2 && args[0] == webRuntimeFlag && args[1] != "" {
		return args[1], nil
	}

	if len(args) != 0 {
		return "", errors.New("expected " + webRuntimeFlag + " DIRECTORY")
	}

	values, err := configfile.Read(path)
	if err != nil {
		return "", err
	}

	dir := values[panel.WebDirConfigKey]
	if dir == "" {
		return "", errors.New("missing Netaro web runtime directory")
	}

	return dir, nil
}

func webHealth(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if err := webruntime.ManagerHealth(ctx, dir); err != nil {
		return err
	}

	cfg, err := webruntime.ReadConfig(dir)
	if err != nil {
		return err
	}

	return webruntime.Health(ctx, cfg, dir)
}
