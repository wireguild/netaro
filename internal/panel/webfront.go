package panel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/panel/webfront"
)

type webExit int

// ExitCode returns the process exit status.
func (e webExit) ExitCode() int { return int(e) }

// Error describes the web process failure.
func (e webExit) Error() string { return "web setup status" }

// WebCommand names the web process command.
func (p *Panel) WebCommand(ctx context.Context, args []string) error {
	if len(args) != 2 || !validHost(args[1]) {
		return errors.New("expected domain, check or add and a hostname")
	}

	if args[1] == "" && (args[0] == keyAdd || args[0] == keyRemove) {
		return errors.New("invalid panel address")
	}

	switch args[0] {
	case keyDomain:
		return p.tls.UpdateSettings(ctx, func(settings data.Object) error {
			settings[keyDomain] = args[1]
			return nil
		})
	case "check":
		info := p.webInfo(ctx, args[1])
		if data.Map(info["web"])[keyHost] == args[1] {
			fmt.Println("ACME webroot is configured for", args[1])
			return webExit(3)
		}

		if info[keyKind] == keyNone {
			fmt.Println("Port", p.config().ACMEPort, "is free")
			return webExit(1)
		}

		fmt.Println(data.String(info["snippet"]))

		if info["auto"] != true {
			return webExit(2)
		}

		return nil
	case keyAdd:
		if err := p.changeWeb(ctx, keyAdd, args[1]); err != nil {
			return err
		}

		fmt.Println("ACME webroot is configured for", args[1])

		return nil
	case keyRemove:
		return p.changeWeb(ctx, keyRemove, args[1])
	default:
		return errors.New("unknown web command")
	}
}

func (p *Panel) front() webfront.Manager {
	return webfront.Manager{Demo: p.cfg.Discovery.Demo, ACMEPort: p.config().ACMEPort, DockerSocket: p.cfg.Discovery.DockerSocket, HostPath: p.hostPath, HostCommand: p.hostCommand}
}

func (p *Panel) webInfo(ctx context.Context, host string) data.Object {
	view := p.front().Info(ctx, host)
	view["web"] = p.tls.Settings()["web"]

	return view
}

func (p *Panel) changeWeb(ctx context.Context, action, host string) error {
	p.tlsJob.Lock()
	defer p.tlsJob.Unlock()

	lock, err := filelock.Acquire(ctx, filepath.Join(p.cfg.DataDir, certificates.WebLock))
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	settings, err := p.tls.EditableSettings()
	if err != nil {
		return err
	}

	if host == "" {
		host = p.tls.HostForDomain(data.String(settings[keyDomain]))
	}

	if !validHost(host) {
		return errors.New("invalid panel address")
	}

	return p.front().Change(ctx, action, host, data.Map(settings["web"]), func(web data.Object) error {
		domain := data.String(settings[keyDomain])
		if web == nil {
			domain = ""
		}

		return p.saveWebSetting(ctx, domain, web)
	})
}

func (p *Panel) saveWebSetting(ctx context.Context, previousDomain string, web data.Object) error {
	return p.tls.UpdateSettings(ctx, func(settings data.Object) error {
		if web == nil {
			delete(settings, "web")
			return nil
		}

		if data.String(settings[keyDomain]) != previousDomain {
			return errors.New("certificate domain changed during webroot setup")
		}

		settings["web"] = web

		return nil
	})
}

func (p *Panel) hostCommand(ctx context.Context, args ...string) (string, error) {
	if !p.cfg.Discovery.HostLocal {
		args = nscmd.Enter(1, nscmd.Native, args...)
	}

	return nscmd.Run(ctx, "", args...)
}

func (p *Panel) hostPath(path string) (string, error) {
	root := p.cfg.Discovery.HostRoot
	if root == "" {
		return filepath.Clean(path), nil
	}

	todo, resolved, links := strings.Split(path, "/"), []string{}, 0
	for len(todo) > 0 {
		part := todo[0]
		todo = todo[1:]

		switch part {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}

			continue
		}

		candidate := filepath.Join(root, strings.Join(resolved, "/"), part)
		if dest, err := os.Readlink(candidate); err == nil {
			links++
			if links > 40 {
				return "", errors.New("too many host symlinks")
			}

			if filepath.IsAbs(dest) {
				resolved = nil
			}

			todo = append(strings.Split(dest, "/"), todo...)
		} else {
			resolved = append(resolved, part)
		}
	}

	return filepath.Join(root, strings.Join(resolved, "/")), nil
}
