package panel

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/panel/webfront"
	"github.com/wireguild/netaro/internal/web"
)

const (
	engineFile          = "engine.json"
	kernelLogFile       = "kernel.log"
	netaroKernelVersion = "3.1.20261113-02-netaro.1"
	kernelRebootLogKey  = "netaro_kernel_reboot="
	kernelJobLogLimit   = 40
	kernelJobStarted    = "started"
)

const kernelJobResult = "kernel-job-result"

type kernelResult struct {
	OperationID *string // Older cached results contain only the start time.
	Started     float64
	Exit        int
	Boot        string
	Log         []string
}

func (p *Panel) startKernel(ctx context.Context, operationID string) (any, error) {
	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	previous := p.engineJob()
	if previous[keyState] == installjob.Running {
		return nil, problem(http.StatusConflict, "eng.inst_running")
	}

	if !p.kernelFit() {
		return nil, problem(http.StatusConflict, "eng.fit_os")
	}

	if err := p.checkpointPreviousInstaller(ctx, web.KernelInstallationResource, previous); err != nil {
		return nil, err
	}

	st := p.engineSettings()

	job := data.Object{kernelJobStarted: data.Now()}
	if operationID != "" {
		job["operationId"] = operationID
	}

	st["job"] = job

	log := filepath.Join(p.cfg.DataDir, kernelLogFile)
	if err := atomicfile.Write(log, []byte("Kernel module from the panel\n"), 0o600); err != nil {
		return nil, err
	}

	if err := p.saveEngine(st); err != nil {
		return nil, err
	}

	if p.cfg.Discovery.Demo {
		_ = atomicfile.Write(log, []byte("Netaro demo kernel job\nexit=0\n"), 0o600)
		return p.engineJob(), nil
	}

	dir, hostLog, err := p.installerPaths(ctx, kernelLogFile)
	if err != nil || !webfront.ValidWebPath(dir) || hostLog == "" {
		_ = atomicfile.Write(log, []byte("Installation directory could not be located\nexit=1\n"), 0o600)
		return nil, problem(http.StatusConflict, "err.update_dir")
	}

	script := `cd "$1" && AWGR_YES=y bash "$1/install.sh" --install-kernel >>"$2" 2>&1; code=$?; printf '\nexit=%s\n' "$code" >>"$2"; exit "$code"`

	_, err = p.hostCommand(ctx, "systemd-run", "--unit", "netaro-kernel", "--collect", "--quiet", "--property=OOMPolicy=continue", "/bin/bash", "-c", script, "netaro-kernel", dir, hostLog)
	if err != nil {
		_ = atomicfile.Write(log, []byte("systemd could not launch the kernel installer\nexit=1\n"), 0o600)
		return nil, problem(http.StatusConflict, "err.update_no_systemd")
	}

	return p.engineJob(), nil
}

func (p *Panel) chooseEngine(ctx context.Context, choice string) (any, error) {
	if choice != awg.EngineGo && choice != awg.EngineKernel {
		return invalidResult("err.bad_value", keyEngine)
	}

	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	t, err := p.findTarget(ctx)
	if err != nil || t == nil || !t.Exists(ctx) {
		return nil, problem(http.StatusConflict, "srv.no_server")
	}

	if p.engineJob()[keyState] == installjob.Running {
		return nil, problem(http.StatusConflict, "eng.inst_running")
	}

	if choice == awg.EngineKernel && !data.Bool(moduleInfo()["ok"]) && t.Kind != awg.TargetDemo {
		out, err := p.startKernel(ctx, "")
		if err != nil {
			return nil, err
		}

		p.engineMu.Lock()
		defer p.engineMu.Unlock()

		st := p.engineSettings()
		if st["choice"] == awg.EngineGo {
			st["choice"] = nil

			st["retry_marker"] = data.Map(st["job"])[kernelJobStarted]
			if err := p.saveEngine(st); err != nil {
				return nil, err
			}
		}

		return data.Object{"action": keyInstall, keyInstall: out}, nil
	}

	old, err := t.EngineChoice(ctx)
	if err != nil {
		return nil, err
	}

	if choice == awg.EngineGo && t.Kind != awg.TargetDemo {
		if err := t.EnableUserspaceSelection(ctx); err != nil {
			return nil, err
		}
	}

	if err := t.SetEngineChoice(ctx, choice); err != nil {
		return nil, err
	}

	p.serverActivity.Store(&serverActivity{phase: phaseEngine, start: time.Now()})
	defer p.wake()

	if err := t.Restart(ctx); err != nil {
		p.serverActivity.Store(nil)

		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
		defer cancel()

		if rollbackErr := t.SetEngineChoice(rollbackCtx, old); rollbackErr != nil {
			return nil, errors.Join(err, rollbackErr)
		}

		return nil, errors.Join(err, t.Restart(rollbackCtx))
	}

	p.routes.ServerRestarted()
	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	st := p.engineSettings()
	st["choice"] = choice
	delete(st, keyDisabled)
	delete(st, "lost")
	delete(st, "seen")
	delete(st, "retry_marker")

	if err := p.saveEngine(st); err != nil {
		return nil, err
	}

	return data.Object{"action": keyRestarted, keyReboot: false}, nil
}

func (p *Panel) engineView(n network) data.Object {
	mod, job, st := moduleInfo(), p.engineJob(), p.engineSettings()

	var notice any

	fit := p.kernelFit()

	server := n.serverEngine
	if p.cfg.Discovery.Demo {
		server = awg.EngineGo

		if job[keyState] == installjob.Done {
			mod = data.Object{"loaded": true, "ok": true, "optimized": true, keyVersion: netaroKernelVersion}

			if st["choice"] == awg.EngineKernel {
				server = awg.EngineKernel
			}
		}
	}

	if n.config != nil {
		switch {
		case job[keyState] == installjob.Running:
			notice = "installing"
		case job[keyReboot] == true && mod["optimized"] != true:
			notice = "reboot"
		case st["choice"] == awg.EngineGo:
		case st[keyDisabled] != nil:
			notice = "disabled"
		case st["lost"] != nil:
			notice = "lost"
		case mod["ok"] == true && server == awg.EngineGo:
			notice = "restart"
		case mod["loaded"] == true && mod["ok"] != true && fit:
			notice = "old"
		case mod["loaded"] == true && mod["optimized"] != true && fit:
			notice = "upgrade"
		case mod["loaded"] != true && fit:
			notice = "offer"
		}
	}

	if notice != "installing" && notice == st["hidden"] {
		notice = nil
	}

	forced := p.config().Routing.ExitEngine

	exits := p.config().Routing.ExitEngineFor(server)
	if n.plan.KernelFallback != nil {
		exits = awg.EngineGo
	}

	return data.Object{
		"module": mod, keyServer: server, "exits_now": exits, keyInstall: job, "min": 3, "fit": fit,
		"notice": notice, "choice": st["choice"], keyDisabled: st[keyDisabled], "forced": forced, keyFallback: n.plan.KernelFallback,
	}
}

func (p *Panel) hideEngine(body data.Object) error {
	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	st := p.engineSettings()

	v := data.String(body["hidden"])
	if len(v) > 32 || strings.ContainsAny(v, "\r\n") {
		return errors.New("invalid engine notification")
	}

	st["hidden"] = v

	return p.saveEngine(st)
}

func (p *Panel) engineJob() data.Object {
	return p.engineJobWithLog(installjob.LogLines)
}

func (p *Panel) engineJobWithLog(readLog func(string) []string) data.Object {
	job := data.Map(p.engineSettings()["job"])
	storage := p.runtimeStorage()

	for job != nil {
		started, id := data.Number(job[kernelJobStarted]), data.String(job["operationId"])

		var saved kernelResult
		if storage.DB != nil && storage.ReadJSON(kernelJobResult, &saved) == nil &&
			saved.Started == started && (saved.OperationID == nil || *saved.OperationID == id) {
			return kernelJobView(started, id, saved.Exit, saved.Boot, saved.Log)
		}

		lines := readLog(filepath.Join(p.cfg.DataDir, kernelLogFile))
		if len(lines) != 0 {
			// A new installer can replace the log while this request is reading it.
			latest := data.Map(p.engineSettings()["job"])
			if data.Number(latest[kernelJobStarted]) != started || data.String(latest["operationId"]) != id {
				job = latest
				continue
			}
		}

		var (
			exit       any
			rebootBoot string
		)

		log := []string{}

		for _, ln := range lines {
			if value, ok := strings.CutPrefix(ln, "exit="); ok {
				if code, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
					exit = code
				}
			} else if value, ok := strings.CutPrefix(ln, kernelRebootLogKey); ok {
				rebootBoot = strings.TrimSpace(value)
			} else {
				log = append(log, ln)
			}
		}

		log = log[max(0, len(log)-kernelJobLogLimit):]
		if code, ok := exit.(int); ok && storage.DB != nil {
			_ = storage.WriteJSON(kernelJobResult, kernelResult{Started: started, OperationID: &id, Exit: code, Boot: rebootBoot, Log: log})
		}

		return kernelJobView(started, id, exit, rebootBoot, log)
	}

	return data.Object{keyState: installjob.Idle, "log": []string{}}
}

func kernelJobView(started float64, id string, exit any, rebootBoot string, log []string) data.Object {
	view := data.Object{kernelJobStarted: started, "log": log, keyExit: exit}
	if id != "" {
		view["operationId"] = id
	}

	switch {
	case exit == 0:
		view[keyState] = installjob.Done
		view[keyReboot] = rebootBoot != "" && rebootBoot == datafile.ReadTrimmed("/proc/sys/kernel/random/boot_id")
	case exit != nil || data.Now()-started > installjob.KernelInstallationTimeout.Seconds():
		view[keyState] = installjob.Failed
	default:
		view[keyState] = installjob.Running
	}

	return view
}

func (p *Panel) engineSettings() data.Object {
	st, _ := p.documents().Object(engineFile)
	if st == nil {
		st = data.Object{}
	}

	return st
}

func (p *Panel) saveEngine(st data.Object) error {
	return p.documents().Write(engineFile, st)
}

func (p *Panel) kernelFit() bool {
	if p.cfg.Discovery.Demo {
		return true
	}

	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		return false
	}

	path, err := p.hostPath("/etc/os-release")
	if err != nil {
		return false
	}

	fields := map[string]string{}

	for line := range strings.SplitSeq(datafile.ReadTrimmed(path), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = strings.Trim(v, "\"'")
		}
	}

	part, _, _ := strings.Cut(fields["VERSION_ID"], ".")
	v, _ := strconv.Atoi(part)

	return fields["ID"] == "ubuntu" && v >= 22 || fields["ID"] == "debian" && v >= 12
}

func detectServerEngine(t *awg.Target, link string) string {
	for _, dir := range []string{"/var/run/wireguard", "/run/wireguard", "/run/amneziawg"} {
		if fi, err := os.Stat(filepath.Join(t.Root, dir, t.Interface+".sock")); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return awg.EngineGo
		}
	}

	if strings.Contains(link, "amneziawg") {
		return awg.EngineKernel
	}

	if strings.Contains(link, "tun ") {
		return awg.EngineGo
	}

	return ""
}

func moduleInfo() data.Object {
	return moduleInfoAt("/sys/module/amneziawg")
}

func moduleInfoAt(dir string) data.Object {
	v := datafile.ReadTrimmed(filepath.Join(dir, keyVersion))
	_, err := os.Stat(dir)
	major, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), ".")
	n, _ := strconv.Atoi(major)

	optimized := v == netaroKernelVersion
	for _, name := range []string{"udp_gso", "udp_gro", "rx_gro_batch", "rx_tx_gso"} {
		if !optimized || datafile.ReadTrimmed(filepath.Join(dir, "parameters", name)) != "Y" {
			optimized = false
			break
		}
	}

	return data.Object{"loaded": err == nil, keyVersion: v, "ok": n >= 3, "optimized": optimized}
}
