package panel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	installjob "github.com/wireguild/netaro/internal/installer/job"
)

const (
	serverStartupGrace = 30 * time.Second
	serverDownAfter    = 10 * time.Minute
	serverSettleTime   = 90 * time.Second
	kernelRestartLimit = 2
)

const (
	phaseStarting      = "starting"
	phaseRunning       = "running"
	phaseError         = "error"
	phaseEngine        = "engine"
	phaseServerRestart = "server_restart"
	phaseServerDown    = "server_down"
)

type serverWatch struct {
	target  string
	down    time.Time
	next    time.Time
	retries int
}

type serverActivity struct {
	phase string
	start time.Time
}

func (w *serverWatch) missing(now time.Time, kind string) bool {
	if w.down.IsZero() {
		w.down = now
	}

	if kind == awg.TargetContainer && now.Sub(w.down) < serverStartupGrace || now.Before(w.next) {
		return false
	}

	serverRestartPauses := [...]time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute}
	w.next = now.Add(serverRestartPauses[min(w.retries, len(serverRestartPauses)-1)])
	w.retries++

	return true
}

// watchServer runs under targetMu. A restart can replace a container's network namespace.
func (p *Panel) watchServer(ctx context.Context, n *network) bool {
	t := n.target
	if t.Kind == awg.TargetDemo {
		n.serverEngine = awg.EngineGo
		return true
	}

	w := &p.serverWatch

	key := t.Kind + ":" + t.Name + ":" + t.Interface
	if w.target != key {
		*w = serverWatch{target: key}
	}

	p.allowKernelRetry(ctx, t)

	if t.Kind != awg.TargetContainer || t.PID > 0 {
		link, err := t.Net(ctx, "", "ip", "-details", "link", "show", "dev", t.Interface)
		if ctx.Err() == nil && err == nil && link != "" {
			*w = serverWatch{target: key}
			n.serverEngine = detectServerEngine(t, link)
			p.trackServerModule(n.serverEngine, moduleInfo())

			return true
		}
	}

	if ctx.Err() != nil {
		n.issue = ctx.Err()
		return false
	}

	restart := w.missing(time.Now(), t.Kind)
	n.serverDown = w.down
	n.issue = errors.New("AmneziaWG server interface is unavailable")

	if !restart {
		return false
	}

	p.addEvent(keyServer, keyWarn, fmt.Sprintf("Restarting AmneziaWG because %s is missing.", t.Interface))

	if w.retries > kernelRestartLimit && data.Bool(moduleInfo()["loaded"]) {
		if err := p.fallbackServerEngine(ctx, t); err != nil {
			p.addEvent(keyServer, keyError, "Could not switch AmneziaWG to the Go engine: "+err.Error())
		}
	}

	if err := t.Restart(ctx); err != nil {
		n.issue = fmt.Errorf("restart AmneziaWG: %w", err)
		p.addEvent(keyServer, keyError, n.issue.Error())

		return false
	}

	p.routes.ServerRestarted()
	p.wake()

	return false
}

func (p *Panel) fallbackServerEngine(ctx context.Context, t *awg.Target) error {
	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	st := p.engineSettings()
	if st[keyDisabled] != nil || st["choice"] == awg.EngineGo {
		if t.Managed {
			return nil
		}

		return t.EnableUserspaceSelection(ctx)
	}

	choice, err := t.EngineChoice(ctx)
	if err != nil {
		return err
	}
	// The managed image already supports the engine stored in SQLite.
	if !t.Managed {
		if err := t.EnableUserspaceSelection(ctx); err != nil {
			return err
		}
	}

	if choice == awg.EngineGo {
		return nil
	}

	if err := t.SetEngineChoice(ctx, awg.EngineGo); err != nil {
		return err
	}

	st[keyDisabled] = data.Object{"at": data.Now(), keyError: nil, "uses_marker": true}
	delete(st, "seen")
	delete(st, "lost")

	if err := p.saveEngine(st); err != nil {
		return errors.Join(err, t.SetEngineChoice(ctx, choice))
	}

	p.addEvent(keyServer, keyError, "AmneziaWG could not start on the kernel module and switched to amneziawg-go.")

	return nil
}

func (p *Panel) allowKernelRetry(ctx context.Context, t *awg.Target) {
	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	st := p.engineSettings()
	disabled := data.Map(st[keyDisabled])

	retry := data.Number(st["retry_marker"])
	if data.Bool(disabled["uses_marker"]) {
		retry = max(retry, data.Number(disabled["at"]))
	}

	if retry == 0 {
		return
	}

	job := p.engineJob()
	if job[keyState] != installjob.Done || data.Number(job["started"]) < retry {
		return
	}

	if err := t.SetEngineChoice(ctx, awg.EngineKernel); err != nil {
		return
	}

	delete(st, keyDisabled)
	delete(st, "retry_marker")

	if err := p.saveEngine(st); err != nil {
		_ = t.SetEngineChoice(ctx, awg.EngineGo)
	}
}

func (p *Panel) trackServerModule(engine string, mod data.Object) {
	if engine != awg.EngineKernel && engine != awg.EngineGo {
		return
	}

	p.engineMu.Lock()
	defer p.engineMu.Unlock()

	st := p.engineSettings()
	if st["choice"] == awg.EngineGo || st[keyDisabled] != nil {
		return
	}

	version := data.String(mod[keyVersion])

	seen := data.String(st["seen"])
	switch {
	case data.Bool(mod["ok"]) && engine == awg.EngineKernel && version != "" && (seen != version || st["lost"] != nil):
		st["seen"] = version
		delete(st, "lost")
	case !data.Bool(mod["loaded"]) && engine == awg.EngineGo && seen != "":
		delete(st, "seen")
		st["lost"] = data.Now()
	default:
		return
	}

	if p.saveEngine(st) == nil {
		if engine == awg.EngineGo {
			p.addEvent(keyServer, keyWarn, "AmneziaWG kernel module "+seen+" is unavailable. The server is running on amneziawg-go.")
		} else {
			p.addEvent(keyServer, keyInfo, "AmneziaWG is using kernel module "+version+".")
		}
	}
}

func (p *Panel) serverPhase(n network, phase string) string {
	now := time.Now()

	activity := p.serverActivity.Load()
	if activity != nil && now.Sub(activity.start) < serverSettleTime && activity.phase == phaseEngine {
		return activity.phase
	}

	if !n.serverDown.IsZero() {
		if now.Sub(n.serverDown) >= serverDownAfter {
			return phaseServerDown
		}

		return phaseServerRestart
	}

	if activity != nil && now.Sub(activity.start) < serverSettleTime {
		return activity.phase
	}

	return phase
}
