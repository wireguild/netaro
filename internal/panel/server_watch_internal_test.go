package panel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

func TestKernelInstallerStatusReadsResultAfterLongLog(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.saveEngine(data.Object{"job": data.Object{"started": data.Now()}}); err != nil {
		t.Fatal(err)
	}
	log := strings.Repeat("compiling kernel module\n", 60000) + "exit=0\n"
	if err := atomicfile.Write(filepath.Join(p.cfg.DataDir, "kernel.log"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	if job := p.engineJob(); job["state"] != "done" || job["exit"] != 0 {
		t.Errorf("kernel installer status = %v, want completed job with exit=0", job)
	}
}

func TestServerWatchAppliesContainerGraceAndRestartBackoff(t *testing.T) {
	now := time.Now()
	var host, container serverWatch
	if !host.missing(now, awg.TargetHost) || host.missing(now.Add(time.Second), awg.TargetHost) {
		t.Fatal("host should restart immediately and then observe backoff")
	}
	if container.missing(now, awg.TargetContainer) || container.missing(now.Add(29*time.Second), awg.TargetContainer) {
		t.Fatal("container should wait until the startup grace has passed")
	}
	if !container.missing(now.Add(30*time.Second), awg.TargetContainer) ||
		container.missing(now.Add(89*time.Second), awg.TargetContainer) ||
		!container.missing(now.Add(90*time.Second), awg.TargetContainer) ||
		!container.next.Equal(now.Add(210*time.Second)) {
		t.Fatalf("unexpected container restart schedule: %+v", container)
	}
}

func TestServerKernelFallbackMarkerSurvivesUntilSuccessfulRetry(t *testing.T) {
	p := openDemoPanel(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const supportedQuick = `#!/bin/bash
CONFIG_FILE="$(readlink -f "$CONFIG_FILE")"
add_if() {
	if [[ -r "${CONFIG_FILE%.conf}.netaro-engine" ]] && [[ $(<"${CONFIG_FILE%.conf}.netaro-engine") == go ]]; then
		cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"
		return
	fi
	if ! cmd ip link add "$INTERFACE" type amneziawg; then
		cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"
	fi
}
`
	if err := os.WriteFile(filepath.Join(dir, "awg-quick"), []byte(supportedQuick), 0o700); err != nil {
		t.Fatal(err)
	}
	target := &awg.Target{Kind: awg.TargetHost, Dir: dir, Interface: awg.DefaultInterface, HostLocal: true}
	if err := os.WriteFile(target.File(target.ConfigName()), []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.fallbackServerEngine(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	marker := target.File(target.EngineMarkerName())
	if got := datafile.ReadTrimmed(marker); got != awg.EngineGo {
		t.Fatalf("engine marker = %q, want %q", got, awg.EngineGo)
	}
	st := p.engineSettings()
	disabled := data.Number(data.Map(st["disabled"])["at"])
	if disabled == 0 {
		t.Fatal("fallback was not persisted")
	}
	st["job"] = data.Object{"started": disabled + 1}
	if err := p.saveEngine(st); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(p.cfg.DataDir, "kernel.log")
	if err := atomicfile.Write(log, []byte("exit=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.allowKernelRetry(t.Context(), target)
	if got := datafile.ReadTrimmed(marker); got != awg.EngineGo {
		t.Fatal("failed kernel installation cleared the fallback marker")
	}
	if err := atomicfile.Write(log, []byte("exit=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.allowKernelRetry(t.Context(), target)
	if _, err := os.Stat(marker); !os.IsNotExist(err) || p.engineSettings()["disabled"] != nil {
		t.Fatal("successful installation did not clear the fallback marker and notice")
	}
}

func TestServerModuleLossRemainsVisibleAcrossRestarts(t *testing.T) {
	p := openDemoPanel(t)
	p.trackServerModule(awg.EngineKernel, data.Object{"loaded": true, "ok": true, "version": "3.1"})
	p.trackServerModule(awg.EngineGo, data.Object{"loaded": false})
	st := p.engineSettings()
	if st["seen"] != nil || st["lost"] == nil {
		t.Fatalf("engine settings after module loss = %v", st)
	}
	p.trackServerModule(awg.EngineKernel, data.Object{"loaded": true, "ok": true, "version": "3.2"})
	if st := p.engineSettings(); st["seen"] != "3.2" || st["lost"] != nil {
		t.Fatalf("engine settings after module recovery = %v", st)
	}
}
