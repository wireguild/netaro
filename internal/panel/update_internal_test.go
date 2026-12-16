package panel

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/panel/update"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/store"
)

func TestDemoUpdateCompletesWithoutDocker(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.Discovery.DockerSocket = filepath.Join(p.cfg.DataDir, "unused.sock")
	synctest.Test(t, func(t *testing.T) {
		result, err := p.runUpdate(t.Context(), "")
		if job := data.Map(result); err != nil || job["state"] != "running" || job["from"] != Version || job["exit"] != nil {
			t.Fatalf("start demo update = %v, %v", result, err)
		}
		var api apiError
		if _, err := p.runUpdate(t.Context(), ""); !errors.As(err, &api) || api.status != http.StatusConflict || api.label != "err.update_running" {
			t.Errorf("second demo update = %v, want update_running", err)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if job := p.updateJob(); job["state"] != "done" || job["exit"] != 0 || !slices.Contains(data.Strings(job["log"]), "exit=0") {
			t.Errorf("completed demo update = %v", job)
		}
	})
}

func TestUpdateOperationRecoversAcrossGatewayRestart(t *testing.T) {
	p := openDemoPanel(t)
	id := data.Token(opstate.CommandIDBytes)
	op := operations.Record{
		ID: id, Kind: "system/updates", State: "running", Started: time.Now().UTC(),
		Epoch: "before-restart",
	}
	if err := p.journal.Save(op); err != nil {
		t.Fatal(err)
	}
	storage := p.runtimeStorage()
	job := data.Object{"operationId": id, "started": data.Now(), "from": "0.1.0", "to": "0.1.1"}
	if err := storage.WriteJSON(update.JobFile, job); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(p.cfg.DataDir, update.LogFile)
	if err := os.WriteFile(log, []byte("Replacing gateway\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "running" {
		t.Fatalf("in-progress installation after restart = %+v, %v", got, err)
	}
	if err := os.WriteFile(log, []byte("Gateway started\nexit=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "succeeded" || data.Map(got.Result)["to"] != "0.1.1" {
		t.Fatalf("completed installation after restart = %+v, %v", got, err)
	}
	if err := p.checkpointPreviousInstaller(t.Context(), "system/updates", p.updateJob()); err != nil {
		t.Fatal(err)
	}
	job["operationId"] = data.Token(opstate.CommandIDBytes)
	if err := storage.WriteJSON(update.JobFile, job); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "succeeded" || got.Finished == nil {
		t.Fatalf("completed installation after a later job = %+v, %v", got, err)
	}
}

func TestKernelInstallationReceiptFollowsInstallerAfterManagerRestart(t *testing.T) {
	p := openDemoPanel(t)
	id := data.Token(opstate.CommandIDBytes)
	const kind = "server/engine/installations"
	op := operations.Record{
		ID: id, Kind: kind, State: "running", Started: time.Now().UTC(),
		Epoch: "before-restart",
	}
	if err := p.journal.Save(op); err != nil {
		t.Fatal(err)
	}
	if err := p.saveEngine(data.Object{"job": data.Object{"operationId": id, "started": data.Now()}}); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "running" {
		t.Fatalf("installing after manager restart = %+v, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(p.cfg.DataDir, kernelLogFile), []byte("Kernel installer failed\nexit=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "failed" {
		t.Fatalf("failed installer after manager restart = %+v, %v", got, err)
	}
	if err := p.checkpointPreviousInstaller(t.Context(), kind, p.engineJob()); err != nil {
		t.Fatal(err)
	}
	if err := p.saveEngine(data.Object{}); err != nil {
		t.Fatal(err)
	}
	if got, err := p.readOperation(id); err != nil || got.State != "failed" || got.Finished == nil {
		t.Fatalf("previous installer result after log reset = %+v, %v", got, err)
	}
}

func TestRunUpdateStartsOnlyOneJob(t *testing.T) {
	t.Run("branch", func(t *testing.T) { checkUpdateJob(t, "unstable", "0123456789abcdef0123456789abcdef01234567") })
	t.Run("implicit release", func(t *testing.T) { checkUpdateJob(t, "stable", "") })
	t.Run("pinned", func(t *testing.T) {
		checkUpdateJob(t, "stable", "https://github.com/fixture/netaro/releases/tag/v999.0.0")
	})
}

func TestUnstableUpdateChecksMasterDirectly(t *testing.T) {
	p, err := Open(Config{DataDir: t.TempDir(), Password: "native-demo", Repository: "fixture/netaro"})
	if err != nil {
		t.Fatalf("open panel: %v", err)
	}
	if _, err := p.setUpdateChannel("unstable"); err != nil {
		t.Fatal(err)
	}
	const revision = "0123456789abcdef0123456789abcdef01234567"
	const source = "https://api.github.com/repos/fixture/netaro/commits/master"
	var requests []string
	offline := false
	useTestTransport(t, func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.Method+" "+req.URL.String())
		if req.Method != http.MethodGet {
			return nil, fmt.Errorf("unexpected update method %s", req.Method)
		}
		if offline {
			return nil, errors.New("test service unavailable")
		}
		switch req.URL.String() {
		case source:
			return testHTTPResponse(http.StatusOK, revision), nil
		default:
			return nil, fmt.Errorf("unexpected update endpoint: %s", req.URL)
		}
	})
	results := make(chan data.Object, 10)
	for range cap(results) {
		go func() { results <- p.checkUpdate(t.Context()) }()
	}
	cached := 0
	for range cap(results) {
		got := <-results
		if got["latest"] != revision || got["available"] != true || got["error"] != nil {
			t.Errorf("unexpected update status %v", got)
		}
		if data.Number(got["retry_after"]) > 0 {
			cached++
		}
	}
	if cached != 9 || !slices.Equal(requests, []string{"GET " + source}) {
		t.Fatalf("cached %d requests %v", cached, requests)
	}
	p.nextUpdateLookup = time.Time{} // Simulate restart with only the saved check.
	if got := p.checkUpdate(t.Context()); data.Number(got["retry_after"]) <= 0 || len(requests) != 1 {
		t.Fatalf("lost cooldown after restart: %v", got)
	}
	p.nextUpdateLookup = time.Now().Add(-time.Second)
	if events, _, _ := p.eventView(true); len(events) != 1 || events[0]["msg"] != "Netaro "+revision+" is available." {
		t.Errorf("update announcements = %v, want one announcement for the revision", events)
	}
	offline = true
	if got := p.checkUpdate(t.Context()); got["latest"] != revision || got["available"] != true || got["error"] == nil {
		t.Errorf("update check after service failure = %v, want cached update and an error", got)
	}
	if _, err := p.setUpdateChannel("stable"); err != nil {
		t.Fatal(err)
	}
	if got := p.updateStatus(); got["latest"] != nil || got["available"] != false {
		t.Errorf("status after changing the branch = %v, want no cached update", got)
	}
	if got := p.checkUpdate(t.Context()); got["latest"] != nil || data.Number(got["retry_after"]) <= 0 || len(requests) != 2 {
		t.Fatalf("channel change bypassed cooldown: %v %v", got, requests)
	}
	p.nextUpdateLookup = time.Now().Add(-time.Second)
	if got := p.checkUpdate(t.Context()); got["latest"] != nil || got["available"] != false || got["error"] == nil {
		t.Errorf("offline check for the new branch = %v, want only an error", got)
	}
	nextRepo := p.config()
	nextRepo.Repository = "invalid"
	p.activeConfig.Store(&nextRepo)
	if got := p.updateStatus(); got["latest"] != nil || got["available"] != false || got["error"] != nil {
		t.Errorf("status with repository unset = %v, want no update or lookup error", got)
	}
}

func TestStagedUpdateRejectsDifferentRelease(t *testing.T) {
	p := openDemoPanel(t)
	if _, err := p.runReleaseUpdate(t.Context(), "", "different"); err == nil || p.updateJob()["state"] != "idle" {
		t.Fatal("unexpected installation")
	}
}

func TestKernelResultIdentity(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	p := &Panel{cfg: Config{DataDir: dir}, db: db}
	job := data.Object{"operationId": "first", "started": data.Now()}
	log := filepath.Join(dir, kernelLogFile)
	if err := p.saveEngine(data.Object{"job": job}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, []byte("exit=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := p.engineJob(); got[keyExit] != 1 {
		t.Fatalf("first installer result = %v", got)
	}
	if err := os.WriteFile(log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := p.engineJob(); got[keyExit] != 1 {
		t.Fatalf("missing cached result = %v", got)
	}
	job["operationId"] = "second"
	if err := p.saveEngine(data.Object{"job": job}); err != nil {
		t.Fatal(err)
	}
	if got := p.engineJob(); got[keyState] != "running" || got[keyExit] != nil {
		t.Fatalf("second installer result = %v", got)
	}
}

func TestKernelJobChangesDuringLogRead(t *testing.T) {
	p := &Panel{cfg: Config{DataDir: t.TempDir()}}
	started := data.Now()
	save := func(id string) {
		t.Helper()
		if err := p.saveEngine(data.Object{"job": data.Object{"operationId": id, "started": started}}); err != nil {
			t.Fatal(err)
		}
	}
	save("previous")
	changed := false
	got := p.engineJobWithLog(func(string) []string {
		if !changed {
			changed = true
			save("next")
			return []string{"exit=1"}
		}
		return []string{"Starting"}
	})
	if got["operationId"] != "next" || got[keyState] != "running" || got[keyExit] != nil {
		t.Fatalf("job changed during log read: %v", got)
	}
}

func checkUpdateJob(t *testing.T, channel, release string) {
	const branch = "master"
	t.Helper()
	dir, err := os.MkdirTemp("", "netaro-update-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	mount := filepath.Join(dir, "data")
	runtimeDir := filepath.Join(mount, "runtime")
	socket := filepath.Join(dir, "engine.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("Unix socket bind unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	firstLookup, resume := make(chan struct{}), make(chan struct{})
	var requests atomic.Int32
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/containers/netaro/json" {
			http.NotFound(w, r)
			return
		}
		if requests.Add(1) == 1 {
			close(firstLookup)
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		}
		if _, err := fmt.Fprintf(w, `{"Config":{"Labels":{"com.docker.compose.project.working_dir":"/opt/netaro"}},"Mounts":[{"Source":"/srv/netaro/data","Destination":%q}]}`, mount); err != nil {
			t.Errorf("write Docker lookup response: %v", err)
		}
	})}}
	server.Start()
	t.Cleanup(server.Close)
	p, err := Open(Config{DataDir: runtimeDir, Password: "native-demo", Repository: "fixture/netaro", Branch: branch,
		Discovery: awg.Discovery{DockerSocket: socket}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.setUpdateChannel(channel); err != nil {
		t.Fatal(err)
	}
	check := data.Object{"latest": "999.0.0", "repository": "fixture/netaro", "branch": branch, "channel": channel, "release_tag": "v999.0.0"}
	if channel == "unstable" {
		check["latest"] = release
		delete(check, "release_tag")
	}
	if err := datafile.Write(filepath.Join(runtimeDir, update.CheckFile), check); err != nil {
		t.Fatal(err)
	}
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["own_src"] = "127.0.0.1"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.network.value.plan.Sources = map[string]router.SourceRoute{"127.0.0.1": {Up: true}}
	const launch = `#!/bin/bash
mkdir "$NETARO_TEST_UPDATE_JOB" || exit 1
printf '%s\n' "$@" >"$NETARO_TEST_UPDATE_JOB/args"
printf '%s\n' "${@: -5}" >"$NETARO_TEST_UPDATE_JOB/source"
`
	if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte(launch), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_TEST_UPDATE_JOB", filepath.Join(dir, "job"))
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := p.runReleaseUpdate(t.Context(), "", release); first <- err }()
	select {
	case <-firstLookup:
	case <-time.After(4 * time.Second):
		close(resume)
		t.Fatal("first update did not reach Docker")
	}
	// Discovery is part of the critical section. Checking while it is blocked
	// does not depend on when the scheduler runs the second caller.
	if p.updateRunMu.TryLock() {
		p.updateRunMu.Unlock()
		t.Error("update lock was released before the Docker lookup completed")
	}
	go func() { _, err := p.runReleaseUpdate(t.Context(), "", release); second <- err }()
	close(resume)
	var successes, conflicts int
	for _, result := range []chan error{first, second} {
		select {
		case err := <-result:
			var problem apiError
			switch {
			case err == nil:
				successes++
			case errors.As(err, &problem) && problem.status == http.StatusConflict && problem.label == "err.update_running":
				conflicts++
			default:
				t.Errorf("unexpected update result: %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("update request did not finish")
		}
	}
	if successes != 1 || conflicts != 1 || p.updateJob()["state"] != "running" {
		t.Errorf("successes=%d conflicts=%d job=%v, want one running update", successes, conflicts, p.updateJob())
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("Docker lookups = %d, want one for the accepted update", got)
	}
	wantArchive := "https://github.com/fixture/netaro/releases/download/v999.0.0/netaro.tar.gz"
	if channel == "unstable" {
		wantArchive = "https://codeload.github.com/fixture/netaro/tar.gz/" + release
	}
	args, err := os.ReadFile(filepath.Join(dir, "job", "args"))
	if err != nil || !slices.Contains(strings.Split(string(args), "\n"), "--setenv=AWGR_SRC_URL="+wantArchive) {
		t.Fatalf("installer arguments missing pinned archive: args=%q, read error=%v", args, err)
	}
	if source, err := os.ReadFile(filepath.Join(dir, "job", "source")); err != nil || string(source) != "/opt/netaro\n/srv/netaro/data/runtime/update.log\nfixture/netaro\n"+branch+"\n127.0.0.1\n" {
		t.Errorf("installer source = %q, err=%v", source, err)
	}
}

func TestAutomaticUpdateDelay(t *testing.T) {
	status := data.Object{"interval_hours": 24, "checked": 100}
	if updateDelay(status, 100+3600) != 23*time.Hour || updateDelay(status, 100+86400) != 0 {
		t.Fatal("incorrect daily schedule")
	}
	status["interval_hours"] = 48
	if updateDelay(status, 100+86400) != 24*time.Hour {
		t.Fatal("interval change ignored")
	}
}
