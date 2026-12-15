//go:build linux

package awg

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/dockerapi"
	"github.com/wireguild/netaro/internal/store"
)

// The shell driver recreates dockerd between these phases. The same test can
// run across a VM reboot by setting NETARO_TEST_HOST_REBOOT=1 in verify.
func TestExternalAWGEngineRestart(t *testing.T) {
	phase := os.Getenv("NETARO_TEST_DAEMON_PHASE")
	if phase == "" {
		t.Skip("run tests/external_restart_test.sh in an isolated Docker daemon")
	}
	image := os.Getenv("NETARO_TEST_EXTERNAL_RESTART_IMAGE")
	for i, fixture := range []struct {
		name, policy string
		stop, resume bool
	}{
		{"always-stopped", "always", true, true},
		{"unless-stopped", "unless-stopped", true, false},
		{"unless-running", "unless-stopped", false, true},
		{"failure-running", "on-failure", false, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			name := "external-reboot-" + fixture.name
			dir := filepath.Join("/e2e", fixture.name)
			port := 52000 + i
			bridge := fixture.name == "always-stopped"
			d := Discovery{DockerSocket: "/proc/1/root/run/docker.sock", HostRoot: "/proc/1/root", DataDir: filepath.Join(dir, "data"), Container: name}
			if os.Getenv("NETARO_TEST_SQLITE_STATE") == "1" {
				db, err := store.Open(filepath.Join(d.DataDir, "node.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer cleanup.Close(db)
				d.Database = db
			}
			call := func(method, path string, input, out any) {
				t.Helper()
				if err := dockerapi.Do(t.Context(), d.DockerSocket, method, path, input, out); err != nil {
					t.Fatal(err)
				}
			}
			inspect := func() containerStatus {
				t.Helper()
				var status containerStatus
				call(http.MethodGet, recoveryContainerPath(name)+"/json", nil, &status)
				return status
			}
			bootFile := filepath.Join(dir, "boot")
			switch phase {
			case "prepare":
				if err := os.MkdirAll(d.DataDir, 0o700); err != nil {
					t.Fatal(err)
				}
				host := data.Object{"NetworkMode": "host", "RestartPolicy": externalRestartPolicy{Name: fixture.policy}}
				create := data.Object{
					"Image": image, "Entrypoint": []string{"/bin/sh", "-ec"},
					"Cmd": []string{`trap 'exit 42' TERM; while :; do sleep .1; done`}, "HostConfig": host,
				}
				if bridge {
					key := fmt.Sprintf("%d/udp", port)
					create["ExposedPorts"] = data.Object{key: data.Object{}}
					host["NetworkMode"] = "bridge"
					host["PortBindings"] = map[string][]udpPublication{key: {{HostPort: strconv.Itoa(port)}}}
				}
				call(http.MethodPost, "/containers/create?name="+name, create, nil)
				call(http.MethodPost, recoveryContainerPath(name)+"/start", nil, nil)
				status := inspect()
				target := &Target{ContainerID: status.ID, PID: status.State.PID, Name: name, ExternalContainer: true, DockerSocket: d.DockerSocket, DataDir: d.DataDir, Database: d.Database}
				if err := d.ManageExternalRestart(t.Context(), target, port); err != nil {
					t.Fatal(err)
				}
				if err := target.ReadyIngress(t.Context(), port, false); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(bootFile, []byte(restartBootID()), 0o600); err != nil {
					t.Fatal(err)
				}
				if fixture.stop {
					call(http.MethodPost, recoveryContainerPath(name)+"/stop?t=3", nil, nil)
				}
			case "verify":
				status := inspect()
				if status.State.Status != "exited" || status.HostConfig.RestartPolicy.Name != "no" {
					t.Fatalf("Docker started AWG independently: status=%s, policy=%s", status.State.Status, status.HostConfig.RestartPolicy.Name)
				}
				if !fixture.stop && status.State.ExitCode == 0 {
					t.Fatal("fixture did not exit with a failure when Docker stopped")
				}
				boot, err := os.ReadFile(bootFile)
				if err != nil {
					t.Fatal(err)
				}
				if reboot := os.Getenv("NETARO_TEST_HOST_REBOOT") == "1"; (string(boot) != restartBootID()) != reboot {
					t.Fatalf("unexpected kernel generation, expected host reboot=%t", reboot)
				}
				if !fixture.resume {
					for range 2 {
						if name, err := d.RecoverExternalRestart(t.Context()); err != nil || name != "" {
							t.Fatalf("unexpected recovery of stopped container: %q, %v", name, err)
						}
					}
					return
				}
				if got, err := d.RecoverExternalRestart(t.Context()); err != nil || got != name {
					t.Fatalf("managed resume after restart: %q, %v", got, err)
				}
				if !inspect().State.Running {
					t.Fatal("container was not resumed")
				}
				families := []string{"inet"}
				if bridge {
					families = append(families, "bridge")
				}
				for _, family := range families {
					out, err := exec.CommandContext(t.Context(), "nft", "list", "table", family, ingressTable).CombinedOutput()
					if err != nil || !strings.Contains(string(out), fmt.Sprintf("udp dport %d drop", port)) {
						t.Fatalf("resumed without saved %s ingress protection: %s (%v)", family, out, err)
					}
				}
			default:
				t.Fatalf("invalid Docker restart test phase %q", phase)
			}
		})
	}
}
