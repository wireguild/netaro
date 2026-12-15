package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	configfile "github.com/wireguild/netaro/internal/installer/config"
)

func TestDemoConfigUsesLoopbackAndKeepsTrafficOptional(t *testing.T) {
	dir := t.TempDir()
	for _, traffic := range []bool{false, true} {
		cfg, err := DemoConfig(dir, 8181, traffic)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Discovery.Demo || cfg.DemoTraffic != traffic ||
			cfg.Host != "127.0.0.1" || cfg.Port != "8181" ||
			cfg.DataDir != dir || cfg.Discovery.DataDir != dir {
			t.Fatalf("unexpected demo configuration for traffic=%t", traffic)
		}
	}
}

func TestLoadDemoConfigIsolatedDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netaro.conf")
	write := func(config string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("DRY_RUN=1\n")
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("demo configuration inherited the default data directory")
	}

	write("DRY_RUN=1\nDATA_DIR=" + filepath.Join(dir, "data") + "\n")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "127.0.0.1" {
		t.Errorf("demo config listens on %q by default, want loopback", cfg.Host)
	}
}

func TestConfigDemoModeUsesSingleBooleanValue(t *testing.T) {
	for _, tt := range []struct {
		name, value string
		demo        bool
	}{
		{"one", "1", true}, {"mixed_case_with_spaces", " TrUe ", true}, {"yes", "yes", true}, {"on", "on", true},
		{"zero", "0", false}, {"empty", "", false}, {"two_values", "true|yes", false}, {"all_values", "1|true|yes|on", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parseConfig(configfile.Values{"DRY_RUN": tt.value})
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Discovery.Demo; got != tt.demo {
				t.Errorf("DRY_RUN=%q enabled demo=%t, want %t", tt.value, got, tt.demo)
			}
		})
	}
}

func TestDemoTrafficRequiresDryRunAndOptIn(t *testing.T) {
	for _, mode := range []string{"0", "1"} {
		for _, traffic := range []string{"0", "1"} {
			cfg, err := parseConfig(configfile.Values{"DRY_RUN": mode, "DEMO_TRAFFIC": traffic})
			if err != nil {
				t.Fatal(err)
			}
			if want := mode == "1" && traffic == "1"; cfg.DemoTraffic != want {
				t.Errorf("DRY_RUN=%s DEMO_TRAFFIC=%s: simulation = %t, want %t", mode, traffic, cfg.DemoTraffic, want)
			}
		}
	}
}

func TestConfigDoesNotOverflowReconcileInterval(t *testing.T) {
	for _, tt := range []struct {
		name, env string
		want      time.Duration
	}{
		{"overflows_duration", "9223372036854775807", 0},
		{"overflows_with_command_grace", "9223372036", 0},
		{"valid_interval", "17", 17 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parseConfig(configfile.Values{"RECONCILE_INTERVAL": tt.env})
			if (err != nil) != (tt.want == 0) {
				t.Fatalf("parse interval: %v", err)
			}
			if got := cfg.Interval; got != tt.want {
				t.Errorf("RECONCILE_INTERVAL=%q produced %v, want %v", tt.env, got, tt.want)
			}
		})
	}
}

func TestConfigCapturesRoutingOptions(t *testing.T) {
	cfg, err := parseConfig(configfile.Values{
		"EXIT_ENGINE": "go", "SNI_PROXY_PORT": "18443",
		"EXIT_CHECK_INTERVAL": "15", "EXIT_FAILURE_THRESHOLD": "4",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Routing.ExitEngineFor(awg.EngineKernel); got != awg.EngineGo || cfg.Routing.SNIProxyPort != 18443 {
		t.Errorf("captured routing options = %+v, effective engine = %q", cfg.Routing, got)
	}
	if cfg.Routing.ExitCheckInterval != 15*time.Second || cfg.Routing.ExitFailureThreshold != 4 {
		t.Errorf("captured exit health options = %+v", cfg.Routing)
	}
	fallback, err := parseConfig(configfile.Values{"EXIT_ENGINE": "auto"})
	if err != nil {
		t.Fatal(err)
	}
	defaults := fallback.Routing
	if got := defaults.ExitEngineFor(awg.EngineKernel); got != awg.EngineKernel || defaults.SNIProxyPort != 0 {
		t.Errorf("default routing options = %+v, effective engine = %q", defaults, got)
	}
	if defaults.ExitCheckInterval != 0 || defaults.ExitFailureThreshold != 0 {
		t.Errorf("exit health overrides should be unset, got %+v", defaults)
	}
}

func TestConfigRejectsInvalidExitHealthOptions(t *testing.T) {
	for _, key := range []string{"EXIT_CHECK_INTERVAL", "EXIT_FAILURE_THRESHOLD"} {
		for _, raw := range []string{"0", "-1", "1.5", "9223372036854775808"} {
			_, err := parseConfig(configfile.Values{key: raw})
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%q: expected an error naming the setting, got %v", key, raw, err)
			}
		}
	}

	if _, err := parseConfig(configfile.Values{"EXIT_CHECK_INTERVAL": "9223372037"}); err == nil {
		t.Error("accepted an exit check interval that overflows time.Duration")
	}
}

func TestConfigFindsCurrentHostDockerSocket(t *testing.T) {
	for _, tt := range []struct {
		values configfile.Values
		want   string
	}{
		{configfile.Values{}, "/proc/1/root/run/docker.sock"},
		{configfile.Values{"DOCKER_SOCK": "/var/run/docker.sock"}, "/proc/1/root/run/docker.sock"},
		{configfile.Values{"DOCKER_SOCK": "/custom/docker.sock"}, "/custom/docker.sock"},
		{configfile.Values{"HOST_ROOT": ""}, ""},
	} {
		cfg, err := parseConfig(tt.values)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Discovery.DockerSocket != tt.want {
			t.Errorf("%v: Docker socket = %q, want %q", tt.values, cfg.Discovery.DockerSocket, tt.want)
		}
	}
}
