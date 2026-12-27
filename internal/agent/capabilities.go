package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func moduleAvailable(ctx context.Context, name string) bool {
	if _, e := os.Stat("/sys/module/" + name); e == nil {
		return true
	}

	_, e := runToolContext(ctx, "", "modprobe", "-n", name)

	return e == nil
}

// Minimal containers often have no module tree. Creating a down, unconfigured
// link triggers kernel autoload. Only remove the link if creation succeeded.
func wireGuardAvailable(ctx context.Context) bool {
	if moduleAvailable(ctx, domain.KindWireGuard) {
		return true
	}

	// Once started, let the probe remove its temporary link even on shutdown.
	return ctx.Err() == nil && probeWireGuard(runTool)
}

func probeWireGuard(run func(string, string, ...string) (string, error)) bool {
	name := "ntwg" + rand.Text()[:10]
	if _, err := run("", "ip", "link", "add", "dev", name, "type", domain.KindWireGuard); err != nil {
		return false
	}

	_, err := run("", "ip", "link", "del", "dev", name)

	return err == nil
}

func inspectBuild(image string) error {
	return inspectBuildContext(context.Background(), image)
}

func inspectBuildContext(ctx context.Context, image string) error {
	if !imageID.MatchString(image) {
		return domain.ErrInvalid
	}

	info, e := runToolContext(ctx, "", "docker", "image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", image)
	if e != nil {
		return e
	}

	if info != image+" linux/"+runtime.GOARCH {
		return domain.ErrInvalid
	}

	return nil
}

func kernelAWGAvailable() bool {
	return kernelAWGAvailableContext(context.Background())
}

func kernelAWGAvailableContext(ctx context.Context) bool {
	_, err := exec.LookPath(domain.FamilyAWG)
	return err == nil && moduleAvailable(ctx, "amneziawg")
}

// A version string cannot establish that both awg and the loaded module
// understand the 3.1 attributes. Probe an isolated down link with no peers.
func probeAWG31(run func(string, string, ...string) (string, error)) bool {
	name := "ntaw" + rand.Text()[:10]
	if _, err := run("", "ip", "link", "add", "dev", name, "type", "amneziawg"); err != nil {
		return false
	}

	var key [32]byte
	rand.Read(key[:])
	header := base64.StdEncoding.EncodeToString(key[:])
	config := "[Interface]\n" + awgParams(domain.LinkSpec{Kind: domain.KindAWG31}, header)
	_, setErr := run(config, "awg", "setconf", name, "/dev/stdin")

	var confirmed bool

	if setErr == nil {
		output, err := run("", "awg", "showconf", name)
		confirmed = err == nil && strings.Contains("\n"+output+"\n", "\nHeaderProtectionKey = "+header+"\n")
	}

	_, err := run("", "ip", "link", "del", "dev", name)

	return err == nil && confirmed
}

func kernelCompatible(kind string, run func(string, string, ...string) (string, error)) bool {
	return (domain.Resource{Kind: kind}).SupportsKernelAWG() && (kind != domain.KindAWG31 || probeAWG31(run))
}

func detect() []syncwire.Capability {
	return detectContext(context.Background())
}

func detectContext(ctx context.Context) []syncwire.Capability {
	if ctx.Err() != nil {
		return nil
	}

	list := make([]syncwire.Capability, 0, len(domain.Protocols))

	_, tunErr := os.Stat("/dev/net/tun")

	wg := wireGuardAvailable(ctx)
	if ctx.Err() != nil {
		return nil
	}

	kernel := kernelAWGAvailableContext(ctx)

	if ctx.Err() != nil {
		return nil
	}

	xfrm := moduleAvailable(ctx, "xfrm_interface")
	builds := map[string]bool{}

	for _, kind := range slices.Sorted(maps.Keys(domain.Protocols)) {
		if ctx.Err() != nil {
			return nil
		}

		v := domain.Resource{Kind: kind}
		c := syncwire.Capability{Engine: kind, Build: resourceImage(v), Features: []string{domain.FamilyIPv4}}

		if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
			c.Features = append(c.Features, domain.FamilyIPv6)
		}

		c.Features = append(c.Features, domain.Protocols[kind].Encodings()...)
		if v.IsProxy() {
			c.Features = append(c.Features, "stats")
		}

		if v.IsIKE() {
			c.Features = append(c.Features, "xfrm", "vici")
		}

		if v.ImageVar() == "" {
			version, e := runToolContext(ctx, "", "wg", "--version")
			if e != nil || !wg {
				c.Unavailable = "wireguard kernel or wg unavailable"
			} else {
				c.Build = version
			}
		} else {
			if _, ok := builds[c.Build]; !ok {
				builds[c.Build] = inspectBuildContext(ctx, c.Build) == nil
			}

			if !builds[c.Build] {
				c.Unavailable = v.ImageVar() + " unavailable or wrong platform"
				if c.Build == "" {
					c.Unavailable = v.ImageVar() + " not configured or not pinned for linux/" + runtime.GOARCH
				}

				c.Build = ""
			}

			if v.IsIKE() && !xfrm {
				c.Unavailable = "XFRM unavailable"
			}

			if !v.IsProxy() && tunErr != nil {
				c.Unavailable = "TUN unavailable"
			}
		}

		// Avoid starting an AWG probe after cancellation. Once started,
		// it must finish removing its temporary link, just like WireGuard.
		finishCapability(&c, kernel && ctx.Err() == nil && kernelCompatible(kind, runTool))
		list = append(list, c)
	}

	return list
}

func finishCapability(c *syncwire.Capability, kernel bool) {
	if kernel {
		c.Features = append(c.Features, syncwire.FeatureKernelAWG)
		if c.Unavailable != "" {
			c.Unavailable = ""
			c.Build = domain.KernelBuild
		}
	}

	for _, tool := range []string{"ip", "nft"} {
		if _, e := exec.LookPath(tool); e != nil {
			c.Unavailable = tool + " unavailable"
		}
	}

	if c.Unavailable != "" {
		c.Features = nil
	}
}

// CheckEngines runs the same probes as a gateway before switching releases.
func CheckEngines(ctx context.Context, keys []string) error {
	caps := detectContext(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}

	return checkEngines(caps, keys)
}

func checkEngines(caps []syncwire.Capability, keys []string) error {
	for _, key := range append([]string{""}, keys...) {
		found := 0

		for _, c := range caps {
			p, ok := domain.Protocols[c.Engine]
			if !ok || p.ImageVar != key {
				continue
			}

			found++

			if c.Unavailable != "" {
				return fmt.Errorf("%s: %s", c.Engine, c.Unavailable)
			}

			// Kernel AWG alone cannot replace a configured userspace engine.
			if key != "" && (c.Build == "" || c.Build != os.Getenv(key)) {
				return fmt.Errorf("%s: incompatible engine image", c.Engine)
			}
		}

		expected := 0

		for _, protocol := range domain.Protocols {
			if protocol.ImageVar == key {
				expected++
			}
		}

		if found == 0 || found != expected {
			return fmt.Errorf("missing gateway capability for %q", key)
		}
	}

	return nil
}
