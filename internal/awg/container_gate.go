package awg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/dockerapi"
	"github.com/wireguild/netaro/internal/filelock"
)

const (
	ingressTable = "netaro_awg_start"
	ingressFile  = "awg-ingress.nft"
)

type udpPublication struct {
	HostIP   string `json:"HostIp"`
	HostPort string
}

// HasSavedIngress reports whether the configured runtime still contains an ingress guard.
func (d Discovery) HasSavedIngress() (bool, error) {
	_, err := d.runtime().Updated(ingressFile)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	return err == nil, err
}

// RestoreBootIngress applies the last saved host guard before Docker starts.
func (d Discovery) RestoreBootIngress(ctx context.Context) error {
	raw, err := d.runtime().Read(ingressFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if len(raw) == 0 {
		return errors.New("AWG host ingress rules are empty")
	}

	return installIngress(string(raw), ctx)
}

// GateIngress closes published UDP ingress until the routing revision is ready.
func (t *Target) GateIngress(ctx context.Context, port, replacement int) error {
	if t.Managed {
		bindings := []udpPublication{{HostPort: strconv.Itoa(port)}}
		if config.ValidPort(replacement) {
			bindings = append(bindings, udpPublication{HostPort: strconv.Itoa(replacement)})
		}

		return installIngress(ingressRules(bindings), ctx)
	}

	rules, err := t.ingressForPort(ctx, port, replacement, (Discovery{DataDir: t.DataDir, Database: t.Database}).HasExternalRestart())
	if err != nil || rules == "" {
		return err
	}

	if err := t.writeIngressFile(rules); err != nil {
		return err
	}

	return installIngress(rules, ctx)
}

// ArmSavedIngress closes the ports again when an external container exits.
func (t *Target) ArmSavedIngress(ctx context.Context) error {
	if !t.ExternalContainer || t.DataDir == "" {
		return nil
	}

	raw, err := t.runtime().Read(ingressFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil || len(raw) == 0 {
		return err
	}

	return installIngress(string(raw), ctx)
}

// ReadyIngress records the next boot's guard before releasing the live one.
func (t *Target) ReadyIngress(ctx context.Context, port int, restoreOnStop bool) error {
	if t.DataDir == "" {
		return nil
	}

	if t.ExternalContainer {
		// Serialize the final namespace check and release with managed Docker
		// starts, even if a second panel process shares this data directory.
		lock, err := filelock.Acquire(ctx, filepath.Join(t.DataDir, externalRestartFile+".lock"))
		if err != nil {
			return err
		}
		defer cleanup.Close(lock)
	}

	_, statErr := t.runtime().Updated(ingressFile)
	if !t.ExternalContainer && !t.Managed && errors.Is(statErr, os.ErrNotExist) {
		return nil
	}

	rules := ""

	if t.ExternalContainer && config.ValidPort(port) {
		var err error

		rules, err = t.ingressForPort(ctx, port, 0, (Discovery{DataDir: t.DataDir, Database: t.Database}).HasExternalRestart())
		if err != nil {
			return err
		}
	}

	if restoreOnStop {
		rules = ""
	}

	if rules != "" {
		if err := t.writeIngressFile(rules); err != nil {
			return err
		}
	}

	host := Target{HostLocal: true}

	var release strings.Builder

	for _, family := range []string{"inet", "bridge"} {
		if _, err := host.Net(ctx, "", "nft", "list", "table", family, ingressTable); err == nil {
			_, _ = fmt.Fprintf(&release, "delete table %s %s\n", family, ingressTable)
		} else if !strings.Contains(err.Error(), "No such file or directory") && !strings.Contains(err.Error(), "Address family not supported") {
			return err
		}
	}

	if release.Len() != 0 {
		if _, err := host.Net(ctx, release.String(), "nft", "-f", "-"); err != nil {
			return err
		}
	}

	if rules == "" {
		return t.writeIngressFile("")
	}

	return nil
}

// Docker can assign a different address during startup. Guard the listener port
// on each attached bridge, including direct traffic and the Docker UDP proxy.
func (t *Target) bridgeIngress(ctx context.Context, networks []string, port, replacement int, requireIsolation bool) (string, error) {
	const dockerBridgeIDPrefixBytes = 12

	var matches strings.Builder

	for _, id := range networks {
		if id == "" {
			return "", errors.New("AWG Docker network has no ID")
		}

		var network struct {
			Driver  string
			Options map[string]string
			IPAM    struct{ Config []struct{ Subnet string } }
		}
		if err := dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, "/networks/"+url.PathEscape(id), nil, &network); err != nil {
			return "", err
		}

		if network.Driver != "bridge" {
			if requireIsolation && network.Driver != "null" {
				return "", fmt.Errorf("cannot guard AWG ingress on Docker %q network", network.Driver)
			}

			continue
		}

		bridge := network.Options["com.docker.network.bridge.name"]
		if bridge == "" && len(id) >= dockerBridgeIDPrefixBytes {
			bridge = "br-" + id[:dockerBridgeIDPrefixBytes]
		}

		if !config.ValidInterface(bridge) {
			return "", errors.New("invalid AWG Docker bridge interface")
		}

		if len(network.IPAM.Config) == 0 {
			return "", errors.New("AWG Docker bridge has no IP subnets")
		}

		for _, pool := range network.IPAM.Config {
			subnet, err := netip.ParsePrefix(pool.Subnet)
			if err != nil {
				return "", fmt.Errorf("invalid AWG Docker bridge subnet: %w", err)
			}

			family := "ip"
			if subnet.Addr().Is6() {
				family = "ip6"
			}

			ports := strconv.Itoa(port)
			if config.ValidPort(replacement) && replacement != port {
				ports = fmt.Sprintf("{ %d, %d }", port, replacement)
			}

			fmt.Fprintf(&matches, "  meta obrname %q %s daddr %s udp dport %s drop\n", bridge, family, subnet.Masked(), ports)
		}
	}

	if matches.Len() == 0 {
		return "", nil
	}

	return "table bridge " + ingressTable + "\nflush table bridge " + ingressTable +
		"\ntable bridge " + ingressTable + " {\n" +
		" chain forwarded_gate { type filter hook forward priority -200; policy accept;\n" + matches.String() + " }\n" +
		" chain local_gate { type filter hook output priority -200; policy accept;\n" + matches.String() + " }\n}\n", nil
}

func (t *Target) ingressForPort(ctx context.Context, port, replacement int, requireIsolation bool) (string, error) {
	if !t.ExternalContainer || !config.ValidPort(port) {
		return "", nil
	}

	var info struct {
		containerStatus
		HostConfig struct {
			NetworkMode  string
			PortBindings map[string][]udpPublication
		}
		NetworkSettings struct {
			Ports    map[string][]udpPublication
			Networks map[string]struct{ NetworkID string }
		}
	}
	if err := dockerapi.Do(ctx, t.DockerSocket, http.MethodGet, recoveryContainerPath(t.Name)+"/json", nil, &info); err != nil {
		return "", err
	}

	if !t.matchesRunningContainer(info.containerStatus) {
		return "", errors.New("AWG container changed before its ingress could be updated")
	}

	name := strconv.Itoa(port) + "/udp"

	bindings := info.NetworkSettings.Ports[name]
	if len(bindings) == 0 {
		bindings = info.HostConfig.PortBindings[name]
	}

	bindings = slices.Clone(bindings)
	if info.HostConfig.NetworkMode == TargetHost {
		bindings = []udpPublication{{HostPort: strconv.Itoa(port)}}
	}

	if config.ValidPort(replacement) {
		if len(bindings) == 0 && !strings.HasPrefix(info.HostConfig.NetworkMode, "container:") {
			bindings = append(bindings, udpPublication{HostPort: strconv.Itoa(replacement)})
		}

		for _, pub := range bindings {
			pub.HostPort = strconv.Itoa(replacement)
			bindings = append(bindings, pub)
		}
	}

	rules := ingressRules(bindings)
	if info.HostConfig.NetworkMode == TargetHost {
		return rules, nil
	}

	if requireIsolation && strings.HasPrefix(info.HostConfig.NetworkMode, "container:") {
		return "", errors.New("cannot guard AWG ingress in a shared Docker network namespace")
	}

	networks := make([]string, 0, len(info.NetworkSettings.Networks))
	for _, name := range slices.Sorted(maps.Keys(info.NetworkSettings.Networks)) {
		networks = append(networks, info.NetworkSettings.Networks[name].NetworkID)
	}

	bridge, err := t.bridgeIngress(ctx, networks, port, replacement, requireIsolation)

	return rules + bridge, err
}

func (t *Target) writeIngressFile(rules string) error {
	if t.DataDir == "" {
		return nil
	}

	raw := []byte(rules)
	if rules == "" {
		return t.runtime().Remove(ingressFile)
	}

	if previous, _ := t.runtime().Read(ingressFile); bytes.Equal(previous, raw) {
		return nil
	}

	return t.runtime().Write(ingressFile, raw)
}

func ingressRules(publications []udpPublication) string {
	var matches strings.Builder

	ports := make(map[int]bool)

	for _, binding := range publications {
		port, err := strconv.Atoi(binding.HostPort)
		if err != nil || !config.ValidPort(port) {
			continue
		}

		ip, err := netip.ParseAddr(binding.HostIP)
		switch {
		case binding.HostIP == "" || err == nil && ip.IsUnspecified():
			ports[port] = true
		case err == nil && ip.Zone() == "":
			ip = ip.Unmap()

			family := "ip"
			if ip.Is6() {
				family = "ip6"
			}

			_, _ = fmt.Fprintf(&matches, "  fib daddr type local %s daddr %s udp dport %d drop\n", family, ip, port)
		}
	}

	for _, port := range slices.Sorted(maps.Keys(ports)) {
		_, _ = fmt.Fprintf(&matches, "  fib daddr type local udp dport %d drop\n", port)
	}

	if matches.Len() == 0 {
		return ""
	}

	return "table inet " + ingressTable + "\nflush table inet " + ingressTable +
		"\ntable inet " + ingressTable + " {\n" +
		" chain gate { type filter hook prerouting priority -110; policy accept;\n" + matches.String() + " }\n" +
		" chain local_gate { type filter hook output priority -110; policy accept;\n" + matches.String() + " }\n}\n"
}

func installIngress(rules string, ctx context.Context) error {
	host := Target{HostLocal: true}
	if _, err := host.Net(ctx, rules, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("hold AmneziaWG ingress: %w", err)
	}

	return nil
}
