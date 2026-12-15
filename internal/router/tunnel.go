package router

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/warp"
)

const (
	exitConnectingWindow = 30 * time.Second
	exitResolveInterval  = time.Minute
)

type tunnel struct {
	warp          *warp.Relay
	sourceMark    int
	signature     [sha256.Size]byte
	identity      [sha256.Size]byte
	worker        *workerProcess
	socksAddress  string
	socksLinkSeen bool
	ipv6          bool
	health        chan data.Object
	lastCheck     time.Time
	lastHealthAt  time.Time
	lastHealth    data.Object
	socksFailures int
	dataHealth    exitDataHealth
	cancelCheck   context.CancelFunc
	started       time.Time
	handshake     int64
	endpoint      string
	lastResolve   time.Time
	resolved      chan string
	cancelLookup  context.CancelFunc
}

// KernelFallback records a fallback from the kernel tunnel engine.
type KernelFallback struct {
	Error     string  `json:"error"`
	Interface string  `json:"iface"`
	At        float64 `json:"at"`
	Config    bool    `json:"conf"`
}

type tunnelDriver struct {
	device, tool, userspace string
}

func driverFor(kind string) tunnelDriver {
	if kind == exitconf.WireGuard {
		return tunnelDriver{device: "wireguard", tool: "wg", userspace: "wireguard-go"}
	}

	return tunnelDriver{device: "amneziawg", tool: "awg", userspace: "amneziawg-go"}
}

func (e *Engine) tunnelBackend(config *exitconf.Config, backend string) string {
	if config.Kind != exitconf.WireGuard {
		return backend
	}

	if e.options.ExitEngine == awg.EngineGo {
		return awg.EngineGo
	}

	return awg.EngineKernel
}

func tunnelSignature(config *exitconf.Config, sourceMark int, backend string) [sha256.Size]byte {
	return sha256.Sum256([]byte(config.Kind + "\x00" + config.Raw + "\x00" + strconv.Itoa(sourceMark) + "\x00" + backend))
}

func tunnelIdentity(cfg *exitconf.Config) [sha256.Size]byte {
	if cfg.Tunnel == nil || len(cfg.Tunnel.Peers) == 0 {
		return [sha256.Size]byte{}
	}

	return sha256.Sum256([]byte(cfg.Tunnel.Get(config.FieldPrivateKey) + "\x00" + cfg.Tunnel.Peers[0].Key))
}

func (e *Engine) tunnel(ctx context.Context, t *awg.Target, state Exit, config *exitconf.Config, sourceMark int, backend string) (bool, error) {
	n, iface := state.Number, state.Interface
	socks := config.Kind == exitconf.SOCKS5
	backend = e.tunnelBackend(config, backend)
	signature := tunnelSignature(config, sourceMark, backend)
	rt := e.running[n]

	_, linkErr := t.Net(ctx, "", "ip", "link", tokenShow, "dev", iface)
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if rt == nil || rt.signature != signature || rt.worker.exited() ||
		linkErr != nil && (!socks || rt.socksLinkSeen || time.Since(rt.started) >= exitConnectingWindow) {
		if rt != nil {
			rt.stop()

			if rt.ipv6 && !config.Address6.IsValid() {
				removeExitRoutes(ctx, t, n, "-6")
			}
		}

		if err := removeExitLink(ctx, t, iface); err != nil {
			slog.WarnContext(ctx, "remove previous exit link",
				slog.Any("interface", iface),
				slog.Any("error", err),
			)
		}

		if _, err := t.Net(ctx, "", "ip", "link", tokenShow, "dev", iface); err == nil {
			return false, fmt.Errorf("exit interface %s is already in use", iface)
		}

		newTunnel := &tunnel{signature: signature, identity: tunnelIdentity(config), started: time.Now(), ipv6: config.Address6.IsValid()}

		var err error
		if socks {
			err = e.socksTunnel(ctx, t, iface, n, config, newTunnel, sourceMark)
		} else {
			newTunnel.sourceMark = sourceMark
			if sourceMark != 0 && config.WarpReserved == nil {
				config.Tunnel.Set("FwMark", strconv.Itoa(sourceMark))
			}

			tryKernel := backend == awg.EngineKernel && (config.Kind == exitconf.WireGuard || e.kernelFallback == nil)
			err = e.setupTunnel(ctx, t, iface, n, config, newTunnel, tryKernel)
		}

		if err != nil {
			newTunnel.stop()

			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			if cleanupErr := removeExitLink(cleanup, t, iface); cleanupErr != nil {
				err = errors.Join(err, cleanupErr)
			}

			if rt != nil && rt.ipv6 && newTunnel.ipv6 {
				removeExitRoutes(cleanup, t, n, "-6")
			}

			cancel()
			delete(e.running, n)

			return false, err
		}

		e.running[n] = newTunnel
		rt = newTunnel
	}

	return e.checkHealth(ctx, t, rt, iface, config, sourceMark, socks)
}

func readTunnelHandshake(ctx context.Context, t *awg.Target, iface string, config *exitconf.Config) (int64, error) {
	out, err := t.Net(ctx, "", driverFor(config.Kind).tool, tokenShow, iface, "latest-handshakes")
	if err != nil {
		return 0, err
	}

	peer := config.Tunnel.Peers[0].Key

	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == peer {
			return strconv.ParseInt(fields[1], 10, 64)
		}
	}

	return 0, nil
}

func recentHandshake(handshake int64, config *exitconf.Config) bool {
	const handshakeGraceSeconds = 70

	now := time.Now().Unix()

	return handshake > 0 && handshake <= now && now-handshake < int64(config.RekeyAfter)+handshakeGraceSeconds
}

func (e *Engine) setupTunnel(ctx context.Context, t *awg.Target, iface string, number int, c *exitconf.Config, rt *tunnel, tryKernel bool) error {
	driver := driverFor(c.Kind)
	isAWG := c.Kind == exitconf.AWG

	host, port, err := net.SplitHostPort(c.Endpoint)
	if err != nil {
		return exitconf.ErrInvalid
	}

	ip, err := resolveExitHost(ctx, t, host)
	if err != nil {
		return err
	}

	raw := resolvedTunnelConfig(c, ip, port)
	configure := func() error {
		_, err := t.Net(ctx, raw, driver.tool, "setconf", iface, "/dev/stdin")
		return err
	}

	var (
		kernelErr      error
		configRejected bool
	)

	if tryKernel {
		_, kernelErr = t.Net(ctx, "", "ip", "link", "add", "dev", iface, "type", driver.device)
		if kernelErr == nil {
			if err := tagExitLink(ctx, t, iface); err != nil {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
				defer cancel()

				_, _ = t.Net(cleanup, "", "ip", "link", "del", "dev", iface)

				return err
			}

			kernelErr = configure()
			configRejected = kernelErr != nil
		}

		if kernelErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			if err := removeExitLink(ctx, t, iface); err != nil {
				slog.WarnContext(ctx, "remove kernel exit link",
					slog.Any("interface", iface),
					slog.Any("error", err),
				)
			}

			if _, err := t.Net(ctx, "", "ip", "link", tokenShow, "dev", iface); err == nil {
				return kernelErr
			}

			if !configRejected && isAWG {
				if _, err := t.Net(ctx, "", "ip", "link", tokenShow, "dev", t.Interface); err != nil {
					return kernelErr
				}

				e.kernelFallback = &KernelFallback{Error: kernelErr.Error(), Interface: iface, At: data.Now()}
			}
		}
	}

	if !tryKernel || kernelErr != nil {
		if err := rt.startUserspace(ctx, t, iface, c.Kind, configure); err != nil {
			return err
		}

		if configRejected && isAWG {
			e.kernelFallback = &KernelFallback{Error: kernelErr.Error(), Interface: iface, At: data.Now(), Config: true}
		}
	}

	if _, err := t.Net(ctx, "", "ip", "address", "replace", exitLinkAddress(number)+"/32", "dev", iface, "noprefixroute"); err != nil {
		return err
	}

	if c.Address6.IsValid() {
		if _, err := t.Net(ctx, "", "ip", "-6", "address", "replace", c.Address6.String()+"/128", "dev", iface, "nodad", "noprefixroute"); err != nil {
			return err
		}
	}

	_, err = t.Net(ctx, "", "ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(c.MTU), "up")
	if err != nil {
		return err
	}

	rt.endpoint = net.JoinHostPort(ip, port)

	_, _ = t.Net(ctx, "", "sysctl", "-qw", "net.ipv4.conf."+iface+".rp_filter=2")
	if c.WarpReserved != nil {
		return rt.connectWarp(ctx, t, iface, c, rt.endpoint)
	}

	return nil
}

func (rt *tunnel) refreshEndpoint(ctx context.Context, t *awg.Target, iface string, config *exitconf.Config, up bool) {
	if rt.resolved != nil {
		select {
		case endpoint := <-rt.resolved:
			rt.resolved, rt.cancelLookup = nil, nil
			if !up && endpoint != "" && endpoint != rt.endpoint {
				var err error
				if config.WarpReserved != nil {
					err = rt.connectWarp(ctx, t, iface, config, endpoint)
				} else {
					_, err = t.Net(ctx, "", driverFor(config.Kind).tool, "set", iface, "peer", config.Tunnel.Peers[0].Key, "endpoint", endpoint)
				}

				if err == nil {
					rt.endpoint = endpoint
				}
			}
		default:
			return
		}
	}

	if up || time.Since(rt.started) < exitConnectingWindow || time.Since(rt.lastResolve) < exitResolveInterval {
		return
	}

	host, port, err := net.SplitHostPort(config.Endpoint)
	if err != nil {
		return
	}

	if _, err := netip.ParseAddr(host); err == nil {
		return
	}

	rt.lastResolve = time.Now()
	lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	result := make(chan string, 1)

	rt.resolved, rt.cancelLookup = result, cancel
	go func() {
		defer cancel()

		ip, err := resolveExitHost(lookup, t, host)
		if err != nil {
			result <- ""
			return
		}

		result <- net.JoinHostPort(ip, port)
	}()
}

func (e *Engine) socksTunnel(ctx context.Context, t *awg.Target, iface string, number int, c *exitconf.Config, rt *tunnel, sourceMark int) error {
	host, err := resolveExitHost(ctx, t, c.Host)
	if err != nil {
		return err
	}

	user, password := "", ""
	if c.SOCKS.User != nil {
		user = c.SOCKS.User.Username()
		password, _ = c.SOCKS.User.Password()
	}

	yaml := fmt.Sprintf("tunnel:\n  name: %q\n  mtu: %d\n  ipv4: %q\nsocks5:\n  address: %q\n  port: %s\n  udp: 'udp'\n", iface, c.MTU, exitLinkAddress(number), host, c.SOCKS.Port())
	if sourceMark != 0 {
		yaml += fmt.Sprintf("  mark: %d\n", sourceMark)
	}

	if user != "" {
		yaml += fmt.Sprintf("  username: %q\n  password: %q\n", user, password)
	}

	yaml += "misc:\n  log-file: stderr\n  log-level: warn\n  connect-timeout: 10000\n  limit-nofile: 65535\n"

	file, err := os.CreateTemp("", "netaro-socks-*.yaml")
	if err != nil {
		return err
	}

	path := file.Name()
	_ = file.Close()

	if err = atomicfile.Write(path, []byte(yaml), 0o600); err != nil {
		_ = os.Remove(path)
		return err
	}

	if rt.worker, err = startWorker(t, "hev-socks5-tunnel", path); err != nil {
		_ = os.Remove(path)
		return err
	}

	rt.socksAddress = host
	go func() { <-rt.worker.done; _ = os.Remove(path) }()

	return nil
}

func exitLinkAddress(number int) string { return "169.254.200." + strconv.Itoa(number) }

func resolveExitHost(ctx context.Context, t *awg.Target, host string) (string, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
		if err != nil || len(ips) == 0 {
			return "", fmt.Errorf("could not resolve exit host %q", host)
		}

		addr = ips[0]
		for _, ip := range ips {
			if ip.Unmap().Is4() {
				addr = ip
				break
			}
		}
	}

	addr = addr.Unmap()
	if addr.Is6() {
		if _, err := t.Net(ctx, "", "ip", "-6", tokenRoute, "get", addr.String()); err != nil {
			return "", fmt.Errorf("no IPv6 route to exit %s: %w", addr, err)
		}
	}

	return addr.String(), nil
}

func (e *Engine) socksHealth(ctx context.Context, t *awg.Target, rt *tunnel, conf *exitconf.Config, mark int) (bool, error) {
	const (
		defaultSOCKSFailureThreshold = 2
		socksRetryInterval           = 6 * time.Second
	)

	if rt.health != nil {
		select {
		case result := <-rt.health:
			failuresBeforeDown := e.options.ExitFailureThreshold
			if failuresBeforeDown == 0 {
				failuresBeforeDown = defaultSOCKSFailureThreshold
			}

			rt.observeSOCKS(result, failuresBeforeDown)
			rt.health, rt.cancelCheck = nil, nil
		default:
		}
	}

	interval := e.options.ExitCheckInterval
	if interval == 0 {
		interval = defaultExitCheckInterval
		if rt.socksFailures == 1 {
			interval = socksRetryInterval
		}
	}

	if rt.health == nil && time.Since(rt.lastCheck) >= interval {
		bin, err := os.Executable()
		if err != nil {
			return false, err
		}

		payload, _ := json.Marshal(ProbeRequest{Mark: mark, SOCKS: conf.Raw, Address: rt.socksAddress})
		job, cancel := context.WithTimeout(context.WithoutCancel(ctx), exitProbeTimeout)
		ch := make(chan data.Object, 1)
		rt.health, rt.cancelCheck, rt.lastCheck = ch, cancel, time.Now()
		namespace := *t

		go func() {
			defer cancel()

			result, err := namespace.Net(job, string(payload), bin, ProbeCommand)
			if err != nil {
				ch <- probeError(errors.New("SOCKS5 check did not complete"))
				return
			}

			check, err := data.Decode(strings.NewReader(result))
			if err != nil {
				check = probeError(errors.New("invalid SOCKS5 check response"))
			}

			ch <- check
		}()
	}

	if rt.lastHealth == nil {
		return false, nil
	}

	if v := data.String(rt.lastHealth[probeErrorField]); v != "" {
		return false, errors.New(v)
	}

	return data.Bool(rt.lastHealth[probeOKField]), nil
}

func (rt *tunnel) observeSOCKS(result data.Object, failuresBeforeDown int) {
	now := time.Now()

	if data.Bool(result[probeOKField]) {
		rt.socksFailures, rt.lastHealth = 0, result
		rt.lastHealthAt = now

		return
	}

	if rt.socksFailures < failuresBeforeDown {
		rt.socksFailures++
	}

	rt.lastCheck = now
	if rt.socksFailures >= failuresBeforeDown || !data.Bool(rt.lastHealth[probeOKField]) {
		rt.lastHealth = result
		rt.lastHealthAt = now
	}
}

func prepareRoutes(ctx context.Context, t *awg.Target, e Exit) error {
	families := []string{"-4"}
	if e.Address6.IsValid() {
		families = append(families, "-6")
	}

	table := strconv.Itoa(exitTableBase + e.Number)
	mark := fmt.Sprintf("0x%x", markBase+e.Number)
	prio := strconv.Itoa(exitPriorityBase + e.Number)

	for _, family := range families {
		if _, err := t.Net(ctx, "", "ip", family, tokenRoute, "replace", "unreachable", "default", "metric", unreachableRouteMetric, tokenTable, table, "proto", netaroRouteProtocol); err != nil {
			return err
		}

		if _, err := t.Net(ctx, "", "ip", family, tokenRoute, "replace", "default", "dev", e.Interface, tokenTable, table, "proto", netaroRouteProtocol); err != nil {
			return err
		}

		if _, err := ensurePolicyRuleFor(ctx, t, family, prio, mark, table); err != nil {
			return err
		}
	}

	return nil
}

func (t *tunnel) stop() {
	t.warp.Close()

	if t.cancelLookup != nil {
		t.cancelLookup()
	}

	if t.cancelCheck != nil {
		t.cancelCheck()
	}

	if t.dataHealth.cancel != nil {
		t.dataHealth.cancel()
	}

	t.worker.stop()
}

func (e *Engine) checkHealth(ctx context.Context, t *awg.Target, rt *tunnel, iface string, config *exitconf.Config, sourceMark int, socks bool) (bool, error) {
	if socks {
		if _, err := t.Net(ctx, "", "ip", "link", tokenShow, "dev", iface); err != nil {
			return false, nil
		}

		if !rt.socksLinkSeen {
			if err := tagExitLink(ctx, t, iface); err != nil {
				return false, err
			}

			rt.socksLinkSeen = true
		}

		return e.socksHealth(ctx, t, rt, config, sourceMark)
	}

	handshake, err := readTunnelHandshake(ctx, t, iface, config)
	rt.handshake = handshake

	if err != nil {
		return false, err
	}

	up := recentHandshake(rt.handshake, config)
	rt.refreshEndpoint(ctx, t, iface, config, up)

	return up, nil
}

func (rt *tunnel) startUserspace(ctx context.Context, t *awg.Target, iface, kind string, configure func() error) error {
	driver := driverFor(kind)

	var err error

	rt.worker, err = startWorker(t, driver.userspace, "-f", iface)
	if err != nil {
		return err
	}

	timer := time.NewTicker(60 * time.Millisecond)
	defer timer.Stop()

	ready := false

	for range 30 {
		if _, err = t.Net(ctx, "", driver.tool, tokenShow, iface); err == nil {
			ready = true
			break
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-rt.worker.done:
			return errors.New(driver.userspace + " stopped")
		case <-timer.C:
		}
	}

	if !ready {
		return errors.New(driver.userspace + " interface did not start")
	}

	if err := tagExitLink(ctx, t, iface); err != nil {
		return err
	}

	return configure()
}

func resolvedTunnelConfig(c *exitconf.Config, ip, port string) string {
	// Resolve in the panel's namespace. The AWG namespace may not reach its DNS resolver.
	tunnelConfig := *c.Tunnel
	tunnelConfig.Peers = append([]config.Peer(nil), tunnelConfig.Peers...)

	// WARP peers get their loopback endpoint after wg has bound a UDP port.
	if c.WarpReserved != nil {
		tunnelConfig.Peers[0].Extra = nil
		return tunnelConfig.Render(true)
	}

	tunnelConfig.Peers[0].Extra = append([]config.Field(nil), tunnelConfig.Peers[0].Extra...)
	for i, field := range tunnelConfig.Peers[0].Extra {
		if field.Key == config.FieldEndpoint {
			tunnelConfig.Peers[0].Extra[i].Value = net.JoinHostPort(ip, port)
		}
	}

	return tunnelConfig.Render(true)
}
