package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

const (
	exitProbeInternet        = "internet"
	exitProbeUDP             = "udp"
	exitHealthFile           = "exit-internet.json"
	defaultExitCheckInterval = time.Minute
	exitProbeTimeout         = 10 * time.Second
)

type exitDataHealth struct {
	pending   <-chan data.Object
	cancel    context.CancelFunc
	lastCheck time.Time
	failures  int
	udp       *bool
	probeAt   int64
	probeOK   *bool
	latencyAt int64
	latency   float64
}

func exitHealthEndpoints() []struct{ address, name string } {
	return []struct{ address, name string }{
		{proxyworker.CloudflarePrimaryDNS, proxyworker.CloudflareDNSName},
		{proxyworker.GooglePrimaryDNS, proxyworker.GoogleDNSName},
	}
}

func exitHealthAddresses() []string {
	addresses := make([]string, 0, len(exitHealthEndpoints()))
	for _, endpoint := range exitHealthEndpoints() {
		addresses = append(addresses, endpoint.address)
	}

	return addresses
}

func (e *Engine) observeExitData(exit *Exit, rt *tunnel, cfg *exitconf.Config) error {
	const defaultTunnelFailureThreshold = 3

	failuresBeforeDown := e.options.ExitFailureThreshold
	if failuresBeforeDown == 0 {
		failuresBeforeDown = defaultTunnelFailureThreshold
	}

	h := &rt.dataHealth

	if cfg.Kind == exitconf.SOCKS5 {
		select {
		case result := <-h.pending:
			h.pending, h.cancel = nil, nil
			if ok, present := result[probeOKField].(bool); present {
				h.udp = &ok
			}
		default:
		}

		exit.UDPAvailable = h.udp

		if rt.lastHealth != nil {
			ok := data.Bool(rt.lastHealth[probeOKField])

			exit.ProbeAt, exit.ProbeOK = rt.lastHealthAt.UnixMilli(), &ok
			if ok && rt.lastHealth[probeLatencyField] != nil {
				exit.LatencyAt = exit.ProbeAt
			}
		}

		return nil
	}

	if e.exitInternetHistory == nil {
		e.exitInternetHistory, _ = e.storage.Object(exitHealthFile)
		if e.exitInternetHistory == nil {
			e.exitInternetHistory = data.Object{}
		}
	}

	exit.healthProbe = exit.Up
	fingerprint := sha256.Sum256([]byte(cfg.Raw))
	key := hex.EncodeToString(fingerprint[:])
	verified := e.exitInternetHistory[exit.ID] == key

	select {
	case result := <-h.pending:
		h.pending, h.cancel = nil, nil
		ok := data.Bool(result[probeOKField])

		h.probeAt, h.probeOK = int64(data.Number(result[probeObservedAtField])), &ok
		if h.probeAt == 0 {
			h.probeAt = time.Now().UnixMilli()
		}

		if ok {
			h.failures = 0
			if result[probeLatencyField] != nil {
				h.latency, h.latencyAt = data.Number(result[probeLatencyField]), h.probeAt
			}

			if !verified {
				if len(e.exitInternetHistory) >= MaxExits && e.exitInternetHistory[exit.ID] == nil {
					delete(e.exitInternetHistory, slices.Sorted(maps.Keys(e.exitInternetHistory))[0])
				}

				e.exitInternetHistory[exit.ID] = key
				_ = e.storage.WriteJSON(exitHealthFile, e.exitInternetHistory)
			}
		} else if result != nil && verified && exit.Up && h.failures < failuresBeforeDown {
			h.failures++
		}
	default:
	}

	exit.ProbeAt, exit.ProbeOK = h.probeAt, h.probeOK

	exit.Latency, exit.LatencyAt = h.latency, h.latencyAt
	if exit.Up && verified && h.failures >= failuresBeforeDown {
		exit.Up = false
		return errors.New("ex.no_tunnel_traffic")
	}

	return nil
}

func (e *Engine) startExitDataChecks(ctx context.Context, target *awg.Target, plan Plan) {
	const (
		maxConcurrentExitChecks = 8
		socksUDPCheckInterval   = 5 * time.Minute
	)

	active := 0

	for _, rt := range e.running {
		if rt.dataHealth.pending != nil && len(rt.dataHealth.pending) == 0 {
			active++
		}
	}

	if active >= maxConcurrentExitChecks {
		return
	}

	bin, err := os.Executable()
	if err != nil {
		return
	}

	now := time.Now()
	namespace := *target

	for _, id := range slices.Sorted(maps.Keys(plan.Exits)) {
		exit := plan.Exits[id]
		rt := e.running[exit.Number]

		mode, interval := exitProbeInternet, e.options.ExitCheckInterval
		if interval == 0 {
			interval = defaultExitCheckInterval
		}

		if exit.Kind == exitconf.SOCKS5 {
			mode, interval = exitProbeUDP, socksUDPCheckInterval
		}

		if rt == nil || !exit.healthProbe && (mode != exitProbeUDP || !exit.Up) {
			continue
		}

		health := &rt.dataHealth
		if health.pending != nil || now.Sub(health.lastCheck) < interval {
			continue
		}

		raw, _ := json.Marshal(ProbeRequest{Mark: markBase + exit.Number, ExitHealth: mode})
		job, cancel := context.WithTimeout(ctx, exitProbeTimeout)
		done := make(chan data.Object, 1)

		health.pending, health.cancel, health.lastCheck = done, cancel, now
		go func() {
			defer cancel()

			output, err := namespace.Net(job, string(raw), bin, ProbeCommand)
			if err != nil {
				done <- nil
				return
			}

			result, _ := data.Decode(strings.NewReader(output))
			if result != nil {
				result[probeObservedAtField] = time.Now().UnixMilli()
			}

			done <- result
		}()

		active++
		if active >= maxConcurrentExitChecks {
			return
		}
	}
}
