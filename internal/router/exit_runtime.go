package router

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
)

const exitLinkPrefix = "awgr"

type exitSetup struct {
	t                         *awg.Target
	p                         *Plan
	used, occupied, occupied6 map[int]bool
	stage                     bool
	exitEngine                string
}

// Explicit paths may become active immediately on commit. Balance members
// join only when ready, so adding an unused member need not block a reload.
func selectedExits(config Settings, peers []config.Peer, upstreams []data.Object) map[string]bool {
	configured := make(map[string]bool, len(upstreams))
	for _, u := range upstreams {
		if id := data.String(u["id"]); id != "" {
			configured[id] = true
		}
	}

	required := map[string]bool{}
	add := func(out string) {
		if configured[out] {
			required[out] = true
		}
	}
	addRules := func(rules []policy.Rule) {
		for _, rule := range rules {
			if !rule.Disabled && len(rule.Balance) == 0 {
				add(rule.Outbound)
			}
		}
	}

	add(config.Routing.Default)
	addRules(config.Routing.Rules)

	for _, peer := range peers {
		if !peer.Enabled || !peer.IP().IsValid() {
			continue
		}

		client := config.Clients[peer.Key]
		add(client.Outbound)

		if client.RulesMode == policy.RulesCustom {
			addRules(client.Rules)
		}
	}

	return required
}

func ownsExitRule(number int, rule data.Object) bool {
	return isRoutingRule(rule, strconv.Itoa(exitPriorityBase+number), fmt.Sprintf("0x%x", markBase+number), strconv.Itoa(exitTableBase+number))
}

func (e *Engine) reconcileExits(ctx context.Context, t *awg.Target, p *Plan, upstreams []data.Object, exitUsage map[string]float64, exitEngine string, stage bool) (map[int]bool, error) {
	used := map[int]bool{}

	occupied, err := occupiedExitSlots(ctx, t, stage, len(upstreams))
	if err != nil {
		return nil, err
	}

	configured := make(map[int]bool, len(upstreams))

	setup := exitSetup{t: t, p: p, used: used, occupied: occupied, stage: stage, exitEngine: exitEngine}

	for _, u := range upstreams {
		id := data.String(u["id"])

		n := int(data.Number(u["num"]))
		if id == "" || n < 1 || n > MaxExits || configured[n] {
			continue
		}

		configured[n] = true
		if before := e.last.Exits[id]; before.Number != 0 && n == int(data.Number(e.last.Options[id]["num"])) && e.running[before.Number] != nil {
			n = before.Number
		}

		if used[n] {
			continue
		}

		p.Options[id] = u
		if quota := data.Number(u["quota"]); quota > 0 && exitUsage[id] >= quota {
			options := maps.Clone(u)
			options["over_quota"] = true
			p.Options[id] = options
		}

		x := Exit{ID: id, Number: n, Interface: exitLinkPrefix + strconv.Itoa(n), State: ExitDisabled}

		pc, err := exitconf.Parse(data.String(u["config"]), data.String(u["kind"]))
		if err == nil {
			x.Kind, x.Endpoint, x.Address, x.Address6 = pc.Kind, pc.Endpoint, pc.Address, pc.Address6
			if x.Address6.IsValid() && u["enabled"] != false && t.Kind != awg.TargetDemo && setup.occupied6 == nil {
				setup.occupied6, err = occupiedRoutingSlotsFor(ctx, t, "-6", exitTableBase, maxExitSlots, stage, ownsExitRule)
				if err != nil {
					return nil, fmt.Errorf("inspect IPv6 exit routing slots: %w", err)
				}

				maps.Copy(occupied, setup.occupied6)
			}
		} else if stage && u["enabled"] != false {
			return nil, fmt.Errorf("prepare exit %s: %w", id, err)
		}

		if u["enabled"] != false {
			if err := setup.enable(ctx, e, &x, pc, u, err); err != nil {
				return nil, err
			}
		}

		p.Exits[id] = x
	}

	if stage {
		for _, id := range slices.Sorted(maps.Keys(p.selectedExits)) {
			if !e.last.selectedExits[id] && !p.Exits[id].Up {
				return nil, fmt.Errorf("selected exit %s is unavailable", id)
			}
		}
	}

	p.KernelFallback = e.kernelFallback

	return used, nil
}

func (e *Engine) exitIdentityInUse(slot int, config *exitconf.Config, stage bool) bool {
	if config.Tunnel == nil {
		return false
	}

	identity := tunnelIdentity(config)
	for liveSlot, live := range e.running {
		if liveSlot != slot && live.identity == identity && (stage || e.last.drainingExits[liveSlot].Number != 0) {
			return true
		}
	}

	return false
}

// Changing the transport mark would recreate an otherwise unchanged exit,
// interrupting the TCP connections flowing through it.
func (e *Engine) keepsExitTransport(old Exit, slot int, source string, rt *tunnel, config *exitconf.Config, backend string) bool {
	if !old.Up || old.Number != slot || rt == nil || rt.worker.exited() ||
		rt.signature != tunnelSignature(config, old.sourceMark, e.tunnelBackend(config, backend)) {
		return false
	}

	sourceSlot := old.sourceMark - sourceMarkBase
	previous := e.last.Sources[source]

	return sourceSlot > 0 && (previous.prepared && previous.Number == sourceSlot ||
		e.last.drainingSources[sourceSlot].IP == source)
}

func (e *Engine) freeExitSlot(occupied, used map[int]bool) int {
	for slot := MaxExits + 1; slot <= maxExitSlots; slot++ {
		if e.running[slot] == nil && !occupied[slot] && !used[slot] {
			return slot
		}
	}

	return 0
}

func (e *Engine) waitForExit(ctx context.Context, t *awg.Target, exit Exit, config *exitconf.Config, mark int, backend string) (bool, error) {
	job, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-job.Done():
			return false, fmt.Errorf("exit did not become ready: %w", job.Err())
		case <-tick.C:
			up, err := e.tunnel(job, t, exit, config, mark, backend)
			if job.Err() != nil {
				return false, fmt.Errorf("exit did not become ready: %w", job.Err())
			}

			if up || err != nil {
				return up, err
			}
		}
	}
}

func (e *Engine) removeUnusedExits(ctx context.Context, t *awg.Target, used map[int]bool) {
	for num, rt := range e.running {
		if !used[num] {
			rt.stop()

			iface := exitLinkPrefix + strconv.Itoa(num)
			err := removeExitLink(ctx, t, iface)
			removeExitRoutes(ctx, t, num, "-4")

			if rt.ipv6 {
				removeExitRoutes(ctx, t, num, "-6")
			}

			if err != nil {
				slog.WarnContext(ctx, "remove unused exit interface",
					slog.Any("interface", iface),
					slog.Any("error", err),
				)

				continue
			}

			delete(e.running, num)
		}
	}
}

func removeExitRoutes(ctx context.Context, t *awg.Target, number int, family string) {
	table := strconv.Itoa(exitTableBase + number)
	mark := fmt.Sprintf("0x%x", markBase+number)
	_, _ = t.Net(ctx, "", policyRuleArgsFor(family, "del", strconv.Itoa(exitPriorityBase+number), mark, table, policyRuleMask(mark))...)
	_, _ = t.Net(ctx, "", "ip", family, tokenRoute, "flush", tokenTable, table, "proto", netaroRouteProtocol)
}

func (x *Exit) setRuntimeState(connecting bool) {
	switch {
	case x.Up:
		x.State = exitUp
	case x.Error != "":
		x.State = exitError
	case connecting:
		x.State = ExitConnecting
	default:
		x.State = exitStale
	}
}

func (p *Plan) exitSource(options data.Object, config *exitconf.Config) string {
	if explicit := data.String(options["bind"]); explicit != "" {
		return explicit
	}

	if config != nil && policy.SourceIP(config.Host).Is6() && p.MainSource6 != "" {
		return p.MainSource6
	}

	return p.MainSource
}

func (setup *exitSetup) enable(ctx context.Context, e *Engine, x *Exit, pc *exitconf.Config, u data.Object, err error) error {
	id, n := x.ID, x.Number
	connecting := false
	source := setup.p.exitSource(u, pc)
	sourceRoute := setup.p.Sources[source]

	sourceMark := 0
	if sourceRoute.Up {
		sourceMark = sourceMarkBase + sourceRoute.Number
	}

	old := e.last.Exits[id]

	rt := e.running[n]
	if err == nil && sourceMark != 0 && old.sourceMark != sourceMark &&
		e.keepsExitTransport(old, n, source, rt, pc, setup.exitEngine) {
		sourceMark = old.sourceMark
	}

	x.sourceMark = sourceMark
	switch {
	case err != nil:
		x.Error = err.Error()
	case sourceRoute.State == SourceChecking:
		connecting = true
	case source != "" && source != policy.SystemSource && sourceMark == 0:
		x.Error = "source address unavailable"
	case setup.t.Kind == awg.TargetDemo:
		x.Up = true
	default:
		return setup.start(ctx, e, x, pc, source)
	}

	x.setRuntimeState(connecting)

	return nil
}

func (setup *exitSetup) start(ctx context.Context, e *Engine, x *Exit, pc *exitconf.Config, source string) error {
	id, n := x.ID, x.Number
	old, rt := e.last.Exits[id], e.running[n]
	sourceMark := x.sourceMark
	replacement := setup.stage && old.Up && old.Number != n
	signature := tunnelSignature(pc, sourceMark, e.tunnelBackend(pc, setup.exitEngine))

	needsSlot := !setup.stage && x.Address6.IsValid() && setup.occupied6[n] || rt == nil && setup.occupied[n] || rt != nil && (e.last.drainingExits[n].Number != 0 ||
		setup.stage && (old.Number != n || rt.signature != signature))
	if needsSlot {
		slot := e.freeExitSlot(setup.occupied, setup.used)
		if slot == 0 {
			return fmt.Errorf("no free routing slot to prepare exit %s", id)
		}

		n, x.Number, x.Interface = slot, slot, exitLinkPrefix+strconv.Itoa(slot)
		replacement = true
	}

	if e.exitIdentityInUse(n, pc, setup.stage) {
		if setup.stage {
			return fmt.Errorf("cannot prepare exit %s beside a running tunnel with the same keys", id)
		}

		x.setRuntimeState(true)

		return nil
	}

	setup.used[n] = true
	rt = e.running[n]
	unchanged := old.Number == n && rt != nil && rt.signature == signature
	mustBeReady := setup.stage && (replacement && old.Up ||
		setup.p.selectedExits[id] && (!e.last.selectedExits[id] || !unchanged))

	return setup.probe(ctx, e, x, pc, source, unchanged, mustBeReady, signature)
}

func (rt *tunnel) setSourceMark(ctx context.Context, target *awg.Target, iface, kind string, mark int) error {
	if rt.warp != nil {
		if err := rt.warp.SetMark(mark); err != nil {
			return err
		}

		rt.sourceMark = mark

		return nil
	}

	_, err := target.Net(ctx, "", driverFor(kind).tool, "set", iface, "fwmark", fmt.Sprintf("0x%x", mark))

	return err
}

func (setup *exitSetup) probe(ctx context.Context, e *Engine, x *Exit, pc *exitconf.Config, source string, unchanged, mustBeReady bool, signature [sha256.Size]byte) error {
	id, n := x.ID, x.Number
	old, rt := e.last.Exits[id], e.running[n]
	sourceMark, sourceRoute := x.sourceMark, setup.p.Sources[source]

	var err error

	probe := func(mark int) error {
		x.Up, err = e.tunnel(ctx, setup.t, *x, pc, mark, setup.exitEngine)
		if mustBeReady && err == nil && !x.Up {
			x.Up, err = e.waitForExit(ctx, setup.t, *x, pc, mark, setup.exitEngine)
		}

		return err
	}

	previousSource := e.last.Sources[source]
	switch {
	case setup.stage && old.Up && unchanged:
		x.Up = true
		if mustBeReady && pc.Tunnel != nil {
			link, linkErr := setup.t.Net(ctx, "", "ip", "link", tokenShow, "up", "dev", x.Interface)

			handshake, handshakeErr := readTunnelHandshake(ctx, setup.t, x.Interface, pc)
			if rt.worker.exited() || linkErr != nil || strings.TrimSpace(link) == "" ||
				handshakeErr != nil || !recentHandshake(handshake, pc) {
				return fmt.Errorf("selected exit %s has no live tunnel with a recent handshake", id)
			}

			x.Handshake = handshake
		}
	case setup.stage && pc.Tunnel != nil && sourceMark != 0 &&
		(!previousSource.Up || previousSource.Number != sourceRoute.Number):
		err = withStagedSourcePath(ctx, setup.t, sourceRoute, "meta l4proto udp", probe)
		if err == nil {
			err = e.running[n].setSourceMark(ctx, setup.t, x.Interface, pc.Kind, sourceMark)
			if err == nil {
				e.running[n].signature = signature
			}
		}

		if err != nil {
			return fmt.Errorf("prepare exit %s through staged outgoing address: %w", id, err)
		}
	default:
		err = probe(sourceMark)
	}

	connecting := false

	if rt := e.running[n]; rt != nil {
		x.SOCKSAddress = rt.socksAddress

		x.Latency = data.Number(rt.lastHealth[probeLatencyField])
		if x.Handshake == 0 {
			x.Handshake = rt.handshake
		}

		connecting = time.Since(rt.started) < exitConnectingWindow && rt.handshake == 0
		if healthErr := e.observeExitData(x, rt, pc); err == nil {
			err = healthErr
		}
	}

	if err != nil {
		if mustBeReady {
			return fmt.Errorf("prepare selected exit %s: %w", id, err)
		}

		x.Error = err.Error()
	}

	x.setRuntimeState(connecting)

	return nil
}

func occupiedExitSlots(ctx context.Context, t *awg.Target, stage bool, count int) (map[int]bool, error) {
	var occupied map[int]bool

	if t.Kind != awg.TargetDemo && count > 0 {
		var err error

		occupied, err = occupiedRoutingSlots(ctx, t, exitTableBase, maxExitSlots, stage, ownsExitRule)
		if err != nil {
			return nil, fmt.Errorf("inspect exit routing slots: %w", err)
		}

		links, err := readExitLinks(ctx, t)
		if err != nil {
			return nil, fmt.Errorf("inspect exit links: %w", err)
		}

		for _, link := range links {
			if slot := exitLinkSlot(link.Name); slot != 0 && link.Alias != exitLinkAlias {
				occupied[slot] = true
			}
		}
	}

	return occupied, nil
}
