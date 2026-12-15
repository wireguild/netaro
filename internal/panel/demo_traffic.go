package panel

import (
	"hash/fnv"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/exithistory"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router/policy"
)

type demoFlow struct {
	key, exit          string
	incoming, outgoing demoSignal
}

type demoWave struct {
	amplitude, period, phase float64
}

type demoSignal struct {
	base  float64
	waves [2]demoWave
}

type demoEdgeClient struct {
	name, address string
	demoFlow
}

func (p *Panel) demoTrafficEnabled(n network) bool {
	return p.config().DemoTraffic && p.cfg.Discovery.Demo && n.target != nil && n.target.Kind == awg.TargetDemo && n.config != nil
}

func demoPhase(id string) float64 {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(id))

	return float64(hash.Sum32()%1000) / 100
}

func demoClientExit(n network, address clientAddress) string {
	exit := effectiveExitID(n.plan, clientDefault(n.plan, address.ip.String()))
	switch {
	case exit == "" || exit == policy.OutboundBlock:
		return ""
	case !n.plan.Exits[exit].Up:
		return policy.OutboundDirect
	}

	return exit
}

func demoTrafficFlows(n network) []demoFlow {
	flows := make([]demoFlow, 0, len(n.config.Peers))
	for _, address := range n.clientAddresses {
		peer := n.config.Peers[address.index]
		if !peer.Enabled {
			continue
		}

		exit := demoClientExit(n, address)
		if exit == "" {
			continue
		}

		phase := demoPhase(peer.Key)
		flows = append(flows, demoFlow{
			key: peer.Key, exit: exit,
			incoming: demoSignal{7e6, [2]demoWave{{4e6, 11, phase}, {1.5e6, 3, phase}}},
			outgoing: demoSignal{1.7e6, [2]demoWave{{1.1e6, 9, phase}, {4e5, 4, -phase}}},
		})
	}

	return flows
}

// Combine short bursts with slower changes so hourly averages retain variation.
func (s demoSignal) components() [4]demoWave {
	a, b := s.waves[0], s.waves[1]

	return [4]demoWave{
		{a.amplitude * .4, a.period, a.phase},
		{b.amplitude * .3, b.period, b.phase},
		{a.amplitude * .6, a.period * 260, a.phase},
		{b.amplitude * .7, b.period * 170, b.phase},
	}
}

func (s demoSignal) rate(at float64) float64 {
	rate := s.base
	for _, wave := range s.components() {
		rate += wave.amplitude * math.Sin(at/wave.period+wave.phase)
	}

	return math.Round(rate)
}

func (s demoSignal) bytes(from, to float64) float64 {
	volume := s.base * (to - from)
	for _, wave := range s.components() {
		volume += wave.amplitude * wave.period * (math.Cos(from/wave.period+wave.phase) - math.Cos(to/wave.period+wave.phase))
	}

	return volume
}

func (f demoFlow) rate(at int64) exitRate {
	t := float64(at) / 1000
	return exitRate{In: f.incoming.rate(t), Out: f.outgoing.rate(t)}
}

func demoExitLatency(id string, at int64) float64 {
	return demoLatencySignal(id).rate(float64(at)/1000) / 10
}

func demoLatencySignal(id string) demoSignal {
	return demoSignal{120 + 20*demoPhase(id), [2]demoWave{{45, 8.5, 0}, {16, 5, 1}}}
}

// An empty --traffic dashboard still has gateway traffic to demonstrate.
// Once peers exist, the master reports only their simulated activity.
func demoEdgeClients(n network, standalone bool) []demoEdgeClient {
	if !standalone && len(n.config.Peers) > 0 {
		return nil
	}

	exit := policy.OutboundDirect

	ids := slices.Sorted(maps.Keys(n.plan.Exits))
	for _, id := range slices.Backward(ids) {
		if n.plan.Exits[id].Up {
			exit = id
			break
		}
	}

	return []demoEdgeClient{
		{"Edge · Laptop", "10.8.2.2", demoFlow{
			key: "client:edge-laptop", exit: exit,
			incoming: demoSignal{40e6, [2]demoWave{{13e6, 12, 0}, {5e6, 3.5, 1}}},
			outgoing: demoSignal{14e6, [2]demoWave{{5e6, 9, 1}, {2e6, 4, 0}}},
		}},
		{"Edge · Tablet", "10.8.2.3", demoFlow{
			key: "client:edge-tablet", exit: exit,
			incoming: demoSignal{28e6, [2]demoWave{{10e6, 10, 2}, {4e6, 4.5, 1}}},
			outgoing: demoSignal{10e6, [2]demoWave{{3e6, 11, 0}, {1e6, 3, 2}}},
		}},
	}
}

func demoOverviewTraffic(n network, now time.Time, standalone bool) (data.Object, map[string][2]int) {
	at := now.Truncate(time.Second).UnixMilli()
	year, month, _ := now.UTC().Date()
	monthStart := float64(time.Date(year, month, 1, 0, 0, 0, 0, time.UTC).Unix())
	atSeconds := float64(at) / 1000

	var monthBytes float64

	totals := map[string]exitRate{policy.OutboundDirect: {}}
	for id := range n.plan.Exits {
		totals[id] = exitRate{}
	}

	speeds := map[string][2]int{}
	peerLatency := data.Object{}
	peerOutbounds := data.Object{}

	for _, flow := range demoTrafficFlows(n) {
		rate := flow.rate(at)
		monthBytes += flow.incoming.bytes(monthStart, atSeconds) + flow.outgoing.bytes(monthStart, atSeconds)
		speeds[flow.key] = [2]int{int(rate.In), int(rate.Out)}
		peerOutbounds[flow.key] = flow.exit
		phase := demoPhase(flow.key)
		peerLatency[flow.key] = math.Round((9+2.5*phase+2*math.Sin(atSeconds/8+phase))*10) / 10
		total := totals[flow.exit]
		totals[flow.exit] = exitRate{In: total.In + rate.In, Out: total.Out + rate.Out}
	}

	rates := data.Object{}

	for id, rate := range totals {
		row := data.Object{keyTotalRate: rate}

		if id == policy.OutboundDirect || n.plan.Exits[id].Up {
			latency := demoExitLatency(id, at)

			row[keyLatencyMs] = latency
			if id != policy.OutboundDirect {
				gatewayLatency := math.Round(latency*(.42+.04*demoPhase(id))*10) / 10
				row["gateway_latency_ms"] = gatewayLatency
				row["egress_latency_ms"] = math.Round((latency-gatewayLatency)*10) / 10
			}
		}

		rates[id] = row
	}

	overview := data.Object{
		"simulated": true, "time": at, "rates": rates,
		"peer_latency_ms": peerLatency, "peer_outbounds": peerOutbounds, "month_bytes": math.Round(monthBytes),
		keyMonth: now.UTC().Format(retention.MonthLayout),
	}

	clients := demoEdgeClients(n, standalone)
	if len(clients) == 0 {
		return overview, speeds
	}

	const (
		edgeID       = "gateway:edge"
		keyOnline    = "online"
		linkCapacity = 1e9 / 8 // 1 Gbit/s in each direction.
	)

	var (
		edgeRate    exitRate
		edgeExit    string
		edgeClients []data.Object
	)

	for _, client := range clients {
		edgeExit = client.exit

		rate := client.rate(at)
		monthBytes += client.incoming.bytes(monthStart, atSeconds) + client.outgoing.bytes(monthStart, atSeconds)
		edgeRate.In += rate.In
		edgeRate.Out += rate.Out

		edgeClients = append(edgeClients, data.Object{
			"id": client.key, "gateway": edgeID, keyName: client.name,
			keyAddress: client.address, keyExitID: edgeExit, keyTotalRate: rate, keyLatencyMs: demoExitLatency(client.key, at),
		})
	}

	total := totals[edgeExit]
	data.Map(rates[edgeExit])[keyTotalRate] = exitRate{In: total.In + edgeRate.In, Out: total.Out + edgeRate.Out}

	overview["month_bytes"] = math.Round(monthBytes)
	if !standalone {
		return overview, speeds
	}

	gateways := []data.Object{
		{
			"id": edgeID, keyName: "Netaro · Edge", keyAddress: "10.8.2.1", keyOnline: true, keyTotalRate: edgeRate, keyExitID: edgeExit,
			"cpu_percent":         math.Round(81 + 11*math.Sin(atSeconds/9)),
			"memory_percent":      math.Round(78 + 7*math.Sin(atSeconds/21+1)),
			"network_utilization": max(edgeRate.In, edgeRate.Out) / linkCapacity,
			keyLinkRxMbps:         1000,
			keyLinkTxMbps:         1000,
			keyLatencyMs:          demoExitLatency(edgeID, at),
		},
		{"id": "gateway:reserve", keyName: "Netaro · Reserve", keyAddress: "10.8.3.1", keyOnline: false, keyTotalRate: exitRate{}, keyExitID: policy.OutboundDirect},
	}
	overview["demo_gateways"], overview["demo_clients"] = gateways, edgeClients

	return overview, speeds
}

func demoExitHistory(n network, id string, window exitHistoryResponse, from, before int64, standalone bool) exitHistoryResponse {
	window.Simulated = true
	if id != policy.OutboundDirect && !n.plan.Exits[id].Up {
		return window
	}

	var flows []demoFlow

	for _, flow := range demoTrafficFlows(n) {
		if flow.exit == id {
			flows = append(flows, flow)
		}
	}

	for _, client := range demoEdgeClients(n, standalone) {
		if client.exit == id {
			flows = append(flows, client.demoFlow)
		}
	}

	first := from - (from-window.From)%window.Step
	if first < from {
		first += window.Step
	}

	latencySignal := demoLatencySignal(id)

	for at := first; at < before; at += window.Step {
		// History represents bucket means, not instantaneous samples.
		start, end := float64(at)/1000, float64(min(at+window.Step, before))/1000
		duration := end - start

		var rate exithistory.Rate
		for _, flow := range flows {
			rate.In += flow.incoming.bytes(start, end) / duration
			rate.Out += flow.outgoing.bytes(start, end) / duration
		}

		latency := math.Round(latencySignal.bytes(start, end)/duration) / 10
		window.Points = append(window.Points, exithistory.Point{At: at, State: "up", Total: &rate, Latency: &latency, LatencyAt: new(at)})
	}

	return window
}
