// Package balance assigns clients to exits using traffic measurements.
package balance

import (
	"maps"
	"math"
	"slices"
	"sort"
)

const (
	idleDecayFloorBytesPerSecond = 100
	activeBytesPerSecond         = 20_000
	busyBytesPerSecond           = 250_000
	loadRounding                 = 0.05
	maxLoadAfterMove             = 0.85
	minimumImbalanceAgeMS        = 120_000
	minimumMoveIntervalMS        = 180_000
	minimumClientPauseMS         = 600_000
	nominalMegabits              = 100
	maxSampleGapMS               = 120_000
	rateSmoothingSeconds         = 30
	bytesPerMegabit              = 1_000_000.0 / 8
)

// Candidate is a live exit and its configured capacity in megabits per second.
type Candidate struct {
	ID               string
	Upload, Download float64
}

// Sample is traffic growth since the previous sample, in bytes.
type Sample struct {
	Client, Exit     string
	Upload, Download float64
}

// Planner retains assignments and smoothed traffic between reconciliation passes.
type Planner struct {
	state        state
	lastSampleMS int64
	exits        map[string]rate
	clients      map[assignment]rate
}

type rate [2]float64

type member struct {
	ID   string
	Up   float64
	Down float64
}

type clientRate struct {
	Client string
	Exit   string
	Rate   rate
}

type assignment struct {
	Client string
	Exit   string
}

type move struct {
	Client string
	From   string
	To     string
	AtMS   int64
}

type state struct {
	Assignments      []assignment
	MovedAtMS        map[string]int64
	ImbalanceSinceMS *int64
	LastMoveAtMS     int64
	Move             *move
}

type request struct {
	State       state
	Members     []member
	Clients     []string
	ExitRates   map[string]rate
	ClientRates map[assignment]rate
	NowMS       int64
}

type exit struct {
	capacity rate
	rate     rate
	load     float64
	active   int
	total    int
}

// Clone isolates tentative balance decisions from assignments already serving traffic.
func (p Planner) Clone() Planner {
	p.exits = maps.Clone(p.exits)
	p.clients = maps.Clone(p.clients)
	p.state.MovedAtMS = maps.Clone(p.state.MovedAtMS)
	p.state.Assignments = slices.Clone(p.state.Assignments)

	return p
}

// Select assigns clients to candidate exits using traffic samples.
func (p *Planner) Select(candidates []Candidate, clients []string, bytes []Sample, nowMS int64) map[string]string {
	return p.selectExits(candidates, clients, bytes, nowMS, nil)
}

// SelectRule selects exits for one rule with the aggregate planner.
func (p *Planner) SelectRule(candidates []Candidate, clients []string, bytes []Sample, nowMS int64, aggregate *Planner) map[string]string {
	return p.selectExits(candidates, clients, bytes, nowMS, aggregate)
}

func (p *Planner) selectExits(candidates []Candidate, clients []string, bytes []Sample, nowMS int64, aggregate *Planner) map[string]string {
	if p.exits == nil {
		p.exits = map[string]rate{}
		p.clients = map[assignment]rate{}
	}

	deltaMS := nowMS - p.lastSampleMS
	if p.lastSampleMS > 0 && (deltaMS < 0 || deltaMS > maxSampleGapMS) {
		clear(p.exits)
		clear(p.clients)

		if deltaMS < 0 {
			// Preserve elapsed cooldowns when the wall clock moves backwards.
			for client, atMS := range p.state.MovedAtMS {
				p.state.MovedAtMS[client] = atMS + deltaMS
			}

			if p.state.LastMoveAtMS != 0 {
				p.state.LastMoveAtMS += deltaMS
			}

			if p.state.ImbalanceSinceMS != nil {
				sinceMS := *p.state.ImbalanceSinceMS + deltaMS
				p.state.ImbalanceSinceMS = &sinceMS
			}
		}
	}

	if p.lastSampleMS > 0 && deltaMS > 0 && deltaMS <= maxSampleGapMS {
		deltaSeconds := float64(deltaMS) / 1000
		weight := 1 - math.Exp(-deltaSeconds/rateSmoothingSeconds)
		perExit := map[string]rate{}
		perClient := make(map[assignment]rate, min(len(bytes), len(clients)))

		for _, s := range bytes {
			r := rate{s.Upload, s.Download}

			perExit[s.Exit] = add(perExit[s.Exit], r)
			if s.Client != "" {
				k := assignment{Client: s.Client, Exit: s.Exit}
				perClient[k] = add(perClient[k], r)
			}
		}

		smooth(p.exits, perExit, weight, deltaSeconds)
		smooth(p.clients, perClient, weight, deltaSeconds)
	}

	p.lastSampleMS = nowMS

	entries := make([]member, 0, len(candidates))
	for _, entry := range candidates {
		entries = append(entries, member{ID: entry.ID, Up: capacity(entry.Upload), Down: capacity(entry.Download)})
	}

	exitRates := p.exits
	if aggregate != nil {
		exitRates = aggregate.exits
	}

	p.state = plan(request{State: p.state, Members: entries, Clients: clients, ExitRates: exitRates, ClientRates: p.clients, NowMS: nowMS})

	out := make(map[string]string, len(p.state.Assignments))
	for _, a := range p.state.Assignments {
		out[a.Client] = a.Exit
	}

	return out
}

func capacity(megabits float64) float64 {
	if megabits > 0 && megabits <= math.MaxFloat64/bytesPerMegabit {
		return megabits
	}

	return 0
}

func plan(input request) state {
	result := state{
		Assignments: make([]assignment, 0, len(input.Clients)),
		MovedAtMS:   make(map[string]int64), LastMoveAtMS: input.State.LastMoveAtMS,
	}

	// Membership and previous exit share the same set of current clients.
	previous := make(map[string]string, len(input.Clients))
	for _, client := range input.Clients {
		previous[client] = ""
		if atMS, ok := input.State.MovedAtMS[client]; ok {
			result.MovedAtMS[client] = atMS
		}
	}

	if len(input.Members) == 0 {
		return result
	}

	result.ImbalanceSinceMS = input.State.ImbalanceSinceMS
	exits := makeExits(input.Members, input.ExitRates)

	rates := input.ClientRates

	for _, item := range input.State.Assignments {
		if _, ok := previous[item.Client]; !ok {
			continue
		}

		previous[item.Client] = item.Exit
		if available := exits[item.Exit]; available != nil {
			result.Assignments = append(result.Assignments, item)
			available.addClient(rates[item])
		}
	}
	// Only new or displaced clients need an ordering for deterministic placement.
	pending := make([]string, 0, max(0, len(previous)-len(result.Assignments)))

	for _, client := range input.Clients {
		if exits[previous[client]] == nil {
			pending = append(pending, client)
		}
	}

	if len(pending) > 0 {
		placePending(input, exits, previous, pending, &result)
	}

	rebalance(input, exits, rates, &result)

	return result
}

func placePending(input request, exits map[string]*exit, previous map[string]string,
	pending []string, result *state,
) {
	// Traffic estimates are only needed when placing new or displaced clients.
	bestRates := make(map[string]rate)

	var (
		typical rate
		active  int
	)

	// Preserve deterministic tie breaking and floating-point summation order.
	samples := make([]clientRate, 0, len(input.ClientRates))
	for key, r := range input.ClientRates {
		samples = append(samples, clientRate{Client: key.Client, Exit: key.Exit, Rate: r})
	}

	sort.Slice(samples, func(i, j int) bool {
		if samples[i].Client == samples[j].Client {
			return samples[i].Exit < samples[j].Exit
		}

		return samples[i].Client < samples[j].Client
	})

	for _, sample := range samples {
		if old, ok := bestRates[sample.Client]; !ok || peak(sample.Rate) > peak(old) {
			bestRates[sample.Client] = sample.Rate
		}

		if peak(sample.Rate) >= activeBytesPerSecond {
			typical = add(typical, sample.Rate)
			active++
		}
	}

	if active > 0 {
		typical = divided(typical, active)
	}

	previousCounts := make(map[string]int)

	for _, item := range input.State.Assignments {
		if _, ok := previous[item.Client]; ok {
			previousCounts[item.Exit]++
		}
	}

	slices.Sort(pending)

	for _, client := range slices.Compact(pending) {
		old := previous[client]
		selected := pick(input.Members, exits)
		item := assignment{Client: client, Exit: selected}

		result.Assignments = append(result.Assignments, item)
		if old != "" {
			result.MovedAtMS[client] = input.NowMS
		}

		estimate, known := bestRates[client]
		if !known {
			estimate = typical
			if count := previousCounts[old]; count > 0 {
				estimate = divided(input.ExitRates[old], count)
			}
		}

		chosen := exits[selected]
		chosen.addClient(input.ClientRates[item])
		chosen.rate = add(chosen.rate, estimate)
		chosen.load = load(chosen.rate, chosen.capacity)
	}
}

func makeExits(members []member, rates map[string]rate) map[string]*exit {
	var top rate
	for _, entry := range members {
		top[0] = max(top[0], entry.Up)
		top[1] = max(top[1], entry.Down)
	}

	for i := range top {
		if top[i] == 0 {
			top[i] = nominalMegabits
		}
	}

	exits := make(map[string]*exit, len(members))
	for _, entry := range members {
		capacity := rate{entry.Up, entry.Down}
		for i := range capacity {
			if capacity[i] == 0 {
				capacity[i] = top[i]
			}

			capacity[i] *= bytesPerMegabit
		}

		current := rates[entry.ID]
		exits[entry.ID] = &exit{capacity: capacity, rate: current, load: load(current, capacity)}
	}

	return exits
}

func pick(members []member, exits map[string]*exit) string {
	best := members[0].ID
	for _, entry := range members[1:] {
		if lessLoaded(exits[entry.ID], exits[best]) {
			best = entry.ID
		}
	}

	return best
}

func lessLoaded(a, b *exit) bool {
	aLoad := math.RoundToEven(a.load / loadRounding)

	bLoad := math.RoundToEven(b.load / loadRounding)
	if aLoad != bLoad {
		return aLoad < bLoad
	}

	aActive := float64(a.active) / a.capacity[1]

	bActive := float64(b.active) / b.capacity[1]
	if aActive != bActive {
		return aActive < bActive
	}

	return float64(a.total)/a.capacity[1] < float64(b.total)/b.capacity[1]
}

func rebalance(input request, exits map[string]*exit, rates map[assignment]rate, result *state) {
	high := input.Members[0].ID
	for _, entry := range input.Members[1:] {
		if exits[entry.ID].load > exits[high].load {
			high = entry.ID
		}
	}

	actual := input.ExitRates[high]
	if len(input.Members) < 2 || peak(actual) < busyBytesPerSecond {
		result.ImbalanceSinceMS = nil
		return
	}

	bestIndex, bestExit, bestLoad := -1, "", math.Inf(1)

	for index, item := range result.Assignments {
		movedAtMS, moved := result.MovedAtMS[item.Client]

		traffic := rates[item]
		if item.Exit != high || moved && input.NowMS-movedAtMS < minimumClientPauseMS || peak(traffic) < activeBytesPerSecond {
			continue
		}

		afterHigh := rate{max(actual[0]-traffic[0], 0), max(actual[1]-traffic[1], 0)}

		highLoad := load(afterHigh, exits[high].capacity)
		for _, entry := range input.Members {
			if entry.ID == high {
				continue
			}

			afterLow := add(input.ExitRates[entry.ID], traffic)

			worst := max(highLoad, load(afterLow, exits[entry.ID].capacity))
			if worst <= maxLoadAfterMove*exits[high].load && worst < bestLoad {
				bestIndex, bestExit, bestLoad = index, entry.ID, worst
			}
		}
	}

	if bestIndex == -1 {
		result.ImbalanceSinceMS = nil
		return
	}

	if result.ImbalanceSinceMS == nil {
		result.ImbalanceSinceMS = &input.NowMS
	}

	if input.NowMS-*result.ImbalanceSinceMS < minimumImbalanceAgeMS || input.NowMS-result.LastMoveAtMS < minimumMoveIntervalMS {
		return
	}

	item := &result.Assignments[bestIndex]
	item.Exit = bestExit
	result.MovedAtMS[item.Client] = input.NowMS
	result.LastMoveAtMS = input.NowMS
	result.ImbalanceSinceMS = nil
	result.Move = &move{Client: item.Client, From: high, To: bestExit, AtMS: input.NowMS}
}

func (e *exit) addClient(traffic rate) {
	e.total++
	if peak(traffic) >= activeBytesPerSecond {
		e.active++
	}
}

func load(r, capacity rate) float64 { return max(r[0]/capacity[0], r[1]/capacity[1]) }
func peak(r rate) float64           { return max(r[0], r[1]) }
func add(a, b rate) rate            { return rate{a[0] + b[0], a[1] + b[1]} }
func divided(r rate, n int) rate    { return rate{r[0] / float64(n), r[1] / float64(n)} }

func smooth[K comparable](past, current map[K]rate, weight, dt float64) {
	for id := range current {
		if _, exists := past[id]; !exists {
			past[id] = rate{}
		}
	}

	for id, old := range past {
		raw, present := current[id]

		next := rate{old[0] + weight*(raw[0]/dt-old[0]), old[1] + weight*(raw[1]/dt-old[1])}
		if !present && peak(next) < idleDecayFloorBytesPerSecond {
			delete(past, id)
			continue
		}

		past[id] = next
	}
}
