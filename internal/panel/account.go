package panel

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/policy"
)

const (
	trafficFile      = "traffic.json"
	keyTrafficByExit = "by_out"
	keyTrafficByRule = "by_rule"
	keyTrafficTotal  = "total"
	keyTrafficMonths = "months"
	keyQuotaCarry    = "quota_carry"
	keyMonth         = "month"
)

type trafficSnapshot struct {
	raw  []byte
	view data.Object
}

type exitTrafficFamily string

const (
	exitTrafficIPv4 exitTrafficFamily = "ipv4"
	exitTrafficIPv6 exitTrafficFamily = "ipv6"
)

type routingUsage struct {
	month string
	rules map[string]float64
	exits map[string]float64
}

func (p *Panel) readTraffic() data.Object {
	v, _ := p.documents().Object(trafficFile)
	return v
}

// trafficForView returns a read-only snapshot after checking the actual file
// contents, including updates made outside the panel or with the same mtime.
func (p *Panel) trafficForView() data.Object {
	var previous []byte

	cached := p.trafficView.Load()
	if cached != nil {
		previous = cached.raw
	}

	raw, changed, err := p.documents().ReadIfChanged(trafficFile, previous)
	if err != nil {
		p.trafficView.CompareAndSwap(cached, nil)
		return nil
	}

	if cached != nil && !changed {
		return cached.view
	}

	view, err := data.Decode(bytes.NewReader(raw))
	if err != nil {
		p.trafficView.CompareAndSwap(cached, nil)
		return nil
	}

	p.trafficView.CompareAndSwap(cached, &trafficSnapshot{raw: raw, view: view})

	return view
}

func (p *Panel) trafficForUpdate() (data.Object, error) {
	value, err := p.documents().Object(trafficFile)
	if errors.Is(err, os.ErrNotExist) {
		return data.Object{}, nil
	}

	return value, err
}

// Keep the durable client checkpoint before routing can reset counters.
// The caller holds targetMu until the exit checkpoint is complete.
func (p *Panel) checkpointClients(live map[string]data.Object) (data.Object, error) {
	tr, err := p.trafficForUpdate()
	if err != nil {
		return nil, err
	}

	if len(live) > 0 && accountClientTraffic(tr, live, month()) {
		if err := p.documents().Write(trafficFile, tr); err != nil {
			return nil, err
		}
	}

	return tr, nil
}

func accountClientTraffic(v data.Object, live map[string]data.Object, currentMonth string) bool {
	changed := false

	clients := data.Map(v[keyClients])
	if clients == nil {
		clients = data.Object{}
		v[keyClients] = clients
	}

	for pk, sample := range live {
		current := data.Map(clients[pk])
		rx, tx := data.Number(sample["rx"]), data.Number(sample["tx"])

		if current == nil {
			current = data.Object{}
			clients[pk] = current
		}

		if current["last"] != nil {
			oldRX, oldTX := sumPair(current["last"])
			if rx == oldRX && tx == oldTX && current[keyTrafficTotal] != nil && data.Map(current[keyTrafficMonths])[currentMonth] != nil {
				continue
			}

			if rx < oldRX {
				oldRX = 0
			}

			if tx < oldTX {
				oldTX = 0
			}

			dx, dy := rx-oldRX, tx-oldTX
			tRX, tTX := sumPair(current[keyTrafficTotal])
			current[keyTrafficTotal] = []float64{tRX + dx, tTX + dy}

			months := data.Map(current[keyTrafficMonths])
			if months == nil {
				months = data.Object{}
				current[keyTrafficMonths] = months
			}

			mRX, mTX := sumPair(months[currentMonth])
			months[currentMonth] = []float64{mRX + dx, mTX + dy}
		}

		changed = true
		current["last"] = []float64{rx, tx}
	}

	return changed
}

func sumPair(x any) (float64, float64) {
	switch values := x.(type) {
	case []any:
		if len(values) >= 2 {
			return data.Number(values[0]), data.Number(values[1])
		}
	case []float64:
		if len(values) >= 2 {
			return values[0], values[1]
		}
	}

	return 0, 0
}

func (p *Panel) checkpointExits(tr data.Object, plan router.Plan, conf *config.Config) error {
	if plan.Counters == nil && plan.Counters6 == nil && plan.RuleCounts == nil {
		return nil
	}

	clientOf := trafficClients(conf)
	currentMonth := month()
	exitOf := plan.SampledExitIDsByInterface()
	changed := accountExitTraffic(tr, exitTrafficIPv4, plan.Counters, exitOf, clientOf, currentMonth)
	changed = accountExitTraffic(tr, exitTrafficIPv6, plan.Counters6, exitOf, clientOf, currentMonth) || changed

	if plan.RuleCounts != nil {
		changed = sampleRules(tr, plan, clientOf, currentMonth) || changed
	}

	if !changed {
		return nil
	}

	return p.documents().Write(trafficFile, tr)
}

func trafficClients(conf *config.Config) map[string]string {
	clientOf := make(map[string]string, 2*len(conf.Peers))
	for _, peer := range conf.Peers {
		if ip := peer.IP(); ip.IsValid() {
			clientOf[ip.String()] = peer.Key
		}

		if ip := peer.IPv6(); ip.IsValid() {
			clientOf[ip.String()] = peer.Key
		}
	}

	return clientOf
}

func accountExitTraffic(tr data.Object, family exitTrafficFamily, counters accounting.Counters, exitOf, clientOf map[string]string, currentMonth string) bool {
	if counters == nil {
		return false
	}

	checkpoint := "acct"
	if family == exitTrafficIPv6 {
		checkpoint = "acct6"
	}

	clients, outs := objectAt(tr, keyClients), objectAt(tr, "outs")
	last := data.Map(tr[checkpoint])
	next := data.Object{}
	changed := last == nil

	for ip, devices := range counters {
		for dev, v := range devices {
			key := ip + "|" + dev
			next[key] = []float64{v[0], v[1]}

			if last == nil {
				continue
			}

			prevUp, prevDown := sumPair(last[key])
			if last[key] == nil || prevUp != v[0] || prevDown != v[1] {
				changed = true
			}

			if prevUp > v[0] {
				prevUp = 0
			}

			if prevDown > v[1] {
				prevDown = 0
			}

			up, down := v[0]-prevUp, v[1]-prevDown
			if up == 0 && down == 0 {
				continue
			}

			id := data.Or(exitOf[dev], policy.OutboundDirect)
			record := objectAt(outs, id)
			addCounter(record, keyTrafficTotal, up, down)
			addCounter(objectAt(record, keyTrafficMonths), currentMonth, up, down)
			protocol := objectAt(record, string(family))
			addCounter(protocol, keyTrafficTotal, up, down)
			addCounter(objectAt(protocol, keyTrafficMonths), currentMonth, up, down)

			if client := clientOf[ip]; client != "" {
				addCounter(objectAt(objectAt(objectAt(clients, client), keyTrafficByExit), currentMonth), id, up, down)
			}
		}
	}

	tr[checkpoint] = next

	return changed || len(next) != len(last)
}

func exitTrafficView(account data.Object) data.Object {
	total := trafficView(account)
	ipv4 := trafficView(data.Map(account[string(exitTrafficIPv4)]))
	ipv6 := trafficView(data.Map(account[string(exitTrafficIPv6)]))

	delete(ipv4, keyTrafficByExit)
	delete(ipv6, keyTrafficByExit)
	total[string(exitTrafficIPv4)], total[string(exitTrafficIPv6)] = ipv4, ipv6

	return total
}

func exitMonthBytes(traffic data.Object, month string) float64 {
	var total float64

	for _, raw := range data.Map(traffic["outs"]) {
		account := data.Map(raw)
		up, down := sumPair(data.Map(account[keyTrafficMonths])[month])
		total += up + down
	}

	return total
}

func (p *Panel) ruleTop(id string) []data.Object {
	n := p.current()
	if n.config == nil {
		return []data.Object{}
	}

	revision := p.store.Revision()
	tr, period := p.trafficForView(), month()

	// Keep only the five leaders, ordered by bytes descending, then key
	// ascending. Reserve one extra slot for insertion before trimming.
	const limit = 5

	type leader struct {
		index  int
		rx, tx float64
	}

	top := make([]leader, 0, limit+1)

	for i, peer := range n.config.Peers {
		if revision.Field(keyClients, peer.Key, keyRulesMode) == policy.RulesCustom {
			continue
		}

		key := id
		if key == "_default" {
			if _, global := n.plan.RuleIdentity(peer.IP().String(), router.DefaultRuleSlot); global == "" {
				continue
			}

			key = "_d"
		}

		rx, tx := sumPair(clientRules(tr, peer.Key, period)[key])
		if rx+tx > 0 {
			pos := 0

			for _, other := range top {
				total := other.rx + other.tx
				if rx+tx > total || rx+tx == total && peer.Key < n.config.Peers[other.index].Key {
					break
				}

				pos++
			}

			if pos < limit {
				top = slices.Insert(top, pos, leader{i, rx, tx})
				top = top[:min(limit, len(top))]
			}
		}
	}

	result := make([]data.Object, 0, len(top))
	for _, item := range top {
		peer := n.config.Peers[item.index]
		name := data.Or(data.String(n.names[peer.Key][keyTableClientName]), peer.IP().String())
		result = append(result, data.Object{"pk": peer.Key, keyName: name, "rx": item.rx, "tx": item.tx})
	}

	return result
}

func sampleRules(tr data.Object, plan router.Plan, clientOf map[string]string, currentMonth string) bool {
	clients, rules := objectAt(tr, keyClients), objectAt(tr, keyRules)
	previous := data.Map(tr["racct"])
	changed := previous == nil
	current := data.Object{}

	for ip, slots := range plan.RuleCounts {
		pk := clientOf[ip]
		if pk == "" {
			continue
		}

		for slot, n := range slots {
			key := ip + "|" + strconv.Itoa(slot)
			current[key] = n[:]

			up, down := sumPair(previous[key])
			if previous[key] == nil || up != n[0] || down != n[1] {
				changed = true
			}

			ref := plan.RuleSample[ip][slot]
			if previous == nil || ref[0] == "" {
				continue
			}

			if up > n[0] {
				up = 0
			}

			if down > n[1] {
				down = 0
			}

			up, down = n[0]-up, n[1]-down
			if up == 0 && down == 0 {
				continue
			}

			addCounter(objectAt(objectAt(objectAt(clients, pk), keyTrafficByRule), currentMonth), ref[0], up, down)

			if ref[1] != "" {
				addCounter(objectAt(objectAt(rules, ref[1]), keyTrafficMonths), currentMonth, up, down)
			}
		}
	}

	tr["racct"] = current

	return changed || len(previous) != len(current)
}

func clientRules(tr data.Object, pk, currentMonth string) data.Object {
	v := data.Map(data.Map(data.Map(tr[keyClients])[pk])[keyTrafficByRule])
	if row := data.Map(v[currentMonth]); row != nil {
		return row
	}

	return data.Object{}
}

func ruleUsage(tr data.Object, currentMonth string) (data.Object, map[string]float64) {
	monthTotals, usage := data.Object{}, map[string]float64{}

	for id, v := range data.Map(tr[keyRules]) {
		if pair := data.Map(data.Map(v)[keyTrafficMonths])[currentMonth]; pair != nil {
			a, b := sumPair(pair)
			monthTotals[id], usage[id] = pair, a+b
		}
	}

	for pk := range data.Map(tr[keyClients]) {
		for id, pair := range clientRules(tr, pk, currentMonth) {
			a, b := sumPair(pair)
			usage[pk+"|"+id] = a + b
		}
	}

	return monthTotals, usage
}

func exitUsage(account data.Object, currentMonth string) float64 {
	rx, tx := sumPair(data.Map(account[keyTrafficMonths])[currentMonth])
	return rx + tx
}

// refresh keeps the last readable usage for the current quota period.
func (u routingUsage) refresh(traffic data.Object, currentMonth string) routingUsage {
	if traffic == nil {
		if u.month == currentMonth {
			return u
		}

		return routingUsage{}
	}

	_, rules := ruleUsage(traffic, currentMonth)
	exits := data.Map(traffic["outs"])

	usage := make(map[string]float64, len(exits))
	for id, account := range exits {
		usage[id] = exitUsage(data.Map(account), currentMonth)
	}

	return routingUsage{month: currentMonth, rules: rules, exits: usage}
}

func (u routingUsage) runtime(engine string) router.Runtime {
	return router.Runtime{ServerEngine: engine, RuleUsage: u.rules, ExitUsage: u.exits}
}

func ruleState(plan router.Plan) string {
	if plan.RulesEnabled {
		return "ok"
	}

	return keyOff
}

func ruleTraffic(plan router.Plan, own bool, tr data.Object, pk string) data.Object {
	assign := data.Object{}

	for group, assignments := range plan.RuleAssignments {
		name, id, scoped := strings.Cut(group, "|")
		if out := assignments[pk]; out != "" {
			if scoped && own && name == pk {
				assign[id] = out
			} else if !scoped && !own {
				assign[group] = out
			}
		}
	}

	return data.Object{keyState: ruleState(plan), keyRules: clientRules(tr, pk, month()), "assign": assign}
}

func objectAt(o data.Object, name string) data.Object {
	result := data.Map(o[name])
	if result == nil {
		result = data.Object{}
		o[name] = result
	}

	return result
}

func addCounter(o data.Object, key string, up, down float64) {
	beforeUp, beforeDown := sumPair(o[key])
	o[key] = []float64{beforeUp + up, beforeDown + down}
}

func month() string { return time.Now().UTC().Format(retention.MonthLayout) }

type trafficTotals struct {
	TotalRx float64     `json:"total_rx"`
	TotalTx float64     `json:"total_tx"`
	MonthRx float64     `json:"month_rx"`
	MonthTx float64     `json:"month_tx"`
	ByOut   data.Object `json:"by_out"`
}

func readTrafficTotals(v data.Object, currentMonth string) trafficTotals {
	rx, tx := sumPair(v[keyTrafficTotal])
	mrx, mtx := sumPair(data.Map(v[keyTrafficMonths])[currentMonth])

	by := data.Map(data.Map(v[keyTrafficByExit])[currentMonth])
	if by == nil {
		by = data.Object{}
	}

	return trafficTotals{TotalRx: rx, TotalTx: tx, MonthRx: mrx, MonthTx: mtx, ByOut: by}
}

func trafficView(v data.Object) data.Object {
	t := readTrafficTotals(v, month())
	return data.Object{"total_rx": t.TotalRx, "total_tx": t.TotalTx, "month_rx": t.MonthRx, "month_tx": t.MonthTx, keyTrafficByExit: t.ByOut}
}

func serverTraffic(v data.Object) data.Object {
	if rec := data.Map(v[keyServer]); rec != nil {
		return trafficView(rec)
	}

	var rx, tx, mrx, mtx float64

	currentMonth := month()

	for _, raw := range data.Map(v[keyClients]) {
		account := data.Map(raw)
		totalRX, totalTX := sumPair(account[keyTrafficTotal])
		monthRX, monthTX := sumPair(data.Map(account[keyTrafficMonths])[currentMonth])
		rx += totalRX
		tx += totalTX
		mrx += monthRX
		mtx += monthTX
	}

	return data.Object{"total_rx": rx, "total_tx": tx, "month_rx": mrx, "month_tx": mtx}
}
