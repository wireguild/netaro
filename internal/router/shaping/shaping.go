// Package shaping applies bandwidth limits to VPN clients and exits.
package shaping

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
)

const (
	shapeHandle = "7a77"
	ifbPrefix   = "awgq"
	clientIFB   = ifbPrefix + "0"
)

// Bounds for a nonzero traffic shaping rate in megabits per second.
const (
	MinMegabits = 0.1
	MaxMegabits = 100_000
)

// Target describes the interface on which traffic control is applied.
type Target struct {
	Namespace nscmd.NetNS
	Interface string
	Demo      bool
}

// Plan describes the bandwidth limits to install.
type Plan struct {
	Rates   map[string][]string
	Ingress map[string]string
}

// State tracks installed traffic shaping rules.
type State struct {
	signature [sha256.Size]byte
	retryAt   time.Time
	err       error
	installed map[string][sha256.Size]byte
}

// ExitLimit describes a live exit and its configured bandwidth limits.
type ExitLimit struct {
	Interface        string
	Slot             int
	Upload, Download float64
}

// ExitLayout identifies the exit interfaces whose ingress redirects we own.
type ExitLayout struct {
	Prefix string
	Slots  int
}

// Build constructs a shaping plan from peer and exit limits.
func Build(iface string, peers []config.Peer, limits data.Object, totalDown, totalUp float64, exits []ExitLimit) Plan {
	s := Plan{Rates: map[string][]string{}, Ingress: map[string]string{}}
	down, up := map[netip.Addr]float64{}, map[netip.Addr]float64{}
	ipv6 := make(map[netip.Addr]netip.Addr)

	for _, peer := range peers {
		if ip := peer.IP(); ip.Is4() && peer.Enabled {
			l := data.Map(limits[peer.Key])

			down[ip], up[ip] = Megabits(l["rate_down"]), Megabits(l["rate_up"])
			if address := peer.IPv6(); address.IsValid() {
				ipv6[ip] = address
			}
		}
	}

	if conf := shapedClients(iface, limitRate(totalDown), down, ipv6, "dst"); len(conf) > 0 {
		s.Rates[iface] = conf
	}

	if conf := shapedClients(clientIFB, limitRate(totalUp), up, ipv6, "src"); len(conf) > 0 {
		s.Rates[clientIFB] = conf
		s.Ingress[iface] = clientIFB
	}

	for _, exit := range exits {
		if r := limitRate(exit.Upload); r > 0 {
			s.Rates[exit.Interface] = shapedExit(exit.Interface, r)
		}

		if r := limitRate(exit.Download); r > 0 {
			ifb := ifbPrefix + strconv.Itoa(exit.Slot)
			s.Rates[ifb], s.Ingress[exit.Interface] = shapedExit(ifb, r), ifb
		}
	}

	return s
}

// Apply installs the shaping plan and reports its status.
func (s *State) Apply(ctx context.Context, t Target, plan Plan, layout ExitLayout) data.Object {
	raw, _ := json.Marshal(plan)
	sig := sha256.Sum256(raw)

	if t.Demo {
		if len(plan.Rates) > 0 {
			return data.Object{tokenState: "on"}
		}

		return nil
	}

	if s.signature == sig && time.Now().Before(s.retryAt) {
		return shapeStatus(plan, s.err)
	}

	installed := s.installed
	if installed == nil {
		installed = map[string][sha256.Size]byte{}
	}

	err := applyShaping(ctx, t, plan, installed, layout)

	delay := 30 * time.Second
	if err != nil {
		delay = 15 * time.Second
	}

	*s = State{signature: sig, retryAt: time.Now().Add(delay), err: err, installed: installed}

	return shapeStatus(plan, err)
}

// Cleanup removes traffic shaping resources for the exit layout.
func (layout ExitLayout) Cleanup(ctx context.Context, t Target) error {
	return applyShaping(ctx, t, Plan{}, map[string][sha256.Size]byte{}, layout)
}

// Megabits converts a configured rate to megabits per second.
func Megabits(v any) float64 {
	return limitRate(data.Number(v))
}

func shapeStatus(plan Plan, err error) data.Object {
	if err != nil {
		return data.Object{tokenState: "error", "error": err.Error()}
	}

	if len(plan.Rates) > 0 {
		return data.Object{tokenState: "on"}
	}

	return nil
}

func applyShaping(ctx context.Context, t Target, p Plan, installed map[string][sha256.Size]byte, layout ExitLayout) error {
	if t.Demo {
		return nil
	}

	ingressTargets := make(map[string]bool, len(p.Ingress))
	for _, ifb := range p.Ingress {
		if ifb == t.Interface {
			return fmt.Errorf("tc: AWG interface %s conflicts with an ingress IFB", ifb)
		}

		ingressTargets[ifb] = true
	}

	q, err := qdiscState(ctx, t)
	if err != nil {
		return err
	}

	ours, foreign := map[string]bool{}, map[string]bool{}
	ingress := make(map[string]string)

	for _, row := range q {
		dev := data.String(row["dev"])
		if !config.ValidInterface(dev) {
			continue
		}

		kind := data.String(row["kind"])
		if kind == "ingress" || kind == "clsact" {
			ingress[dev] = kind
		}

		if row["root"] == true {
			switch {
			case row["handle"] == shapeHandle+":":
				ours[dev] = true
			case row["handle"] != "0:" && row["handle"] != "":
				foreign[dev] = true
			}
		}
	}

	ownedIfbs := readableIfbs(t, q, layout)
	// A failed tc batch can leave the redirect installed after losing its root qdisc.
	for src, kind := range ingress {
		if ownedIfbs[src] != "" {
			continue
		}

		ifb := p.Ingress[src]
		if ifb == "" && kind == "ingress" {
			ifb = layout.ingressIFB(t.Interface, src)
			if foreign[ifb] {
				continue
			}
		}

		if ifb != "" && ifb != t.Interface && ownsIngress(ctx, t, src, ifb) {
			ownedIfbs[src] = ifb
		}
	}

	problems := cleanupShaping(ctx, t, p, ownedIfbs, ingress, ours, installed)
	managed, created, setupErrors := configureIFBs(ctx, t, p, ownedIfbs)
	problems = append(problems, setupErrors...)
	ready, rateErrors := applyRates(ctx, t, p, installed, foreign, ingressTargets, managed, created, ours)
	problems = append(problems, rateErrors...)
	problems = append(problems, redirectIngress(ctx, t, p, ready, ingress, ownedIfbs)...)

	return errors.Join(problems...)
}

// ValidRate accepts zero (no limit) or a supported rate in megabits per second.
func ValidRate(n float64) bool {
	return n == 0 || n >= MinMegabits && n <= MaxMegabits
}

func limitRate(n float64) float64 {
	if n != 0 && ValidRate(n) {
		return n
	}

	return 0
}

func shapedClass(dev, parent string, slot int, rate, ceil float64) string {
	const (
		minBurstBytes       = 64 << 10
		burstBytesPerMbps   = 1250
		minQuantumBytes     = 1514
		maxQuantumBytes     = 60000
		quantumBytesPerMbps = 12500
	)

	burst := max(minBurstBytes, int(ceil*burstBytesPerMbps))
	quantum := max(minQuantumBytes, min(maxQuantumBytes, int(rate*quantumBytesPerMbps)))

	return fmt.Sprintf("class add dev %s parent %s classid %s:%x htb rate %dkbit ceil %dkbit burst %d cburst %d quantum %d",
		dev, parent, shapeHandle, slot, max(1, int(math.Round(rate*1000))), max(1, int(math.Round(ceil*1000))), burst, burst, quantum)
}

func shapedLeaf(dev string, slot int) string {
	return fmt.Sprintf("qdisc add dev %s parent %s:%x fq_codel", dev, shapeHandle, slot)
}

func shapedClients(dev string, total float64, clients map[netip.Addr]float64, ipv6 map[netip.Addr]netip.Addr, key string) []string {
	members := make([]netip.Addr, 0, len(clients))
	for ip, limit := range clients {
		if ip.Is4() && (total != 0 || limit != 0) {
			members = append(members, ip)
		}
	}

	if total == 0 && len(members) == 0 {
		return nil
	}

	slices.SortFunc(members, netip.Addr.Compare)

	root := total
	if root == 0 {
		root = MaxMegabits
	}

	share := root / float64(1+len(members))

	out := []string{
		fmt.Sprintf("qdisc add dev %s root handle %s: htb default 2", dev, shapeHandle),
		shapedClass(dev, shapeHandle+":", 1, root, root), shapedClass(dev, shapeHandle+":1", 2, share, root), shapedLeaf(dev, 2),
	}
	if len(members) == 0 {
		return out
	}

	offset := 12
	if key == "dst" {
		offset = 16
	}

	filter := fmt.Sprintf("filter add dev %s parent %s: protocol ip prio 10", dev, shapeHandle)
	out = append(out, filter+" u32", filter+" handle 2: u32 divisor 256",
		fmt.Sprintf("%s u32 ht 800:: match u32 0 0 hashkey mask 0x000000ff at %d link 2:", filter, offset))

	for i, ip := range members {
		limit := clients[ip]
		if limit == 0 || limit > root {
			limit = root
		}

		slot := 0x100 + i

		out = append(out, shapedClass(dev, shapeHandle+":1", slot, min(limit, share), limit), shapedLeaf(dev, slot),
			fmt.Sprintf("%s u32 ht 2:%x: match ip %s %s/32 flowid %s:%x", filter, ip.As4()[3], key, ip, shapeHandle, slot))
		if address := ipv6[ip]; address.IsValid() {
			out = append(out, fmt.Sprintf("filter add dev %s parent %s: protocol ipv6 prio 11 u32 match ip6 %s %s/128 flowid %s:%x",
				dev, shapeHandle, key, address, shapeHandle, slot))
		}
	}

	return out
}

func shapedExit(dev string, rate float64) []string {
	return []string{
		fmt.Sprintf("qdisc add dev %s root handle %s: htb default 1", dev, shapeHandle),
		shapedClass(dev, shapeHandle+":", 1, rate, rate), shapedLeaf(dev, 1),
	}
}

func shapeBatch(ctx context.Context, t Target, lines ...string) error {
	_, err := t.Namespace.Run(ctx, strings.Join(lines, "\n")+"\n", "tc", "-batch", "-")
	return err
}

func qdiscState(ctx context.Context, t Target) ([]data.Object, error) {
	out, err := t.Namespace.Run(ctx, "", "tc", "-j", "qdisc", "show")
	if err != nil {
		return nil, err
	}

	v, err := data.Decode(bytes.NewBufferString("{\"rows\":" + out + "}"))

	return data.Rows(v["rows"]), err
}

func (layout ExitLayout) ingressIFB(server, source string) string {
	if source == server {
		return clientIFB
	}

	slot, ok := strings.CutPrefix(source, layout.Prefix)
	if !ok {
		return ""
	}

	n, err := strconv.Atoi(slot)
	if err != nil || n < 1 || n > layout.Slots || strconv.Itoa(n) != slot {
		return ""
	}

	return ifbPrefix + slot
}

func readableIfbs(t Target, qdiscs []data.Object, layout ExitLayout) map[string]string {
	res := map[string]string{}

	for _, row := range qdiscs {
		if row["root"] != true || row["handle"] != shapeHandle+":" {
			continue
		}

		dev := data.String(row["dev"])
		if dev == t.Interface {
			continue
		}

		if n, ok := strings.CutPrefix(dev, ifbPrefix); ok {
			i, err := strconv.Atoi(n)
			if err != nil || i < 0 || i > layout.Slots || strconv.Itoa(i) != n {
				continue
			}

			src := layout.Prefix + n
			if i == 0 {
				src = t.Interface
			}

			res[src] = dev
		}
	}

	return res
}

func ownsIngress(ctx context.Context, t Target, src, ifb string) bool {
	raw, err := t.Namespace.Run(ctx, "", "tc", "-j", "filter", "show", "dev", src, "parent", "ffff:")
	if err != nil {
		return false
	}

	view, err := data.Decode(bytes.NewBufferString("{\"rows\":" + raw + "}"))
	if err != nil {
		return false
	}

	owned := false

	for _, f := range data.Rows(view["rows"]) {
		actions := data.Rows(data.Map(f["options"])["actions"])
		for _, a := range actions {
			if a["kind"] == "mirred" && a["mirred_action"] == "redirect" && a["direction"] == "egress" &&
				(a["to_dev"] == ifb || a["dev"] == ifb) {
				owned = true
			} else {
				return false
			}
		}
	}

	return owned
}

func configureIFBs(ctx context.Context, t Target, p Plan, ownedIfbs map[string]string) (map[string]bool, map[string]bool, []error) {
	var problems []error

	managed := map[string]bool{}
	created := map[string]bool{}

	for src, ifb := range p.Ingress {
		if _, err := t.Namespace.Run(ctx, "", "ip", "link", "show", "dev", ifb); err != nil {
			if _, err = t.Namespace.Run(ctx, "", "ip", "link", "add", ifb, "type", "ifb"); err != nil {
				problems = append(problems, err)
				continue
			}

			created[ifb] = true
		} else if ownedIfbs[src] != ifb {
			// A similarly named interface without our qdisc is owned by someone else.
			problems = append(problems, fmt.Errorf("tc: interface %s already exists", ifb))
			continue
		}

		if _, err := t.Namespace.Run(ctx, "", "ip", "link", "set", "dev", ifb, "up"); err != nil {
			problems = append(problems, err)

			if created[ifb] {
				_, _ = t.Namespace.Run(ctx, "", "ip", "link", "del", ifb)
			}

			continue
		}

		managed[ifb] = true
	}

	return managed, created, problems
}

func applyRates(ctx context.Context, t Target, p Plan, installed map[string][sha256.Size]byte, foreign, ingressTargets, managed, created, ours map[string]bool) (map[string]bool, []error) {
	var problems []error

	ready := map[string]bool{}

	for dev, commands := range p.Rates {
		if foreign[dev] {
			problems = append(problems, fmt.Errorf("tc: %s has a custom root qdisc", dev))
			continue
		}

		if ingressTargets[dev] && !managed[dev] {
			continue
		}

		id := sha256.Sum256([]byte(strings.Join(commands, "\n")))
		if ours[dev] && installed[dev] == id {
			ready[dev] = true
			continue
		}

		if ours[dev] {
			if err := shapeBatch(ctx, t, "qdisc del dev "+dev+" root"); err != nil {
				problems = append(problems, err)
				continue
			}
		}

		if err := shapeBatch(ctx, t, commands...); err != nil {
			problems = append(problems, fmt.Errorf("tc %s: %w", dev, err))
			_ = shapeBatch(ctx, t, "qdisc del dev "+dev+" root")
			delete(installed, dev)

			if created[dev] {
				_, _ = t.Namespace.Run(ctx, "", "ip", "link", "del", dev)
			}

			continue
		}

		ready[dev] = true
		installed[dev] = id
	}

	return ready, problems
}

func redirectIngress(ctx context.Context, t Target, p Plan, ready map[string]bool, ingress, ownedIfbs map[string]string) []error {
	var problems []error

	for src, ifb := range p.Ingress {
		if !ready[ifb] {
			continue
		}

		if ingress[src] != "" {
			if ownsIngress(ctx, t, src, ifb) {
				continue
			}

			problems = append(problems, fmt.Errorf("tc: %s already has an ingress qdisc", src))
			if ownedIfbs[src] != ifb {
				_ = shapeBatch(ctx, t, "qdisc del dev "+ifb+" root")
				_, _ = t.Namespace.Run(ctx, "", "ip", "link", "del", ifb)
			}

			continue
		}

		add := "qdisc add dev " + src + " handle ffff: ingress"
		filter := fmt.Sprintf("filter add dev %s parent ffff: protocol all prio 1 ", src)
		redirect := " action mirred egress redirect dev " + ifb

		err := shapeBatch(ctx, t, add, filter+"matchall"+redirect)
		if err != nil {
			_ = shapeBatch(ctx, t, "qdisc del dev "+src+" ingress")
			err = shapeBatch(ctx, t, add, filter+"u32 match u32 0 0"+redirect)
		}

		if err != nil {
			problems = append(problems, err)
			_ = shapeBatch(ctx, t, "qdisc del dev "+src+" ingress")

			_ = shapeBatch(ctx, t, "qdisc del dev "+ifb+" root")
			if ownedIfbs[src] != ifb {
				_, _ = t.Namespace.Run(ctx, "", "ip", "link", "del", ifb)
			}
		}
	}

	return problems
}

func cleanupShaping(ctx context.Context, t Target, p Plan, ownedIfbs, ingress map[string]string, ours map[string]bool, installed map[string][sha256.Size]byte) []error {
	var problems []error

	for src, ifb := range ownedIfbs {
		if p.Ingress[src] == ifb {
			continue
		}

		rootOwned := ours[ifb]
		// Keep the root qdisc as an ownership marker if link removal fails.
		delete(ours, ifb)
		// Without a root qdisc, the redirect is the only evidence of ownership.
		if ingress[src] != "" && ownsIngress(ctx, t, src, ifb) {
			if err := shapeBatch(ctx, t, "qdisc del dev "+src+" ingress"); err != nil {
				problems = append(problems, err)
				continue
			}
		} else if !rootOwned {
			continue
		}

		if _, err := t.Namespace.Run(ctx, "", "ip", "link", "del", ifb); err != nil {
			problems = append(problems, fmt.Errorf("remove shaping interface %s: %w", ifb, err))
			continue
		}

		delete(installed, ifb)
	}

	for dev := range ours {
		if _, ok := p.Rates[dev]; !ok {
			if err := shapeBatch(ctx, t, "qdisc del dev "+dev+" root"); err != nil {
				problems = append(problems, fmt.Errorf("remove shaping qdisc on %s: %w", dev, err))
				continue
			}

			delete(installed, dev)
		}
	}

	return problems
}
