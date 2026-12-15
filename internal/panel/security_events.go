package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/protection"
)

const journalCommand = "journalctl"

var (
	firewallLine = regexp.MustCompile(`(?:^| )netaro:(rule-[0-9]{1,3}|default|management|ssh) .*?\bSRC=([0-9a-fA-F.:]+)\s`)
	firewallPort = regexp.MustCompile(`\bDPT=([0-9]{1,5})\b`)
)

type dropSample struct {
	checked time.Time
	totals  [2]uint64
}

type alertSettings map[string]bool

// Compare addresses and deadlines, since a ban can replace another without
// changing the total. Preserve the original deadline on removal.
func banEvents(before, after protectionRecord, now int64, viaMaster bool) []auth.SecurityEvent {
	old := map[netip.Addr]int64{}
	for _, b := range before.Bans {
		old[b.IP] = b.Until
	}

	var events []auth.SecurityEvent

	for _, b := range after.Bans {
		until := old[b.IP]
		delete(old, b.IP)

		if b.Until == until {
			continue
		}

		kind := "ssh_ban"
		if until > now {
			kind = "ssh_extended"
		} else if until != 0 {
			events = append(events, auth.SecurityEvent{Kind: "ssh_expired", IP: b.IP.String(), Until: until})
		}

		events = append(events, auth.SecurityEvent{Kind: kind, IP: b.IP.String(), Until: b.Until, Count: uint64(max(0, after.Policy.Threshold)), Window: after.Policy.Window})
	}

	for ip, until := range old {
		kind := "ssh_removed"
		if after.Cleared[ip.String()] > before.Cleared[ip.String()] {
			kind = "ssh_unban"
		} else if until <= now {
			kind = "ssh_expired"
		}

		events = append(events, auth.SecurityEvent{Kind: kind, IP: ip.String(), Until: until, ViaMaster: viaMaster})
	}

	return events
}

func droppedPackets(raw string) (uint64, error) {
	var table struct {
		NFTables []struct {
			Rule struct {
				Expr []struct {
					Counter struct{ Packets uint64 }
					Accept  json.RawMessage
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(raw), &table); err != nil {
		return 0, err
	}

	var packets uint64

	for _, item := range table.NFTables {
		if len(item.Rule.Expr) > 0 && item.Rule.Expr[len(item.Rule.Expr)-1].Accept != nil {
			continue
		}

		for _, expr := range item.Rule.Expr {
			packets += expr.Counter.Packets
		}
	}

	return packets, nil
}

// Sample drop deltas once a minute, excluding counters on accepted traffic.
func (p *Panel) sampleDrops(ctx context.Context, n network, now time.Time) {
	g := &p.protection
	if n.target == nil || n.target.Kind == awg.TargetDemo || p.cfg.Discovery.Demo || now.Sub(g.drops.checked) < time.Minute {
		return
	}

	policy := g.record.Policy
	if g.trial != nil {
		policy = *g.trial
	}

	if !policy.Enabled {
		return
	}

	g.drops.checked = now

	var events []auth.SecurityEvent

	for i, name := range []string{protection.HostTable, protection.ClientTable} {
		if i == 1 && !policy.Isolate {
			continue
		}

		args := []string{"nft", "-j", "list", "table", "inet", name}

		if i == 1 && n.target.Kind == awg.TargetContainer {
			if n.target.PID <= 0 {
				continue
			}

			args = nscmd.Enter(n.target.PID, nscmd.Network, args...)
		}

		job, cancel := context.WithTimeout(ctx, 2*time.Second)
		raw, err := nscmd.Run(job, "", args...)

		cancel()

		if err != nil {
			continue
		}

		total, err := droppedPackets(raw)
		if err != nil {
			continue
		}

		prev := g.drops.totals[i]

		g.drops.totals[i] = total
		if total < prev {
			prev = 0
		}

		if total > prev {
			events = append(events, auth.SecurityEvent{Kind: [2]string{"host_drop", "vpn_drop"}[i], Count: total - prev})
		}
	}

	p.auth.Audit(events...)
}

func (p *Panel) notifySecurityEvent(e auth.SecurityEvent) {
	if !p.protection.notifications.Load().enabled(e.Kind) {
		return
	}

	text := "Netaro · " + e.Kind
	if e.IP != "" {
		text += " · " + e.IP
	}

	if e.Rule != "" {
		text += fmt.Sprintf(" · %s · %d", e.Rule, e.Port)
	}

	if e.Until > 0 {
		text += " · " + time.Unix(e.Until, 0).UTC().Format(time.RFC3339)
	}

	p.addEvent("security."+e.Kind, keyWarn, text)
}

func (p *Panel) collectFirewallLog(ctx context.Context, now int64) {
	g := &p.protection

	since := max(g.logSince, now-30)
	if since >= now {
		return
	}

	args := []string{journalCommand, "-k", "--no-pager", "-o", "cat", "-n", "256", "--since", fmt.Sprintf("@%d", since), "--until", fmt.Sprintf("@%d.999999", now-1), "--grep", "netaro:"}
	if p.cfg.Discovery.Managed || p.cfg.Discovery.Mode == awg.TargetContainer && !p.cfg.Discovery.HostLocal {
		args = nscmd.Enter(1, nscmd.Native, args...)
	}

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	raw, err := nscmd.Run(job, "", args...)

	cancel()

	if err == nil {
		p.auth.Audit(firewallEvents(raw)...)
	}

	g.logSince = now
}

func (a *alertSettings) enabled(kind string) bool { return a != nil && (*a)[kind] }

func firewallEvents(raw string) []auth.SecurityEvent {
	var events []auth.SecurityEvent

	for line := range strings.SplitSeq(raw, "\n") {
		m := firewallLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}

		addr, err := netip.ParseAddr(m[2])
		if err != nil {
			continue
		}

		e := auth.SecurityEvent{IP: addr.String(), Kind: "firewall_ip", Rule: m[1]}

		if port := firewallPort.FindStringSubmatch(line); port != nil {
			n, _ := strconv.ParseUint(port[1], 10, 16)
			e.Port = uint16(n)
		}

		events = append(events, e)
	}

	return events
}
