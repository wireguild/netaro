package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	protectionFile     = "gateway-protection.json"
	protectionConfirm  = "confirm"
	protectionRollback = "rollback"
	protectionUnban    = "unban"
	protectionNotify   = "notify"
)

type protectionRecord struct {
	PreviewReceipt string `json:",omitempty"`
	Port           int
	Policy         protection.Policy
	Revision       string
	Cleared        map[string]int64
	Bans           []protection.Ban
}

type gatewayProtection struct {
	notifications atomic.Pointer[alertSettings]
	logSince      int64
	ports         []string
	portsComplete bool
	portsAt       time.Time
	drops         dropSample
	ssh           map[string]string
	checkedSSH    time.Time
	sync.Mutex
	record                             protectionRecord
	loaded                             bool
	trialReceipt                       string
	trial                              *protection.Policy
	deadline                           int64
	token, applied, warning, initiator string
}

type protectionCommand struct {
	Action, Revision, Token, IP string
	Policy                      *protection.Policy
	Notify                      map[string]bool
}

// BootProtection restores the confirmed host policy before Docker starts.
func BootProtection(ctx context.Context, db *sql.DB) error {
	p := &Panel{db: db}
	if err := p.loadProtection(); err != nil {
		return err
	}

	rec := p.protection.record
	if !rec.Policy.Enabled {
		return nil
	}

	port, err := awg.ManagedVPNPort(ctx, db)
	if errors.Is(err, sql.ErrNoRows) {
		port = rec.Port
	} else if err != nil {
		return err
	}

	return protection.Boot(ctx, nscmd.Run, port, p.protection.plan())
}

// ResetProtection is for the host console with the VPN manager stopped.
func ResetProtection(ctx context.Context, db *sql.DB) error {
	p := &Panel{db: db}

	rec := protectionRecord{Policy: protection.Default(), Revision: data.Token(16)}
	if err := p.runtimeStorage().WriteJSON(protectionFile, rec); err != nil {
		return err
	}

	if err := protection.Remove(ctx, nscmd.Run, protection.Network{}); err != nil {
		return err
	}

	auth.AuditRecovery(db)

	return nil
}

func (g *gatewayProtection) plan() protection.Plan {
	return protection.Plan{Current: g.record.Policy, Trial: g.trial, Deadline: g.deadline, Bans: g.record.Bans}
}

func (g *gatewayProtection) canConfirm(r *http.Request) bool {
	return sessionValue(r) != "" && g.initiator != configTag("session", sessionValue(r))
}

func (p *Panel) loadProtection() error {
	g := &p.protection
	if g.loaded {
		return nil
	}

	var rec protectionRecord

	err := p.runtimeStorage().ReadJSON(protectionFile, &rec)
	if errors.Is(err, os.ErrNotExist) {
		rec = protectionRecord{Policy: protection.Default(), Revision: keyInitial}
		if port, err := strconv.ParseUint(p.cfg.Port, 10, 16); err == nil && port > 0 && int(port) != rec.Policy.SSHPort && !net.ParseIP(p.cfg.Host).IsLoopback() {
			rec.Policy.PanelPort = int(port)
		}
	} else if err != nil {
		return err
	}

	if err := rec.Policy.Validate(); err != nil {
		return err
	}

	if rec.Cleared == nil {
		rec.Cleared = map[string]int64{}
	}

	alerts := alertSettings(rec.Policy.Notify)
	g.notifications.Store(&alerts)
	g.record = rec
	g.loaded = true

	return nil
}

func (p *Panel) protectionNetwork(n network) (protection.Network, error) {
	if n.target == nil || n.config == nil {
		return protection.Network{}, errVPNServerUnavailable
	}

	out := protection.Network{Subnets: []netip.Prefix{n.config.Network(), n.config.IPv6Network()}, Interface: n.target.Interface, Identity: n.target.ContainerID, Port: n.config.Port(), Peers: map[string][]netip.Addr{}, DNS: data.Bool(p.store.Revision().Field(keySettings, keyPanelDNS))}
	if n.target.Kind == awg.TargetContainer {
		out.PID = n.target.PID
		if out.PID <= 0 {
			return out, errVPNServerUnavailable
		}
	}

	for _, peer := range n.config.Peers {
		if peer.Enabled {
			out.Peers[peerID(peer.Key)] = []netip.Addr{peer.IP(), peer.IPv6()}
		}
	}

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out, err
	}

	for _, addr := range addrs {
		if prefix, e := netip.ParsePrefix(addr.String()); e == nil {
			out.Local = append(out.Local, prefix.Addr())
		}
	}

	return out, nil
}

func (p *Panel) installProtection(ctx context.Context, n network, next, prev protection.Plan) error {
	g := &p.protection

	nw, err := p.protectionNetwork(n)
	if err != nil {
		return err
	}

	if next.Current.Isolate || next.Trial != nil && next.Trial.Isolate {
		if err := gatewayNetworks(ctx, n, &nw); err != nil {
			return err
		}
	}

	if next.Trial != nil && next.Trial.VPNOnly && !next.Trial.CanManage(nw) {
		return invalid("err.bad_value", "Access")
	}

	tag := configTag("protection", []any{nw, next})
	if tag == g.applied {
		return nil
	}

	now := time.Now().Unix()
	if p.cfg.Discovery.Demo || n.target.Kind == awg.TargetDemo {
		_, err = next.Compile(nw, now)
	} else {
		err = protection.Apply(ctx, nscmd.Run, nw, next, prev, now)
	}

	if err != nil {
		g.applied = ""
		return err
	}

	g.drops.totals = [2]uint64{}
	g.applied = tag

	return nil
}

func (p *Panel) syncProtection(ctx context.Context, n network) error {
	g := &p.protection
	g.Lock()
	defer g.Unlock()

	if err := p.loadProtection(); err != nil {
		return err
	}

	if g.record.Revision == keyInitial && g.trial == nil {
		return nil
	}

	return p.installProtection(ctx, n, g.plan(), g.plan())
}

func (p *Panel) removeProtection(ctx context.Context) error {
	g := &p.protection
	g.Lock()
	defer g.Unlock()

	if err := p.loadProtection(); err != nil {
		return err
	}

	if p.cfg.Discovery.Demo || g.record.Revision == keyInitial && g.trial == nil {
		return nil
	}

	var nw protection.Network
	if t, err := p.findTarget(ctx); err == nil && t.Kind == awg.TargetContainer {
		nw.PID = t.PID
	}

	return protection.Remove(ctx, nscmd.Run, nw)
}

func (p *Panel) watchProtection(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := p.refreshProtection(ctx, now.Unix()); err != nil {
				slog.WarnContext(ctx, "gateway protection", slog.Any("error", err))
			}
		}
	}
}

func (p *Panel) expireTrial(now int64) {
	g := &p.protection
	if g.trial != nil && now >= g.deadline {
		g.trial = nil
		g.token = ""
		g.trialReceipt = ""
		g.deadline = 0
		g.applied = ""

		p.auth.Audit(auth.SecurityEvent{Kind: "trial_expired"})
		p.addEvent("protection", keyInfo, "Protection trial expired. Previous policy restored.")
	}
}

func (p *Panel) refreshProtection(ctx context.Context, now int64) error {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	n := p.current()
	g := &p.protection
	g.Lock()
	defer g.Unlock()

	if err := p.loadProtection(); err != nil {
		return err
	}

	p.expireTrial(now)
	p.sampleDrops(ctx, n, time.Unix(now, 0))

	policy := g.record.Policy
	if policy.Enabled && policy.LogDrops && !p.cfg.Discovery.Demo {
		p.collectFirewallLog(ctx, now)
	}

	if !policy.Enabled || !policy.AutoBan || g.trial != nil || p.cfg.Discovery.Demo {
		g.warning = ""
		return nil
	}

	args := []string{journalCommand, "--no-pager", "-o", "short-unix", "-n", "4096", "--since", fmt.Sprintf("@%d", now-int64(policy.Lookback())), "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"}
	if p.cfg.Discovery.Managed || p.cfg.Discovery.Mode == awg.TargetContainer && !p.cfg.Discovery.HostLocal {
		args = nscmd.Enter(1, nscmd.Native, args...)
	}

	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	raw, err := nscmd.Run(job, "", args...)
	if err != nil {
		if g.warning == "" {
			p.auth.Audit(auth.SecurityEvent{Kind: "journal_error"})
		}

		g.warning = journalCommand

		return err
	}

	if g.warning != "" {
		p.auth.Audit(auth.SecurityEvent{Kind: "journal_ready"})
	}

	g.warning = ""

	bans := protection.Failures(raw, policy, now, g.record.Cleared)
	for _, b := range g.record.Bans {
		if len(bans) < protection.MaxBans && b.Until > now && !slices.ContainsFunc(bans, func(x protection.Ban) bool { return x.IP == b.IP }) {
			bans = append(bans, b)
		}
	}

	if slices.Equal(bans, g.record.Bans) {
		return nil
	}

	rec := g.record

	rec.Bans = bans
	if err := p.saveProtection(ctx, n, rec); err != nil {
		return err
	}

	p.addEvent("protection", keyInfo, fmt.Sprintf("Active SSH bans: %d", len(bans)))

	return nil
}

func (p *Panel) saveProtection(ctx context.Context, n network, rec protectionRecord) error {
	g := &p.protection
	prev := g.plan()

	next := protection.Plan{Current: rec.Policy, Bans: rec.Bans}
	if err := p.installProtection(ctx, n, next, prev); err != nil {
		return err
	}

	rec.Port = n.config.Port()
	if err := p.runtimeStorage().WriteJSON(protectionFile, rec); err != nil {
		return errors.Join(err, p.installProtection(context.WithoutCancel(ctx), n, prev, next))
	}

	p.auth.Audit(banEvents(g.record, rec, time.Now().Unix(), isClusterRequest(ctx))...)
	alerts := alertSettings(rec.Policy.Notify)
	g.notifications.Store(&alerts)
	g.record = rec
	g.trial = nil
	g.token = ""
	g.trialReceipt = ""
	g.deadline = 0

	return nil
}

func (p *Panel) protectionAPI(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if r.URL.RawQuery != "" {
		return 0, nil, invalid("err.bad_value", "query")
	}

	var cmd protectionCommand

	if r.Method == http.MethodPost {
		v, err := v1Decode[protectionCommand](w, r, 128<<10, true)
		if err != nil {
			return 0, nil, err
		}

		cmd = v
	}

	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	n := p.current()
	g := &p.protection
	g.Lock()
	defer g.Unlock()

	if err := p.loadProtection(); err != nil {
		return 0, nil, err
	}

	now := time.Now().Unix()
	p.expireTrial(now)

	if r.Method == http.MethodPost {
		if cmd.Action == protectionConfirm && (!g.canConfirm(r) || g.trial != nil && g.trial.VPNOnly && !p.vpnProof(r.Context(), n)) {
			return 0, nil, problem(http.StatusForbidden, "err.unauthorized")
		}

		if err := p.applyProtectionCommand(r.Context(), n, cmd, now); err != nil {
			return 0, nil, err
		}

		if cmd.Action == protection.ActionPreview {
			g.initiator = configTag("session", sessionValue(r))

			g.trialReceipt = ""
			if isClusterRequest(r.Context()) {
				g.trialReceipt = protection.PreviewReceipt(r.Header.Get(httpserver.IdempotencyKeyHeader))
			}
		}

		if cmd.Action != protectionUnban {
			event := auth.SecurityEvent{Kind: cmd.Action, IP: r.RemoteAddr, ViaMaster: isClusterRequest(r.Context())}
			if cmd.Action == protection.ActionPreview {
				event.Until = g.deadline
			}

			p.auth.Audit(event)
		}

		p.addEvent("protection", keyInfo, "Server protection: "+cmd.Action)
	}

	peers := []data.Object{}

	port := 0
	if n.config != nil {
		port = n.config.Port()
		for _, peer := range n.config.Peers {
			peers = append(peers, data.Object{"id": peerID(peer.Key), keyName: data.String(n.names[peer.Key][keyTableClientName]), "ip": peer.IP().String(), keyEnabled: peer.Enabled})
		}
	}

	if r.Method == http.MethodGet && !p.cfg.Discovery.Demo && time.Since(g.checkedSSH) > time.Minute {
		g.ssh = p.sshSettings(r.Context())
		g.checkedSSH = time.Now()
	}

	if time.Since(g.portsAt) > 15*time.Second || cmd.Action == protection.ActionPreview {
		g.ports, g.portsComplete = p.inspectPorts(r.Context())
		g.portsAt = time.Now()
	}

	w.Header().Set("Cache-Control", "no-store")

	rev := p.store.Revision()

	state := data.Object{keyDetected: gatewayIPs(n), "backupLast": data.Number(rev.Field(keySettings, "telegram", "backup_last")), keyUpdate: p.updateStatus()["available"], "dockerAllowed": data.Bool(rev.Field(keySettings, keyAllowDockerClients)), "ports": g.ports, "portsComplete": g.portsComplete, "counters": p.firewallStatus(r.Context()), "ssh": g.ssh, keyPolicy: g.record.Policy, keyRevision: g.record.Revision, "trial": g.trial, keyToken: g.token, "canConfirm": g.canConfirm(r) && (g.trial == nil || !g.trial.VPNOnly || p.vpnProof(r.Context(), n)), "remaining": max(0, g.deadline-now), "now": now, "bans": g.record.Bans, keyWarning: g.warning, keyPort: port, "peers": peers, keyDemo: p.cfg.Discovery.Demo}
	if isClusterRequest(r.Context()) {
		receipt := g.record.PreviewReceipt
		if g.trial != nil {
			receipt = g.trialReceipt
		}

		state["previewReceipt"] = receipt
	}

	return http.StatusOK, state, nil
}

// The caller holds the protection lock through the update and response snapshot.
func (p *Panel) applyProtectionCommand(ctx context.Context, n network, cmd protectionCommand, now int64) error {
	g := &p.protection
	if cmd.Revision != g.record.Revision || cmd.Token != g.token {
		return problem(http.StatusPreconditionFailed, web.OperationScopeChanged)
	}

	rec := g.record
	rec.Revision = data.Token(16)

	switch cmd.Action {
	case protectionNotify:
		if g.trial != nil || cmd.Policy != nil || cmd.Notify == nil {
			return invalid("err.bad_value", "Notify")
		}

		// Subscriptions never install a firewall plan or start a trial.
		rec.Policy.Notify = maps.Clone(cmd.Notify)
		if err := p.runtimeStorage().WriteJSON(protectionFile, rec); err != nil {
			return err
		}

		g.record = rec
		alerts := alertSettings(rec.Policy.Notify)
		g.notifications.Store(&alerts)
	case protection.ActionPreview:
		if g.trial != nil || cmd.Policy == nil || cmd.Policy.Validate() != nil {
			return invalid("err.bad_value", "Policy")
		}

		if index, hidden := cmd.Policy.ShadowedRule(now); cmd.Policy.Enabled && hidden {
			return invalid("err.bad_value", fmt.Sprintf("Policy.Rules[%d]", index))
		}

		next := g.plan()
		next.Trial = cmd.Policy

		const trialSeconds = int64(2 * time.Minute / time.Second)

		next.Deadline = now + trialSeconds
		if err := p.installProtection(ctx, n, next, g.plan()); err != nil {
			return err
		}

		g.trial = cmd.Policy
		g.token = data.Token(16)
		g.deadline = next.Deadline
	case protectionConfirm, protectionRollback, protectionUnban:
		if cmd.Action == protectionUnban {
			if g.trial != nil {
				return invalid("err.bad_value", "Token")
			}

			if err := rec.clearBan(cmd.IP, now); err != nil {
				return err
			}
		} else {
			if g.trial == nil {
				return problem(http.StatusConflict, web.OperationScopeChanged)
			}

			if cmd.Action == protectionConfirm {
				rec.Policy = *g.trial

				rec.PreviewReceipt = g.trialReceipt
				if !rec.Policy.AutoBan {
					rec.Bans = nil
				}
			}
		}

		if err := p.saveProtection(ctx, n, rec); err != nil {
			return err
		}
	default:
		return invalid("err.bad_value", "Action")
	}

	return nil
}

// Only expose global sshd switches. Match blocks can override these defaults.
func (p *Panel) sshSettings(ctx context.Context) map[string]string {
	args := []string{"/usr/sbin/sshd", "-T"}
	if p.cfg.Discovery.Managed || p.cfg.Discovery.Mode == awg.TargetContainer && !p.cfg.Discovery.HostLocal {
		args = nscmd.Enter(1, nscmd.Native, args...)
	}

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	raw, err := nscmd.Run(job, "", args...)
	if err != nil {
		return nil
	}

	settings := map[string]string{}

	for line := range strings.SplitSeq(raw, "\n") {
		k, v, _ := strings.Cut(line, " ")
		switch k {
		case "port", "passwordauthentication", "permitrootlogin", "pubkeyauthentication":
			settings[k] = v
		}
	}

	return settings
}

func (rec *protectionRecord) clearBan(address string, now int64) error {
	ip, err := netip.ParseAddr(address)
	if err != nil || !slices.ContainsFunc(rec.Bans, func(b protection.Ban) bool { return b.IP == ip }) {
		return invalid("err.bad_value", "IP")
	}

	rec.Bans = slices.DeleteFunc(slices.Clone(rec.Bans), func(b protection.Ban) bool { return b.IP == ip })

	const clearedBanRetentionSeconds = int64(8 * 24 * time.Hour / time.Second)

	rec.Cleared = maps.Clone(rec.Cleared)
	for k, t := range rec.Cleared {
		if t < now-clearedBanRetentionSeconds {
			delete(rec.Cleared, k)
		}
	}

	rec.Cleared[ip.String()] = now

	return nil
}
