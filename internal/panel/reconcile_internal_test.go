package panel

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/router/policy"
)

func TestReconcileReloadsConfigOnRequest(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.Interval = time.Hour
	p.cfg.TLSMode = "selfsigned"
	tlsConfig, err := p.tls.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := certificates.SelfSigned(p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, certificates.SettingsFile), data.Object{
		"source": certificates.Custom, "cert": string(cert), "key": string(key),
	}); err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, "state.json"), data.Object{
		"routing": data.Object{"default": policy.OutboundBlock},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.loop(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	p.RequestReload()

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(4 * time.Second)
	defer timeout.Stop()
	dst := netip.MustParseAddr("198.51.100.25")
	for {
		if outbound, _ := p.current().plan.Trace("", "", dst); outbound == policy.OutboundBlock {
			break
		}
		select {
		case <-ticker.C:
		case <-timeout.C:
			t.Fatal("routing policy was not applied after the reload request")
		}
	}
	pair, err := tlsConfig.GetCertificate(nil)
	expected, _ := pem.Decode(cert)
	if err != nil || pair == nil || !bytes.Equal(pair.Certificate[0], expected.Bytes) {
		t.Fatalf("existing TLS config did not return the reloaded certificate: %v", err)
	}
}

func TestReconcileAppliesTrafficQuotasWithoutChangingSettings(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	peer := client.addPeer(t, "private policy")
	rule := func() data.Object {
		return data.Object{"id": "test", "lists": []string{"testnet"}, "outbound": "direct", "quota": 10, "quota_action": "block"}
	}
	if err := p.store.Update(func(state data.Object) error {
		state["lists"] = []any{data.Object{"id": "testnet", "kind": "manual", "source": "198.51.100.0/24"}}
		state["upstreams"] = []any{data.Object{"id": "exit", "num": 1, "config": "socks5://127.0.0.1:1080", "quota": 10, "quota_action": "block"}}
		data.Map(state["routing"])["rules"] = []any{rule()}
		data.Map(state["clients"])[peer] = data.Object{"rules_mode": policy.RulesCustom, "rules": []any{rule()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	totals := data.Object{"months": data.Object{month(): []int{4, 6}}}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, trafficFile), data.Object{
		"outs":  data.Object{"exit": totals},
		"rules": data.Object{"test": totals},
	}); err != nil {
		t.Fatal(err)
	}

	p.Reconcile(t.Context())
	n := p.current()
	if n.issue != nil {
		t.Fatal(n.issue)
	}
	if !n.plan.Exits["exit"].Up || n.plan.Resolve("exit") != n.plan.Resolve(policy.OutboundBlock) {
		t.Error("healthy exit did not switch to its quota action")
	}
	dst := netip.MustParseAddr("198.51.100.25")
	if got, _ := n.plan.Trace("", "", dst); got != policy.OutboundBlock {
		t.Errorf("global rule at quota routes to %q", got)
	}
	if len(n.config.Peers) != 1 {
		t.Fatalf("expected one peer, got %d", len(n.config.Peers))
	}
	if got, _ := n.plan.Trace(n.config.Peers[0].IP().String(), "", dst); got != policy.OutboundDirect {
		t.Errorf("private rule with the same ID routes to %q", got)
	}
	state := p.store.Snapshot()
	if state["runtime_server_engine"] != nil || state["runtime_rule_usage"] != nil ||
		data.Find(state["upstreams"], "exit")["over_quota"] != nil {
		t.Error("runtime observations leaked into saved settings")
	}
}

func TestRoutingKeepsQuotaActionsWhenTrafficHistoryCannotBeRead(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.store.Update(func(state data.Object) error {
		state["lists"] = []any{data.Object{"id": "testnet", "kind": "manual", "source": "198.51.100.0/24"}}
		state["upstreams"] = []any{data.Object{"id": "exit", "num": 1, "config": "socks5://127.0.0.1:1080", "quota": 10, "quota_action": "block"}}
		data.Map(state["routing"])["rules"] = []any{
			data.Object{"id": "test", "lists": []string{"testnet"}, "outbound": "direct", "quota": 10, "quota_action": "block"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	trafficPath := filepath.Join(p.cfg.DataDir, trafficFile)
	writeTotals := func(used int) {
		t.Helper()
		totals := data.Object{"months": data.Object{month(): []int{used, 0}}}
		if err := datafile.Write(trafficPath, data.Object{
			"outs":  data.Object{"exit": totals},
			"rules": data.Object{"test": totals},
		}); err != nil {
			t.Fatal(err)
		}
	}
	dst := netip.MustParseAddr("198.51.100.25")
	check := func(t *testing.T, n network, blocked bool) {
		t.Helper()
		if n.issue != nil {
			t.Fatal(n.issue)
		}
		if got, _ := n.plan.Trace("", "", dst); (got == policy.OutboundBlock) != blocked {
			t.Errorf("rule resolves to %q, want blocked=%v", got, blocked)
		}
		if got := n.plan.Resolve("exit") == n.plan.Resolve(policy.OutboundBlock); got != blocked {
			t.Errorf("exit blocked=%v, want %v", got, blocked)
		}
	}

	writeTotals(10)
	p.Reconcile(t.Context())
	check(t, p.current(), true)
	if err := os.WriteFile(trafficPath, []byte(`{"rules":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("scheduled reconciliation", func(t *testing.T) {
		p.Reconcile(t.Context())
		check(t, p.current(), true)
	})
	t.Run("panel views", func(t *testing.T) {
		client := &testPanelClient{panel: p}
		client.login(t)
		view := func(section string) data.Object {
			return decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/"+section, nil, http.StatusOK))
		}
		rule := data.Find(data.Map(view("routing")["routing"])["rules"], "test")
		exit := data.Find(view("exits")["upstreams"], "exit")
		if rule["quota_hit"] != month() || exit["over_quota"] != true {
			t.Errorf("quota markers missing after a read error: rule=%v exit=%v", rule["quota_hit"], exit["over_quota"])
		}
	})
	t.Run("configuration reload", func(t *testing.T) {
		n, err := p.applyReloadRouting(t.Context(), p.config(), p.store.Snapshot(), p.current())
		if err != nil {
			t.Fatal(err)
		}
		check(t, n, true)
	})
	writeTotals(5)
	p.Reconcile(t.Context())
	check(t, p.current(), false)
}

func TestReloadRejectsMixedRevisions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netaro.conf")
	writeConfig := func(base, extra string) {
		t.Helper()
		raw := "DRY_RUN=1\nDATA_DIR=" + filepath.Join(dir, "data") + "\nPANEL_BASE_PATH=" + base + "\n" + extra
		if err := atomicfile.Write(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig("/before", "")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(cfg.DataDir, "state.json")
	routing := func(text string) {
		t.Helper()
		if err := atomicfile.Write(statePath, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	routing(`{"routing":{"default":"block"}}`)
	if err := p.reloadConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertActive := func(base, outbound string) {
		t.Helper()
		if got := p.config().Base; got != base {
			t.Errorf("active base = %q, want %q", got, base)
		}
		policy := data.Map(p.store.Snapshot()["routing"])
		if got := policy["default"]; got != outbound {
			t.Errorf("active stored policy = %v, want %q", got, outbound)
		}
		current := p.current()
		if got := current.plan.Global.Default; got != outbound {
			t.Errorf("active applied policy = %q, want %q", got, outbound)
		}
		if want := routingTag(policy); current.routingRev != want {
			t.Errorf("applied policy revision = %q, want %q", current.routingRev, want)
		}
	}

	writeConfig("/after", "")
	routing(`{"routing":[]}`)
	if err := p.reloadConfig(t.Context()); err == nil {
		t.Fatal("accepted a malformed routing section")
	}
	assertActive("/before", "block")

	writeConfig("/after", "PANEL_PORT=not-a-port\n")
	routing(`{"routing":{"default":"direct"}}`)
	if err := p.reloadConfig(t.Context()); err == nil {
		t.Fatal("accepted malformed deployment settings")
	}
	assertActive("/before", "block")

	writeConfig("/after", "")
	if err := p.reloadConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertActive("/after", "direct")
}

func TestReloadInvalidTLSKeepsActiveCertificateAndRouting(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.TLSMode = "selfsigned"
	serving, err := p.tls.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	before, err := serving.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, "state.json"), data.Object{
		"routing": data.Object{"default": policy.OutboundBlock},
	}); err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, certificates.SettingsFile), data.Object{
		"source": certificates.Custom, "cert": "bad certificate", "key": "bad key",
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.reloadConfig(t.Context()); err == nil {
		t.Fatal("reload accepted an invalid TLS certificate")
	}
	after, err := serving.GetCertificate(nil)
	if err != nil || after != before {
		t.Fatalf("rejected reload changed the active TLS pair: %v", err)
	}
	if active := p.store.Snapshot()["routing"]; data.Map(active)["default"] != policy.OutboundDirect {
		t.Fatalf("rejected TLS update changed routing: %v", active)
	}
}

func TestReloadPasswordFailureRestoresRouting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netaro.conf")
	writeConfig := func(password string) {
		t.Helper()
		raw := "DRY_RUN=1\nDATA_DIR=" + dir + "\nPANEL_HOST=127.0.0.1\nPANEL_PASSWORD=" + password + "\n"
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeConfig("initial-demo-password")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}

	p.Reconcile(t.Context())
	writeConfig("changed-demo-password")
	if err := datafile.Write(filepath.Join(dir, "state.json"), data.Object{
		"routing": data.Object{"default": policy.OutboundBlock},
	}); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(dir, "bound-sessions.json")
	if err := os.Remove(sessions); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sessions, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := p.reloadConfig(t.Context()); err == nil || !strings.Contains(err.Error(), "bound-sessions.json") {
		t.Fatalf("reload error = %v, want a session storage failure", err)
	}

	// The panel snapshot alone cannot tell whether the routing engine rolled back.
	engineDefault := reflect.ValueOf(p.routes).Elem().FieldByName("last").FieldByName("Global").FieldByName("Default").String()
	if panelDefault := p.current().plan.Global.Default; engineDefault != policy.OutboundDirect || panelDefault != policy.OutboundDirect {
		t.Errorf("engine default = %q, panel default = %q, want direct on both", engineDefault, panelDefault)
	}
	if p.config().Password != cfg.Password {
		t.Error("rejected reload changed the active password")
	}
}

func TestReloadKeepsConfiguredClientNames(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Original")
	state := p.store.Snapshot()
	state[keyClientNames] = data.Object{key: "Renamed"}
	n, err := p.applyReloadRouting(t.Context(), p.config(), state, p.current())
	if err != nil {
		t.Fatal(err)
	}
	if n.names[key]["clientName"] != "Renamed" || len(n.clientAddresses) != 1 || n.clientAddresses[0].sortName != "renamed" {
		t.Fatal("routing reload lost the configured client name or catalogue order")
	}
}
