package panel

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
)

func TestSecurityBanEvents(t *testing.T) {
	a := protection.Ban{IP: netip.MustParseAddr("192.0.2.1"), Until: 100}
	b := protection.Ban{IP: netip.MustParseAddr("2001:db8::1"), Until: 300}
	old := protectionRecord{Policy: protection.Default(), Bans: []protection.Ban{a}}
	next := protectionRecord{Policy: old.Policy, Bans: []protection.Ban{b}}
	changes := banEvents(old, next, 101, false)
	if len(changes) != 2 || changes[0].Kind != "ssh_ban" || changes[0].IP != b.IP.String() || changes[0].Count != 5 || changes[0].Until != 300 || changes[1].Kind != "ssh_expired" {
		t.Fatal(changes)
	}
	if len(banEvents(next, next, 101, false)) != 0 {
		t.Fatal("duplicate ban")
	}
	cleared := protectionRecord{Cleared: map[string]int64{b.IP.String(): 102}}
	changes = banEvents(next, cleared, 102, true)
	if len(changes) != 1 || changes[0].Kind != "ssh_unban" || !changes[0].ViaMaster {
		t.Fatal(changes)
	}
}

func TestSecurityJournalAPI(t *testing.T) {
	const path = "/secret/api/v1/server/protection/events"
	c := testPanelClient{panel: openDemoPanel(t)}
	c.do(t, "GET", path, nil, 401)
	c.do(t, "POST", "/secret/api/v1/session", data.Object{"password": "wrong-fixture-value"}, 403)
	c.login(t)
	c.do(t, "POST", path, data.Object{}, 405)
	res := c.do(t, "GET", path, nil, 200)
	for _, secret := range []string{"wrong-fixture-value", "native-demo", c.session.Value} {
		if strings.Contains(res.Body.String(), secret) {
			t.Fatal("sensitive value in journal")
		}
	}
	items := data.Rows(decodePanelResponse(t, res)["items"])
	if len(items) != 2 || items[0]["kind"] != "panel_login" || items[1]["kind"] != "login_failed" {
		t.Fatal(items)
	}
}
func TestSecurityCounters(t *testing.T) {
	total, err := droppedPackets(`{"nftables":[{"metainfo":{}},{"rule":{"expr":[{"counter":{"packets":4,"bytes":44}},{"drop":null}]}},{"rule":{"expr":[{"counter":{"packets":6}}]}}]}`)
	if err != nil || total != 10 {
		t.Fatal(total, err)
	}
}

func TestFirewallLog(t *testing.T) {
	events := firewallEvents("netaro:rule-12 IN=eth0 SRC=2001:db8::1 DST=2001:db8::2 PROTO=TCP DPT=1234\nother SRC=192.0.2.1 ")
	if len(events) != 1 || events[0].Rule != "rule-12" || events[0].Port != 1234 {
		t.Fatal(events)
	}
}

func TestSecuritySettingsApproval(t *testing.T) {
	const base = "/secret/api/v1/system/security/"
	c := testPanelClient{panel: openDemoPanel(t)}
	c.login(t)
	cfg := data.Map(decodePanelResponse(t, c.do(t, "GET", base+"access", nil, 200))["policy"])
	cfg["Confirm"] = true
	cfg["Minutes"] = 15
	challenge := decodePanelResponse(t, c.do(t, "POST", base+"access", cfg, 428))
	c.do(t, "POST", base+"reconfirm", data.Object{"Password": "native-demo", "Scope": challenge["scope"]}, 200)
	cfg["Minutes"] = 30
	c.do(t, "POST", base+"access", cfg, 428)
	cfg["Minutes"] = 15
	c.do(t, "POST", base+"access", cfg, 200)
	c.do(t, "POST", base+"access", cfg, 428)
	a := c.panel.auth
	policy := a.Access()
	if !policy.Confirm || policy.Minutes != 15 {
		t.Fatal(policy)
	}
	policy.RequireTOTP = true
	if a.SetAccess(policy, "192.0.2.1") == nil {
		t.Fatal("missing enrollment")
	}
	policy.RequireTOTP = false
	policy.VPNOnly = true
	policy.VPN = []string{"192.0.2.0/24"}
	policy.APIFailures = 2
	if a.SetAccess(policy, "198.51.100.1") == nil || a.SetAccess(policy, "192.0.2.1") != nil || a.PermitBrowser("198.51.100.1") {
		t.Fatal("VPN policy")
	}
	a.FailedBrowser("192.0.2.1", false)
	if !a.PermitBrowser("192.0.2.1") {
		t.Fatal("early lock")
	}
	a.FailedBrowser("192.0.2.1", false)
	if a.PermitBrowser("192.0.2.1") || !a.PermitBrowser("192.0.2.2") {
		t.Fatal("lock scope")
	}
}
