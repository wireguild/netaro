package panel

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
)

func TestProtectionLifecycle(t *testing.T) {
	p := openDemoPanel(t)
	c := testPanelClient{panel: p}
	const path = "/secret/api/v1/server/protection"
	c.do(t, "GET", path, nil, 401)
	c.login(t)
	get := func() data.Object { return decodePanelResponse(t, c.do(t, "GET", path, nil, 200)) }
	first := get()
	if data.Bool(data.Map(first["policy"])["Enabled"]) {
		t.Fatal(first)
	}
	policy := protection.Default()
	policy.Enabled = true
	policy.Isolate = true
	policy.DenyVPN = []string{"192.0.2.1"}
	policy.DenyPanel = []string{"2001:db8::1"}
	policy.Rules = []protection.Rule{{Protocol: "both", Port: 53, Family: "ip6", Destination: "2001:db8::1"}}
	trial := data.Object{"Action": "preview", "Policy": policy, "Revision": first["revision"]}
	state := decodePanelResponse(t, c.do(t, "POST", path, trial, 200))
	if data.String(state["token"]) == "" || data.Bool(state["canConfirm"]) {
		t.Fatal(state)
	}
	c.do(t, "POST", path, trial, 412)
	confirm := data.Object{"Action": "confirm", "Token": state["token"], "Revision": first["revision"]}
	c.do(t, "POST", path, confirm, 403)
	other := testPanelClient{panel: p}
	other.login(t)
	other.do(t, "POST", path, confirm, 200)
	var saved protectionRecord
	if err := p.runtimeStorage().ReadJSON(protectionFile, &saved); err != nil || !saved.Policy.Isolate {
		t.Fatal(err, saved)
	}
	if len(saved.Policy.DenyVPN) != 1 || len(saved.Policy.DenyPanel) != 1 || len(saved.Policy.Rules) != 1 || saved.Policy.Rules[0].Destination != "2001:db8::1" {
		t.Fatal("address restrictions lost on confirmation")
	}
	trial["Revision"] = saved.Revision
	trial["Policy"] = protection.Default()
	other.do(t, "POST", path, trial, 200)
	p.protection.deadline = 1
	if result := get(); result["trial"] != nil || !data.Bool(data.Map(result["policy"])["Isolate"]) {
		t.Fatal(result)
	}
}

func TestProtectionNotifications(t *testing.T) {
	p := openDemoPanel(t)
	c := testPanelClient{panel: p}
	c.login(t)
	const path = "/secret/api/v1/server/protection"
	first := decodePanelResponse(t, c.do(t, "GET", path, nil, 200))
	cmd := data.Object{"Action": "notify", "Revision": first["revision"], "Notify": data.Object{"ssh_ban": true}}
	state := decodePanelResponse(t, c.do(t, "POST", path, cmd, 200))
	if state["trial"] != nil || state["token"] != "" || !p.protection.notifications.Load().enabled("ssh_ban") {
		t.Fatal("notification change did not take effect immediately", state)
	}
	var saved protectionRecord
	if err := p.runtimeStorage().ReadJSON(protectionFile, &saved); err != nil || !saved.Policy.Notify["ssh_ban"] || saved.Revision != state["revision"] {
		t.Fatal(err, saved)
	}
	c.do(t, "POST", path, cmd, 412)
	cmd["Revision"] = state["revision"]
	cmd["Notify"] = data.Object{}
	cmd["Policy"] = protection.Policy{Enabled: true}
	c.do(t, "POST", path, cmd, 400)
	delete(cmd, "Policy")
	state = decodePanelResponse(t, c.do(t, "POST", path, cmd, 200))
	if p.protection.notifications.Load().enabled("ssh_ban") || data.Bool(data.Map(state["policy"])["Enabled"]) {
		t.Fatal("clearing notifications changed protection or left alerts enabled")
	}
	trial := data.Object{"Action": "preview", "Revision": state["revision"], "Policy": protection.Default()}
	active := decodePanelResponse(t, c.do(t, "POST", path, trial, 200))
	cmd["Revision"], cmd["Token"] = active["revision"], active["token"]
	c.do(t, "POST", path, cmd, 400)
}

func TestClusterPreviewReceipt(t *testing.T) {
	p := openDemoPanel(t)
	call := func(session, key string, cmd any) data.Object {
		t.Helper()
		a := cluster.Action{Method: "GET", Path: "v1/server/protection", Session: session, RequestKey: key}
		if cmd != nil {
			a.Method = "POST"
			a.Body, _ = json.Marshal(cmd)
		}
		result := p.clusterAction(t.Context(), a)
		var state data.Object
		if result.Code != 200 || json.Unmarshal(result.Body, &state) != nil {
			t.Fatalf("protection returned %d", result.Code)
		}
		return state
	}
	initial := call("one", "", nil)
	policy := protection.Default()
	policy.Enabled = true
	preview := data.Object{"Action": "preview", "Policy": policy, "Revision": initial["revision"]}
	call("one", "first", preview)
	state := call("one", "", nil)
	receipt := protection.PreviewReceipt("first")
	if state["previewReceipt"] != receipt || state["canConfirm"] != false {
		t.Fatal("missing receipt or initiator can confirm")
	}
	call("two", "", data.Object{"Action": "confirm", "Token": state["token"], "Revision": initial["revision"]})
	saved := call("one", "", nil)
	if saved["previewReceipt"] != receipt || saved["trial"] != nil {
		t.Fatal("confirmed receipt lost")
	}
	preview["Revision"] = saved["revision"]
	call("one", "second", preview)
	if call("one", "", nil)["previewReceipt"] != protection.PreviewReceipt("second") {
		t.Fatal("new trial reused receipt")
	}
	p.protection.deadline = 1
	if call("one", "", nil)["previewReceipt"] != receipt {
		t.Fatal("expired trial retained receipt")
	}
}
